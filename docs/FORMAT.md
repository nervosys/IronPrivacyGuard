# IPG native format v1

This is an experimental protocol specification, not an OpenPGP profile. All
artifacts are UTF-8 JSON with strict fields, generated schemas from `ipg schema`,
and an exact versioned `format` discriminator. Cryptographic byte fields use hex;
fixed-length fields must be lowercase. Unknown versions, suites and KDFs fail.

Define `frame(domain, fields)` as the UTF-8 bytes of the domain followed, for each
field, by its unsigned 64-bit big-endian byte length and then its exact bytes.
Domains below do not contain a trailing NUL or newline.

## Identity suites

Every identity belongs to exactly one suite, named by its public-key `format`.
Envelopes, signatures and certificates name the matching suite or algorithm, and
any mismatch fails. IPG never infers a suite from lengths or substitutes one.

| Public format | Keys | Envelope suite | Signature algorithm | Private keys |
| --- | --- | --- | --- | --- |
| `ipg-public-v1` | X25519, Ed25519 | `x25519-hkdf-sha256-chacha20poly1305` | `ed25519` | `ipg-secret-v1` software file |
| `ipg-public-hybrid-v1` | ML-KEM-768 + X25519, Ed25519 + ML-DSA-65 | `mlkem768-x25519-hkdf-sha256-chacha20poly1305` | `ed25519-mldsa65` | `ipg-secret-hybrid-v1` software file |
| `ipg-public-p384-v1` | P-384 ECDH, P-384 ECDSA | `p384-x963kdf-sha384-aes256gcm` | `ecdsa-p384-sha384` | PKCS#11 token, via `ipg-pkcs11-key-v1` |
| `ipg-public-mlkem1024-p384-v1` | MLKEM1024-P384, P-384 ECDSA + ML-DSA-87 | `mlkem1024-p384-hkdf-sha384-aes256gcm` | `ecdsa-p384-mldsa87` | `ipg-secret-mlkem1024-p384-v1` software file |

The P-384 suite exists because hardware tokens and HSMs widely support NIST P-384
with FIPS-approved mechanisms, while Curve25519 support in PKCS#11 is sparse. Its
sections below describe only the differences from v1 framing.

## Public identity: ipg-public-v1

Fields: `format`, `encryption_key`, `signing_key`, `fingerprint`.

Generate 64 OS-random bytes: first 32 are the X25519 private input, last 32 are an
independent Ed25519 seed. Derive each 32-byte public key with IronCrypto.

Fingerprint = lowercase hex of SHA-256 of
`frame("IPG identity v1", [raw encryption public key, raw signing public key])`.
The full 256-bit fingerprint is required, not a truncated key ID. It binds the
two public keys, not a name, email address, organization, validity period or
identity-provider claim.

## Public identity: ipg-public-p384-v1

Fields: `format`, `encryption_key`, `signing_key`, `fingerprint`, as in v1.

Both keys are 97-byte SEC1 uncompressed P-384 points (`04 || X || Y`), 194 lowercase
hex characters. Compressed points, the identity and off-curve points are rejected.
P-384 has cofactor one, so on-curve points are in the prime-order group.

Fingerprint = lowercase hex of SHA-384 of
`frame("IPG identity p384 v1", [encryption point, signing point])`: 48 bytes, 96 hex
characters, as CNSA 1.0 expects for P-384. `ipg-public-v1` keeps 32-byte SHA-256
fingerprints for compatibility. Every fingerprint field accepts either length and
pins compare exactly, so the two never mix. The domain differs from v1, so equal
key bytes cannot collide across suites.

## Public identity: ipg-public-hybrid-v1

Fields as in v1. `encryption_key` is the 1184-byte ML-KEM-768 encapsulation key
followed by the 32-byte X25519 public key (1216 bytes, 2432 hex characters).
`signing_key` is the 32-byte Ed25519 key followed by the 1952-byte ML-DSA-65 key
(1984 bytes). The encapsulation key must pass the FIPS 203 modulus check.
Fingerprint = SHA-384 of `frame("IPG identity hybrid v1", [encryption_key bytes,
signing_key bytes])`, 48 bytes.

The suite adds post-quantum confidentiality and composite post-quantum signatures.

### Composite signatures: ed25519-mldsa65

Hybrid identities sign every content signature, revocation and validity certificate
with algorithm `ed25519-mldsa65`. The signature is the 64-byte Ed25519 signature
followed by the 3309-byte ML-DSA-65 signature (3373 bytes), both over the same
framed message. ML-DSA uses pure FIPS 204 signing with context string
`IPG ed25519-mldsa65 v1` and fresh randomness (hedged). Verification requires both
halves. The algorithm name is part of every signed frame, so the Ed25519 half cannot
be presented as an `ed25519` signature.

## Public identity: ipg-public-p384-mldsa65-v1

Fields as in v1. `encryption_key` is a 97-byte uncompressed P-384 point, exactly as
in `ipg-public-p384-v1`, and envelopes to these identities use the
`p384-x963kdf-sha384-aes256gcm` suite. `signing_key` is a 97-byte uncompressed P-384
point followed by the 1952-byte ML-DSA-65 key (2049 bytes, 4098 hex characters).
Fingerprint = SHA-384 of `frame("IPG identity p384-mldsa65 v1", [encryption_key
bytes, signing_key bytes])`, 48 bytes. The suite backs AWS KMS identities that add an
ML-DSA key; it has no software secret format, and its encryption is not post-quantum.

### Composite signatures: ecdsa-p384-mldsa65

The signature is the 96-byte fixed-width low-s ECDSA P-384/SHA-384 signature
followed by the 3309-byte ML-DSA-65 signature (3405 bytes), both over the same framed
message. ML-DSA is pure FIPS 204 signing with context string
`IPG ecdsa-p384-mldsa65 v1`. A signer may compute the message representative
`mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || M, 64)` and sign `mu`
directly (external mu, as AWS KMS does); the signature is identical in form and
verifies the same way. Verification requires both halves and low-s. The algorithm
name is part of every signed frame, so the ECDSA half cannot be presented as an
`ecdsa-p384-sha384` signature.

## Protected private identity: ipg-secret-v1

Fields: `format`, `public`, `kdf`, `salt`, `nonce`, `ciphertext`, `tag`.

* `kdf` is exactly `argon2id-m65536-t3-p4`.
* Argon2id v1.3 uses memory 65,536 KiB, 3 passes, 4 lanes, 16 random salt bytes,
  and 32 output bytes. Costs are fixed; attacker-controlled files cannot request
  arbitrary allocations or downgrade the KDF.
* ChaCha20-Poly1305 encrypts the 64 seed bytes with a fresh 12-byte random nonce.
  Its detached tag is 16 bytes.
* AAD = `frame("IPG secret v1 argon2id-m65536-t3-p4",
  [canonical public JSON bytes, raw salt, raw nonce])`.
* Canonical public JSON is compact, with keys in exactly the order listed in the
  public identity section. All values contain the restricted ASCII data above;
  no whitespace or alternate escaping is used. Decoders reconstruct this
  representation; external JSON whitespace and object order do not affect AAD.
* Unlock verifies the AEAD and re-derives both public keys, rejecting any mismatch.
* `public` must be an `ipg-public-v1` identity. There is no software P-384 secret.

`ipg-secret-hybrid-v1` is identical except: `public` is an `ipg-public-hybrid-v1`
identity; 160 seed bytes are protected (X25519 [0..32], Ed25519 [32..64], the FIPS 203
ML-KEM-768 seed `d || z` [64..128] and the FIPS 204 ML-DSA-65 seed [128..160]); and
the AAD domain is `IPG secret hybrid v1 argon2id-m65536-t3-p4`. Key generation runs
ML-KEM and ML-DSA pairwise consistency checks before protecting the seed.

## Category-5 hybrid: ipg-public-mlkem1024-p384-v1

* `encryption_key` is an MLKEM1024-P384 encapsulation key (IronCrypto's
  `ic_hpke::mlkem1024_p384`, draft-irtf-cfrg-concrete-hybrid-kems): the 1,568-byte
  ML-KEM-1024 key, then a 97-byte uncompressed P-384 point (1,665 bytes). The
  ML-KEM half must pass the FIPS 203 modulus check and the point must be on the
  curve.
* `signing_key` is a 97-byte uncompressed P-384 point, then a 2,592-byte ML-DSA-87
  public key.
* `fingerprint` = SHA-384(frame("IPG identity mlkem1024-p384 v1", [encryption,
  signing])).
* Envelopes use suite `mlkem1024-p384-hkdf-sha384-aes256gcm`. `ephemeral_key` is the
  1,665-byte KEM ciphertext (ML-KEM-1024 ciphertext, then a P-384 point, which must
  be on the curve). The KEM's 32-byte shared secret is its own combination of both
  components, made inside IronCrypto with SHA3-256; IPG does not combine secrets.
  The content key is HKDF-SHA-384(ikm = shared secret, salt = "IPG encryption
  mlkem1024-p384 v1", info = envelope AAD), 32 bytes, used with AES-256-GCM and a
  fresh 12-byte nonce.
* Signatures use algorithm `ecdsa-p384-mldsa87`: a 96-byte low-s ECDSA P-384
  (SHA-384) signature, then a 4,627-byte hedged ML-DSA-87 signature with FIPS 204
  context `IPG ecdsa-p384-mldsa87 v1`, both over the same framed message. Both must
  verify. This is the two-signature form; a successor format will use IronCrypto's
  MLDSA87-ECDSA-P384 composite once it is released.
* The software secret `ipg-secret-mlkem1024-p384-v1` has `kdf`
  `pbkdf2-hmac-sha2-512-i600000`: PBKDF2-HMAC-SHA-512 with 600,000 iterations and
  a 16-byte salt derives a 32-byte key, and AES-256-GCM seals 112 seed bytes (the
  MLKEM1024-P384 seed [0..32], the ECDSA P-384 scalar [32..80] and the ML-DSA-87 seed
  [80..112]) with a fresh 12-byte nonce. AAD domain: `IPG secret mlkem1024-p384 v1
  pbkdf2-hmac-sha2-512-i600000`. Key generation redraws a P-384 scalar outside
  [1, n) and runs the KEM and ML-DSA-87 pairwise consistency checks before
  protecting the seeds.

Passphrase bytes are not Unicode-normalized, decoded or trimmed. There is no
plaintext private-key export. Copy the encrypted artifact for backup.

## Encrypted content: ipg-envelope-v1

Fields: `format`, `suite`, `recipient`, `ephemeral_key`, `nonce`, `ciphertext`, `tag`.

Suite = `x25519-hkdf-sha256-chacha20poly1305`. Recipient is the full fingerprint.
Generate a fresh ephemeral X25519 key and a fresh 12-byte random nonce for each
envelope. Ephemeral public key is 32 bytes. X25519 rejects all-zero shared secrets.

AAD = `frame("IPG envelope v1", [UTF-8 suite, UTF-8 recipient fingerprint,
UTF-8 ephemeral public-key hex, UTF-8 nonce hex])`.

Content key = HKDF-HMAC-SHA256(shared secret, salt=`IPG encryption v1`, info=AAD),
32 bytes. Encrypt the exact file bytes with ChaCha20-Poly1305(content key, nonce,
AAD); store ciphertext and a detached 16-byte tag. Authentication must succeed
before any plaintext is published. Unsupported format discriminators are rejected
before decryption; all other cryptographic metadata is bound by AAD.

### Hybrid post-quantum envelopes

Suite = `mlkem768-x25519-hkdf-sha256-chacha20poly1305`, required when the recipient
identity is `ipg-public-hybrid-v1`. The sender encapsulates to the recipient's
ML-KEM-768 key (1088-byte ciphertext, 32-byte secret `ss_K`) and runs X25519 with a
fresh ephemeral key (`ss_X`). `ephemeral_key` = ML-KEM ciphertext followed by the
X25519 ephemeral public key (1120 bytes). AAD is framed exactly as in v1, so it
binds the suite, the recipient fingerprint (both public keys) and both ciphertexts.

Content key = HKDF-HMAC-SHA256(`ss_K || ss_X`, salt=`IPG encryption v1`, info=AAD),
32 bytes, then ChaCha20-Poly1305 as in v1. The key stays secret while either ML-KEM-768
or X25519 is unbroken. A corrupted ML-KEM ciphertext yields an unrelated secret by
implicit rejection, so the envelope fails authentication without a decryption
oracle.

### P-384 envelopes

Suite = `p384-x963kdf-sha384-aes256gcm`, required when the recipient identity is
`ipg-public-p384-v1`. The ephemeral key is a fresh P-384 key pair whose public
point is stored as 97-byte uncompressed SEC1 hex. The shared secret is the 48-byte
ECDH x-coordinate. AAD is framed exactly as above.

Content key = the first 32 bytes of the ANSI X9.63 KDF with SHA-384, which for one
block is `SHA-384(Z || 00000001 || SharedInfo)`, with `SharedInfo = SHA-384(AAD)`.
Encrypt with AES-256-GCM(content key, 12-byte random nonce, AAD) and a detached
16-byte tag.

The KDF is PKCS#11 `CKD_SHA384_KDF`, available in FIPS-mode HSMs. A token-held
recipient key therefore decrypts entirely in-token: `CKM_ECDH1_DERIVE` with that KDF
yields a sensitive, non-extractable AES key, and `CKM_AES_GCM` decrypts with it.
Tokens without that path release Z through `CKD_NULL` and IPG runs the same KDF;
TPM and KMS providers do likewise. Every path yields the same key.

There is one recipient per envelope. File names and paths are not embedded.
Empty content is valid. Encryption provides no sender authentication, traffic
padding, replay prevention, or forward secrecy after recipient private-key loss.

## Multi-recipient stream: ipg-stream-v1

A binary file for any number of bytes and 1..64 recipients:

```text
"IPGSTRM1" (8 bytes) || header length (u32 big-endian, 1..1048576) || header || chunks
```

The header is compact JSON with fields in declared order, and only that canonical
encoding is accepted: `format` (`ipg-stream-v1`), `content_cipher`
(`aes-256-gcm` when every recipient is `ipg-public-p384-v1` or
`ipg-public-p384-mldsa65-v1`, otherwise `chacha20-poly1305`), `chunk_size`
(65536), `stream_id` (16 random bytes, hex), `nonce_prefix` (7 random bytes, hex) and
`recipients`: one `ipg-envelope-v1` per recipient, distinct by fingerprint, whose
plaintext is `stream_id || content key` (48 bytes). The content key is 32 random
bytes. Any identity suite and key provider can therefore be a recipient.

Each chunk is up to 65536 plaintext bytes encrypted with the content key, followed by
its 16-byte tag. Every chunk but the last is full; the last may be empty only when
the whole plaintext is. Chunk `i` (from 0) uses nonce
`nonce_prefix || i as u32 big-endian || last` where `last` is 1 for the final chunk
and 0 otherwise, and associated data SHA-384 of
`frame("IPG stream v1", [header bytes])`. A reader knows a chunk is final only
because input ends after it.

Decrypting finds the envelope for the key's fingerprint, opens it, requires its
first 16 bytes to equal `stream_id`, and authenticates every chunk before IPG
publishes the plaintext file. Reordered, truncated, extended or altered chunks, and
any change to the header (including adding or removing a recipient), fail
authentication.

The stream does not identify or authenticate a sender. Every recipient learns the
content key and could produce different content for the others; sign the plaintext
when its origin matters.

## Detached signature: ipg-signature-v1

Fields: `format`, `signer`, `algorithm`, `signature`.
Algorithm = `ed25519`; signer = full fingerprint; signature = 64 bytes.

Ed25519 signs `frame("IPG detached signature v1 ed25519",
[UTF-8 signer fingerprint, exact content bytes])`. This is standard Ed25519 over
a domain-separated IPG message, not Ed25519ph. Verification requires the public
identity plus a caller-supplied expected fingerprint. Signature identity metadata
must match that public identity. Text line endings are significant.

For `ipg-public-p384-v1` signers the algorithm is `ecdsa-p384-sha384`, the domain
is `IPG detached signature v1 ecdsa-p384-sha384`, and the signature is a 96-byte
fixed-width `r || s`. ECDSA uses SHA-384 over the framed message; tokens receive
the 48-byte digest and sign with raw `CKM_ECDSA`. `s` must be in low form
(`s <= n/2`): IPG canonicalizes when signing and rejects high-s signatures, so each
signature has one valid encoding. IPG verifies every new signature against the
bound public identity before publishing it.

No created-at or expiry fields exist in v1. There is no implicit clock, identity
certification, revocation check or policy claim in a content signature.

## Self-revocation: ipg-revocation-v1

Fields: `format`, `fingerprint`, `scope`, `reason`, `algorithm`, `signature`.
Format = `ipg-revocation-v1`; scope = `entire-identity`; algorithm = `ed25519`.
Fingerprint is the full identity fingerprint; signature is 64 bytes as lowercase
hex. Reason is exactly `compromised`, `superseded`, or `retired`.

Ed25519 signs `frame("IPG revocation v1", [UTF-8 format, UTF-8 fingerprint,
UTF-8 scope, UTF-8 reason, UTF-8 algorithm])` with the identity's signing seed.
The domain differs from ordinary content signatures. Every certificate field is
either signed or the signature itself. JSON ordering and whitespace do not affect
verification; fields are reconstructed in the specified framing order.

P-384 identities use algorithm `ecdsa-p384-sha384` with a 96-byte low-s signature
over the same framing; the algorithm field is part of the signed frame.

Verification validates fixed fields and lengths, pins the public identity,
requires the certificate fingerprint to match, and verifies Ed25519. The
certificate requests permanent retirement of both keys. It contains no trusted
time or proof of distribution. No active-key status can be inferred from the
absence of a certificate. See [lifecycle semantics](LIFECYCLE.md).

## Agent message: ipg-message-v1

A signed, sealed message: sender, recipient, 16-byte message ID, optional
conversation label, creation and expiry times (lifetime at most one day),
optional channel binding, and an `ipg-envelope-v1` carrying the signature, an
optional attached grant and the content. The signed framing, opening checks and
replay markers are specified in [MESSAGES.md](MESSAGES.md).

## JSON signature: ipg-json-signature-v1

A detached signature over the signer fingerprint and the SHA-384 of a JSON
document's RFC 8785 canonical form, so re-serialization does not break it.
Provenance statements are standard DSSE envelopes holding canonical in-toto v1
statements; `inspect` reports them as `dsse-v1+in-toto`. Both are specified in
[PROVENANCE.md](PROVENANCE.md).

## MLS: ipg-mls-key-package-v1 and sealed state

`ipg-mls-key-package-v1` carries an RFC 9420 KeyPackage (hex), its reference
and the bound IPG fingerprint. `ipg-mls-state-v1` and
`ipg-mls-key-package-secrets-v1` are Argon2id and ChaCha20-Poly1305 sealed
files. MLS messages and Welcomes are raw RFC 9420 bytes. See [MLS.md](MLS.md).

## Backup share: ipg-share-v1

One of n threshold shares of a backup: a Shamir share of a random key, plus the
file sealed under that key, which every share repeats. See
[LIFECYCLE.md](LIFECYCLE.md#threshold-backups-ipg-share-v1).

## Rotation: ipg-rotation-v1

A statement in which an identity names its successor's complete public identity,
signed by both keys, with a reason and host time. See
[LIFECYCLE.md](LIFECYCLE.md#rotation-ipg-rotation-v1).

## Audit log: ipg-audit-v1

An append-only, newline-delimited log of RFC 8785 canonical lines: a header with
a random log ID, then SHA-384 hash-chained entries carrying a sequence number,
host time and JSON event. `ipg-audit-checkpoint-v1` signs a log's size and head.
See [AUDIT.md](AUDIT.md).

## Approval: ipg-approval-v1

A short-lived signature binding an approver to the SHA-384 of specific content
(exact bytes or RFC 8785 canonical JSON), an action, creation and expiry (at
most seven days) and a 16-byte nonce. `quorum.verify` counts distinct pinned
approvers. See [PROVENANCE.md](PROVENANCE.md#quorum-approvals-ipg-approval-v1).

## Delegation grant: ipg-grant-v1

A chain of 1..8 signed links from a root principal to an acting identity. Each
link carries the subject's public identity, delegable operations, purposes, a
time window, remaining depth, a 16-byte nonce and the issuer's suite signature,
and commits to the previous link with SHA-384. The signed framing, attenuation
rules and host-clock checks are specified in [DELEGATION.md](DELEGATION.md).

## Trust snapshots: ipg-trust-v1, ipg-trust-v2 and ipg-trust-v3

The public-identity and revocation collection format, canonical snapshot digest,
and enforcement rules are specified in [TRUST.md](TRUST.md). Every snapshot is a
new artifact and requires an external digest pin when used as policy. IPG writes
v3 (SHA-384 digest, 96 hex characters); v1 and v2 (SHA-256, 64 hex) remain readable.

## Validity certificate: ipg-validity-v1

Fields in declared order: `format`, `fingerprint`, `scope`, `not_before`,
`not_after`, `algorithm`, `signature`. Format is `ipg-validity-v1`, scope is
`entire-identity`, algorithm is `ed25519`. Time fields are integer Unix seconds:
`0 <= not_before < not_after <= 253402300799`. The interval is half-open.

Ed25519 signs `frame("IPG validity v1", [UTF-8 format, UTF-8 fingerprint,
UTF-8 scope, not_before as 8-byte unsigned big-endian, not_after as 8-byte unsigned
big-endian, UTF-8 algorithm])`. Signature is 64 bytes in lowercase hex. This domain
is distinct from content signatures and revocations. The signer is the pinned
identity itself. The certificate makes no claim of trusted issuance/signing time.
Verification authenticates evidence; import and policy enforcement are separate.
P-384 identities sign with `ecdsa-p384-sha384` and 96-byte low-s signatures.

## Hardware key reference: ipg-pkcs11-key-v1

Fields in declared order: `format`, `public`, `token`, `encryption_key_id`,
`signing_key_id`. This file is public: it contains no secret material and grants
nothing without the token and its user PIN.

* `public` is an `ipg-public-p384-v1` identity.
* `token` has `serial` (1..16 characters), `label` (at most 32), `manufacturer`
  (at most 32) and `model` (at most 16), copied from PKCS#11 token information with
  trailing blanks removed. All four must match the present token exactly.
* `encryption_key_id` and `signing_key_id` are distinct PKCS#11 `CKA_ID` values,
  1..64 bytes as lowercase hex. Generated identities use 16 random bytes each.

Opening a reference selects the only present token with that serial, logs in, and
requires for each role a single P-384 private key object with `CKA_SENSITIVE` true,
`CKA_EXTRACTABLE` false and the role's usage (`CKA_DERIVE` or `CKA_SIGN`). The
matching public objects must equal the pinned identity. See [HARDWARE.md](HARDWARE.md).

## AWS KMS key: ipg-kms-key-v1

Fields in declared order: `format`, `public`, `region`, `encryption_key_arn`,
`signing_key_arn`, and optional `mldsa_signing_key_arn`. `public` is an
`ipg-public-p384-v1` identity, or an `ipg-public-p384-mldsa65-v1` identity exactly
when `mldsa_signing_key_arn` is present. All ARNs must be exact KMS key ARNs
(`arn:<partition>:kms:<region>:<account>:key/<id>`), distinct, in `region` and in one
partition. The encryption key is an `ECC_NIST_P384` `KEY_AGREEMENT` key, the signing
key an `ECC_NIST_P384` `SIGN_VERIFY` key, and the ML-DSA key an `ML_DSA_65`
`SIGN_VERIFY` key. The file holds no secret. See [HARDWARE.md](HARDWARE.md#aws-kms).

## Windows TPM key: ipg-cng-key-v1

Fields in declared order: `format`, `public`, `provider`, `vendor`,
`encryption_key_name`, `signing_key_name`. `public` is an `ipg-public-p384-v1`
identity, `provider` is exactly `Microsoft Platform Crypto Provider`, and `vendor` is
the TPM vendor from the provider's platform description. Key names are
`ipg-<32 hex>-enc` and `ipg-<32 hex>-sig` with the same random prefix. The keys are
persisted, non-exportable ECDH P-384 and ECDSA P-384 keys whose usage authorization
is SHA-256 of `frame("IPG CNG authorization v1", [PIN])`. See
[HARDWARE.md](HARDWARE.md#windows).

## Streaming detached signature: ipg-stream-signature-v1

Fields in declared order: `format`, `signer`, `algorithm`, `digest_algorithm`,
`digest`, `bytes`, `signature`. `digest_algorithm` is exactly `sha2-384`; `digest`
is SHA-384 of the exact input bytes as 96 lowercase hex characters; `bytes` is
the u64 byte count. `signer`, `algorithm` and `signature` follow the identity
suite's native fingerprint and signature encodings, including both required
halves for composite signatures.

The suite signs
`frame("IPG stream signature v1 {algorithm}", [signer ASCII, digest_algorithm ASCII, bytes u64 BE, digest raw 48 bytes])`.
`frame` is the existing domain followed by each field's u64 big-endian length
and bytes. The framed commitment is signed using the existing suite signing
function, including composite ML-DSA contexts and low-s ECDSA enforcement.
Verification authenticates this commitment before hashing the input, then
requires both digest and byte count to match. Hashing uses 64 KiB input buffers.
The SHA-384 collision resistance bounds this hash-then-sign protocol; it is
distinct from ordinary IPG signatures and standardized external prehash modes.

There is no timestamp, freshness, filename binding or confidentiality. A
concurrently modified file is not a stable snapshot: callers must sign and
consume immutable content. Independent protocol review remains necessary.

## OpenPGP key: ipg-openpgp-key-v1

An IPG-held v4 or v6 OpenPGP key with its transferable secret key sealed under a
passphrase. It is an OpenPGP-boundary artifact, never a native identity; see
[OPENPGP.md](OPENPGP.md#key-file) for its fields and sealing.

## TPM attestation: ipg-tpm-evidence-v1 and related formats

`ipg-tpm-evidence-v1`, `ipg-tpm-challenge-v1`, `ipg-tpm-challenge-secret-v1` and
`ipg-tpm-response-v1` carry the key-attestation protocol. Their fields, checks and
cryptography are specified in [ATTESTATION.md](ATTESTATION.md); JSON Schemas are in
`schemas/formats.json`.

## TPM key: ipg-tpm-key-v1

Fields in declared order: `format`, `public`, `tpm`, `parent`, `encryption_key`,
`signing_key`.

* `public` is an `ipg-public-p384-v1` identity.
* `tpm` has `manufacturer` (at most 4 characters) and `vendor` (at most 16), read from
  TPM properties. Both must match the TPM that opens the file.
* `parent` is `ipg-owner-ecc-p384-srk-v1` (Linux): a restricted P-384 decryption key
  under the owner hierarchy with SHA-384 name algorithm and AES-256-CFB symmetric
  protection, re-derived on each use; or `windows-srk-81000001` (Windows): the
  Windows storage root key at persistent handle `0x81000001`.
* `encryption_key` and `signing_key` each hold `public` (a marshalled TPM2B_PUBLIC)
  and `private` (the TPM2B_PRIVATE wrapped by the parent) as lowercase hex, at most
  2048 bytes each. The ECDH key has no scheme; the signing key uses ECDSA/SHA-384.

Blob authorization is SHA-384 of `frame("IPG TPM authorization v1", [PIN])`. The file
holds no plaintext secret but is the only copy of the keys. See
[HARDWARE.md](HARDWARE.md#tpm-20).
