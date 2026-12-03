# Changelog

## Unreleased

Breaking changes are marked. They respond to the NSA's Cybersecurity Advisory
PP-26-4956 and CISA's alert of 2026-11-30; see
[the deployment guide](docs/DEPLOYMENT.md#post-quantum-migration).

- **Breaking: new identities default to the CNSA 2.0 identity.** `key.generate`
  without `identity` now makes `ipg-public-mlkem1024-p384-v1` (ML-KEM-1024 with
  ECDH P-384, HKDF-SHA-384, AES-256-GCM; ECDSA P-384 and ML-DSA-87, both
  required), under every policy. It used to make `ipg-public-v1`. This follows
  NSA's CNSA 2.0 profile ("CNSA first, PQ fallback", the owner's decision of
  2026-12-03); it is not a validated module and not an NSA-approved
  configuration. The fallback, `ipg-public-hybrid-v1` (ML-KEM-768 with X25519,
  Ed25519 with ML-DSA-65: post-quantum, category 3), and `ipg-public-v1`
  remain available by name; a classical-only identity is never the default.
  **Opting back:** `--identity ipg-public-hybrid-v1` for the hybrid, or
  `--identity ipg-public-v1` for the classical identity of 0.4. Signatures made
  with the default identity are `ecdsa-p384-mldsa87`.
  **Migration:** nothing to do for existing identities. Every
  `ipg-public-v1` secret, public key, envelope, signature, certificate and
  trust snapshot made before keeps decrypting and verifying, and
  `--identity ipg-public-v1` still makes a classical identity for a recipient
  that needs one. A script that relied on the old default, for example by
  expecting a 64-character fingerprint, must name `--identity ipg-public-v1`;
  the category-5 identity's fingerprint, key and signature sizes differ, and its
  secret key file is larger.
  To move a correspondent to post-quantum protection, generate a hybrid
  identity, pin and distribute its fingerprint, rotate to it with `key.rotate`
  (which links the two identities), and retire the old one once its envelopes
  and backups no longer need it; envelopes already sent keep their original
  protection.
- **Diagnostics for non-CNSA identities.** The JSON outcome of `key.generate`,
  `encrypt`, `decrypt`, `sign`, `verify`, `stream.sign`, `stream.verify`,
  `json.sign` and `json.verify` carries a `cnsa` object (`identity`, `status`,
  `reason`, `recommendation`) when the identity used is not
  `ipg-public-mlkem1024-p384-v1`: `status` is `pq-hybrid-fallback` for the
  hybrid identities and `no-post-quantum` for the classical ones, and the
  recommendation names the CNSA identity. It is diagnostic only: artifacts,
  policy and errors are unchanged, and the CNSA identity's outcomes omit it.
  The outcome and call schemas gained the optional field.
- New identity `ipg-public-mlkem1024-p384-v1`, the category-5 hybrid: IronCrypto's
  MLKEM1024-P384 KEM, HKDF-SHA-384 over its shared secret and AES-256-GCM
  (envelope suite `mlkem1024-p384-hkdf-sha384-aes256gcm`), and an ECDSA P-384
  and an ML-DSA-87 signature over the same message, both required
  (`ecdsa-p384-mldsa87`). Its software secret `ipg-secret-mlkem1024-p384-v1` is
  sealed with PBKDF2-HMAC-SHA-512 (600,000 iterations) and AES-256-GCM, so the
  FIPS policy accepts it. It is the profile's two-signature form until
  IronCrypto ships the MLDSA87-ECDSA-P384 composite signature. The KEM's
  combiner is SHA3-256, which CSA Table I lists only for internal hardware;
  IronCrypto has no SHA-384-based combiner for it yet.
- New `--algorithm-policy cnsa` (and `IPG_ALGORITHM_POLICY=cnsa`): an exclusive
  profile that permits only `ipg-public-mlkem1024-p384-v1` identities and
  refuses everything with no post-quantum part or outside the profile: other
  identity suites, MLS, OpenPGP, Shamir backups, hardware and KMS identities
  (P-384 key establishment only) and TPM attestation. It implies `fips`.
- **Breaking: `ipg mcp` is least-privilege by default.** Without `--allow`, a
  session exposes only operations whose sole effect is reading named files:
  discovery, schemas, planning, verification, inspection and hashing. Anything
  that writes a file, unlocks a private key, reads a PIN, loads a key provider
  or reaches the network must be named. `--allow all` restores the former
  behaviour. `--require-approval` naming an operation the session does not
  expose is now a startup error.
- Requires IronCrypto 0.5.0, which adds the MLKEM1024-P384 KEM
  (`ic_hpke::mlkem1024_p384`); the existing code needed no change for 0.5.0's
  interface. **Not yet buildable from the committed manifest:** `Cargo.toml`
  still pins `=0.3.2`, which lacks that KEM, and moves to `=0.5.0` when 0.5.0
  is published. Until then build with a local `[patch.crates-io]` pointing at
  an IronCrypto 0.5.0 checkout. IronPKI, IronKeys and IronSocketLayer must move to 0.5.0 before
  the pin does: otherwise the optional backends link a second IronCrypto
  (0.3.2), whose self-test error state IPG's does not reach
  (`tests/error_state.rs` fails with `attestation`).

## 0.4.1 — 2026-10-25

- Moved to IronCrypto 0.3.2, IronPKI 0.4.1, `ironkeys-tpm2` and
  `ironkeys-kms` 0.2.1 and, through `ironkeys-kms`, IronSocketLayer 0.7.1. IronCrypto 0.3.2 changes no interface: ML-KEM's
  Keccak runs eight lanes wide on AVX-512, and P-384 public-key preparation
  is faster.
- An endorsement-certificate check that IronCrypto refused because the module
  is in its error state is now `internal_error`. It used to be
  `key_not_trusted`, which blames the certificate. IronPKI 0.4.1 reports the
  refusal as `module-state` instead of as a failed path; nothing was accepted
  before that should not have been. `tests/error_state.rs` covers it.
- The TPM 2.0 layer and the AWS KMS provider report the same refusal as
  `internal_error`; they used to report `authentication_failed`. The KMS
  provider also reports IronSocketLayer's `error:fips-module`, a handshake
  the module refused locally, as `internal_error` rather than blaming AWS.
- GnuPG's Ed448 (LibrePGP v5) certificates are read whatever their values.
  GnuPG writes a native Curve448 value that starts with a zero octet with
  that octet kept and counted, which IPG refused as a noncanonical MPI: about
  one such certificate in forty was rejected outright (a zero-led key point)
  or had a self-signature that failed to verify (a zero-led signature value).
  IPG now reads that form for Curve448 points and Ed448 signature values, and
  writes an X448 ephemeral point to such a key the same way. Nothing that
  should have been refused is accepted; other MPIs stay as strict.
  `tests/vectors/openpgp-librepgp-v5-leading-zeros.json` keeps four GnuPG
  certificates, one for each place it occurred.

## 0.4.0 — 2026-10-17

- Moved to IronCrypto 0.3.1, IronPKI 0.4.0, IronKeys 0.2.0 and, through
  `ironkeys-kms`, IronSocketLayer 0.7.0: the IronSecurity stack's move to
  IronCrypto 0.3.
- From IronCrypto 0.3.0, hashes, XOFs and MACs refuse once the module is in
  its error state, where they used to go on working. IPG passes each refusal
  on: no fingerprint, audit-log hash, key derivation, transcript hash or
  signed digest is made by a module that failed its self-tests. Such a
  refusal is now `internal_error`; it used to be reported as
  `authentication_failed`, which blames the input.
- IronCrypto 0.3.0 fixes ChaCha20 keystream reuse on AVX2 CPUs in 0.2.7 to
  0.2.24, for a single ChaCha20-Poly1305 message over 256 GiB or a raw
  ChaCha20 call near the top of the block counter. IPG did not reach it: a
  message is at most 32 MiB and a stream chunk 64 KiB, each under its own
  nonce. IronCrypto 0.3.1 also clears vector registers and dead stack after
  code that handles secrets.
- IronPKI 0.3 added URI alternative names and PKCS#10 requests, and
  0.4.0 refuses to validate or issue once IronCrypto is in its error state.
  IPG's certificate validation is otherwise unchanged.

## 0.3.0 — 2026-10-12

- Added `docs/DEPLOYMENT.md`, deployment guidance for regulated environments:
  validated key custody, the FIPS algorithm policy, the MCP host flags,
  audit-log operation, what the organization must do for each practice IPG
  meets only in part, and the evidence to keep. It is the organization's half
  of `docs/controls.json`.
- Moved to IronPKI 0.2.1, and through `ironkeys-kms` 0.1.2 to IronSocketLayer
  0.5.0. IronPKI 0.2.1 fixes two defects in the certificate-policy processing
  that 0.1.3 introduced. Neither accepted a path it should not have: a valid
  path with policy mappings could be refused as too involved to evaluate, and
  a chain issued under a trusted anchor could make one evaluation take about
  170 ms. A certificate that lists one policy twice, or has malformed policy
  qualifiers, is now refused. IPG names no certificate policies, so any
  policy remains acceptable.
- Added `docs/controls.json`: IPG's CMMC 2.0 statements in the IronSecurity
  stack's `ironsecurity-controls/1` form, for IronEvidence to write as OSCAL.
  7 practices are met for IPG's part, 9 are partial with the gap named, and
  SC.L2-3.13.11 (FIPS-validated cryptography) is unmet.
- Moved the lockfile to IronSocketLayer 0.4.1, which changes no API or
  handshake default.
- The PKCS#11 and Windows FFI crates, the TPM 2.0 layer and the AWS KMS client
  now come from IronKeys (`ironkeys-pkcs11`, `ironkeys-cng` and
  `ironkeys-tpm2` 0.1.0, `ironkeys-kms` 0.1.1), the IronSecurity stack's
  key-custody project. `crates/ipg-pkcs11`, `crates/ipg-cng`, `src/tpm2/`,
  the KMS client in `src/kms.rs`, `src/tls_roots.rs`, the bundled TLS roots
  in `data/` and `scripts/import-tls-roots.py` are removed. The code is the
  same, and no format, schema or behaviour changes: `IPG_KMS_ENDPOINT` and
  `IPG_KMS_FIPS` work as before. IPG's own key backends and key files are
  unchanged.
- Certificate validation now uses IronPKI 0.1.0, the IronSecurity stack's
  shared validator, and IPG's own X.509 parser and path validator are removed.
  `x509::verify_endorsement_certificate` keeps its signature and verdicts: all
  40 independent path and endorsement-key cases agree. Changes:
  - removed `x509::verify_tls_server`, `x509::verify_tls_server_anchors` and
    `x509::TrustAnchor`; use IronPKI directly for TLS server certificates;
  - a path under a directory-name constraint is refused rather than
    evaluated.
- Moved to IronPKI 0.1.3, which processes certificate policies. An
  endorsement-certificate path is now refused when a CA in it requires an
  explicit policy and none is valid down to the leaf, and when a
  `certificatePolicies` extension is malformed. A critical
  `policyConstraints`, `policyMappings` or `inhibitAnyPolicy` extension is
  understood, where it was refused as an unknown critical extension. The path
  vectors gain eight policy cases.
- Moved to IronCrypto 0.2.24 and IronPKI 0.1.2. IronPKI now evaluates
  directory-name and URI name constraints instead of refusing a path under
  one, so an endorsement-certificate path whose subject a directory-name
  constraint permits is accepted where it was refused. The path vectors are
  regenerated with three directory-name cases.
- Moved the IronPKI pin to 0.1.1, which evaluates rfc822Name constraints,
  including over subject `emailAddress` attributes, as IPG's former validator
  did.
- Moved the exact pins to IronCrypto 0.2.23 and IronSocketLayer 0.4.0, which
  also validates with IronPKI. The dependency policy now allows `ironpki`.
- The `kms` feature now reaches AWS over IronSocketLayer's TLS 1.3 client, so
  the IronSecurity stack has one TLS implementation. IPG's experimental
  `tls-native` feature, its `tls::Client` Rust API and the `native_tls_probe`
  example are removed. Connections offer X25519MLKEM768 first; with
  `IPG_KMS_FIPS=1` they use P-384 or P-256 with AES-GCM. The dependency policy
  now allows IronSocketLayer alongside IronCrypto.
- Security: moved the exact IronCrypto pins to 0.2.20, which fixes
  [GHSA-xr22-8pqp-gwfh](https://github.com/nervosys/IronCrypto/security/advisories/GHSA-xr22-8pqp-gwfh)
  (Poly1305 overflow, IronCrypto 0.2.5 to 0.2.19). In IPG, whose release builds
  check overflow, a crafted ChaCha20-Poly1305 ciphertext made the process panic
  before authentication: a denial of service against `decrypt`, `message.open`,
  `stream.decrypt`, MLS suite 3, `backup.combine` and passphrase-sealed files,
  including long-running `mcp`, `mcp-http` and `serve` processes. No key or
  plaintext was exposed. P-384 identities and AES-GCM paths were not affected.
- A panic while executing a request, including one inside a dependency, now
  returns `internal_error` for that request instead of ending the process.
- The FIPS algorithm policy now allows MLS in suite 7 with P-384 identities.
  Under the policy, group state and KeyPackage secrets are sealed with
  PBKDF2-HMAC-SHA-512 (600,000 iterations) and AES-256-GCM, and suites 1 and 3
  are refused.
- Moved the exact IronCrypto pins to 0.2.15 and added MLS cipher suite 7
  (`p384-aes256gcm-sha384-p384`): HPKE with DHKEM(P-384, HKDF-SHA384),
  AES-256-GCM, SHA-384 and DER-encoded ECDSA P-384 signatures, verified
  against the MLS working group's suite 7 test vectors, including the
  passive-client scenarios. KeyPackage references are 48 bytes in suite 7.
- Security: fixed every finding of the 2026-10 audit
  ([SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)): authorization (delegation
  purposes, chain revocation, MLS custody and grants), host path confinement
  (`--root`, `--secrets-dir`), a reserved MCP audit log, faithful approval
  prompts, an authenticate-first HTTP transport with deadlines, strict
  canonical-JSON integers, staged multi-output publication, OpenPGP and X.509
  hardening, wiped secret buffers and redacted KMS errors. Added `audit.repair`
  (82 operations) and the `--algorithm-policy fips` host mode.
- Added scoped, chained delegation grants (`ipg-grant-v1`) for agents and
  multi-agent systems: `grant.issue` and `grant.verify`, an optional `delegation`
  requirement on `verify` and `stream.verify`, and MCP host pinning with
  `--grant`, `--grant-root` and `--expected-grant-root-fingerprint`. Each link
  can only narrow its parent's operations, purposes, window and depth, and
  commits to the previous link. Independent PyCA checks cover both directions.
  56 operations.
- Added authenticated, confidential agent messages (`ipg-message-v1`):
  `message.seal` and `message.open` bind sender, recipient, message ID,
  conversation, lifetime (up to one day), optional channel binding and an
  optional attached grant; opening checks everything before release and can
  record exclusive replay markers (`replay_detected`). Independent PyCA checks
  cover both directions. 58 operations.
- Added inline data for agents: input path fields accept bounded
  `data:...;base64,` URIs and non-streaming outputs accept `return:<name>`, with
  the bytes returned in the response's `returned` map (each at most 1 MiB).
  Passphrase and PIN files refuse inline data, streaming outputs require files,
  and `ipg mcp --inline-data deny` disables both forms. Control messages are now
  bounded at 2 MiB instead of 64 KiB.
- Added RFC 8785 canonical JSON signatures and agent provenance:
  `json.canonicalize`, `json.sign` and `json.verify` (`ipg-json-signature-v1`
  over the SHA-384 of the canonical form; strict I-JSON input), and
  `provenance.attest` and `provenance.verify`, which write and check standard
  DSSE envelopes with in-toto v1 statements, SHA-384 subject and material
  digests and an IPG agent-action predicate. `json.sign` and
  `provenance.attest` are delegable. Independent Python/PyCA checks cover
  canonicalization over random documents and both directions. 63 operations.
- Added m-of-n quorum approvals: `approval.sign` writes `ipg-approval-v1`
  (content digest as bytes or RFC 8785 JSON, action, lifetime up to seven days,
  nonce) and `quorum.verify` requires distinct, valid, unexpired approvals from
  a pinned approver set, optionally under a trust snapshot, and reports
  rejections. `approval.sign` is delegable. 65 operations.
- Added tamper-evident audit logs: `audit.init`, `audit.append`,
  `audit.checkpoint` and `audit.verify` over `ipg-audit-v1` (canonical,
  SHA-384 hash-chained NDJSON with locked appends) and signed
  `ipg-audit-checkpoint-v1` checkpoints that detect truncation and rewritten
  history. `ipg mcp --audit-log` records every executed tool call before and
  after it runs and refuses calls it cannot record (`audit_unavailable`).
  `audit.checkpoint` is delegable. 69 operations.
- Added key rotation statements: `key.rotate` writes `ipg-rotation-v1`, signed
  by both the previous and the successor key, and `rotation.verify` follows a
  chain of up to 16 statements from a pinned identity and can write the current
  public identity. Rotation is not revocation. 71 operations.
- Added MLS groups for agents (RFC 9420, cipher suites 1 and 3):
  - operations: `mls.key_package`, `mls.group.create`, `mls.commit`,
    `mls.join`, `mls.encrypt`, `mls.process`, `mls.status` and `mls.export`;
  - identity: each leaf binds a fresh MLS signature key to an IPG identity, so
    members are pinned and reported by fingerprint;
  - state: sealed and replaced atomically under a lock;
  - interoperability: messages and Welcomes are standard RFC 9420 bytes;
  - conformance: verified against the MLS working group vectors, including
    the passive-client scenarios;
  - fix found during development: message keys are consumed only after a
    message is fully accepted.
  - fuzzing: a new `mls_messages` fuzz target covers the RFC 9420 decoders
    and ratchet-tree validation.

  81 operations.
- Added threshold backups. `backup.split` seals a file of up to 1 MiB under a
  fresh key and splits that key into k-of-n `ipg-share-v1` shares with
  IronCrypto's Shamir sharing (n at most 16). `backup.combine` authenticates
  the file before writing it, so wrong, altered or insufficient shares fail.
  Independent Python Shamir and PyCA checks cover both directions.
  73 operations.
- Added MCP human approval, cancellation and tasks:
  - `ipg mcp --require-approval <operations>` asks a person through form
    elicitation before each listed call and returns `approval_declined` unless
    they approve. Clients without elicitation are refused.
  - `notifications/cancelled` drops calls awaiting approval.
  - Task-augmented `tools/call` with `tasks/get`, `tasks/result` and
    `tasks/cancel` is supported; gated tasks wait in `input_required`.
- Corrected the documented MCP frame limit to 2 MiB.
- Added `ipg mcp-http`, MCP Streamable HTTP for loopback clients:
  - security: loopback listeners only, a bearer token from a file, and `Origin`
    checks;
  - sessions: `Mcp-Session-Id`, at most 8 at once, each with the full
    `ipg mcp` host controls;
  - JSON responses without SSE, so `--require-approval` is refused at startup.

  Verified with the official Python SDK's streamable HTTP client.
- Moved the exact IronCrypto pins to 0.2.12. MLS now derives HPKE node keys
  with `ic_hpke::KeyPair::derive` and stores HPKE private keys as their
  derivation seeds, which retires IPG's temporary DeriveKeyPair.
- Moved the exact IronCrypto pins to 0.2.11 and added `ic-hpke`. OpenPGP ECDSA
  over non-native digests now uses IronCrypto's `verify_prehash`, and public
  points are validated by IronCrypto's ECDH. This removes IPG's first-party
  NIST curve arithmetic. `ipg-cng` now declares Rust 1.87, as 0.2.11 requires.
- Moved the exact IronCrypto pins from 0.2.7 to 0.2.10, a compatible release with
  bounded-stack ML-KEM/ML-DSA and non-allocating curve tables (ML-DSA signing is
  slower; outputs are unchanged). This also lets IPG share a dependency graph
  with IronSocketLayer, which requires 0.2.10 or later.

## 0.2.0 — 2026-10-05

Every feature now depends only on IronCrypto and first-party crates. The rPGP
OpenPGP backend and rustls are removed.

Breaking changes:

- `openpgp` is an alias of the default native `openpgp-native` feature; the
  `iron_privacy_guard::json` types replace serde in the Rust API.
- Refused OpenPGP secret-key imports report `policy_mismatch` instead of
  `invalid_format`; certificates with unsupported algorithms now inspect with
  per-key issues instead of failing to parse.
- AWS KMS endpoints must support TLS 1.3 (all current AWS KMS endpoints do);
  TLS 1.2-only endpoints are refused without downgrade.
- Linux TPM access uses native device/swtpm commands; ESAPI-only transports
  must migrate. Atomic publication requires filesystem hard links.

Changes:

- Read GnuPG's LibrePGP v5 certificates and signatures, including Ed448 and
  Curve448 keys: SHA-256 `0x9a` fingerprints, v5 signature trailers and the
  literal metadata hashed by v5 document signatures. IPG encrypts to v5
  recipients with v3 session-key packets, SEIPDv1 and the LibrePGP 20-octet KDF
  fingerprint. V5 secret keys and tag-20 OCB packets remain unsupported.
- Added a bounded, CRC-verified BZip2 decoder, so every standard OpenPGP
  compression algorithm can be read.
- Added decrypt-only IDEA, TripleDES, CAST5, Blowfish, Twofish and
  Camellia-128/192/256 for SEIPDv1 messages and v4 secret-key protection on
  import. IPG never encrypts with them.
- Tests: GnuPG 2.5 v5 fixtures and live checks, BZip2 and legacy-cipher GnuPG
  messages, published and PyCA vectors for every legacy cipher, and Python
  `bz2` vectors with mutation tests.
- **Every feature combination now depends only on IronCrypto and first-party
  crates.** `cargo deny` allows only the AGPL first-party/IronCrypto graph, denies
  duplicate versions and has no advisory exceptions; CI gates `--all-features`.
- Replaced the rPGP OpenPGP backend with the native implementation. `openpgp` is
  now an alias of the default `openpgp-native` feature. Native OpenPGP adds
  correspondent RSA 2048-4096 (PKCS#1 v1.5 verification and encryption),
  ECDSA/ECDH P-256 and P-521, prehash ECDSA for non-native digests such as P-384
  with SHA-512, Ed448 verification, X448 and v4 X25519 encryption, AES-128/192
  session keys, SEIPDv2 EAX and GCM, User Attributes, and Padding/Marker packets.
  DSA signatures are verified only to report binding status. IPG-held secret keys
  remain Ed25519/Curve25519 and P-384. RUSTSEC-2023-0071 no longer applies.
- Unsupported OpenPGP algorithms are now parsed and reported per key instead of
  failing the whole certificate; refused secret-key imports report
  `policy_mismatch`. GnuPG's unhashed embedded back signatures are accepted,
  because they must verify under the signing subkey itself.
- Moved AWS KMS onto the native TLS 1.3 client and removed rustls and ic-rustls.
  The bundled roots are applied as key-form trust anchors with their name
  constraints. The client now offers X25519, P-256 and P-384 key shares, which
  AWS FIPS and GovCloud endpoints require. TLS 1.2-only endpoints are refused
  without downgrade; response size limits report `provider_error`.
- Added `x509::TrustAnchor` and `verify_tls_server_anchors` for up to 256
  certificate or key-form anchors, and `tls::Client::connect_with_anchors`.
- Added the independent `openpgp_recipient_reference.py` PyCA suite, RFC 9580
  appendix A.9-A.11 EAX/OCB/GCM vectors, PyCA RSA/DSA/ECDSA vectors, RFC 8032 and
  RFC 7748 Ed448/X448 vectors, and P-256/P-521/RSA-4096 and AES-128/192 GnuPG
  interoperability checks.
- Tightened TPM endorsement-certificate binding to compare both RSA modulus and
  exponent. Added independent public X.509 fixtures covering complete key binding,
  validity, EK usage, CA leaf rejection, and unknown critical extensions.
- Replaced cryptoki and secrecy with a first-party PKCS#11 boundary. The `pkcs11`
  build now passes the IronCrypto-only dependency gate. Vendor modules remain
  runtime requirements; sessions close on drop and modules stay loaded until exit.
- Replaced Linux tss-esapi access with native TPM device/swtpm commands, retaining
  the existing P-384 key templates and SHA-384 salted authorization sessions.
  ESAPI-only transports must migrate to a supported transport.
- Replaced direct serde, serde_json and schemars dependencies with first-party
  native JSON and derive crates. Default/core builds now depend only on IPG and
  IronCrypto crates; optional provider migrations remain in progress. Existing
  wire order and generated schemas are preserved, with strict duplicate-key,
  integer, Unicode and nesting checks.
- Replaced direct getrandom, hex, zeroize and tempfile dependencies with
  IronCrypto-backed randomness/codecs/erasure and native exclusive temporary
  files. Atomic publication now requires hard-link support from the filesystem.
- Replaced the Windows helper's windows-sys dependency with minimal native
  CNG/TBS ABI declarations; existing handle ownership and buffer checks remain.
- Enabled native OpenPGP by default without adding packages to the core dependency
  graph. Hardware, cloud services and the broader rPGP backend remain opt-in.
- Added live per-operation build availability to discovery and knowledge searches,
  explicit dependency boundaries, and shared knowledge safety guidance. Build
  availability never implies readiness, authorization or reviewed security.
- Added `openpgp-native`: native v4/v6 Ed25519/X25519 and P-384 interchange using
  the existing IronCrypto dependencies, with no additional Cargo packages.
- Added bounded packet/armor parsing, certificate policy, AES-CFB/OCB message and
  secret-key protection, and ZIP/ZLIB decoding for the native profile.
- Added independent PyCA/GnuPG interchange coverage and frozen OCB/compression
  vectors. The existing `openpgp` backend remains available for broader profiles.

## 0.1.2 — 2026-10-03

- Published the CLI package as `ipg`; its executable is `ipg` and its Rust library
  remains `iron_privacy_guard`.
- Updated the fuzz workspace to resolve the root package as `ipg`, preserving its
  `iron_privacy_guard` library import name after the crates.io package rename.
- Added a documented RustSec audit exception for rPGP's unfixed RSA timing advisory;
  IPG restricts RSA to public operations and rejects RSA secret-key profiles.
- Added an RSA-secret-import regression test and a cross-platform cargo-deny policy
  for advisories, licenses, dependency sources and duplicate versions.
- Recorded a successful lifecycle test against a Windows host's physical TPM.
- Updated README installation, release version and OpenPGP security guidance.

## 0.1.1 — 2026-10-02

Patch release following v0.1.0.

- Simplified the OpenPGP certificate-expiry check without changing its behavior.
- Switched IronCrypto dependencies to the exact published `0.2.7` releases so the crate can be installed from crates.io.
- Prepared the Windows TPM FFI helper as the companion `ipg-cng` package required by the `tpm` feature.
- Expanded recorded boundary-fuzzing results and added an external security-review scope.
- Documented Linux `swtpm` TPM lifecycle and attestation validation. This is software simulation, not physical TPM or FIPS validation.
- Published the installation instructions for the Rust package and linked release binaries.

IronPrivacyGuard remains experimental and has not received an independent security audit. See [SECURITY.md](SECURITY.md) and the [security review scope](docs/SECURITY_REVIEW.md).
