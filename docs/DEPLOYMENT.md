# Deploying IPG in a regulated environment

This guide is for an organization that uses IPG on systems that handle
Controlled Unclassified Information (CUI) or that are assessed against NIST
SP 800-53 or CMMC 2.0. It covers two things:

- how to configure IPG so that it does its part of each control;
- what the organization must do itself.

IPG's part is stated, control by control, in [`controls.json`](controls.json).
This guide is the other half of that file: for each control IPG marks partial
or unmet, it says who closes the gap and how.

Nothing here is an assessment. Whether a system meets SP 800-53 or CMMC is
decided by assessing the whole system. This configuration does not make IPG a
FIPS 140 validated module. IronCrypto, which IPG uses for its cryptography, is
not CMVP validated; a validation is planned, with no date.

## The short version

1. Keep private keys in a FIPS 140 validated module: a PKCS#11 HSM, a TPM, or
   AWS KMS. Refuse software keys with `--key-custody`.
2. Restrict IPG to FIPS-approved algorithms with `--algorithm-policy fips`.
3. Run agents through the MCP server with:
   - an operation allowlist;
   - human approval for private-key operations;
   - path confinement and a separate secrets directory;
   - a pinned trust store;
   - an audit log.
4. Checkpoint the audit log with an identity agents cannot use, and send the log
   and checkpoints to storage the host cannot rewrite.
5. Record in your System Security Plan (SSP), and in a Plan of Action and
   Milestones (POA&M), that IronCrypto is not validated. Use IPG for CUI only
   where that gap is accepted.

## 1. Build

Build only the features you use. Each one adds code and attack surface.

| Keys in | Feature | Notes |
| --- | --- | --- |
| A PKCS#11 HSM or token | `pkcs11` | The vendor module is loaded at run time from the absolute path in `IPG_PKCS11_MODULE`. |
| A TPM 2.0 | `tpm` | Linux TPM device or Windows TPM Base Services. |
| AWS KMS | `kms` | TLS 1.3 to AWS through IronSocketLayer, with bundled public roots. |

```sh
cargo install ipg --locked --features pkcs11   # or tpm, or kms
```

`--locked` builds the exact dependency versions IPG was tested with. To confirm
that nothing outside the IronSecurity stack is built in, run:

```sh
python scripts/check-ironcrypto-only.py --features <your features>
```

## 2. Keys

| Setting | Use |
| --- | --- |
| `--key-custody hardware` | Only PKCS#11 and TPM keys. Software and KMS keys are refused with `policy_mismatch`. |
| `--key-custody non-exportable` | PKCS#11, TPM and KMS keys. Use this for KMS. |

For each module, record in your SSP:

- the product;
- its CMVP certificate number;
- the security level;
- the configuration it was validated in.

For example, run an HSM in its FIPS-approved mode. For AWS KMS, take the
certificate from AWS's compliance documentation.

IPG records whatever validation you declare; it cannot check a certificate
against a device. A PKCS#11 interface fronts validated HSMs and software tokens
alike, so the choice of module is yours to make and to evidence.

### AWS KMS

- Set `IPG_KMS_FIPS=1`. IPG then:
  - connects to the `kms-fips` and `sts-fips` endpoints;
  - narrows the TLS handshake to P-384 or P-256 key exchange with AES-GCM.
- For CUI in AWS, use an AWS GovCloud (US) region.
- Bind existing keys with `kms.key.bind`. IPG does not create KMS keys. Use
  `ECC_NIST_P384` keys, one for key agreement and one for signing, plus
  `ML_DSA_65` if you want composite signatures.
- Grant the host's IAM identity only these actions on those key ARNs:
  - `kms:GetPublicKey`;
  - `kms:Sign`;
  - `kms:DeriveSharedSecret`.

  Keep CloudTrail enabled for them.
- `DeriveSharedSecret` returns the shared secret to the host. KMS holds the
  private key; it does not keep the derived secret.

### PINs

PINs and passphrases are never accepted inline. They are read only from files.
Put those files in the directory named by `--secrets-dir` (section 4), readable
only by the account that runs IPG.

## 3. Algorithms

`--algorithm-policy fips` (and `IPG_ALGORITHM_POLICY=fips` for the direct CLI)
refuses:

- Argon2id;
- ChaCha20-Poly1305;
- Curve25519 and the `ipg-public-hybrid-v1` identity;
- Shamir backups;
- OpenPGP;
- MLS suites 1 and 3.

What remains:

- P-384 identities, optionally with ML-DSA-65;
- the category-5 hybrid identity `ipg-public-mlkem1024-p384-v1`, which is the
  default identity under every policy and the only one this policy admits;
- AES-256-GCM, SHA-384, PBKDF2-HMAC-SHA-512, ML-KEM-768 and ML-KEM-1024;
- MLS suite 7.

See [MCP.md](MCP.md#algorithm-policy) for the full list. Two consequences to
plan for:

- **Identities:** must be `ipg-public-p384-v1`, `ipg-public-p384-mldsa65-v1`
  or `ipg-public-mlkem1024-p384-v1`. Create them under this policy from the
  start, rather than converting software Curve25519 identities later.
- **MLS suite 7:** its key schedule derives keys with HKDF over labelled inputs,
  not through an SP 800-56C KDF. If you use MLS, your assessor must accept
  that construction.

Every component of `ipg-public-mlkem1024-p384-v1` is a FIPS-approved
algorithm: ML-KEM-1024, ECDH and ECDSA on P-384, SHA3-256 (the KEM's
combiner), HMAC-SHA-384 in HKDF, AES-256-GCM, ML-DSA-87, and PBKDF2 with
HMAC-SHA-512 for its sealed software secret. Whether your assessor accepts the
hybrid KEM's construction (an Internet-Draft combiner, see below) is theirs to
decide; none of it runs in a validated module.

### The exclusive CNSA hybrid profile

`--algorithm-policy cnsa` (and `IPG_ALGORITHM_POLICY=cnsa`) implies `fips` and
narrows it to one identity, `ipg-public-mlkem1024-p384-v1`. Under it IPG
generates, encrypts to, decrypts with, signs with and verifies only that
identity. It refuses:

- every other identity suite, including P-384 identities and the
  hardware, TPM and KMS identities built on them, whose key establishment is
  P-384 alone;
- MLS (no cipher suite has a post-quantum key exchange), OpenPGP and Shamir
  backups;
- TPM attestation, whose certificate chains use RSA and ECDSA outside the
  profile.

The profile's algorithms, by role, are listed in IPG's ontology
(`ipg discover`, `suites.cnsa_profile`) and in `MLKEM1024_P384_ALGORITHMS`:

| Role | Algorithm | CSA PP-26-4956 appendix |
| --- | --- | --- |
| Key establishment | ML-KEM-1024 with ECDH P-384 (IronCrypto's MLKEM1024-P384) | Table I (ML-KEM-1024), Table II (ECDH P-384) |
| KEM combiner | SHA3-256, inside IronCrypto | **Outside both tables** (see below) |
| Key derivation | HKDF-SHA-384 over the KEM secret | Table I (SHA-384) |
| Content encryption | AES-256-GCM | Table I (AES-256) |
| Signatures | ECDSA P-384 with SHA-384 **and** ML-DSA-87, both required | Table II (ECDSA P-384), Table I (ML-DSA-87) |
| Fingerprints | SHA-384 | Table I |
| Secret-key sealing | PBKDF2-HMAC-SHA-512 and AES-256-GCM | Table I (SHA-512, AES-256) |

A test, `cnsa_profile_admits_no_outsider` in `src/crypto.rs`, enumerates this
list against the two tables and fails on any outsider but the combiner, and
checks that the profile admits no other identity suite;
`tests/default_identity.rs` checks the refusals end to end.

The profile is hybrid by design, not lattice-alone: IronSecurity's policy pairs
each CNSA 2.0 lattice algorithm with its P-384 counterpart from CNSA 1.0, so
confidentiality and authenticity hold while either half does. That is a
stricter local policy built from CNSA 2.0 and CNSA 1.0 components, not CNSA
2.0 as listed, and it is not "CNSA 2.0 compliant": nothing here is assessed,
and CNSA 2.0 for National Security Systems assumes validated modules, which
IronCrypto is not.

**Two known gaps, both in IronCrypto:**

- **The KEM's combiner is SHA3-256.** IronCrypto's MLKEM1024-P384 follows
  draft-irtf-cfrg-concrete-hybrid-kems, whose combiner hashes the two shared
  secrets with SHA3-256. CSA Table I allows SHA-3 only "for internal hardware
  functionality". IronCrypto has no SHA-384-based combiner for ML-KEM-1024
  with P-384, and IPG does not write combiners of its own. When IronCrypto
  provides one, a successor identity format will adopt it. Until then, if your
  assessor reads Table I strictly, record this component in your POA&M.
- **Two signatures, not a composite.** The signature is an ECDSA P-384
  signature followed by an ML-DSA-87 signature over the same framed message,
  and both must verify. IronCrypto is adding the MLDSA87-ECDSA-P384-SHA512
  composite of draft-ietf-lamps-pq-composite-sigs; once it is released, a
  successor format will use it over the same two key pairs.

TLS and SSH are not IPG's: it has no negotiating peer and nothing to offer or
accept. Its only network client is the KMS provider's TLS to AWS, through
IronSocketLayer, which this profile does not use.

### Post-quantum migration

**Which suite an identity uses.** Since IPG 0.5, `key.generate` without
`--identity` makes the post-quantum hybrid `ipg-public-hybrid-v1`, and under
`--algorithm-policy fips` or `cnsa` it makes `ipg-public-mlkem1024-p384-v1`.
Before 0.5 it made `ipg-public-v1`, with no post-quantum component; that
suite is still available by name. A flow is post-quantum only if its
recipient's identity is one of the hybrids below.

| Identity | Key establishment | Signatures | Level |
| --- | --- | --- | --- |
| `ipg-public-v1` (default before 0.5) | X25519 | Ed25519 | classical |
| `ipg-public-hybrid-v1` (post-quantum fallback, by name) | ML-KEM-768 with X25519, HKDF-SHA-256, ChaCha20-Poly1305 | Ed25519 with ML-DSA-65 | category 3 |
| `ipg-public-mlkem1024-p384-v1` (default) | MLKEM1024-P384, HKDF-SHA-384, AES-256-GCM | ECDSA P-384 and ML-DSA-87, both required | category 5 |
| `ipg-public-p384-v1` | P-384 ECDH | ECDSA P-384 | classical (CNSA 1.0 curve) |
| `ipg-public-p384-mldsa65-v1` | P-384 ECDH, not post-quantum | ECDSA P-384 with ML-DSA-65 | signatures only |

IPG's highest post-quantum level is now category 5, in
`ipg-public-mlkem1024-p384-v1`. It is available in software only: PKCS#11,
TPM and KMS identities are P-384, because none of those providers holds
ML-KEM keys through IPG.

**Migrating.** Existing identities and their artifacts are unchanged and stay
readable: an `ipg-public-v1` envelope still decrypts and its signatures still
verify. To move a correspondent, generate a hybrid identity, pin and
distribute its fingerprint, link it to the old one with `key.rotate`
(`rotation.verify` checks the chain from the old pin), move new traffic to it,
and retire the old identity with `key.revoke` or `trust.revoke` once its
envelopes and backups no longer need it. Moving new traffic leaves existing
envelopes under their original protection, so re-encrypt stored data that
must stay confidential for long. Test recipient migration and restore before
retiring the old keys.

What follows is IPG's own guidance, not a requirement of any document below.
Inventory the actual identity format, encryption and signature algorithms,
recipient and signer fingerprints, hardware or managed-service custody, and
client software for each flow. Track stored envelopes and backup copies by
how long they must remain confidential. Record compatibility and a rotation
owner for each recipient or trust store. Prioritize long-lived confidential
data and keys whose hardware is hard to replace.

### Government advisories and research, 2026-11-30 to 2026-12-02

These are the documents this section maps. Nothing here is a statement of
compliance with any of them: they are advisories, nobody certifies
conformance to them, and IPG has not been assessed against them. IronCrypto,
which does IPG's cryptography, is not CMVP validated.

1. **NSA**, press release, 2026-12-02: *NSA Advises Immediate Transition to
   Post-Quantum Cryptography to Protect National Security Systems*,
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>.
2. **ONCD, NSA and CISA**, joint statement (NSA's copy), 2026-12-02: *Joint
   Statement from ONCD, NSA, and CISA on Recent Advances in Cryptographic and
   Cybersecurity Capabilities*,
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/>.
3. **ONCD, NSA and CISA**, the same joint statement (CISA's copy), released
   2026-12-02: *Joint Statement on Recent Advances in Cryptographic and
   Cybersecurity Capabilities*, subtitled *Importance of Coordination Across
   Industries to Protect our Digital Infrastructure and the American People*,
   <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>.
   It cites Executive Order 14412, "Securing the Nation Against Advanced
   Cryptographic Attacks".
4. **NSA**, Cybersecurity Advisory PP-26-4956, December 2026, Ver 1.0:
   *Immediate Actions to Push Toward Post-Quantum*,
   <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>.
   The site refuses automated retrieval; the owner supplied the PDF on
   2026-12-03 (SHA-256
   `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`). It is
   not kept in this repository.
5. **CISA**, alert, 2026-11-30: *Defending Against Malicious Use of Agentic
   Offensive Frameworks*,
   <https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks>.
6. **CISA, the U.S. Army and federal partners**, 2026-12-02: *Defense Critical
   Infrastructure Community Coordination Guide*,
   <https://www.cisa.gov/resources-tools/resources/defense-critical-infrastructure-community-coordination-guide>.
7. **Anthropic**, formal-math `lattices/`, pinned at commit
   [487d55985d80f85f6b749248c513ec43eae38336](https://github.com/anthropics/formal-math/tree/487d55985d80f85f6b749248c513ec43eae38336/lattices)
   ([README](https://github.com/anthropics/formal-math/blob/main/lattices/README.md)),
   November 2026, with four papers:
   1. *Galactic quasi-polynomial quantum algorithms for integral and module
      lattices*, `lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf`;
   2. *Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE
      and GapSVP*, `lattices/papers/02-search-svp-to-sis-and-lwe.pdf`;
   3. *A converse of the dual attack, and a quantum equivalence of SIVP and
      LWE at small noise rates*, `lattices/papers/03-converse-of-the-dual-attack.pdf`;
   4. *Public-key encryption from GapSVP within Õ(n), classically: an adaptive
      reduction to decision LWE in dimension kn with exponential modulus*,
      `lattices/papers/04-pke-from-gapsvp-classical.pdf`.
8. **Cryptography Incident Review Group**, 2026-11-30: *Initial Assessment of
   Anthropic's Findings on Lattice Cryptography*,
   <https://cirg.org/statements/1/>
   ([archived](https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/)).

The research results (7 and 8) are discussed in
[SECURITY.md](../SECURITY.md#research-results-and-expert-assessments).

#### The Cybersecurity Advisory's six actions (source 4)

The advisory's own disclaimer: reference to any product "does not constitute
or imply its endorsement, recommendation, or favoring by the United States
Government, and this guidance shall not be used for advertising or product
endorsement purposes." This mapping is not an endorsement and must not be
presented as one. Each action's heading is quoted.

| Action | What IPG does | What the operator does |
| --- | --- | --- |
| 1. "Inventory where cryptography is currently used" | Every IPG artifact names its suite; nothing is inferred or negotiated. `ipg inspect` reports an artifact's identity format, envelope suite or signature algorithm without unlocking anything, so stored envelopes and trust stores can be inventoried. `ipg ontology` lists the suites and the IronCrypto algorithms each operation uses, and `ipg algorithms` exports IronCrypto's registry. The action flags "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA": `ipg-public-v1` and `ipg-public-hybrid-v1` use X25519 and Ed25519 and belong on that list; so does OpenPGP. | Enumerate the systems that use IPG, their identities, owners and the data's protection lifetime, and produce the product list the action asks for. IPG describes itself, not your system. |
| 2. "Move TLS services to TLS 1.3 with approved crypto profiles" | IPG runs no TLS service and has no negotiating peer. Its one TLS client, the AWS KMS provider, uses TLS 1.3 through IronSocketLayer; with `IPG_KMS_FIPS=1` it narrows key exchange to P-384 or P-256 with AES-GCM. That client offers no RFC 10024 hybrid group, and P-256 is a curve the advisory asks to remove. Changing it belongs to IronKeys and IronSocketLayer. | Configure the TLS services around IPG, including the MCP HTTP transport if it is ever exposed beyond loopback (it must not be). |
| 3. "Stand up PQC Certificate Authorities and roots of trust" | Not a CA. Trust snapshots pin identities by fingerprint, and under the CNSA profile only `ipg-public-mlkem1024-p384-v1` identities can be used. TPM attestation verifies vendor RSA and ECDSA certificate chains; it is refused under the CNSA profile. | Operate the CAs and roots of trust (IronPKI in this stack). |
| 4. "Replace or reconfigure certificates, PKI, and code signing" | IPG's signing operations (detached, JSON, DSSE provenance, stream, approval, audit checkpoint, revocation, validity, rotation and grant) sign with the signer identity's suite, so an `ipg-public-mlkem1024-p384-v1` signer produces `ecdsa-p384-mldsa87`, both signatures required. `key.rotate` links an old identity to its successor; `trust.revoke` removes the old one from a snapshot. | Re-sign artifacts with post-quantum identities, track who owns each signing identity, remove old identities from trust stores, and include identities that cannot change in the mitigation plan. |
| 5. "Update and upgrade software and firmware to enable PQC" | New identities default to the category-5 hybrid `ipg-public-mlkem1024-p384-v1`, so no non-PQC default is left in place for software keys; `ipg-public-hybrid-v1` is the named post-quantum fallback. For the action's "configure the product to exclusively use the approved cryptography profile", `--algorithm-policy cnsa` permits only the category-5 hybrid identity and refuses every other suite and mechanism; a test enumerates the profile and fails on any outsider (see section 3). | Upgrade IPG and IronCrypto, set `--algorithm-policy cnsa` (MCP) or `IPG_ALGORITHM_POLICY=cnsa` (direct CLI) where the profile is required, and record hardware, TPM and KMS identities, which stay P-384-only, as risks in the mitigation plan. |
| 6. "Triage non-upgradable systems and add live detection for residual weak cryptography" | IPG sends no traffic of its own to detect. `ipg inspect` finds classical envelopes and identities at rest. For the action's interim, "update to use CNSA 1.0 algorithms", the P-384 identities and hardware, TPM and KMS custody remain available outside the CNSA profile. | Mitigation plans, isolation and live traffic detection. |

#### The press release (source 1)

It is addressed to National Security Systems, and IPG does not claim any
deployment meets it. It asks organizations to "inventory cryptographic
dependencies, including public-key algorithms, digital signatures, and
firmware validation mechanisms" (IPG's part is as for action 1 above). Its
other actions map as follows:

- "Prioritize quantum-resistant firmware signatures and hardware roots of
  trust ...": IPG signs no firmware and is not a root of trust.
- "Specify CNSA 2.0 requirements in acquisitions and prioritize appropriately
  validated products.": IronCrypto is not CMVP validated, so IPG is not an
  appropriately validated product, whatever algorithms it offers.
- "Develop transition plans for fielded equipment ...": the operator's.
- "Ensure systems support cryptographic agility ...": suites are named in
  every artifact and new ones are added beside old ones, which is how the
  category-5 identity arrived without changing any existing format. IPG does
  not yet consult IronCrypto's run-time assumption controls.
- "Track and report quantum-vulnerable systems ...": the operator's.

#### The joint statement (sources 2 and 3)

Both copies carry the same text. It assesses that "recent SI advances do not
present an immediate and widespread threat to that cryptography" (SI is Super
Intelligence; the NSA's press release says "Frontier SI companies" disclosed
"recent discoveries that impact the security of some cryptographic systems
currently in use", without naming them), and urges industry and government
to "expeditiously upgrade our digital infrastructure". It adds no concrete
action for IPG; the category-5 default identity and the named hybrid fallback
are IPG's upgrade.

#### The CISA alert (source 5)

Operational, with nothing on cryptography. See
[Defending the deployment from automated intrusions](#defending-the-deployment-from-automated-intrusions)
in section 4. For its "Use principles of least privilege", `ipg mcp` now
exposes only read-only tools unless the host names more.

#### The coordination guide (source 6)

It covers coordination between military installations and the utilities,
commercial partners and local governments that supply their infrastructure.
It contains nothing on cryptography or software and asks nothing of a tool.
It is the organization's. IPG can at most supply inputs to its planning and
exercises: `ipg ontology` and `controls.json` describe what IPG depends on,
and audit logs with checkpoints are evidence for exercises.

## 4. The MCP server

Agents should reach IPG only through `ipg mcp` (or `ipg mcp-http`), started by
the host with flags the agent cannot change.

Since IPG 0.5 a session started without `--allow` exposes only the read-only
operations: discovery, schemas, planning, verification, inspection and
hashing, whose only effect is reading files the caller names. Every operation
that writes a file, unlocks or uses a private key, reads a passphrase or PIN,
loads a key provider or reaches the network is hidden and cannot be called
until the host names it. `--allow all` restores the earlier behaviour of
exposing everything; do not use it for untrusted agents. `--require-approval`
must name only exposed operations, or the server refuses to start.

| Flag | Purpose | Control |
| --- | --- | --- |
| `--allow <operations>` | Advertise and accept only the listed operation IDs. Without it only read-only operations are exposed; `--allow all` exposes every operation. | CM.L2-3.4.6, AC.L2-3.1.5 |
| `--require-approval <operations>` | A person approves each listed call, seeing its arguments. List every private-key operation you expose. | AC.L2-3.1.7 |
| `--key-custody hardware` or `non-exportable` | Refuse software keys. | SC.L2-3.13.10 |
| `--algorithm-policy fips` or `cnsa` | Approved algorithms only; `cnsa` further allows only the category-5 hybrid identity (section 3). | SC.L2-3.13.11 (approved algorithms, not a validated module) |
| `--root <dir>` | Every tool path must resolve inside `dir`. | AC.L2-3.1.3 |
| `--secrets-dir <dir>` | PIN and passphrase files live here and nowhere else; tools cannot read it as data. | IA.L2-3.5.10 |
| `--replay-directory <dir>` | Replayed messages are always refused. | SC.L2-3.13.15 |
| `--inline-data deny` | No plaintext passed through tool arguments or returned in results. | AC.L2-3.1.3 |
| `--trust-store <file>` with `--expected-store-digest <digest>` | Pin the recipients and signers agents may use. Keep the digest outside the host. | AC.L2-3.1.3 |
| `--audit-log <log>` | Record every call; refuse calls that cannot be recorded. | AU.L2-3.3.1, AU.L2-3.3.4 |

A client configuration for a PKCS#11 HSM:

```json
{
  "command": "ipg",
  "args": [
    "mcp",
    "--key-custody", "hardware",
    "--algorithm-policy", "fips",
    "--allow", "hardware.tokens,encrypt,decrypt,sign,verify",
    "--require-approval", "decrypt,sign",
    "--root", "/srv/cui-work",
    "--secrets-dir", "/etc/ipg/secrets",
    "--replay-directory", "/var/lib/ipg/replay",
    "--inline-data", "deny",
    "--trust-store", "/etc/ipg/trust.json",
    "--expected-store-digest", "<digest kept outside the host>",
    "--audit-log", "/var/log/ipg/audit.log"
  ],
  "env": { "IPG_PKCS11_MODULE": "/usr/lib/<vendor>/libpkcs11.so" }
}
```

For `ipg mcp-http`:

- Its listener is restricted to loopback.
- On Unix, its bearer token file must be mode 600.
- Do not put a proxy in front of it that exposes it beyond the host.

### Defending the deployment from automated intrusions

CISA's alert of 2026-11-30,
["Defending Against Malicious Use of Agentic Offensive Frameworks"](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks),
is operational. It does not mention cryptography, and nothing in this
document takes cryptographic advice from it. Among the actions it urges, three
bear on an MCP deployment:

- **Least privilege.** "Verify that accounts, roles, and processes operate
  with the minimum permissions necessary", and give public-facing appliances
  and service principals "access only to the internal resources they need".
  For IPG: run the MCP process under a dedicated identity that reaches only
  the work root, key references and secrets it needs.
- **Exposure of secrets and credentials.** The alert asks for incident
  response playbooks that cover "exposure of secrets or credentials". For
  IPG: rehearse revoking an exposed credential, and checking the last
  independently stored audit checkpoint after a suspected tampering.
- **Outbound traffic.** "Examine outgoing network traffic for activity that
  deviates from a system's normal operations ..." For IPG: watch the MCP host's
  outbound connections as well as inbound ones. The alert also asks that logs
  be collected and offloaded to a SIEM that defenders protect from tampering.

The alert also lists limiting internet-facing assets, patch management,
phishing-resistant MFA, eliminating legacy authentication and network
segmentation; those apply to the host and its management services.

The following is IPG's own hardening, not CISA's: keep the policy and trust
store pin under the operator's control, use a small operation allowlist,
require human approval for exposed private-key operations, send signed
checkpoints off the host, and monitor repeated denials, rate limits and
failures to record calls.

## 5. Audit logging

IPG's part:

- Every call is recorded before it runs.
- A call the log cannot record is refused.
- The log is a hash chain that detects edits, insertions, deletions and
  reordering.

Your part:

1. **Create** the log with `audit.init` before starting the server; it must
   exist and verify at startup.
2. **Checkpoint** it regularly with `audit.checkpoint`, using an identity the
   MCP server does not expose to agents. Without checkpoints, truncation and
   wholesale rewriting are not detectable.
3. **Ship** the log and its checkpoints to storage the IPG host cannot
   rewrite, such as a SIEM or write-once storage, and keep them as long as
   your retention policy requires.
4. **Verify** with `audit.verify` against the pinned checkpoint signer, on a
   schedule and before relying on the log.
5. **Alert** on `audit_unavailable` errors and on `time_regressions` reported
   by `audit.verify`.

The log records the SHA-384 of each call's arguments, not the arguments.

## 6. What remains yours

For each control IPG marks partial or unmet in [`controls.json`](controls.json):

| Practice | IPG's gap | What the organization does |
| --- | --- | --- |
| SC.L2-3.13.11 FIPS-validated cryptography | IronCrypto is not CMVP validated. | Keep private keys in validated modules (section 2). Record in the SSP that symmetric encryption, hashing and key derivation still run in IronCrypto. Open a POA&M item. Use IPG for CUI only where that is accepted, or where CUI is also protected by validated components. |
| SC.L2-3.13.8 CUI in transit | Rests on unvalidated cryptography. | As for 3.13.11. Where possible, carry IPG's encrypted output over a validated channel. |
| SC.L2-3.13.16 CUI at rest | Rests on unvalidated cryptography. | As for 3.13.11. Where possible, store IPG's encrypted files on validated encrypted storage. |
| MP.L2-3.8.9 Backup CUI | Shares are protected by unvalidated cryptography; Shamir backups are refused under the FIPS policy. | Back up keys with the HSM's or KMS's own validated mechanisms instead. |
| SC.L2-3.13.10 Key management | Software keys come from IronCrypto. | Generate keys in the validated module (section 2). Define rotation and revocation periods, and run `key.rotate` and `key.revoke` (or `trust.revoke`) on that schedule. |
| IA.L2-3.5.10 Protected passwords | Default sealing uses Argon2id. | With the FIPS policy, software sealing uses PBKDF2 and AES-256-GCM; with hardware custody, PINs unlock the module. Protect the secrets directory with OS access control. |
| AU.L2-3.3.1 Audit records | IPG does not retain, rotate or forward its log, and calls outside the MCP server are not logged. | Section 5. Give agents no other way to run IPG. |
| AU.L2-3.3.2 Traceability | Actions are attributed to keys, not people. | Assign each key to one accountable person or service, and record the mapping. Do not share keys or PINs. |
| AU.L2-3.3.8 Protect audit information | The chain detects tampering but does not prevent it. | Section 5, steps 2 and 3. Restrict write access to the log to the IPG service account. |
| SI.L1-3.14.1 Flaw remediation | The project's audit was a self-review. | Track IPG and IronCrypto security advisories, update promptly, and record versions in your inventory. |

These are entirely the organization's, and IPG does not address them:

- account management;
- awareness training;
- personnel and physical security;
- incident response;
- risk assessment;
- system boundaries and monitoring.

## 7. Evidence to keep

An assessor will ask for:

- **Configuration:** the IPG version and build features, and your MCP client
  configuration.
- **Modules:** the CMVP certificates of the HSM, TPM or KMS you use, and the
  configuration they run in.
- **Trust store:** its digest, and the record of who approved it.
- **Audit:** the audit logs, their checkpoints and the `audit.verify` results.
- **Statements:** IPG's `controls.json` for the version you run, or the OSCAL
  document IronEvidence writes from it, with your SSP's statement of how you
  close each gap.
- **POA&M:** the item for SC.L2-3.13.11.

## Recommended deployment

See [the README](../README.md#recommended-deployment) for the IronSecurity product to use for TLS, SSH, S/MIME, PKI and key custody, with the status each has today. IPG follows the CNSA 2.0 profile by default for the files and signatures it makes; it does not terminate TLS, run SSH or provide a VPN.

## What this does not change

Following this guide does not make IPG, or a system that uses it, FIPS 140
validated, CMMC certified or SP 800-53 compliant. It makes IPG do its share of
the controls it bears on. It also makes the remaining gaps explicit, so your SSP
can account for them.
