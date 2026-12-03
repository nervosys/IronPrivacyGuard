//! Versioned native IPG formats. All cryptographic primitives come from IronCrypto.
//!
//! Three identity suites exist. `ipg-public-v1` binds X25519 and Ed25519 keys.
//! `ipg-public-hybrid-v1` combines ML-KEM-768 with X25519 for encryption and ML-DSA-65
//! with Ed25519 for composite signatures, so both confidentiality and authenticity
//! survive a break of either component; both suites have passphrase-protected
//! software secrets.
//! `ipg-public-p384-v1` binds P-384 ECDH and ECDSA keys, the curve hardware tokens
//! widely support; its private keys are held by a provider such as a PKCS#11 token.
//! `ipg-public-p384-mldsa65-v1` adds an ML-DSA-65 key to the P-384 signing key for
//! composite post-quantum signatures, for providers such as AWS KMS that hold
//! ML-DSA but not ML-KEM keys; its encryption is P-384 only.
//! `ipg-public-mlkem1024-p384-v1` is the category-5 hybrid built only from the
//! algorithms of CNSA 2.0 (CSA PP-26-4956 Table I) and P-384 from CNSA 1.0
//! (Table II): IronCrypto's MLKEM1024-P384 KEM, HKDF-SHA-384 and AES-256-GCM for
//! envelopes, and ECDSA P-384 with ML-DSA-87 for signatures, both of which must
//! verify. Its software secret is sealed with PBKDF2-HMAC-SHA-512 and AES-256-GCM.
//! The KEM's own combiner is SHA3-256 (see [`MLKEM1024_P384_COMBINER`]).
use crate::error::{Error, Result};
use crate::secrets::Zeroizing;
use ic_cipher::{Aes256Gcm, ChaCha20Poly1305};
use ic_core::traits::{Aead, Digest, Kdf, KeyAgreement, SignatureScheme};
use ic_ec::{EcdhP384, EcdsaP384Sha384, Ed25519, X25519, p384::AffinePoint};
use ic_hash::{Sha256, Sha384, Shake256};
use ic_hpke::mlkem1024_p384 as hybrid_kem;
use ic_kdf::{Argon2Params, Hkdf, Variant, argon2};
use ic_mac::{HmacSha256, HmacSha384};
use ic_mldsa::sign as mldsa;
use ic_mldsa::sign87 as mldsa87;
use ic_mlkem::{
    MlKem768,
    kem::{CIPHERTEXT_LEN, DECAPS_KEY_LEN, ENCAPS_KEY_LEN, SHARED_SECRET_LEN},
};
use ic_mlkem::{MlKem1024, kem1024};
use ipg_json::JsonSchema;
use ipg_json::{Deserialize, Serialize};

pub const SUITE: &str = "x25519-hkdf-sha256-chacha20poly1305";
pub const P384_SUITE: &str = "p384-x963kdf-sha384-aes256gcm";
pub const HYBRID_SUITE: &str = "mlkem768-x25519-hkdf-sha256-chacha20poly1305";
pub const KEY_FORMAT: &str = "ipg-public-v1";
pub const P384_KEY_FORMAT: &str = "ipg-public-p384-v1";
pub const HYBRID_KEY_FORMAT: &str = "ipg-public-hybrid-v1";
pub const P384_MLDSA_KEY_FORMAT: &str = "ipg-public-p384-mldsa65-v1";
/// Category-5 hybrid identity: MLKEM1024-P384 encryption, ECDSA P-384 plus
/// ML-DSA-87 signatures.
pub const MLKEM1024_P384_KEY_FORMAT: &str = "ipg-public-mlkem1024-p384-v1";
/// Envelope suite of `ipg-public-mlkem1024-p384-v1` identities.
pub const MLKEM1024_P384_SUITE: &str = "mlkem1024-p384-hkdf-sha384-aes256gcm";
/// Software secret format of `ipg-public-mlkem1024-p384-v1` identities.
pub const MLKEM1024_P384_SECRET_FORMAT: &str = "ipg-secret-mlkem1024-p384-v1";
/// Passphrase KDF of `ipg-secret-mlkem1024-p384-v1`: SP 800-132 PBKDF2 with
/// HMAC-SHA-512, a 16-byte salt and 600,000 iterations.
pub const APPROVED_SECRET_KDF: &str = "pbkdf2-hmac-sha2-512-i600000";
/// The combiner inside IronCrypto's MLKEM1024-P384 KEM
/// (draft-irtf-cfrg-concrete-hybrid-kems). CSA PP-26-4956 Table I allows SHA-3
/// only "for internal hardware functionality", so this one component is outside
/// the CNSA 2.0 and CNSA 1.0 lists. IronCrypto has no SHA-384-based combiner for
/// ML-KEM-1024 with P-384; when it ships one, a successor format adopts it.
/// IPG does not combine KEM secrets itself.
pub const MLKEM1024_P384_COMBINER: &str = "sha3-256";
pub const SECRET_FORMAT: &str = "ipg-secret-v1";
pub const HYBRID_SECRET_FORMAT: &str = "ipg-secret-hybrid-v1";
pub const ED25519: &str = "ed25519";
pub const ECDSA_P384: &str = "ecdsa-p384-sha384";
/// Composite Ed25519 and ML-DSA-65 signatures; both must verify.
pub const COMPOSITE: &str = "ed25519-mldsa65";
/// FIPS 204 context string for the ML-DSA half of composite signatures.
const MLDSA_CONTEXT: &[u8] = b"IPG ed25519-mldsa65 v1";
/// Composite ECDSA P-384 and ML-DSA-65 signatures; both must verify.
pub const P384_MLDSA: &str = "ecdsa-p384-mldsa65";
/// FIPS 204 context string for the ML-DSA half of `ecdsa-p384-mldsa65` signatures.
pub const P384_MLDSA_CONTEXT: &[u8] = b"IPG ecdsa-p384-mldsa65 v1";
/// Length of the P-384 part of `ecdsa-p384-mldsa65` keys and signatures.
const P384_POINT_LEN: usize = 97;
const P384_SIGNATURE_LEN: usize = 96;
/// Two signatures, ECDSA P-384 and ML-DSA-87; both must verify. This is the
/// fallback the owner's decision D1 prescribes until IronCrypto ships the
/// draft-ietf-lamps-pq-composite-sigs MLDSA87-ECDSA-P384-SHA512 composite; a
/// successor identity format will adopt that over the same two key pairs.
pub const P384_MLDSA87: &str = "ecdsa-p384-mldsa87";
/// FIPS 204 context string for the ML-DSA-87 half of `ecdsa-p384-mldsa87`.
pub const P384_MLDSA87_CONTEXT: &[u8] = b"IPG ecdsa-p384-mldsa87 v1";
/// Seed layout of `ipg-secret-mlkem1024-p384-v1`: the MLKEM1024-P384
/// decapsulation seed, the ECDSA P-384 scalar, then the ML-DSA-87 seed.
const CNSA_KEM_SEED: core::ops::Range<usize> = 0..32;
const CNSA_ECDSA_SCALAR: core::ops::Range<usize> = 32..80;
const CNSA_MLDSA_SEED: core::ops::Range<usize> = 80..112;
const CNSA_SEED_LEN: usize = 112;

/// An identity suite. Every artifact names its suite explicitly; nothing is inferred
/// from key lengths and no suite is ever substituted for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    Curve25519,
    P384,
    /// ML-KEM-768 and X25519 encryption with Ed25519 signatures.
    Hybrid,
    /// P-384 ECDH encryption with composite ECDSA P-384 and ML-DSA-65 signatures.
    P384MlDsa,
    /// MLKEM1024-P384 encryption with ECDSA P-384 and ML-DSA-87 signatures.
    MlKem1024P384,
}
impl Suite {
    /// Every identity suite, for exhaustive policy checks.
    pub const ALL: [Suite; 5] = [
        Self::Curve25519,
        Self::P384,
        Self::Hybrid,
        Self::P384MlDsa,
        Self::MlKem1024P384,
    ];
    pub fn from_key_format(format: &str) -> Result<Self> {
        match format {
            KEY_FORMAT => Ok(Self::Curve25519),
            P384_KEY_FORMAT => Ok(Self::P384),
            HYBRID_KEY_FORMAT => Ok(Self::Hybrid),
            P384_MLDSA_KEY_FORMAT => Ok(Self::P384MlDsa),
            MLKEM1024_P384_KEY_FORMAT => Ok(Self::MlKem1024P384),
            _ => Err(Error::new(
                "invalid_format",
                "Public key fingerprint or format mismatch",
            )),
        }
    }
    pub fn from_algorithm(algorithm: &str) -> Result<Self> {
        match algorithm {
            ED25519 => Ok(Self::Curve25519),
            ECDSA_P384 => Ok(Self::P384),
            COMPOSITE => Ok(Self::Hybrid),
            P384_MLDSA => Ok(Self::P384MlDsa),
            P384_MLDSA87 => Ok(Self::MlKem1024P384),
            _ => Err(Error::new(
                "invalid_format",
                "Unsupported signature algorithm",
            )),
        }
    }
    pub fn from_envelope_suite(suite: &str) -> Result<Self> {
        match suite {
            SUITE => Ok(Self::Curve25519),
            P384_SUITE => Ok(Self::P384),
            HYBRID_SUITE => Ok(Self::Hybrid),
            MLKEM1024_P384_SUITE => Ok(Self::MlKem1024P384),
            _ => Err(Error::new(
                "invalid_format",
                "Unsupported envelope format or suite",
            )),
        }
    }
    pub fn key_format(self) -> &'static str {
        match self {
            Self::Curve25519 => KEY_FORMAT,
            Self::P384 => P384_KEY_FORMAT,
            Self::Hybrid => HYBRID_KEY_FORMAT,
            Self::P384MlDsa => P384_MLDSA_KEY_FORMAT,
            Self::MlKem1024P384 => MLKEM1024_P384_KEY_FORMAT,
        }
    }
    pub fn envelope_suite(self) -> &'static str {
        self.envelope().envelope_suite_name()
    }
    fn envelope_suite_name(self) -> &'static str {
        match self {
            Self::Curve25519 => SUITE,
            Self::P384 | Self::P384MlDsa => P384_SUITE,
            Self::Hybrid => HYBRID_SUITE,
            Self::MlKem1024P384 => MLKEM1024_P384_SUITE,
        }
    }
    /// The suite whose envelope construction this identity uses: P-384 for
    /// `ipg-public-p384-mldsa65-v1`, whose encryption key is a P-384 point.
    pub fn envelope(self) -> Self {
        match self {
            Self::P384MlDsa => Self::P384,
            other => other,
        }
    }
    pub fn signature_algorithm(self) -> &'static str {
        match self {
            Self::Curve25519 => ED25519,
            Self::P384 => ECDSA_P384,
            Self::Hybrid => COMPOSITE,
            Self::P384MlDsa => P384_MLDSA,
            Self::MlKem1024P384 => P384_MLDSA87,
        }
    }
    /// Encoded encryption key: a raw X25519 key, an uncompressed SEC1 P-384 point,
    /// or an ML-KEM-768 encapsulation key followed by an X25519 key.
    pub fn encryption_key_len(self) -> usize {
        match self {
            Self::Curve25519 => 32,
            Self::P384 | Self::P384MlDsa => 97,
            Self::Hybrid => ENCAPS_KEY_LEN + 32,
            Self::MlKem1024P384 => hybrid_kem::ENCAPS_KEY_LEN,
        }
    }
    /// Ed25519, an uncompressed P-384 point, or Ed25519 followed by ML-DSA-65.
    pub fn signing_key_len(self) -> usize {
        match self {
            Self::Curve25519 => 32,
            Self::P384 => 97,
            Self::Hybrid => 32 + mldsa::PUBLIC_KEY_LEN,
            Self::P384MlDsa => P384_POINT_LEN + mldsa::PUBLIC_KEY_LEN,
            Self::MlKem1024P384 => P384_POINT_LEN + mldsa87::PUBLIC_KEY_LEN,
        }
    }
    /// Envelope `ephemeral_key`: the sender's ephemeral public key, preceded by the
    /// ML-KEM-768 ciphertext in the hybrid suite.
    pub fn ephemeral_len(self) -> usize {
        match self {
            Self::Curve25519 => 32,
            Self::P384 | Self::P384MlDsa => 97,
            Self::Hybrid => CIPHERTEXT_LEN + 32,
            Self::MlKem1024P384 => hybrid_kem::CIPHERTEXT_LEN,
        }
    }
    pub fn signature_len(self) -> usize {
        match self {
            Self::Curve25519 => 64,
            Self::P384 => 96,
            Self::Hybrid => 64 + mldsa::SIGNATURE_LEN,
            Self::P384MlDsa => P384_SIGNATURE_LEN + mldsa::SIGNATURE_LEN,
            Self::MlKem1024P384 => P384_SIGNATURE_LEN + mldsa87::SIGNATURE_LEN,
        }
    }
    /// Fingerprint length: SHA-256 for the original ipg-public-v1 suite, SHA-384 for
    /// the P-384 (CNSA-aligned) and hybrid post-quantum suites.
    pub fn fingerprint_len(self) -> usize {
        match self {
            Self::Curve25519 => 32,
            Self::P384 | Self::Hybrid | Self::P384MlDsa | Self::MlKem1024P384 => 48,
        }
    }
    /// Software secret format and protected seed length, if the suite has one.
    pub fn software_secret(self) -> Option<(&'static str, usize)> {
        match self {
            Self::Curve25519 => Some((SECRET_FORMAT, 64)),
            Self::Hybrid => Some((HYBRID_SECRET_FORMAT, 160)),
            Self::MlKem1024P384 => Some((MLKEM1024_P384_SECRET_FORMAT, CNSA_SEED_LEN)),
            Self::P384 | Self::P384MlDsa => None,
        }
    }
    /// The passphrase KDF a suite's software secret must name.
    pub fn secret_kdf(self) -> &'static str {
        match self {
            Self::MlKem1024P384 => APPROVED_SECRET_KDF,
            _ => "argon2id-m65536-t3-p4",
        }
    }
    fn identity_domain(self) -> &'static str {
        match self {
            Self::Curve25519 => "IPG identity v1",
            Self::P384 => "IPG identity p384 v1",
            Self::Hybrid => "IPG identity hybrid v1",
            Self::P384MlDsa => "IPG identity p384-mldsa65 v1",
            Self::MlKem1024P384 => "IPG identity mlkem1024-p384 v1",
        }
    }
}

/// Where a private-key operation ran. Reported only as evidence from this process;
/// counterparties cannot verify it from public artifacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Custody {
    Software,
    /// A local PKCS#11 token or TPM.
    Hardware,
    /// A managed key service (AWS KMS); keys never leave the service.
    Service,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = crate::contract::public_suite)]
pub struct PublicKey {
    #[schemars(schema_with = "crate::contract::public_format")]
    pub format: String,
    #[schemars(schema_with = "crate::contract::public_key_bytes")]
    pub encryption_key: String,
    #[schemars(schema_with = "crate::contract::public_key_bytes")]
    pub signing_key: String,
    #[schemars(schema_with = "crate::contract::fingerprint")]
    pub fingerprint: String,
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = crate::contract::secret_suite)]
pub struct SecretKey {
    #[schemars(schema_with = "crate::contract::secret_format")]
    pub format: String,
    #[schemars(schema_with = "crate::contract::software_public_key")]
    pub public: PublicKey,
    #[schemars(schema_with = "crate::contract::kdf")]
    pub kdf: String,
    #[schemars(schema_with = "crate::contract::hex_bytes::<16>")]
    pub salt: String,
    #[schemars(schema_with = "crate::contract::hex_bytes::<12>")]
    pub nonce: String,
    #[schemars(schema_with = "crate::contract::seed_ciphertext")]
    pub ciphertext: String,
    #[schemars(schema_with = "crate::contract::hex_bytes::<16>")]
    pub tag: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = crate::contract::envelope_suite)]
pub struct Envelope {
    #[schemars(schema_with = "crate::contract::envelope_format")]
    pub format: String,
    #[schemars(schema_with = "crate::contract::suite")]
    pub suite: String,
    #[schemars(schema_with = "crate::contract::fingerprint")]
    pub recipient: String,
    #[schemars(schema_with = "crate::contract::ephemeral_bytes")]
    pub ephemeral_key: String,
    #[schemars(schema_with = "crate::contract::hex_bytes::<12>")]
    pub nonce: String,
    #[schemars(schema_with = "crate::contract::ciphertext")]
    pub ciphertext: String,
    #[schemars(schema_with = "crate::contract::hex_bytes::<16>")]
    pub tag: String,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = crate::contract::signature_suite)]
pub struct Signature {
    #[schemars(schema_with = "crate::contract::signature_format")]
    pub format: String,
    #[schemars(schema_with = "crate::contract::fingerprint")]
    pub signer: String,
    #[schemars(schema_with = "crate::contract::signature_algorithm")]
    pub algorithm: String,
    #[schemars(schema_with = "crate::contract::signature_bytes")]
    pub signature: String,
}

impl SecretKey {
    /// Check public structure and identity binding without password work or AEAD.
    pub fn validate(&self) -> Result<()> {
        self.seed_len()?;
        bytes::<16>(&self.salt)?;
        bytes::<12>(&self.nonce)?;
        bytes::<16>(&self.tag)?;
        Ok(())
    }
    /// Validate format, KDF and identity binding; return the protected seed length.
    fn seed_len(&self) -> Result<usize> {
        let suite = self.public.suite()?;
        if self.kdf != suite.secret_kdf() {
            return Err(Error::new(
                "invalid_format",
                "Unsupported secret format or KDF",
            ));
        }
        self.public.validate()?;
        let (format, seeds) = suite.software_secret().ok_or_else(|| {
            Error::new(
                "invalid_format",
                "This identity suite has no software secret-key format",
            )
        })?;
        if self.format != format {
            return Err(Error::new(
                "invalid_format",
                "Unsupported secret format or KDF",
            ));
        }
        hex_exact(&self.ciphertext, seeds)?;
        Ok(seeds)
    }
}
impl Envelope {
    /// Validate encoding only. A valid shape is not an authenticated envelope.
    pub fn validate(&self) -> Result<()> {
        if self.format != "ipg-envelope-v1" {
            return Err(Error::new(
                "invalid_format",
                "Unsupported envelope format or suite",
            ));
        }
        let suite = Suite::from_envelope_suite(&self.suite)?;
        check_fingerprint(&self.recipient)?;
        let ephemeral = hex_exact(&self.ephemeral_key, suite.ephemeral_len())?;
        if suite == Suite::P384 {
            p384_point(&ephemeral)?;
        }
        if suite == Suite::MlKem1024P384 {
            p384_point(&ephemeral[kem1024::CIPHERTEXT_LEN..])?;
        }
        bytes::<12>(&self.nonce)?;
        bytes::<16>(&self.tag)?;
        if !self.ciphertext.len().is_multiple_of(2)
            || !self.ciphertext.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::new(
                "invalid_format",
                "Invalid ciphertext hexadecimal encoding",
            ));
        }
        Ok(())
    }
}
impl Signature {
    /// Check signature representation without authenticating signed content.
    pub fn validate(&self) -> Result<()> {
        if self.format != "ipg-signature-v1" {
            return Err(Error::new(
                "invalid_format",
                "Unsupported signature format or algorithm",
            ));
        }
        let suite = Suite::from_algorithm(&self.algorithm)?;
        check_fingerprint(&self.signer)?;
        hex_exact(&self.signature, suite.signature_len())?;
        Ok(())
    }
}

thread_local! {
    /// Whether the current call runs under the host's FIPS-approved-only policy.
    static FIPS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether the current call runs under the host's exclusive CNSA hybrid profile.
    static CNSA: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Installs the host's exclusive CNSA profile for one call, restoring it on drop.
/// The CNSA profile implies the FIPS policy; callers install both.
pub(crate) struct CnsaScope(bool);
impl CnsaScope {
    pub(crate) fn install(on: bool) -> Self {
        Self(CNSA.with(|f| f.replace(on)))
    }
}
impl Drop for CnsaScope {
    fn drop(&mut self) {
        CNSA.with(|f| f.set(self.0));
    }
}

/// True under `--algorithm-policy cnsa`: only `ipg-public-mlkem1024-p384-v1`
/// identities, and nothing classical-only, may be used.
pub(crate) fn cnsa() -> bool {
    CNSA.with(std::cell::Cell::get)
}

/// Every algorithm an `ipg-public-mlkem1024-p384-v1` identity uses, by role.
/// The exclusive-profile test checks each against CSA PP-26-4956's Tables I
/// and II; the only entry outside them is [`MLKEM1024_P384_COMBINER`].
pub const MLKEM1024_P384_ALGORITHMS: &[(&str, &str)] = &[
    ("key-establishment", "ml-kem-1024"),
    ("key-establishment", "ecdh-p384"),
    ("kem-combiner", MLKEM1024_P384_COMBINER),
    ("key-derivation", "hkdf-sha384"),
    ("content-encryption", "aes-256-gcm"),
    ("signature", "ecdsa-p384-sha384"),
    ("signature", "ml-dsa-87"),
    ("fingerprint", "sha-384"),
    ("secret-key-kdf", "pbkdf2-hmac-sha512"),
    ("secret-key-encryption", "aes-256-gcm"),
];

/// Installs the host's algorithm policy for one call, restoring it on drop.
pub(crate) struct FipsScope(bool);
impl FipsScope {
    pub(crate) fn install(on: bool) -> Self {
        Self(FIPS.with(|f| f.replace(on)))
    }
}
impl Drop for FipsScope {
    fn drop(&mut self) {
        FIPS.with(|f| f.set(self.0));
    }
}

pub(crate) fn fips() -> bool {
    FIPS.with(std::cell::Cell::get)
}

fn not_approved(what: &str) -> Error {
    Error::new(
        "policy_mismatch",
        format!("The host allows only FIPS-approved algorithms; {what} is not approved"),
    )
}

/// Under the FIPS policy only suites built from FIPS-approved components are
/// usable: the P-384 suites (ECDH/ECDSA P-384, AES-256-GCM, SHA-384, and
/// ML-DSA-65 in the composite suite) and `ipg-public-mlkem1024-p384-v1`. Under
/// the exclusive CNSA profile only `ipg-public-mlkem1024-p384-v1` is.
pub(crate) fn require_approved(suite: Suite) -> Result<()> {
    if cnsa() && suite != Suite::MlKem1024P384 {
        return Err(Error::new(
            "policy_mismatch",
            "The host allows only the CNSA hybrid profile; only ipg-public-mlkem1024-p384-v1 identities may be used",
        ));
    }
    if fips() && !matches!(suite, Suite::P384 | Suite::P384MlDsa | Suite::MlKem1024P384) {
        return Err(not_approved(
            "this identity's suite (X25519, Ed25519 or ChaCha20-Poly1305)",
        ));
    }
    Ok(())
}

/// Refuse a non-approved mechanism under the FIPS policy.
pub(crate) fn require_fips_allows(what: &str) -> Result<()> {
    if fips() {
        return Err(not_approved(what));
    }
    Ok(())
}

pub fn bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
    let mut out = [0; N];
    out.copy_from_slice(&hex_exact(s, N)?);
    Ok(out)
}
/// Decode canonical fixed-length lowercase hexadecimal.
pub fn hex_exact(s: &str, len: usize) -> Result<Vec<u8>> {
    if s.len() != len * 2
        || s.bytes()
            .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
    {
        return Err(Error::new(
            "invalid_format",
            "Expected fixed-length lowercase hexadecimal",
        ));
    }
    crate::hex::decode(s).map_err(|_| Error::new("invalid_format", "Invalid hexadecimal"))
}
/// Accept only an uncompressed SEC1 P-384 point that lies on the curve. P-384 has
/// cofactor one, so every such point is in the prime-order group.
pub fn p384_point(encoded: &[u8]) -> Result<()> {
    if encoded.len() != 97 || encoded[0] != 0x04 || AffinePoint::from_sec1(encoded).is_none() {
        return Err(Error::new(
            "invalid_format",
            "Expected an uncompressed P-384 point on the curve",
        ));
    }
    Ok(())
}
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    fill_random(out.as_mut()).map_err(|_| {
        Error::new(
            "entropy_unavailable",
            "Operating system randomness unavailable",
        )
    })?;
    Ok(out)
}
pub(crate) fn fill_random(out: &mut [u8]) -> ic_core::Result<()> {
    // Fresh OS seeding per request avoids inherited generator state after fork.
    ic_drbg::Rng::from_os()?.fill(out)
}
pub(crate) fn frame(domain: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = domain.as_bytes().to_vec();
    for f in fields {
        out.extend_from_slice(&(f.len() as u64).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}
fn fingerprint(suite: Suite, encryption: &[u8], signing: &[u8]) -> Result<String> {
    let framed = frame(suite.identity_domain(), &[encryption, signing]);
    Ok(match suite {
        Suite::Curve25519 => crate::hex::encode(Sha256::digest(&framed)?),
        Suite::P384 | Suite::Hybrid | Suite::P384MlDsa | Suite::MlKem1024P384 => {
            crate::hex::encode(Sha384::digest(&framed)?)
        }
    })
}
/// Check a fingerprint field: 32-byte (ipg-public-v1) or 48-byte (P-384 and hybrid)
/// lowercase hexadecimal. Pins then compare exactly, so lengths never mix.
pub fn check_fingerprint(fingerprint: &str) -> Result<()> {
    let length = if fingerprint.len() == 96 { 48 } else { 32 };
    hex_exact(fingerprint, length).map(|_| ())
}
/// Bind validated encryption and signing public keys into a fingerprinted identity.
pub fn identity(suite: Suite, encryption: &[u8], signing: &[u8]) -> Result<PublicKey> {
    let public = PublicKey {
        format: suite.key_format().into(),
        encryption_key: crate::hex::encode(encryption),
        signing_key: crate::hex::encode(signing),
        fingerprint: fingerprint(suite, encryption, signing)?,
    };
    public.validate()?;
    Ok(public)
}
/// ML-KEM-768 keys from the FIPS 203 seed `d || z` held in hybrid seeds [64..128].
struct MlKemKeys {
    encapsulation: Box<[u8; ENCAPS_KEY_LEN]>,
    decapsulation: Box<Zeroizing<[u8; DECAPS_KEY_LEN]>>,
}
fn mlkem_keys(seeds: &[u8]) -> Result<MlKemKeys> {
    let (d, z): (&[u8; 32], &[u8; 32]) = (
        seeds[64..96].try_into().expect("hybrid seed layout"),
        seeds[96..128].try_into().expect("hybrid seed layout"),
    );
    let mut keys = MlKemKeys {
        encapsulation: Box::new([0; ENCAPS_KEY_LEN]),
        decapsulation: Box::new(Zeroizing::new([0; DECAPS_KEY_LEN])),
    };
    MlKem768::keygen_deterministic(d, z, &mut keys.encapsulation, &mut keys.decapsulation)?;
    Ok(keys)
}
/// ML-DSA-65 keys from the FIPS 204 seed held in hybrid seeds [128..160]. Key
/// generation includes the pairwise sign/verify consistency test.
struct MlDsaKeys {
    public: Box<[u8; mldsa::PUBLIC_KEY_LEN]>,
    secret: Box<Zeroizing<[u8; mldsa::SECRET_KEY_LEN]>>,
}
fn mldsa_keys(seeds: &[u8]) -> Result<MlDsaKeys> {
    let seed: &[u8; 32] = seeds[128..160].try_into().expect("hybrid seed layout");
    let mut keys = MlDsaKeys {
        public: Box::new([0; mldsa::PUBLIC_KEY_LEN]),
        secret: Box::new(Zeroizing::new([0; mldsa::SECRET_KEY_LEN])),
    };
    if !mldsa::keygen(seed, &mut keys.public, &mut keys.secret) {
        return Err(Error::new(
            "entropy_unavailable",
            "ML-DSA key pair failed its pairwise consistency check",
        ));
    }
    Ok(keys)
}
fn cnsa_kem_seed(seeds: &[u8]) -> Result<&[u8; hybrid_kem::DECAPS_KEY_LEN]> {
    seeds
        .get(CNSA_KEM_SEED)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| Error::new("invalid_format", "Unexpected seed length"))
}
/// ML-DSA-87 keys from the FIPS 204 seed in `ipg-secret-mlkem1024-p384-v1`.
struct MlDsa87Keys {
    public: Box<[u8; mldsa87::PUBLIC_KEY_LEN]>,
    secret: Box<Zeroizing<[u8; mldsa87::SECRET_KEY_LEN]>>,
}
fn mldsa87_keys(seeds: &[u8]) -> Result<MlDsa87Keys> {
    let seed: &[u8; 32] = seeds
        .get(CNSA_MLDSA_SEED)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| Error::new("invalid_format", "Unexpected seed length"))?;
    let mut keys = MlDsa87Keys {
        public: Box::new([0; mldsa87::PUBLIC_KEY_LEN]),
        secret: Box::new(Zeroizing::new([0; mldsa87::SECRET_KEY_LEN])),
    };
    if !mldsa87::keygen(seed, &mut keys.public, &mut keys.secret) {
        return Err(Error::new(
            "entropy_unavailable",
            "ML-DSA-87 key pair failed its pairwise consistency check",
        ));
    }
    Ok(keys)
}
/// The MLKEM1024-P384 encapsulation key, and the ECDSA P-384 point followed by
/// the ML-DSA-87 public key, of `ipg-secret-mlkem1024-p384-v1` seeds.
fn cnsa_public_keys(seeds: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let scalar = seeds
        .get(CNSA_ECDSA_SCALAR)
        .ok_or_else(|| Error::new("invalid_format", "Unexpected seed length"))?;
    let mut enc = vec![0; hybrid_kem::ENCAPS_KEY_LEN];
    hybrid_kem::generate_key_pair_derand(
        cnsa_kem_seed(seeds)?,
        enc.as_mut_slice().try_into().expect("sized above"),
    )?;
    let mut sig = vec![0; P384_POINT_LEN];
    EcdsaP384Sha384::public_key(scalar, &mut sig)?;
    sig.extend_from_slice(&mldsa87_keys(seeds)?.public[..]);
    Ok((enc, sig))
}
/// Derive the public identity of software seeds: X25519 [0..32], Ed25519 [32..64],
/// and for hybrid identities the ML-KEM-768 seed [64..128] and ML-DSA-65 seed
/// [128..160].
fn public_from_seeds(suite: Suite, seeds: &[u8]) -> Result<PublicKey> {
    if suite == Suite::MlKem1024P384 {
        let (enc, sig) = cnsa_public_keys(seeds)?;
        return Ok(PublicKey {
            format: suite.key_format().into(),
            encryption_key: crate::hex::encode(&enc),
            signing_key: crate::hex::encode(&sig),
            fingerprint: fingerprint(suite, &enc, &sig)?,
        });
    }
    let (mut x25519, mut ed25519) = ([0; 32], [0; 32]);
    X25519::public_key(&seeds[..32], &mut x25519)?;
    Ed25519::public_key(&seeds[32..64], &mut ed25519)?;
    let mut enc = Vec::with_capacity(suite.encryption_key_len());
    let mut sig = ed25519.to_vec();
    if suite == Suite::Hybrid {
        enc.extend_from_slice(&mlkem_keys(seeds)?.encapsulation[..]);
        sig.extend_from_slice(&mldsa_keys(seeds)?.public[..]);
    }
    enc.extend_from_slice(&x25519);
    Ok(PublicKey {
        format: suite.key_format().into(),
        encryption_key: crate::hex::encode(&enc),
        signing_key: crate::hex::encode(&sig),
        fingerprint: fingerprint(suite, &enc, &sig)?,
    })
}
impl PublicKey {
    pub fn suite(&self) -> Result<Suite> {
        Suite::from_key_format(&self.format)
    }
    pub fn encryption_key_bytes(&self) -> Result<Vec<u8>> {
        hex_exact(&self.encryption_key, self.suite()?.encryption_key_len())
    }
    pub fn signing_key_bytes(&self) -> Result<Vec<u8>> {
        hex_exact(&self.signing_key, self.suite()?.signing_key_len())
    }
    pub fn validate(&self) -> Result<()> {
        let suite = self.suite()?;
        let enc = self.encryption_key_bytes()?;
        let sig = self.signing_key_bytes()?;
        if suite == Suite::P384 {
            p384_point(&enc)?;
            p384_point(&sig)?;
        }
        if suite == Suite::P384MlDsa {
            p384_point(&enc)?;
            p384_point(&sig[..P384_POINT_LEN])?;
        }
        if suite == Suite::MlKem1024P384 {
            // FIPS 203 modulus check on the ML-KEM-1024 half, curve check on P-384's.
            let (kem, point) = enc.split_at(kem1024::ENCAPS_KEY_LEN);
            MlKem1024::validate_encapsulation_key(kem.try_into().expect("checked length"))
                .map_err(|_| {
                    Error::new(
                        "invalid_format",
                        "ML-KEM-1024 encapsulation key is not canonically encoded",
                    )
                })?;
            p384_point(point)?;
            p384_point(&sig[..P384_POINT_LEN])?;
        }
        if suite == Suite::Hybrid {
            // FIPS 203 modulus check: a non-canonical key would be reinterpreted.
            MlKem768::validate_encapsulation_key(
                enc[..ENCAPS_KEY_LEN].try_into().expect("checked length"),
            )
            .map_err(|_| {
                Error::new(
                    "invalid_format",
                    "ML-KEM-768 encapsulation key is not canonically encoded",
                )
            })?;
        }
        if self.fingerprint != fingerprint(suite, &enc, &sig)? {
            return Err(Error::new(
                "invalid_format",
                "Public key fingerprint or format mismatch",
            ));
        }
        Ok(())
    }
    pub fn pin(&self, expected: &str) -> Result<()> {
        self.validate()?;
        if self.fingerprint != expected {
            return Err(Error::new(
                "identity_mismatch",
                "Key does not match the expected fingerprint",
            ));
        }
        Ok(())
    }
}

/// A private identity that can sign and agree keys without exposing key material.
/// Implementations: unlocked software seeds, or PKCS#11 token objects.
pub trait IdentityKey {
    fn public(&self) -> &PublicKey;
    fn custody(&self) -> Custody;
    /// Raw suite signature over exact message bytes. Callers canonicalize and
    /// self-verify through [`sign_message`]; never use this output directly.
    fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>>;
    /// Raw shared secret for an envelope's decoded `ephemeral_key` in this suite: a
    /// curve-validated peer key, or for hybrid identities the ML-KEM ciphertext and
    /// X25519 key, returning `ss_ML-KEM || ss_X25519`.
    fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
    /// Decrypt a P-384 envelope entirely inside the device: key agreement, the X9.63
    /// KDF and AES-GCM, so no shared secret leaves it. `Ok(None)` means the device
    /// cannot; the caller then uses [`IdentityKey::agree`] and derives in software,
    /// which yields the same key.
    fn open_in_device(&self, _sealed: &Sealed) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(None)
    }
}

/// A P-384 envelope prepared for in-device decryption.
pub struct Sealed<'a> {
    /// Uncompressed ephemeral point.
    pub peer: &'a [u8],
    /// X9.63 SharedInfo: SHA-384 of the envelope AAD.
    pub shared_info: &'a [u8],
    pub nonce: &'a [u8],
    pub aad: &'a [u8],
    /// Ciphertext followed by the 16-byte tag, as PKCS#11 AES-GCM expects.
    pub ciphertext_and_tag: &'a [u8],
}

/// Unlocked software seeds. Private material is wiped on drop.
pub struct SoftwareIdentity {
    public: PublicKey,
    seeds: Zeroizing<Vec<u8>>,
}
impl IdentityKey for SoftwareIdentity {
    fn public(&self) -> &PublicKey {
        &self.public
    }
    fn custody(&self) -> Custody {
        Custody::Software
    }
    fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>> {
        if self.public.suite()? == Suite::MlKem1024P384 {
            return cnsa_sign(&self.seeds, message);
        }
        let mut signature = vec![0; 64];
        Ed25519::sign(&self.seeds[32..64], message, &mut signature)?;
        if self.public.suite()? == Suite::Hybrid {
            // Hedged ML-DSA: fresh randomness guards against fault and side-channel
            // attacks on deterministic signing.
            let keys = mldsa_keys(&self.seeds)?;
            let mut composite = [0; mldsa::SIGNATURE_LEN];
            if !mldsa::sign(
                &keys.secret,
                message,
                MLDSA_CONTEXT,
                &*random::<32>()?,
                &mut composite,
            ) {
                return Err(Error::new("authentication_failed", "ML-DSA signing failed"));
            }
            signature.extend_from_slice(&composite);
        }
        Ok(signature)
    }
    fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.public.suite()? == Suite::MlKem1024P384 {
            let ciphertext: &[u8; hybrid_kem::CIPHERTEXT_LEN] = peer.try_into().map_err(|_| {
                Error::new(
                    "invalid_format",
                    "Ephemeral key does not match the identity suite",
                )
            })?;
            let mut shared = Zeroizing::new([0; hybrid_kem::SHARED_SECRET_LEN]);
            // ML-KEM's implicit rejection: a forged ML-KEM half yields an unrelated
            // secret, so the envelope fails AEAD authentication without an oracle.
            hybrid_kem::decapsulate(cnsa_kem_seed(&self.seeds)?, ciphertext, &mut shared)?;
            return Ok(Zeroizing::new(shared.to_vec()));
        }
        let (ciphertext, x25519) = match self.public.suite()? {
            Suite::Hybrid if peer.len() == CIPHERTEXT_LEN + 32 => peer.split_at(CIPHERTEXT_LEN),
            Suite::Curve25519 => (&[][..], peer),
            _ => {
                return Err(Error::new(
                    "invalid_format",
                    "Ephemeral key does not match the identity suite",
                ));
            }
        };
        let mut shared = Zeroizing::new(Vec::with_capacity(SHARED_SECRET_LEN + 32));
        if !ciphertext.is_empty() {
            let mut kem = Zeroizing::new([0; SHARED_SECRET_LEN]);
            // Implicit rejection: a forged ciphertext yields an unrelated secret, so
            // the envelope then fails AEAD authentication without an oracle.
            MlKem768::decapsulate(
                &mlkem_keys(&self.seeds)?.decapsulation[..]
                    .try_into()
                    .expect("key length"),
                ciphertext.try_into().expect("split length"),
                &mut kem,
            )?;
            shared.extend_from_slice(kem.as_ref());
        }
        let mut classical = Zeroizing::new([0; 32]);
        X25519::agree(&self.seeds[..32], x25519, classical.as_mut())?;
        shared.extend_from_slice(classical.as_ref());
        Ok(shared)
    }
}
/// ECDSA P-384 (SHA-384) followed by hedged ML-DSA-87 over the same message.
fn cnsa_sign(seeds: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let scalar = seeds
        .get(CNSA_ECDSA_SCALAR)
        .ok_or_else(|| Error::new("invalid_format", "Unexpected seed length"))?;
    let mut signature = vec![0; P384_SIGNATURE_LEN];
    EcdsaP384Sha384::sign(scalar, message, &mut signature)?;
    let keys = mldsa87_keys(seeds)?;
    let mut pq = vec![0; mldsa87::SIGNATURE_LEN];
    if !mldsa87::sign(
        &keys.secret,
        message,
        P384_MLDSA87_CONTEXT,
        &*random::<32>()?,
        pq.as_mut_slice().try_into().expect("sized above"),
    ) {
        return Err(Error::new("authentication_failed", "ML-DSA signing failed"));
    }
    signature.extend_from_slice(&pq);
    Ok(signature)
}
pub fn unlock_identity(secret: &SecretKey, password: &[u8]) -> Result<SoftwareIdentity> {
    Ok(SoftwareIdentity {
        seeds: unlock_seeds(secret, password)?,
        public: secret.public.clone(),
    })
}

/// FIPS 204 message representative for pure ML-DSA with a context string:
/// `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || M, 64)`. Providers
/// such as AWS KMS sign `mu` directly (external mu), so large messages and IPG's
/// context never cross the provider interface, and the result verifies as an
/// ordinary pure ML-DSA signature over `M` with that context.
pub fn mldsa_mu(public_key: &[u8], context: &[u8], message: &[u8]) -> Result<[u8; 64]> {
    let context_len = u8::try_from(context.len())
        .map_err(|_| Error::new("invalid_request", "ML-DSA context exceeds 255 bytes"))?;
    let mut tr = [0; 64];
    Shake256::xof(public_key, &mut tr)?;
    let input = [&tr[..], &[0, context_len], context, message].concat();
    let mut mu = [0; 64];
    Shake256::xof(&input, &mut mu)?;
    Ok(mu)
}

/// SHA-384 of a framed message, the input a token signs with raw CKM_ECDSA. Signing
/// the digest keeps large messages off the provider interface.
pub fn p384_digest(message: &[u8]) -> Result<Vec<u8>> {
    Ok(Sha384::digest(message)?.to_vec())
}

/// Verify a suite signature over framed message bytes. The algorithm must be the
/// signer's suite algorithm; P-384 signatures must use canonical low-s form.
pub(crate) fn verify_message(
    public: &PublicKey,
    algorithm: &str,
    message: &[u8],
    signature: &str,
) -> Result<()> {
    let suite = public.suite()?;
    require_approved(suite)?;
    if algorithm != suite.signature_algorithm() {
        return Err(Error::new(
            "invalid_format",
            "Signature algorithm does not match the signer's key suite",
        ));
    }
    let key = public.signing_key_bytes()?;
    match suite {
        Suite::Curve25519 => Ed25519::verify(&key, message, &bytes::<64>(signature)?)?,
        Suite::Hybrid => {
            // Both halves must verify over the same framed message.
            let signature = hex_exact(signature, 64 + mldsa::SIGNATURE_LEN)?;
            Ed25519::verify(&key[..32], message, &signature[..64])?;
            let valid = mldsa::verify(
                key[32..].try_into().expect("checked length"),
                message,
                MLDSA_CONTEXT,
                signature[64..].try_into().expect("checked length"),
            );
            if !valid {
                return Err(Error::new(
                    "authentication_failed",
                    "Cryptographic operation rejected its input",
                ));
            }
        }
        Suite::P384 => {
            let signature = hex_exact(signature, 96)?;
            if !EcdsaP384Sha384::has_low_s(&signature)? {
                return Err(Error::new(
                    "authentication_failed",
                    "ECDSA signature is not in canonical low-s form",
                ));
            }
            EcdsaP384Sha384::verify(&key, message, &signature)?
        }
        Suite::P384MlDsa => {
            // Both halves must verify over the same framed message.
            let signature = hex_exact(signature, suite.signature_len())?;
            let (ecdsa, pq) = signature.split_at(P384_SIGNATURE_LEN);
            if !EcdsaP384Sha384::has_low_s(ecdsa)? {
                return Err(Error::new(
                    "authentication_failed",
                    "ECDSA signature is not in canonical low-s form",
                ));
            }
            EcdsaP384Sha384::verify(&key[..P384_POINT_LEN], message, ecdsa)?;
            let valid = mldsa::verify(
                key[P384_POINT_LEN..].try_into().expect("checked length"),
                message,
                P384_MLDSA_CONTEXT,
                pq.try_into().expect("checked length"),
            );
            if !valid {
                return Err(Error::new(
                    "authentication_failed",
                    "Cryptographic operation rejected its input",
                ));
            }
        }
        Suite::MlKem1024P384 => {
            // Two signatures over the same framed message; both must verify.
            let signature = hex_exact(signature, suite.signature_len())?;
            let (ecdsa, pq) = signature.split_at(P384_SIGNATURE_LEN);
            if !EcdsaP384Sha384::has_low_s(ecdsa)? {
                return Err(Error::new(
                    "authentication_failed",
                    "ECDSA signature is not in canonical low-s form",
                ));
            }
            EcdsaP384Sha384::verify(&key[..P384_POINT_LEN], message, ecdsa)?;
            let valid = mldsa87::verify(
                key[P384_POINT_LEN..].try_into().expect("checked length"),
                message,
                P384_MLDSA87_CONTEXT,
                pq.try_into().expect("checked length"),
            );
            if !valid {
                return Err(Error::new(
                    "authentication_failed",
                    "Cryptographic operation rejected its input",
                ));
            }
        }
    }
    Ok(())
}

/// Sign, canonicalize and verify the result against the bound public identity.
/// Self-verification detects provider faults and token objects that no longer
/// match the pinned identity before any signature leaves the process.
pub(crate) fn sign_message(key: &dyn IdentityKey, message: &[u8]) -> Result<String> {
    require_approved(key.public().suite()?)?;
    let public = key.public();
    let suite = public.suite()?;
    let failure = || {
        Error::new(
            match key.custody() {
                Custody::Hardware | Custody::Service => "provider_error",
                Custody::Software => "authentication_failed",
            },
            "Private-key signature did not verify against the bound public identity",
        )
    };
    let mut signature = key.sign_raw(message)?;
    if signature.len() != suite.signature_len() {
        return Err(failure());
    }
    if matches!(suite, Suite::P384 | Suite::P384MlDsa | Suite::MlKem1024P384) {
        EcdsaP384Sha384::normalize_s(&mut signature[..P384_SIGNATURE_LEN])
            .map_err(|_| failure())?;
    }
    let signature = crate::hex::encode(signature);
    verify_message(public, suite.signature_algorithm(), message, &signature)
        .map_err(|_| failure())?;
    Ok(signature)
}

/// PBKDF2 iterations for FIPS-policy sealing: IronCrypto's recommended floor.
pub(crate) const FIPS_PBKDF2_ITERATIONS: u32 = ic_kdf::PBKDF2_MIN_RECOMMENDED_ITERATIONS;

/// The SP 800-132 passphrase key used under the FIPS policy:
/// PBKDF2-HMAC-SHA-512 with a 16-byte salt.
pub(crate) fn approved_password_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if !(16..=4096).contains(&password.len()) {
        return Err(Error::new(
            "invalid_request",
            "Passphrase must contain 16..4096 bytes",
        ));
    }
    let mut key = Zeroizing::new([0; 32]);
    ic_kdf::pbkdf2::<ic_mac::HmacSha512>(password, salt, FIPS_PBKDF2_ITERATIONS, key.as_mut())?;
    Ok(key)
}

pub(crate) fn password_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    require_fips_allows("passphrase protection (Argon2id with ChaCha20-Poly1305)")?;
    if !(16..=4096).contains(&password.len()) {
        return Err(Error::new(
            "invalid_request",
            "Passphrase must contain 16..4096 bytes",
        ));
    }
    let mut key = Zeroizing::new([0; 32]);
    argon2(
        Variant::Argon2id,
        &Argon2Params::INTERACTIVE,
        password,
        salt,
        key.as_mut(),
    )?;
    Ok(key)
}
fn secret_aad(p: &PublicKey, salt: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
    // The hybrid domain keeps the two secret formats from ever sharing AAD.
    let domain = match p.format.as_str() {
        HYBRID_KEY_FORMAT => "IPG secret hybrid v1 argon2id-m65536-t3-p4",
        MLKEM1024_P384_KEY_FORMAT => "IPG secret mlkem1024-p384 v1 pbkdf2-hmac-sha2-512-i600000",
        _ => "IPG secret v1 argon2id-m65536-t3-p4",
    };
    Ok(frame(domain, &[&ipg_json::to_vec(p)?, salt, nonce]))
}
pub fn generate(password: &[u8]) -> Result<SecretKey> {
    generate_identity(Suite::Curve25519, password)
}
/// Generate a software identity in a suite with a software secret format.
pub fn generate_identity(suite: Suite, password: &[u8]) -> Result<SecretKey> {
    require_approved(suite)?;
    let (_, length) = suite.software_secret().ok_or_else(|| {
        Error::new(
            "invalid_request",
            "This identity suite has no software secret-key format",
        )
    })?;
    if suite == Suite::MlKem1024P384 {
        return protect(suite, cnsa_seeds()?, password);
    }
    let seeds = Zeroizing::new(random::<160>()?[..length].to_vec());
    if suite == Suite::Hybrid {
        mlkem_pairwise_check(&seeds)?;
        mldsa_keys(&seeds)?;
    }
    protect(suite, seeds, password)
}
/// Fresh `ipg-secret-mlkem1024-p384-v1` seeds. A P-384 scalar outside [1, n),
/// drawn directly or expanded from the KEM seed, is redrawn (negligible odds).
/// The KEM pair must agree with itself and the ML-DSA-87 pair passes its
/// pairwise test before the seeds are ever stored.
fn cnsa_seeds() -> Result<Zeroizing<Vec<u8>>> {
    for _ in 0..16 {
        let seeds = Zeroizing::new(random::<CNSA_SEED_LEN>()?.to_vec());
        let Ok((enc, _)) = cnsa_public_keys(&seeds) else {
            continue;
        };
        let mut ciphertext = [0; hybrid_kem::CIPHERTEXT_LEN];
        let (mut sent, mut received) = (
            Zeroizing::new([0; hybrid_kem::SHARED_SECRET_LEN]),
            Zeroizing::new([0; hybrid_kem::SHARED_SECRET_LEN]),
        );
        hybrid_kem::encapsulate(
            &mut ic_drbg::Rng::from_os()?,
            enc.as_slice().try_into().expect("encapsulation key length"),
            &mut ciphertext,
            &mut sent,
        )?;
        hybrid_kem::decapsulate(cnsa_kem_seed(&seeds)?, &ciphertext, &mut received)?;
        if !ic_core::ct::verify(sent.as_ref(), received.as_ref()) {
            return Err(Error::new(
                "entropy_unavailable",
                "Generated MLKEM1024-P384 key pair failed its pairwise consistency check",
            ));
        }
        return Ok(seeds);
    }
    Err(Error::new(
        "entropy_unavailable",
        "Could not draw a valid P-384 scalar",
    ))
}
/// Seal or open protected seeds under the suite's passphrase scheme: Argon2id
/// with ChaCha20-Poly1305, or for `ipg-secret-mlkem1024-p384-v1` PBKDF2-HMAC-SHA-512
/// with AES-256-GCM.
fn seal_seeds(
    suite: Suite,
    password: &[u8],
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    seeds: &mut [u8],
) -> Result<[u8; 16]> {
    let mut tag = [0; 16];
    if suite == Suite::MlKem1024P384 {
        let key = approved_password_key(password, salt)?;
        Aes256Gcm::new(key.as_ref())?.seal_detached(nonce, aad, seeds, &mut tag)?;
    } else {
        let key = password_key(password, salt)?;
        ChaCha20Poly1305::new(key.as_ref())?.seal_detached(nonce, aad, seeds, &mut tag)?;
    }
    Ok(tag)
}
fn open_seeds(
    suite: Suite,
    password: &[u8],
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    seeds: &mut [u8],
    tag: &[u8],
) -> Result<()> {
    if suite == Suite::MlKem1024P384 {
        let key = approved_password_key(password, salt)?;
        Aes256Gcm::new(key.as_ref())?.open_detached(nonce, aad, seeds, tag)?;
    } else {
        let key = password_key(password, salt)?;
        ChaCha20Poly1305::new(key.as_ref())?.open_detached(nonce, aad, seeds, tag)?;
    }
    Ok(())
}
/// FIPS 203 pairwise consistency: a fresh key pair must agree with itself before
/// its seed is ever stored.
fn mlkem_pairwise_check(seeds: &[u8]) -> Result<()> {
    let keys = mlkem_keys(seeds)?;
    let message = random::<32>()?;
    let mut ciphertext = [0; CIPHERTEXT_LEN];
    let (mut sent, mut received) = (
        Zeroizing::new([0; SHARED_SECRET_LEN]),
        Zeroizing::new([0; SHARED_SECRET_LEN]),
    );
    MlKem768::encapsulate_deterministic(&message, &keys.encapsulation, &mut ciphertext, &mut sent)?;
    MlKem768::decapsulate(&keys.decapsulation, &ciphertext, &mut received)?;
    if !ic_core::ct::verify(sent.as_ref(), received.as_ref()) {
        return Err(Error::new(
            "entropy_unavailable",
            "Generated ML-KEM key pair failed its pairwise consistency check",
        ));
    }
    Ok(())
}

/// Consume and wipe private material while creating a fresh protected artifact.
pub(crate) fn protect(
    suite: Suite,
    mut seeds: Zeroizing<Vec<u8>>,
    password: &[u8],
) -> Result<SecretKey> {
    let (format, length) = suite.software_secret().ok_or_else(|| {
        Error::new(
            "invalid_request",
            "This identity suite has no software secret-key format",
        )
    })?;
    if seeds.len() != length {
        return Err(Error::new("invalid_format", "Unexpected seed length"));
    }
    let public = public_from_seeds(suite, &seeds)?;
    let salt = random::<16>()?;
    let nonce = random::<12>()?;
    let tag = seal_seeds(
        suite,
        password,
        salt.as_ref(),
        nonce.as_ref(),
        &secret_aad(&public, salt.as_ref(), nonce.as_ref())?,
        &mut seeds[..],
    )?;
    Ok(SecretKey {
        format: format.into(),
        public,
        kdf: suite.secret_kdf().into(),
        salt: crate::hex::encode(salt.as_ref()),
        nonce: crate::hex::encode(nonce.as_ref()),
        ciphertext: crate::hex::encode(&seeds[..]),
        tag: crate::hex::encode(tag),
    })
}
/// Unlock an `ipg-secret-v1` identity's 64 seed bytes. Hybrid secrets hold 128 seed
/// bytes; use [`unlock_identity`] for any software suite.
pub fn unlock(secret: &SecretKey, password: &[u8]) -> Result<Zeroizing<[u8; 64]>> {
    if secret.format != SECRET_FORMAT {
        return Err(Error::new(
            "invalid_format",
            "unlock returns ipg-secret-v1 seeds only; use unlock_identity",
        ));
    }
    let seeds = unlock_seeds(secret, password)?;
    let mut out = Zeroizing::new([0; 64]);
    out.copy_from_slice(&seeds);
    Ok(out)
}
pub(crate) fn unlock_seeds(secret: &SecretKey, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    secret.validate()?;
    let suite = secret.public.suite()?;
    let salt = bytes::<16>(&secret.salt)?;
    let nonce = bytes::<12>(&secret.nonce)?;
    let mut seeds = Zeroizing::new(hex_exact(&secret.ciphertext, secret.seed_len()?)?);
    open_seeds(
        suite,
        password,
        &salt,
        &nonce,
        &secret_aad(&secret.public, &salt, &nonce)?,
        &mut seeds[..],
        &bytes::<16>(&secret.tag)?,
    )?;
    if public_from_seeds(suite, &seeds)?.fingerprint != secret.public.fingerprint {
        return Err(Error::new(
            "authentication_failed",
            "Private and public keys disagree",
        ));
    }
    Ok(seeds)
}
pub(crate) fn envelope_aad(e: &Envelope) -> Vec<u8> {
    frame(
        "IPG envelope v1",
        &[
            e.suite.as_bytes(),
            e.recipient.as_bytes(),
            e.ephemeral_key.as_bytes(),
            e.nonce.as_bytes(),
        ],
    )
}
/// P-384 SharedInfo: a fixed-size commitment to the envelope AAD, short enough for
/// every token's `CK_ECDH1_DERIVE_PARAMS` shared-data limit.
pub(crate) fn p384_shared_info(aad: &[u8]) -> Result<Vec<u8>> {
    Ok(Sha384::digest(aad)?.to_vec())
}
/// ANSI X9.63 KDF with SHA-384 (PKCS#11 `CKD_SHA384_KDF`), truncated to 32 bytes:
/// the first block `SHA-384(Z || 00000001 || SharedInfo)` suffices.
pub fn x963_kdf_sha384(shared: &[u8], shared_info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let input = Zeroizing::new([shared, &1u32.to_be_bytes(), shared_info].concat());
    let block = Zeroizing::new(Sha384::digest(&input)?);
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&block[..32]);
    Ok(key)
}
fn envelope_key(suite: Suite, shared: &[u8], e: &Envelope) -> Result<Zeroizing<[u8; 32]>> {
    let aad = envelope_aad(e);
    match suite {
        Suite::Curve25519 | Suite::Hybrid => {
            let mut key = Zeroizing::new([0; 32]);
            Hkdf::<HmacSha256>::derive(shared, b"IPG encryption v1", &aad, key.as_mut())?;
            Ok(key)
        }
        Suite::P384 | Suite::P384MlDsa => x963_kdf_sha384(shared, &p384_shared_info(&aad)?),
        Suite::MlKem1024P384 => {
            // A KDF over the one KEM secret, not a combiner: IronCrypto's
            // MLKEM1024-P384 has already combined the two components.
            let mut key = Zeroizing::new([0; 32]);
            Hkdf::<HmacSha384>::derive(
                shared,
                b"IPG encryption mlkem1024-p384 v1",
                &aad,
                key.as_mut(),
            )?;
            Ok(key)
        }
    }
}
fn seal(suite: Suite, key: &[u8], nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Result<[u8; 16]> {
    let mut tag = [0; 16];
    match suite {
        Suite::Curve25519 | Suite::Hybrid => {
            ChaCha20Poly1305::new(key)?.seal_detached(nonce, aad, data, &mut tag)?
        }
        Suite::P384 | Suite::P384MlDsa | Suite::MlKem1024P384 => {
            Aes256Gcm::new(key)?.seal_detached(nonce, aad, data, &mut tag)?
        }
    }
    Ok(tag)
}
fn open(
    suite: Suite,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<()> {
    match suite {
        Suite::Curve25519 | Suite::Hybrid => {
            ChaCha20Poly1305::new(key)?.open_detached(nonce, aad, data, tag)?
        }
        Suite::P384 | Suite::P384MlDsa | Suite::MlKem1024P384 => {
            Aes256Gcm::new(key)?.open_detached(nonce, aad, data, tag)?
        }
    }
    Ok(())
}
/// Fresh ephemeral key pair for the recipient suite. A random P-384 scalar outside
/// [1, n) is rejected by IronCrypto and redrawn; that occurs with negligible odds.
pub(crate) fn ephemeral(suite: Suite) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    require_approved(suite)?;
    match suite {
        Suite::Curve25519 | Suite::Hybrid => {
            let secret = random::<32>()?;
            let mut public = vec![0; 32];
            X25519::public_key(secret.as_ref(), &mut public)?;
            Ok((Zeroizing::new(secret.to_vec()), public))
        }
        Suite::P384 | Suite::P384MlDsa => {
            for _ in 0..16 {
                let secret = random::<48>()?;
                let mut public = vec![0; 97];
                if EcdhP384::public_key(secret.as_ref(), &mut public).is_ok() {
                    return Ok((Zeroizing::new(secret.to_vec()), public));
                }
            }
            Err(Error::new(
                "entropy_unavailable",
                "Could not draw a valid ephemeral scalar",
            ))
        }
        Suite::MlKem1024P384 => Err(Error::new(
            "invalid_request",
            "MLKEM1024-P384 envelopes encapsulate; they have no separate ephemeral key",
        )),
    }
}
fn ephemeral_agree(suite: Suite, secret: &[u8], peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    require_approved(suite)?;
    let mut shared = Zeroizing::new(vec![
        0;
        if matches!(suite, Suite::P384 | Suite::P384MlDsa) {
            48
        } else {
            32
        }
    ]);
    match suite {
        Suite::Curve25519 | Suite::Hybrid => X25519::agree(secret, peer, &mut shared)?,
        Suite::P384 | Suite::P384MlDsa => EcdhP384::agree(secret, peer, &mut shared)?,
        Suite::MlKem1024P384 => {
            return Err(Error::new(
                "invalid_request",
                "MLKEM1024-P384 envelopes encapsulate; they have no separate key agreement",
            ));
        }
    }
    Ok(shared)
}
/// Sender side: the envelope `ephemeral_key` bytes and the shared secret. Hybrid
/// envelopes encapsulate to the recipient's ML-KEM key and agree with its X25519 key;
/// the combined secret is `ss_ML-KEM || ss_X25519`.
fn encapsulate(suite: Suite, recipient: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    require_approved(suite)?;
    if suite == Suite::MlKem1024P384 {
        let key: &[u8; hybrid_kem::ENCAPS_KEY_LEN] = recipient.try_into().map_err(|_| {
            Error::new(
                "invalid_format",
                "Encryption key does not match the identity suite",
            )
        })?;
        let mut ciphertext = vec![0; hybrid_kem::CIPHERTEXT_LEN];
        let mut shared = Zeroizing::new([0; hybrid_kem::SHARED_SECRET_LEN]);
        let mut rng = ic_drbg::Rng::from_os().map_err(|_| {
            Error::new(
                "entropy_unavailable",
                "Operating system randomness unavailable",
            )
        })?;
        // Validates both halves of the key (FIPS 203 section 7.2, and on-curve).
        hybrid_kem::encapsulate(
            &mut rng,
            key,
            ciphertext.as_mut_slice().try_into().expect("sized above"),
            &mut shared,
        )?;
        return Ok((ciphertext, Zeroizing::new(shared.to_vec())));
    }
    let (kem_key, classical) = match suite {
        Suite::Hybrid => recipient.split_at(ENCAPS_KEY_LEN),
        _ => (&[][..], recipient),
    };
    let (secret, public) = ephemeral(suite)?;
    let mut ephemeral_key = Vec::with_capacity(suite.ephemeral_len());
    // Sized up front: growing would leave the ML-KEM secret in freed memory.
    let mut shared = Zeroizing::new(Vec::with_capacity(SHARED_SECRET_LEN + 64));
    if suite == Suite::Hybrid {
        let kem_key: &[u8; ENCAPS_KEY_LEN] = kem_key.try_into().expect("split length");
        MlKem768::validate_encapsulation_key(kem_key)?;
        let message = random::<32>()?;
        let mut ciphertext = [0; CIPHERTEXT_LEN];
        let mut kem = Zeroizing::new([0; SHARED_SECRET_LEN]);
        MlKem768::encapsulate_deterministic(&message, kem_key, &mut ciphertext, &mut kem)?;
        ephemeral_key.extend_from_slice(&ciphertext);
        shared.extend_from_slice(kem.as_ref());
    }
    ephemeral_key.extend_from_slice(&public);
    shared.extend_from_slice(&ephemeral_agree(suite, &secret, classical)?);
    Ok((ephemeral_key, shared))
}
pub fn encrypt(p: &PublicKey, expected: &str, input: &[u8]) -> Result<Envelope> {
    p.pin(expected)?;
    let suite = p.suite()?.envelope();
    let (epk, shared) = encapsulate(suite, &p.encryption_key_bytes()?)?;
    let nonce = random::<12>()?;
    let mut e = Envelope {
        format: "ipg-envelope-v1".into(),
        suite: suite.envelope_suite().into(),
        recipient: p.fingerprint.clone(),
        ephemeral_key: crate::hex::encode(epk),
        nonce: crate::hex::encode(nonce.as_ref()),
        ciphertext: String::new(),
        tag: String::new(),
    };
    let key = envelope_key(suite, &shared, &e)?;
    let mut data = Zeroizing::new(input.to_vec());
    let tag = seal(
        suite,
        key.as_ref(),
        nonce.as_ref(),
        &envelope_aad(&e),
        &mut data,
    )?;
    e.ciphertext = crate::hex::encode(&*data);
    e.tag = crate::hex::encode(tag);
    Ok(e)
}
/// Check everything that needs no private key, so bad input fails before any
/// passphrase work or token login.
pub(crate) fn check_envelope(public: &PublicKey, e: &Envelope) -> Result<Suite> {
    require_approved(public.suite()?)?;
    e.validate()?;
    public.pin(&e.recipient)?;
    let suite = public.suite()?.envelope();
    if e.suite != suite.envelope_suite() {
        return Err(Error::new(
            "invalid_format",
            "Envelope suite does not match the recipient key suite",
        ));
    }
    Ok(suite)
}
pub fn decrypt(s: &SecretKey, password: &[u8], e: &Envelope) -> Result<Zeroizing<Vec<u8>>> {
    check_envelope(&s.public, e)?;
    decrypt_with(&unlock_identity(s, password)?, e)
}
/// Authenticate the complete envelope with any identity provider before release.
pub fn decrypt_with(key: &dyn IdentityKey, e: &Envelope) -> Result<Zeroizing<Vec<u8>>> {
    let suite = check_envelope(key.public(), e)?;
    let peer = hex_exact(&e.ephemeral_key, suite.ephemeral_len())?;
    if suite == Suite::P384 {
        let aad = envelope_aad(e);
        let ciphertext_and_tag = [
            crate::hex::decode(&e.ciphertext)
                .map_err(|_| Error::new("invalid_format", "Invalid ciphertext"))?,
            bytes::<16>(&e.tag)?.to_vec(),
        ]
        .concat();
        let sealed = Sealed {
            peer: &peer,
            shared_info: &p384_shared_info(&aad)?,
            nonce: &bytes::<12>(&e.nonce)?,
            aad: &aad,
            ciphertext_and_tag: &ciphertext_and_tag,
        };
        if let Some(plaintext) = key.open_in_device(&sealed)? {
            return Ok(plaintext);
        }
    }
    let shared = key.agree(&peer)?;
    let content_key = envelope_key(suite, &shared, e)?;
    let mut data = Zeroizing::new(
        crate::hex::decode(&e.ciphertext)
            .map_err(|_| Error::new("invalid_format", "Invalid ciphertext"))?,
    );
    open(
        suite,
        content_key.as_ref(),
        &bytes::<12>(&e.nonce)?,
        &envelope_aad(e),
        &mut data,
        &bytes::<16>(&e.tag)?,
    )?;
    Ok(data)
}
fn signature_message(p: &PublicKey, algorithm: &str, data: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(frame(
        &format!("IPG detached signature v1 {algorithm}"),
        &[p.fingerprint.as_bytes(), data],
    ))
}
pub fn sign(s: &SecretKey, password: &[u8], data: &[u8]) -> Result<Signature> {
    sign_with(&unlock_identity(s, password)?, data)
}
pub fn sign_with(key: &dyn IdentityKey, data: &[u8]) -> Result<Signature> {
    let public = key.public();
    let algorithm = public.suite()?.signature_algorithm();
    Ok(Signature {
        format: "ipg-signature-v1".into(),
        signer: public.fingerprint.clone(),
        algorithm: algorithm.into(),
        signature: sign_message(key, &signature_message(public, algorithm, data))?,
    })
}
pub fn verify(p: &PublicKey, expected: &str, s: &Signature, data: &[u8]) -> Result<()> {
    p.pin(expected)?;
    s.validate()?;
    if s.signer != p.fingerprint {
        return Err(Error::new(
            "invalid_format",
            "Signature format or signer mismatch",
        ));
    }
    verify_message(
        p,
        &s.algorithm,
        &signature_message(p, &s.algorithm, data),
        &s.signature,
    )
}

/// A software P-384 identity used only to exercise the provider-generic protocol
/// in unit tests. IPG ships no software P-384 secret-key format.
#[cfg(test)]
pub(crate) mod test_identity {
    use super::*;

    pub struct P384Identity {
        public: PublicKey,
        encryption: [u8; 48],
        signing: [u8; 48],
    }
    impl P384Identity {
        pub fn new(encryption: [u8; 48], signing: [u8; 48]) -> Self {
            let (mut enc, mut sig) = ([0; 97], [0; 97]);
            EcdhP384::public_key(&encryption, &mut enc).unwrap();
            EcdsaP384Sha384::public_key(&signing, &mut sig).unwrap();
            Self {
                public: identity(Suite::P384, &enc, &sig).unwrap(),
                encryption,
                signing,
            }
        }
    }
    impl IdentityKey for P384Identity {
        fn public(&self) -> &PublicKey {
            &self.public
        }
        fn custody(&self) -> Custody {
            Custody::Hardware
        }
        fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>> {
            let mut signature = vec![0; 96];
            EcdsaP384Sha384::sign(&self.signing, message, &mut signature)?;
            Ok(signature)
        }
        fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            let mut shared = Zeroizing::new(vec![0; 48]);
            EcdhP384::agree(&self.encryption, peer, &mut shared)?;
            Ok(shared)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_identity::P384Identity;
    use super::*;

    fn alice() -> P384Identity {
        P384Identity::new([0x11; 48], [0x22; 48])
    }

    #[test]
    fn p384_identity_round_trips_encryption_and_signatures() {
        let key = alice();
        let public = key.public().clone();
        assert_eq!(public.format, P384_KEY_FORMAT);
        assert_eq!(public.fingerprint.len(), 96, "SHA-384 fingerprint");
        let envelope = encrypt(&public, &public.fingerprint, b"secret payload").unwrap();
        assert_eq!(envelope.suite, P384_SUITE);
        assert_eq!(envelope.ephemeral_key.len(), 194);
        assert_eq!(&*decrypt_with(&key, &envelope).unwrap(), b"secret payload");

        let signature = sign_with(&key, b"content").unwrap();
        assert_eq!(signature.algorithm, ECDSA_P384);
        verify(&public, &public.fingerprint, &signature, b"content").unwrap();
        assert!(verify(&public, &public.fingerprint, &signature, b"contenT").is_err());
        let bytes = hex_exact(&signature.signature, 96).unwrap();
        assert!(EcdsaP384Sha384::has_low_s(&bytes).unwrap());
    }

    #[test]
    fn p384_rejects_high_s_and_cross_suite_artifacts() {
        let key = alice();
        let public = key.public().clone();
        let mut signature = sign_with(&key, b"content").unwrap();
        // n - s is an equally valid ECDSA signature; IPG accepts only the low-s form.
        let mut raw = hex_exact(&signature.signature, 96).unwrap();
        let n = crate::hex::decode("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973").unwrap();
        let mut borrow = 0i16;
        for i in (0..48).rev() {
            let v = n[i] as i16 - raw[48 + i] as i16 - borrow;
            raw[48 + i] = v.rem_euclid(256) as u8;
            borrow = (v < 0) as i16;
        }
        EcdsaP384Sha384::verify(
            &public.signing_key_bytes().unwrap(),
            &signature_message(&public, ECDSA_P384, b"content"),
            &raw,
        )
        .unwrap();
        signature.signature = crate::hex::encode(&raw);
        let error = verify(&public, &public.fingerprint, &signature, b"content").unwrap_err();
        assert_eq!(error.code, "authentication_failed");

        let mut relabeled = sign_with(&key, b"content").unwrap();
        relabeled.algorithm = ED25519.into();
        assert!(verify(&public, &public.fingerprint, &relabeled, b"content").is_err());

        let mut envelope = encrypt(&public, &public.fingerprint, b"x").unwrap();
        envelope.suite = SUITE.into();
        assert_eq!(
            decrypt_with(&key, &envelope).unwrap_err().code,
            "invalid_format"
        );
    }

    #[test]
    fn p384_envelopes_authenticate_every_field() {
        let key = alice();
        let public = key.public().clone();
        let envelope = encrypt(&public, &public.fingerprint, b"payload").unwrap();
        let other = P384Identity::new([0x33; 48], [0x44; 48]);
        let mut ephemeral = envelope.ephemeral_key.clone();
        ephemeral.replace_range(..194, &other.public().encryption_key);
        for (field, value) in [
            ("nonce", "00".repeat(12)),
            ("tag", "00".repeat(16)),
            ("ephemeral_key", ephemeral),
            ("ciphertext", "00".repeat(7)),
        ] {
            let mut tampered = ipg_json::to_value(&envelope).unwrap();
            tampered[field] = value.into();
            let tampered: Envelope = ipg_json::from_value(tampered).unwrap();
            assert!(decrypt_with(&key, &tampered).is_err(), "{field}");
        }
        assert_eq!(
            decrypt_with(&other, &envelope).unwrap_err().code,
            "identity_mismatch"
        );
    }

    #[test]
    fn p384_public_keys_require_valid_uncompressed_points() {
        let public = alice().public().clone();
        public.validate().unwrap();
        let mut off_curve = public.clone();
        off_curve.encryption_key.replace_range(
            192..194,
            if public.encryption_key.ends_with("00") {
                "01"
            } else {
                "00"
            },
        );
        assert!(off_curve.validate().is_err());
        let mut compressed = public.clone();
        compressed.signing_key = format!("02{}", &public.signing_key[2..98]);
        assert!(compressed.validate().is_err());
        let mut wrong_suite = public.clone();
        wrong_suite.format = KEY_FORMAT.into();
        assert!(wrong_suite.validate().is_err());
        // A P-384 identity can never carry a software secret-key envelope.
        let software = generate(b"test-only strong passphrase 42").unwrap();
        let mut forged = ipg_json::to_value(&software).unwrap();
        forged["public"] = ipg_json::to_value(&public).unwrap();
        let forged: SecretKey = ipg_json::from_value(forged).unwrap();
        assert!(forged.validate().is_err());
    }

    const PASSWORD: &[u8] = b"test-only strong passphrase 42";

    #[test]
    fn hybrid_identity_round_trips_and_binds_both_components() {
        let secret = generate_identity(Suite::Hybrid, PASSWORD).unwrap();
        assert_eq!(secret.format, HYBRID_SECRET_FORMAT);
        let public = secret.public.clone();
        assert_eq!(public.encryption_key.len(), 2 * (ENCAPS_KEY_LEN + 32));
        let envelope = encrypt(&public, &public.fingerprint, b"quantum-safe").unwrap();
        assert_eq!(envelope.suite, HYBRID_SUITE);
        assert_eq!(envelope.ephemeral_key.len(), 2 * (CIPHERTEXT_LEN + 32));
        assert_eq!(
            &*decrypt(&secret, PASSWORD, &envelope).unwrap(),
            b"quantum-safe"
        );
        // Altering either component's ciphertext breaks authentication.
        for index in [10, 2 * CIPHERTEXT_LEN + 10] {
            let mut tampered = ipg_json::to_value(&envelope).unwrap();
            let mut ephemeral = envelope.ephemeral_key.clone().into_bytes();
            ephemeral[index] = if ephemeral[index] == b'0' { b'1' } else { b'0' };
            tampered["ephemeral_key"] = String::from_utf8(ephemeral).unwrap().into();
            let tampered: Envelope = ipg_json::from_value(tampered).unwrap();
            assert!(decrypt(&secret, PASSWORD, &tampered).is_err(), "{index}");
        }
        let signature = sign(&secret, PASSWORD, b"content").unwrap();
        assert_eq!(signature.algorithm, COMPOSITE);
        verify(&public, &public.fingerprint, &signature, b"content").unwrap();
        // Either half alone is insufficient: corrupt each and the composite fails.
        for index in [10, 2 * 64 + 10, 2 * (64 + mldsa::SIGNATURE_LEN) - 2] {
            let mut altered = ipg_json::to_value(&signature).unwrap();
            let mut text = signature.signature.clone().into_bytes();
            text[index] = if text[index] == b'0' { b'1' } else { b'0' };
            altered["signature"] = String::from_utf8(text).unwrap().into();
            let altered: Signature = ipg_json::from_value(altered).unwrap();
            assert!(
                verify(&public, &public.fingerprint, &altered, b"content").is_err(),
                "{index}"
            );
        }
        // Relabeling the composite as plain Ed25519 is refused.
        let mut stripped = ipg_json::to_value(&signature).unwrap();
        stripped["algorithm"] = ED25519.into();
        stripped["signature"] = signature.signature[..128].into();
        let stripped: Signature = ipg_json::from_value(stripped).unwrap();
        assert!(verify(&public, &public.fingerprint, &stripped, b"content").is_err());
        assert!(unlock(&secret, PASSWORD).is_err());
    }

    #[test]
    fn hybrid_artifacts_cannot_be_downgraded_or_confused() {
        let secret = generate_identity(Suite::Hybrid, PASSWORD).unwrap();
        let public = secret.public.clone();
        let envelope = encrypt(&public, &public.fingerprint, b"x").unwrap();
        let mut downgraded = ipg_json::to_value(&envelope).unwrap();
        downgraded["suite"] = SUITE.into();
        let downgraded: Envelope = ipg_json::from_value(downgraded).unwrap();
        assert!(decrypt(&secret, PASSWORD, &downgraded).is_err());
        // Relabeling a hybrid secret as v1 fails before any passphrase work.
        let mut relabeled = ipg_json::to_value(&secret).unwrap();
        relabeled["format"] = SECRET_FORMAT.into();
        let relabeled: SecretKey = ipg_json::from_value(relabeled).unwrap();
        assert_eq!(relabeled.validate().unwrap_err().code, "invalid_format");
        // A non-canonical ML-KEM key (coefficient >= q) is rejected.
        let mut noncanonical = public.clone();
        noncanonical.encryption_key.replace_range(..4, "ffff");
        assert!(noncanonical.validate().is_err());
        let v1 = generate(PASSWORD).unwrap();
        let v1_envelope = encrypt(&v1.public, &v1.public.fingerprint, b"x").unwrap();
        assert!(decrypt(&secret, PASSWORD, &v1_envelope).is_err());
    }

    fn flip(hex: &str, index: usize) -> String {
        let mut text = hex.to_owned().into_bytes();
        text[index] = if text[index] == b'0' { b'1' } else { b'0' };
        String::from_utf8(text).unwrap()
    }

    #[test]
    fn mlkem1024_p384_identity_round_trips_and_requires_both_signatures() {
        let secret = generate_identity(Suite::MlKem1024P384, PASSWORD).unwrap();
        assert_eq!(secret.format, MLKEM1024_P384_SECRET_FORMAT);
        assert_eq!(secret.kdf, APPROVED_SECRET_KDF);
        assert_eq!(secret.ciphertext.len(), 2 * CNSA_SEED_LEN);
        let public = secret.public.clone();
        assert_eq!(public.format, MLKEM1024_P384_KEY_FORMAT);
        assert_eq!(public.fingerprint.len(), 96, "SHA-384 fingerprint");
        assert_eq!(public.encryption_key.len(), 2 * hybrid_kem::ENCAPS_KEY_LEN);
        assert_eq!(
            public.signing_key.len(),
            2 * (P384_POINT_LEN + mldsa87::PUBLIC_KEY_LEN)
        );

        let envelope = encrypt(&public, &public.fingerprint, b"category five").unwrap();
        assert_eq!(envelope.suite, MLKEM1024_P384_SUITE);
        assert_eq!(envelope.ephemeral_key.len(), 2 * hybrid_kem::CIPHERTEXT_LEN);
        assert_eq!(
            &*decrypt(&secret, PASSWORD, &envelope).unwrap(),
            b"category five"
        );
        // Altering the ML-KEM-1024 half or the P-384 half of the KEM ciphertext
        // breaks authentication (or, for an off-curve point, parsing).
        for index in [10, 2 * kem1024::CIPHERTEXT_LEN + 10] {
            let mut tampered = envelope.clone();
            tampered.ephemeral_key = flip(&envelope.ephemeral_key, index);
            assert!(decrypt(&secret, PASSWORD, &tampered).is_err(), "{index}");
        }
        // Every other envelope field is bound too.
        for field in ["nonce", "tag", "ciphertext"] {
            let mut tampered = ipg_json::to_value(&envelope).unwrap();
            let value = tampered[field].as_str().unwrap().to_owned();
            tampered[field] = flip(&value, 0).into();
            let tampered: Envelope = ipg_json::from_value(tampered).unwrap();
            assert!(decrypt(&secret, PASSWORD, &tampered).is_err(), "{field}");
        }

        let signature = sign(&secret, PASSWORD, b"content").unwrap();
        assert_eq!(signature.algorithm, P384_MLDSA87);
        verify(&public, &public.fingerprint, &signature, b"content").unwrap();
        assert!(verify(&public, &public.fingerprint, &signature, b"contenT").is_err());
        let raw = hex_exact(&signature.signature, Suite::MlKem1024P384.signature_len()).unwrap();
        assert!(EcdsaP384Sha384::has_low_s(&raw[..P384_SIGNATURE_LEN]).unwrap());
        // Both signatures are required: corrupt either and verification fails.
        for index in [
            10,
            2 * P384_SIGNATURE_LEN + 10,
            signature.signature.len() - 2,
        ] {
            let mut altered = clone_signature(&signature);
            altered.signature = flip(&signature.signature, index);
            assert!(
                verify(&public, &public.fingerprint, &altered, b"content").is_err(),
                "{index}"
            );
        }
        // Stripping to the ECDSA half, or relabeling, is refused.
        for (algorithm, bytes) in [
            (ECDSA_P384, &signature.signature[..2 * P384_SIGNATURE_LEN]),
            (P384_MLDSA, &signature.signature[..]),
            (COMPOSITE, &signature.signature[..]),
        ] {
            let mut stripped = clone_signature(&signature);
            stripped.algorithm = algorithm.into();
            stripped.signature = bytes.into();
            assert!(
                verify(&public, &public.fingerprint, &stripped, b"content").is_err(),
                "{algorithm}"
            );
        }
        // Another suite's envelope or signature is never accepted for this identity.
        let hybrid = generate_identity(Suite::Hybrid, PASSWORD).unwrap();
        let foreign = encrypt(&hybrid.public, &hybrid.public.fingerprint, b"x").unwrap();
        assert!(decrypt(&secret, PASSWORD, &foreign).is_err());
        let mut relabeled = envelope.clone();
        relabeled.suite = P384_SUITE.into();
        assert!(decrypt(&secret, PASSWORD, &relabeled).is_err());
    }

    fn clone_signature(s: &Signature) -> Signature {
        ipg_json::from_value(ipg_json::to_value(s).unwrap()).unwrap()
    }

    #[test]
    fn mlkem1024_p384_secret_is_sealed_with_approved_algorithms_only() {
        let secret = generate_identity(Suite::MlKem1024P384, PASSWORD).unwrap();
        unlock_identity(&secret, PASSWORD).unwrap();
        assert!(unlock_identity(&secret, b"another strong passphrase 42").is_err());
        // The KDF is fixed per format: an Argon2id label is refused before any
        // passphrase work, and so is relabeling the secret as a hybrid one.
        let mut relabeled = ipg_json::to_value(&secret).unwrap();
        relabeled["kdf"] = "argon2id-m65536-t3-p4".into();
        let relabeled: SecretKey = ipg_json::from_value(relabeled).unwrap();
        assert_eq!(relabeled.validate().unwrap_err().code, "invalid_format");
        let mut relabeled = ipg_json::to_value(&secret).unwrap();
        relabeled["format"] = HYBRID_SECRET_FORMAT.into();
        let relabeled: SecretKey = ipg_json::from_value(relabeled).unwrap();
        assert_eq!(relabeled.validate().unwrap_err().code, "invalid_format");
        // An older format cannot borrow the PBKDF2 label either.
        let classical = generate(PASSWORD).unwrap();
        let mut borrowed = ipg_json::to_value(&classical).unwrap();
        borrowed["kdf"] = APPROVED_SECRET_KDF.into();
        let borrowed: SecretKey = ipg_json::from_value(borrowed).unwrap();
        assert_eq!(borrowed.validate().unwrap_err().code, "invalid_format");
        // A non-canonical ML-KEM-1024 key or an off-curve P-384 point is refused.
        let mut noncanonical = secret.public.clone();
        noncanonical.encryption_key.replace_range(..4, "ffff");
        assert!(noncanonical.validate().is_err());
        let mut off_curve = secret.public.clone();
        let end = off_curve.encryption_key.len();
        let last = off_curve.encryption_key[end - 2..].to_owned();
        off_curve
            .encryption_key
            .replace_range(end - 2.., if last == "00" { "01" } else { "00" });
        assert!(off_curve.validate().is_err());
    }

    /// CSA PP-26-4956's appendix: Table I (CNSA 2.0) and the P-384 rows of
    /// Table II (CNSA 1.0) that the owner's hybrid policy pairs with it.
    /// HKDF and PBKDF2 are HMAC constructions over the listed hashes.
    const CNSA_TABLES: &[(&str, &str)] = &[
        ("ml-kem-1024", "Table I: ML-KEM-1024"),
        ("ml-dsa-87", "Table I: ML-DSA-87"),
        ("aes-256-gcm", "Table I: AES, 256-bit keys"),
        ("sha-384", "Table I: SHA-384"),
        ("hkdf-sha384", "Table I: SHA-384 (HMAC-based KDF)"),
        ("pbkdf2-hmac-sha512", "Table I: SHA-512 (HMAC-based KDF)"),
        ("ecdh-p384", "Table II: ECDH on P-384"),
        ("ecdsa-p384-sha384", "Table II: ECDSA on P-384 with SHA-384"),
    ];

    /// The exclusive-profile test (CSA action 5). It enumerates every algorithm
    /// the CNSA hybrid identity uses and fails on any outsider except the one
    /// recorded exception, the SHA3-256 combiner inside IronCrypto's KEM (D4).
    /// It also enumerates every identity suite and fails if the CNSA profile
    /// would permit any but the hybrid one.
    #[test]
    fn cnsa_profile_admits_no_outsider() {
        let outsiders: Vec<&str> = MLKEM1024_P384_ALGORITHMS
            .iter()
            .map(|(_, algorithm)| *algorithm)
            .filter(|algorithm| !CNSA_TABLES.iter().any(|(id, _)| id == algorithm))
            .collect();
        assert_eq!(
            outsiders,
            [MLKEM1024_P384_COMBINER],
            "only the D4 combiner may sit outside CSA Tables I and II"
        );
        // The names on the wire say the same thing as the list.
        assert_eq!(MLKEM1024_P384_SUITE, "mlkem1024-p384-hkdf-sha384-aes256gcm");
        assert_eq!(P384_MLDSA87, "ecdsa-p384-mldsa87");
        assert_eq!(APPROVED_SECRET_KDF, "pbkdf2-hmac-sha2-512-i600000");
        assert_eq!(Suite::MlKem1024P384.fingerprint_len(), 48, "SHA-384");

        // Nothing but the hybrid identity is usable under the profile.
        let _fips = FipsScope::install(true);
        let _cnsa = CnsaScope::install(true);
        for suite in Suite::ALL {
            assert_eq!(
                require_approved(suite).is_ok(),
                suite == Suite::MlKem1024P384,
                "{suite:?}"
            );
        }
        // Passphrase sealing other than PBKDF2 with AES-256-GCM is refused, and
        // the hybrid identity works end to end inside the profile.
        assert!(generate_identity(Suite::Hybrid, PASSWORD).is_err());
        assert!(generate_identity(Suite::Curve25519, PASSWORD).is_err());
        let secret = generate_identity(Suite::MlKem1024P384, PASSWORD).unwrap();
        let envelope = encrypt(&secret.public, &secret.public.fingerprint, b"x").unwrap();
        assert_eq!(&*decrypt(&secret, PASSWORD, &envelope).unwrap(), b"x");
        let signature = sign(&secret, PASSWORD, b"x").unwrap();
        verify(&secret.public, &secret.public.fingerprint, &signature, b"x").unwrap();
        let p384 = alice();
        assert!(encrypt(p384.public(), &p384.public().fingerprint, b"x").is_err());
        assert!(sign_with(&p384, b"x").is_err());
    }

    #[test]
    fn fips_policy_admits_the_mlkem1024_p384_identity() {
        let _fips = FipsScope::install(true);
        assert!(generate_identity(Suite::Hybrid, PASSWORD).is_err());
        let secret = generate_identity(Suite::MlKem1024P384, PASSWORD).unwrap();
        let envelope = encrypt(&secret.public, &secret.public.fingerprint, b"y").unwrap();
        assert_eq!(&*decrypt(&secret, PASSWORD, &envelope).unwrap(), b"y");
        // P-384 identities stay usable under FIPS, unlike under the CNSA profile.
        let p384 = alice();
        sign_with(&p384, b"y").unwrap();
    }

    #[test]
    fn provider_signatures_are_self_verified() {
        struct Faulty(P384Identity);
        impl IdentityKey for Faulty {
            fn public(&self) -> &PublicKey {
                self.0.public()
            }
            fn custody(&self) -> Custody {
                Custody::Hardware
            }
            fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>> {
                let mut signature = self.0.sign_raw(message)?;
                signature[10] ^= 1;
                Ok(signature)
            }
            fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
                self.0.agree(peer)
            }
        }
        let error = sign_with(&Faulty(alice()), b"content").unwrap_err();
        assert_eq!(error.code, "provider_error");
    }
}
