//! The default identity (D2) and the exclusive CNSA profile (CSA action 5).
//!
//! New identities default to the post-quantum hybrid `ipg-public-hybrid-v1`,
//! or to `ipg-public-mlkem1024-p384-v1` under the FIPS policy or the CNSA
//! profile. Identities made before IPG 0.5 under the classical default
//! `ipg-public-v1` stay readable and usable.
use ipg_json::{Value, json};
use iron_privacy_guard::{
    Request, crypto, execute_with,
    files::{TempDir, tempdir},
    provider::Host,
};
use std::fs;

const PASS: &[u8] = b"default identity test-only passphrase";

struct Fixture(TempDir);
impl Fixture {
    fn new() -> Self {
        let f = Self(tempdir().unwrap());
        fs::write(f.path("pass"), PASS).unwrap();
        fs::write(f.path("doc"), b"migration document").unwrap();
        f
    }
    fn path(&self, name: &str) -> String {
        self.0.path().join(name).display().to_string()
    }
    fn read(&self, name: &str) -> Value {
        ipg_json::from_slice(&fs::read(self.path(name)).unwrap()).unwrap()
    }
    /// Generate an identity (default suite when `identity` is None) and export
    /// its public key; returns the fingerprint.
    fn identity(&self, host: &Host, name: &str, identity: Option<&str>) -> Result<String, String> {
        let mut request = json!({"operation":"key.generate","output":self.path(name),
            "passphrase_file":self.path("pass")});
        if let Some(identity) = identity {
            request["identity"] = json!(identity);
        }
        let made = run(request, host)?;
        run(
            json!({"operation":"key.public","key":self.path(name),
                "output":self.path(&format!("{name}.public")),"passphrase_file":self.path("pass")}),
            host,
        )?;
        Ok(made["fingerprint"].as_str().unwrap().to_owned())
    }
    /// Encrypt, decrypt, sign and verify with one identity under one host.
    fn round_trip(&self, host: &Host, name: &str, fingerprint: &str) -> Result<(), String> {
        run(
            json!({"operation":"encrypt","input":self.path("doc"),"output":self.path(&format!("{name}.ipg")),
                "recipient":self.path(&format!("{name}.public")),"expected_fingerprint":fingerprint,"policy":null}),
            host,
        )?;
        run(
            json!({"operation":"decrypt","input":self.path(&format!("{name}.ipg")),
                "output":self.path(&format!("{name}.out")),"key":self.path(name),
                "passphrase_file":self.path("pass")}),
            host,
        )?;
        assert_eq!(
            fs::read(self.path(&format!("{name}.out"))).unwrap(),
            b"migration document"
        );
        run(
            json!({"operation":"sign","input":self.path("doc"),"output":self.path(&format!("{name}.sig")),
                "key":self.path(name),"passphrase_file":self.path("pass"),"policy":null}),
            host,
        )?;
        run(
            json!({"operation":"verify","input":self.path("doc"),"signature":self.path(&format!("{name}.sig")),
                "signer":self.path(&format!("{name}.public")),"expected_fingerprint":fingerprint,"policy":null}),
            host,
        )?;
        Ok(())
    }
}

fn run(value: Value, host: &Host) -> Result<Value, String> {
    let request: Request = ipg_json::from_value(value).unwrap();
    execute_with(request, host)
        .map(|outcome| ipg_json::to_value(outcome).unwrap())
        .map_err(|e| e.code.to_string())
}

fn fips() -> Host {
    Host {
        fips: true,
        ..Host::default()
    }
}
fn cnsa() -> Host {
    Host {
        fips: true,
        cnsa: true,
        ..Host::default()
    }
}

#[test]
fn new_identities_default_to_the_hybrid_and_classical_ones_still_work() {
    let f = Fixture::new();
    let any = Host::default();
    let fingerprint = f.identity(&any, "default", None).unwrap();
    assert_eq!(f.read("default")["format"], crypto::HYBRID_SECRET_FORMAT);
    assert_eq!(
        f.read("default.public")["format"],
        crypto::HYBRID_KEY_FORMAT
    );
    f.round_trip(&any, "default", &fingerprint).unwrap();
    assert_eq!(f.read("default.ipg")["suite"], crypto::HYBRID_SUITE);
    assert_eq!(f.read("default.sig")["algorithm"], crypto::COMPOSITE);

    // The former default stays available by name and keeps working.
    let classical = f
        .identity(&any, "classical", Some(crypto::KEY_FORMAT))
        .unwrap();
    assert_eq!(f.read("classical.public")["format"], crypto::KEY_FORMAT);
    f.round_trip(&any, "classical", &classical).unwrap();
    // The migration path: rotate the classical identity to a post-quantum one,
    // both countersigning, and verify the chain from the old pin.
    run(
        json!({"operation":"key.rotate","key":f.path("classical"),"passphrase_file":f.path("pass"),
            "expected_fingerprint":classical,"next_key":f.path("default"),
            "next_passphrase_file":f.path("pass"),"expected_next_fingerprint":fingerprint,
            "reason":"upgraded","output":f.path("rotation")}),
        &any,
    )
    .unwrap();
    let verified = run(
        json!({"operation":"rotation.verify","inputs":[f.path("rotation")],
            "signer":f.path("classical.public"),"expected_fingerprint":classical}),
        &any,
    )
    .unwrap();
    assert!(verified.to_string().contains(&fingerprint));

    // Under the FIPS policy and the CNSA profile, which refuse the hybrid's
    // X25519 and Ed25519 halves, the default is the category-5 identity.
    for (name, host) in [("fips", fips()), ("cnsa", cnsa())] {
        let fingerprint = f.identity(&host, name, None).unwrap();
        assert_eq!(f.read(name)["format"], crypto::MLKEM1024_P384_SECRET_FORMAT);
        assert_eq!(f.read(name)["kdf"], crypto::APPROVED_SECRET_KDF);
        f.round_trip(&host, name, &fingerprint).unwrap();
        assert_eq!(
            f.read(&format!("{name}.ipg"))["suite"],
            crypto::MLKEM1024_P384_SUITE
        );
        assert_eq!(
            f.read(&format!("{name}.sig"))["algorithm"],
            crypto::P384_MLDSA87
        );
    }
}

/// An `ipg-public-v1` identity and its artifacts made before the default
/// changed (independent PyCA fixtures) still decrypt and verify.
#[test]
fn identities_from_before_the_default_changed_remain_readable() {
    let f = Fixture::new();
    let v: Value = ipg_json::from_str(include_str!("vectors/native-v1.json")).unwrap();
    let password = iron_privacy_guard::hex::decode(v["password_hex"].as_str().unwrap()).unwrap();
    fs::write(f.path("old.pass"), password).unwrap();
    fs::write(f.path("old"), ipg_json::to_vec(&v["secret"]).unwrap()).unwrap();
    fs::write(
        f.path("old.public"),
        ipg_json::to_vec(&v["public"]).unwrap(),
    )
    .unwrap();
    assert_eq!(v["public"]["format"], crypto::KEY_FORMAT);
    let fingerprint = v["public"]["fingerprint"].as_str().unwrap();
    let mut checked = 0;
    for message in v["messages"].as_array().unwrap() {
        let plaintext =
            iron_privacy_guard::hex::decode(message["plaintext_hex"].as_str().unwrap()).unwrap();
        fs::write(f.path("m"), &plaintext).unwrap();
        fs::write(
            f.path("m.ipg"),
            ipg_json::to_vec(&message["envelope"]).unwrap(),
        )
        .unwrap();
        fs::write(
            f.path("m.sig"),
            ipg_json::to_vec(&message["signature"]).unwrap(),
        )
        .unwrap();
        let _ = fs::remove_file(f.path("m.out"));
        run(
            json!({"operation":"decrypt","input":f.path("m.ipg"),"output":f.path("m.out"),
                "key":f.path("old"),"passphrase_file":f.path("old.pass")}),
            &Host::default(),
        )
        .unwrap();
        assert_eq!(fs::read(f.path("m.out")).unwrap(), plaintext);
        run(
            json!({"operation":"verify","input":f.path("m"),"signature":f.path("m.sig"),
                "signer":f.path("old.public"),"expected_fingerprint":fingerprint,"policy":null}),
            &Host::default(),
        )
        .unwrap();
        checked += 1;
    }
    assert!(checked > 0);
}

/// The exclusive CNSA profile (CSA action 5: "configure the product to
/// exclusively use the approved cryptography profile. Do not leave non-PQC
/// defaults in place."): nothing but the category-5 hybrid identity is
/// generated, used or verified, and every mechanism outside it is refused.
#[test]
fn cnsa_profile_refuses_everything_outside_it() {
    let f = Fixture::new();
    let any = Host::default();
    let host = cnsa();
    // Identities of every other suite, made outside the profile.
    let hybrid = f
        .identity(&any, "hybrid", Some(crypto::HYBRID_KEY_FORMAT))
        .unwrap();
    let classical = f
        .identity(&any, "classical", Some(crypto::KEY_FORMAT))
        .unwrap();
    f.round_trip(&any, "hybrid", &hybrid).unwrap();
    f.round_trip(&any, "classical", &classical).unwrap();
    for (name, fingerprint) in [("hybrid", &hybrid), ("classical", &classical)] {
        assert_eq!(
            f.round_trip(&host, name, fingerprint).unwrap_err(),
            "policy_mismatch"
        );
        let verify = run(
            json!({"operation":"verify","input":f.path("doc"),"signature":f.path(&format!("{name}.sig")),
                "signer":f.path(&format!("{name}.public")),"expected_fingerprint":fingerprint,"policy":null}),
            &host,
        );
        assert_eq!(
            verify.unwrap_err(),
            "policy_mismatch",
            "{name} signature verified"
        );
    }
    for identity in [crypto::KEY_FORMAT, crypto::HYBRID_KEY_FORMAT] {
        assert_eq!(
            f.identity(&host, "refused", Some(identity)).unwrap_err(),
            "policy_mismatch",
            "{identity}"
        );
    }
    // Mechanisms with no post-quantum part, or outside the profile's algorithms.
    let cnsa_key = f.identity(&host, "cnsa", None).unwrap();
    for request in [
        json!({"operation":"mls.group.create","key":f.path("cnsa"),"passphrase_file":f.path("pass"),
            "expected_fingerprint":cnsa_key,"state_passphrase_file":f.path("pass"),"output":f.path("group"),
            "suite":"p384-aes256gcm-sha384-p384"}),
        json!({"operation":"backup.split","input":f.path("doc"),"threshold":2,
            "outputs":[f.path("s1"), f.path("s2")]}),
        json!({"operation":"openpgp.key.generate","user_id":"Test <test@example.invalid>",
            "output":f.path("pgp"),"passphrase_file":f.path("pass")}),
        json!({"operation":"kms.key.bind","region":"us-east-1",
            "encryption_key_arn":"arn:aws:kms:us-east-1:123456789012:key/x",
            "signing_key_arn":"arn:aws:kms:us-east-1:123456789012:key/y","output":f.path("kms")}),
    ] {
        let operation = request["operation"].as_str().unwrap().to_owned();
        let refused = run(request, &host);
        assert_eq!(refused.unwrap_err(), "policy_mismatch", "{operation}");
    }
    // The profile's own identity works end to end.
    f.round_trip(&host, "cnsa", &cnsa_key).unwrap();
}
