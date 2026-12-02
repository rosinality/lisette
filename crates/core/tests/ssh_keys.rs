//! SSH keys made by OpenSSH's ssh-keygen (fixtures/ssh: OpenSSH with and
//! without a passphrase, PKCS#1 and PKCS#8 PEM, an ECDSA key) import to
//! the same public key and fingerprint ssh-keygen gives.

use lisette_core::ssh_key::{NewKey, SshKeyError, generate, import};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/ssh/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn keys_from_ssh_keygen_match_its_public_key_and_fingerprint() {
    for (name, pass) in [
        ("ed25519", ""),
        ("ed25519_pass", "correct horse"),
        ("rsa_openssh", ""),
        ("rsa_pkcs1", ""),
        ("rsa_pkcs8", ""),
        ("ecdsa", ""),
    ] {
        let k = import(&fixture(name), pass).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            k.public_key.trim(),
            fixture(&format!("{name}.pub")).trim(),
            "{name}"
        );
        assert_eq!(
            k.fingerprint,
            fixture(&format!("{name}.fp")).trim(),
            "{name}"
        );
        assert!(
            k.private_key
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        // What is stored is not encrypted, and reads back the same.
        let again = import(&k.private_key, "").unwrap();
        assert_eq!(again.fingerprint, k.fingerprint, "{name}");
    }
    let locked = fixture("ed25519_pass");
    assert_eq!(
        import(&locked, "").err(),
        Some(SshKeyError::NeedsPassphrase)
    );
    assert_eq!(
        import(&locked, "wrong").err(),
        Some(SshKeyError::WrongPassphrase)
    );
    // An encrypted PKCS#8 key: refused with what to do.
    let encrypted =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB\n-----END ENCRYPTED PRIVATE KEY-----";
    assert_eq!(import(encrypted, "x").err(), Some(SshKeyError::Encrypted));
}

/// Writes a new key of each kind to `$LISETTE_SSH_OUT/<kind>` (and its
/// public key beside it), for `ssh-keygen -y -f` to read.
#[test]
#[ignore]
fn write_new_keys_for_ssh_keygen() {
    let out = std::env::var("LISETTE_SSH_OUT").unwrap();
    for (name, kind) in [("ed25519", NewKey::Ed25519), ("rsa3072", NewKey::Rsa(3072))] {
        let k = generate(kind).unwrap();
        std::fs::write(format!("{out}/{name}"), k.private_key.as_bytes()).unwrap();
        std::fs::write(format!("{out}/{name}.pub"), &k.public_key).unwrap();
        std::fs::write(format!("{out}/{name}.fp"), &k.fingerprint).unwrap();
    }
}
