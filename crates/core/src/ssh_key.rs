//! SSH keys as a Bitwarden SSH key item holds them: the private key in the
//! OpenSSH format (unencrypted: the vault encrypts it), the public key in
//! the `authorized_keys` form and its SHA-256 fingerprint, all three made
//! from the private key, stored as Bitwarden's SDK stores them
//! (bitwarden-ssh lib.rs: `to_openssh(LineEnding::LF)`, the public key
//! with its comment, `fingerprint(HashAlg::Sha256)`). New keys are Ed25519
//! or RSA. Imported ones may be OpenSSH (Ed25519, RSA or ECDSA, with a
//! passphrase or without), or unencrypted PKCS#8 or PKCS#1 PEM (Ed25519,
//! RSA); the SDK also takes encrypted PKCS#8 and PKCS#8 ECDSA, lisette not
//! yet.

use rand_core::OsRng;
use ssh_key::{
    Algorithm, HashAlg, LineEnding, PrivateKey,
    private::{Ed25519Keypair, KeypairData, RsaKeypair},
};
use thiserror::Error;
use zeroize::Zeroizing;

/// A key's three parts, as the item stores them.
pub struct SshKey {
    /// OpenSSH format, unencrypted.
    pub private_key: Zeroizing<String>,
    /// `ssh-ed25519 AAAA… comment`.
    pub public_key: String,
    /// `SHA256:…`.
    pub fingerprint: String,
}

/// What kind of key to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewKey {
    Ed25519,
    /// RSA with this many bits (3072 or 4096).
    Rsa(usize),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SshKeyError {
    #[error("This key is protected by a passphrase: enter it to import the key.")]
    NeedsPassphrase,
    #[error("Wrong passphrase for this key.")]
    WrongPassphrase,
    #[error("This is not a private key lisette can read (OpenSSH, PKCS#8 or PKCS#1 PEM).")]
    NotAKey,
    #[error("This kind of key is not supported: Ed25519, RSA and ECDSA (OpenSSH) are.")]
    Unsupported,
    #[error(
        "lisette reads this encrypted key format only as OpenSSH: convert it with `ssh-keygen -p -f <file>` first."
    )]
    Encrypted,
    #[error("Making the key failed: {0}")]
    Failed(String),
}

fn parts(key: &PrivateKey) -> Result<SshKey, SshKeyError> {
    match key.key_data() {
        KeypairData::Ed25519(_) | KeypairData::Rsa(_) | KeypairData::Ecdsa(_) => {}
        _ => return Err(SshKeyError::Unsupported),
    }
    let private_key = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| SshKeyError::Failed(e.to_string()))?;
    let public_key = key
        .public_key()
        .to_openssh()
        .map_err(|e| SshKeyError::Failed(e.to_string()))?;
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    Ok(SshKey {
        private_key: Zeroizing::new(private_key.to_string()),
        public_key,
        fingerprint,
    })
}

/// A new key.
pub fn generate(kind: NewKey) -> Result<SshKey, SshKeyError> {
    let key = match kind {
        NewKey::Ed25519 => PrivateKey::random(&mut OsRng, Algorithm::Ed25519),
        NewKey::Rsa(bits) => RsaKeypair::random(&mut OsRng, bits)
            .and_then(|k| PrivateKey::new(KeypairData::Rsa(k), "")),
    }
    .map_err(|e| SshKeyError::Failed(e.to_string()))?;
    parts(&key)
}

/// A pasted private key, decrypted with `passphrase` if it has one. Its
/// comment is kept.
pub fn import(text: &str, passphrase: &str) -> Result<SshKey, SshKeyError> {
    let text = text.trim();
    if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        let key = PrivateKey::from_openssh(text).map_err(|e| match e {
            ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
                SshKeyError::Unsupported
            }
            _ => SshKeyError::NotAKey,
        })?;
        let key = if key.is_encrypted() {
            if passphrase.is_empty() {
                return Err(SshKeyError::NeedsPassphrase);
            }
            key.decrypt(passphrase)
                .map_err(|_| SshKeyError::WrongPassphrase)?
        } else {
            key
        };
        return parts(&key);
    }
    if text.contains("BEGIN ENCRYPTED PRIVATE KEY") || text.contains("Proc-Type: 4,ENCRYPTED") {
        // Encrypted PKCS#8 / legacy PEM: convert it first
        // (`ssh-keygen -p -f key` makes it OpenSSH).
        return Err(SshKeyError::Encrypted);
    }
    if text.contains("BEGIN PRIVATE KEY") {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_pem(text) {
            let key = PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from(k)), "")
                .map_err(|e| SshKeyError::Failed(e.to_string()))?;
            return parts(&key);
        }
        let k = rsa::RsaPrivateKey::from_pkcs8_pem(text).map_err(|_| SshKeyError::NotAKey)?;
        return rsa_parts(k);
    }
    if text.contains("BEGIN RSA PRIVATE KEY") {
        use rsa::pkcs1::DecodeRsaPrivateKey as _;
        let k = rsa::RsaPrivateKey::from_pkcs1_pem(text).map_err(|_| SshKeyError::NotAKey)?;
        return rsa_parts(k);
    }
    Err(SshKeyError::NotAKey)
}

fn rsa_parts(k: rsa::RsaPrivateKey) -> Result<SshKey, SshKeyError> {
    let pair = RsaKeypair::try_from(k).map_err(|_| SshKeyError::Unsupported)?;
    let key = PrivateKey::new(KeypairData::Rsa(pair), "")
        .map_err(|e| SshKeyError::Failed(e.to_string()))?;
    parts(&key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_ed25519_key_reads_back_the_same() {
        let k = generate(NewKey::Ed25519).unwrap();
        assert!(
            k.private_key
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert!(
            k.public_key.starts_with("ssh-ed25519 AAAA"),
            "{}",
            k.public_key
        );
        assert!(k.fingerprint.starts_with("SHA256:"));
        let again = import(&k.private_key, "").unwrap();
        assert_eq!(again.public_key, k.public_key);
        assert_eq!(again.fingerprint, k.fingerprint);
        // Two keys differ.
        assert_ne!(generate(NewKey::Ed25519).unwrap().public_key, k.public_key);
    }

    #[test]
    fn rubbish_is_no_key() {
        assert_eq!(import("hello", "").err(), Some(SshKeyError::NotAKey));
        assert_eq!(
            import(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
                ""
            )
            .err(),
            Some(SshKeyError::NotAKey)
        );
    }
}
