//! The account's RSA private key, used to unwrap organization keys.
//!
//! The `rsa` crate has a known timing side channel in decryption
//! (RUSTSEC-2023-0071). Here it only ever decrypts a few organization keys
//! locally, with no attacker timing repeated decryptions, so the exposure is
//! small; revisit when a fixed release exists.

use rsa::{Oaep, RsaPrivateKey, pkcs8::DecodePrivateKey};

use crate::{EncString, Error, Result, SharedKey, SymmetricKey};

/// The account's decrypted RSA private key. `RsaPrivateKey` wipes itself
/// when dropped.
pub struct PrivateKey(RsaPrivateKey);

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

impl PrivateKey {
    /// Decrypts the account's `privateKey` (PKCS#8 DER) with the user key.
    pub fn decrypt(wrapped: &EncString, user_key: &SymmetricKey) -> Result<Self> {
        let der = wrapped.decrypt(user_key)?;
        RsaPrivateKey::from_pkcs8_der(&der)
            .map(Self)
            .map_err(|_| Error::Rsa)
    }

    /// Unwraps a key shared with this account, such as an organization key.
    pub fn unwrap_key(&self, shared: &SharedKey) -> Result<SymmetricKey> {
        let bytes = match shared {
            SharedKey::RsaOaepSha256(data) => self.0.decrypt(Oaep::new::<sha2::Sha256>(), data),
            SharedKey::RsaOaepSha1(data) => self.0.decrypt(Oaep::new::<sha1::Sha1>(), data),
            SharedKey::Deprecated(_) => {
                return Err(Error::Unsupported("deprecated RSA key types 5 and 6"));
            }
        }
        .map(zeroize::Zeroizing::new)
        .map_err(|_| Error::Rsa)?;
        SymmetricKey::from_bytes(&bytes)
    }
}
