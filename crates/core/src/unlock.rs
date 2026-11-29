//! Unwrapping the user key with the master key.

use crate::{EncString, Error, MasterKey, Result, SymmetricKey};

/// Decrypts the protected user key (the account's `key` from the server).
///
/// - Type 2, the normal case: decrypted with the stretched master key.
/// - Type 0, accounts from before 2019 or so: decrypted with the raw master
///   key, with no MAC.
///
/// The result may be a v1 key or, for accounts migrated to v2 encryption, a
/// COSE key; check [`SymmetricKey::format`].
pub fn decrypt_user_key(protected: &EncString, master_key: &MasterKey) -> Result<SymmetricKey> {
    let bytes = match protected {
        EncString::AesCbcHmac { .. } => protected.decrypt(&master_key.stretch())?,
        EncString::AesCbc { .. } => protected.decrypt_legacy(master_key.as_bytes())?,
        EncString::CoseEncrypt0 { .. } => {
            return Err(Error::Unsupported("v2 (COSE) wrapped user key"));
        }
    };
    SymmetricKey::from_bytes(&bytes)
}
