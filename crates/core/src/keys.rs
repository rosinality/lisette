//! Symmetric keys. The variant says which format the key is in, so a v2 key
//! is never mistaken for a v1 one.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Result};

/// A symmetric key in one of the formats Bitwarden uses.
#[derive(Zeroize, ZeroizeOnDrop)]
pub enum SymmetricKey {
    /// v1: 32-byte AES-256-CBC key plus 32-byte HMAC-SHA256 key. Decrypts
    /// type-2 strings. Almost every account and item key today.
    AesCbcHmac {
        /// AES-256 key.
        enc: [u8; 32],
        /// HMAC-SHA256 key.
        mac: [u8; 32],
    },
    /// Legacy 32-byte AES-256-CBC key with no MAC. Decrypts type-0 strings.
    AesCbc([u8; 32]),
    /// v2: a COSE-encoded key (XAES-256-GCM or XChaCha20-Poly1305), used
    /// with type-7 strings. Kept so it can be recognised; not usable yet.
    Cose(Vec<u8>),
}

/// The format of a key, safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFormat {
    /// [`SymmetricKey::AesCbcHmac`].
    AesCbcHmac,
    /// [`SymmetricKey::AesCbc`].
    AesCbc,
    /// [`SymmetricKey::Cose`].
    Cose,
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SymmetricKey::{:?}(..)", self.format())
    }
}

impl SymmetricKey {
    /// A v1 key from its two halves.
    pub fn aes_cbc_hmac(enc: &[u8; 32], mac: &[u8; 32]) -> Self {
        Self::AesCbcHmac {
            enc: *enc,
            mac: *mac,
        }
    }

    /// Reads key bytes as the official clients do: 64 bytes is a v1 key,
    /// 32 bytes a legacy key, anything longer a COSE (v2) key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            64 => {
                let mut enc = [0u8; 32];
                let mut mac = [0u8; 32];
                enc.copy_from_slice(&bytes[..32]);
                mac.copy_from_slice(&bytes[32..]);
                let key = Self::aes_cbc_hmac(&enc, &mac);
                enc.zeroize();
                mac.zeroize();
                Ok(key)
            }
            32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(bytes);
                Ok(Self::AesCbc(key))
            }
            n if n > 64 => Ok(Self::Cose(bytes.to_vec())),
            _ => Err(Error::InvalidKey),
        }
    }

    /// Generates a fresh random v1 key.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 64]);
        getrandom::fill(bytes.as_mut()).map_err(|_| Error::Random)?;
        Self::from_bytes(bytes.as_ref())
    }

    /// The key's format.
    pub fn format(&self) -> KeyFormat {
        match self {
            Self::AesCbcHmac { .. } => KeyFormat::AesCbcHmac,
            Self::AesCbc(_) => KeyFormat::AesCbc,
            Self::Cose(_) => KeyFormat::Cose,
        }
    }

    /// The key's bytes in the form other keys wrap: 64 bytes for v1.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::AesCbcHmac { enc, mac } => [enc.as_slice(), mac.as_slice()].concat(),
            Self::AesCbc(key) => key.to_vec(),
            Self::Cose(bytes) => bytes.clone(),
        })
    }
}
