//! Bitwarden's encrypted strings: `<type>.<base64 parts joined by '|'>`.
//!
//! Symmetric ([`EncString`]):
//! - `0.iv|data`: AES-256-CBC, no MAC (legacy; only for old user keys)
//! - `2.iv|data|mac`: AES-256-CBC with HMAC-SHA256 over `iv || data`
//! - `7.data`: COSE_Encrypt0 (v2 encryption; recognised, not implemented)
//!
//! RSA-wrapped keys ([`SharedKey`]): `3.data` (OAEP SHA-256), `4.data`
//! (OAEP SHA-1), and the deprecated `5.data|mac` and `6.data|mac`.
//!
//! A string with no `N.` header is read as the official clients read it:
//! three parts is the long-removed type 1, otherwise type 0.

use std::{fmt, str::FromStr};

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result, keys::SymmetricKey};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// A symmetrically encrypted value.
#[derive(Clone, PartialEq, Eq)]
pub enum EncString {
    /// Type 0.
    AesCbc {
        /// 16-byte IV.
        iv: [u8; 16],
        /// Ciphertext.
        data: Vec<u8>,
    },
    /// Type 2.
    AesCbcHmac {
        /// 16-byte IV.
        iv: [u8; 16],
        /// Ciphertext.
        data: Vec<u8>,
        /// HMAC-SHA256 of `iv || data`.
        mac: [u8; 32],
    },
    /// Type 7 (v2).
    CoseEncrypt0 {
        /// The serialized COSE_Encrypt0 message.
        data: Vec<u8>,
    },
}

impl EncString {
    /// The type number in the string's header.
    pub fn type_number(&self) -> u8 {
        match self {
            Self::AesCbc { .. } => 0,
            Self::AesCbcHmac { .. } => 2,
            Self::CoseEncrypt0 { .. } => 7,
        }
    }

    /// Encrypts as type 2 with a fresh random IV.
    pub fn encrypt(plaintext: &[u8], key: &SymmetricKey) -> Result<Self> {
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).map_err(|_| Error::Random)?;
        Self::encrypt_with_iv(plaintext, &iv, key)
    }

    /// Encrypts as type 2 with the given IV. Only for tests: reusing an IV
    /// leaks information.
    pub fn encrypt_with_iv(plaintext: &[u8], iv: &[u8; 16], key: &SymmetricKey) -> Result<Self> {
        let SymmetricKey::AesCbcHmac { enc, mac } = key else {
            return Err(match key {
                SymmetricKey::Cose(_) => Error::Unsupported("encrypting with a v2 (COSE) key"),
                _ => Error::NotAllowed("encrypting without a MAC key"),
            });
        };
        let data =
            Aes256CbcEnc::new(enc.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        let tag = compute_mac(mac, iv, &data);
        Ok(Self::AesCbcHmac {
            iv: *iv,
            data,
            mac: tag,
        })
    }

    /// Decrypts with an authenticated key. Type 0 is refused here: an
    /// unauthenticated string in place of a type-2 one would let a server
    /// tamper with data undetected.
    pub fn decrypt(&self, key: &SymmetricKey) -> Result<Zeroizing<Vec<u8>>> {
        match (self, key) {
            (
                Self::AesCbcHmac { iv, data, mac },
                SymmetricKey::AesCbcHmac { enc, mac: mac_key },
            ) => {
                // Check the MAC first, in constant time, so nothing about the
                // padding of tampered data is ever revealed.
                let mut h = HmacSha256::new_from_slice(mac_key).expect("any key length works");
                h.update(iv);
                h.update(data);
                h.verify_slice(mac).map_err(|_| Error::InvalidMac)?;
                aes_cbc_decrypt(enc, iv, data)
            }
            (Self::AesCbc { .. }, _) => Err(Error::NotAllowed("unauthenticated type-0 string")),
            (Self::CoseEncrypt0 { .. }, _) | (_, SymmetricKey::Cose(_)) => {
                Err(Error::Unsupported("v2 (COSE) encryption"))
            }
            (Self::AesCbcHmac { .. }, SymmetricKey::AesCbc(_)) => Err(Error::InvalidKey),
        }
    }

    /// Decrypts a type-0 string with a raw 32-byte key. Only for unwrapping
    /// a legacy user key with the (unstretched) master key.
    pub(crate) fn decrypt_legacy(&self, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::AesCbc { iv, data } => aes_cbc_decrypt(key, iv, data),
            _ => Err(Error::NotAllowed(
                "legacy decryption of a non-type-0 string",
            )),
        }
    }

    /// Decrypts and reads the result as UTF-8 text.
    pub fn decrypt_to_string(&self, key: &SymmetricKey) -> Result<Zeroizing<String>> {
        let mut bytes = self.decrypt(key)?;
        let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| {
            // Wipe the bytes we are about to drop.
            let mut v = e.into_bytes();
            zeroize::Zeroize::zeroize(&mut v);
            Error::InvalidUtf8
        })?;
        Ok(Zeroizing::new(text))
    }

    /// Decrypts bytes that are themselves a key (item keys, private key wrap).
    pub fn decrypt_key(&self, key: &SymmetricKey) -> Result<SymmetricKey> {
        SymmetricKey::from_bytes(&self.decrypt(key)?)
    }
}

fn compute_mac(mac_key: &[u8; 32], iv: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = HmacSha256::new_from_slice(mac_key).expect("any key length works");
    h.update(iv);
    h.update(data);
    h.finalize().into_bytes().into()
}

fn aes_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(data)
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// Splits `N.a|b|c`; a string with no header is read as type 1 (3 parts)
/// or type 0, as the official clients do.
fn split(s: &str) -> (&str, Vec<&str>) {
    match s.split_once('.') {
        Some((ty, rest)) if !rest.contains('.') => (ty, rest.split('|').collect()),
        _ => {
            let parts: Vec<&str> = s.split('|').collect();
            (if parts.len() == 3 { "1" } else { "0" }, parts)
        }
    }
}

fn b64(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| Error::Unparseable)
}

fn b64_array<const N: usize>(s: &str) -> Result<[u8; N]> {
    b64(s)?.try_into().map_err(|_| Error::Unparseable)
}

impl FromStr for EncString {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match split(s) {
            ("0", p) if p.len() == 2 => Ok(Self::AesCbc {
                iv: b64_array(p[0])?,
                data: b64(p[1])?,
            }),
            ("2", p) if p.len() == 3 => Ok(Self::AesCbcHmac {
                iv: b64_array(p[0])?,
                data: b64(p[1])?,
                mac: b64_array(p[2])?,
            }),
            ("7", p) if p.len() == 1 => Ok(Self::CoseEncrypt0 { data: b64(p[0])? }),
            ("1", _) => Err(Error::Unsupported(
                "type 1 (AES-128), removed from Bitwarden",
            )),
            _ => Err(Error::Unparseable),
        }
    }
}

impl fmt::Display for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AesCbc { iv, data } => write!(f, "0.{}|{}", B64.encode(iv), B64.encode(data)),
            Self::AesCbcHmac { iv, data, mac } => {
                write!(
                    f,
                    "2.{}|{}|{}",
                    B64.encode(iv),
                    B64.encode(data),
                    B64.encode(mac)
                )
            }
            Self::CoseEncrypt0 { data } => write!(f, "7.{}", B64.encode(data)),
        }
    }
}

impl fmt::Debug for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Ciphertext is not secret, but there is no reason to fill logs with it.
        write!(f, "EncString(type {})", self.type_number())
    }
}

/// A symmetric key wrapped with an RSA public key (organization keys).
#[derive(Clone, PartialEq, Eq)]
pub enum SharedKey {
    /// Type 3: RSA-2048 OAEP with SHA-256.
    RsaOaepSha256(Vec<u8>),
    /// Type 4: RSA-2048 OAEP with SHA-1. What organization keys use.
    RsaOaepSha1(Vec<u8>),
    /// Types 5 and 6: deprecated forms with an extra MAC. Recognised only.
    Deprecated(u8),
}

impl SharedKey {
    /// The type number in the string's header.
    pub fn type_number(&self) -> u8 {
        match self {
            Self::RsaOaepSha256(_) => 3,
            Self::RsaOaepSha1(_) => 4,
            Self::Deprecated(n) => *n,
        }
    }
}

impl FromStr for SharedKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match split(s) {
            ("3", p) if p.len() == 1 => Ok(Self::RsaOaepSha256(b64(p[0])?)),
            ("4", p) if p.len() == 1 => Ok(Self::RsaOaepSha1(b64(p[0])?)),
            ("5", p) if p.len() == 2 => Ok(Self::Deprecated(5)),
            ("6", p) if p.len() == 2 => Ok(Self::Deprecated(6)),
            _ => Err(Error::Unparseable),
        }
    }
}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SharedKey(type {})", self.type_number())
    }
}
