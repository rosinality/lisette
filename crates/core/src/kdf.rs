//! Master key derivation: PBKDF2-SHA256 or Argon2id over the master password.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Result, keys::SymmetricKey};

/// Bitwarden's minimums. A server may only raise them.
pub const PBKDF2_MIN_ITERATIONS: u32 = 5_000;
/// Argon2id minimum iterations.
pub const ARGON2_MIN_ITERATIONS: u32 = 2;
/// Argon2id minimum memory, in MiB.
pub const ARGON2_MIN_MEMORY_MIB: u32 = 16;
/// Argon2id minimum parallelism.
pub const ARGON2_MIN_PARALLELISM: u32 = 1;

/// The account's KDF settings, as the server's prelogin answer gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    /// `kdf = 0`.
    Pbkdf2 {
        /// `kdfIterations`.
        iterations: u32,
    },
    /// `kdf = 1`.
    Argon2id {
        /// `kdfIterations`.
        iterations: u32,
        /// `kdfMemory`, in MiB.
        memory_mib: u32,
        /// `kdfParallelism`.
        parallelism: u32,
    },
}

impl Kdf {
    /// Rejects settings below Bitwarden's minimums.
    pub fn validate(&self) -> Result<()> {
        let ok = match *self {
            Kdf::Pbkdf2 { iterations } => iterations >= PBKDF2_MIN_ITERATIONS,
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                iterations >= ARGON2_MIN_ITERATIONS
                    && memory_mib >= ARGON2_MIN_MEMORY_MIB
                    && parallelism >= ARGON2_MIN_PARALLELISM
            }
        };
        if ok { Ok(()) } else { Err(Error::WeakKdf) }
    }
}

/// Lower-cases and trims the email, as every Bitwarden client does before
/// using it as the salt.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// The 32-byte key derived from the master password. Never stored or sent.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

impl MasterKey {
    /// Derives the master key from the password and the account's email.
    pub fn derive(password: &[u8], email: &str, kdf: &Kdf) -> Result<Self> {
        let salt = normalize_email(email);
        Self::derive_with_salt(password, salt.as_bytes(), kdf)
    }

    /// Derives with a salt used as given (no email normalization).
    pub fn derive_with_salt(password: &[u8], salt: &[u8], kdf: &Kdf) -> Result<Self> {
        kdf.validate()?;
        let mut out = [0u8; 32];
        match *kdf {
            Kdf::Pbkdf2 { iterations } => {
                pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out);
            }
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                // Bitwarden hashes the salt first: Argon2 wants at least 8 bytes
                // and the email may be shorter.
                let salt = Sha256::digest(salt);
                let params = argon2::Params::new(
                    memory_mib.checked_mul(1024).ok_or(Error::WeakKdf)?,
                    iterations,
                    parallelism,
                    Some(32),
                )
                .map_err(|_| Error::WeakKdf)?;
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(password, &salt, &mut out)
                    .map_err(|_| Error::WeakKdf)?;
            }
        }
        Ok(Self(out))
    }

    /// Builds a master key from raw bytes (tests and key-connector setups).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The hash the server checks at login:
    /// base64(PBKDF2-SHA256(master key, password, 1 iteration)).
    pub fn server_hash(&self, password: &[u8]) -> String {
        self.hash(password, 1)
    }

    /// The hash kept locally to check the password offline (2 iterations).
    pub fn local_hash(&self, password: &[u8]) -> String {
        self.hash(password, 2)
    }

    fn hash(&self, password: &[u8], iterations: u32) -> String {
        let mut out = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(&self.0, password, iterations, out.as_mut());
        B64.encode(out.as_ref())
    }

    /// HKDF-Expand with SHA-256, using the master key itself as the PRK
    /// (no Extract step), into an encryption and a MAC key.
    pub fn stretch(&self) -> SymmetricKey {
        let hk = Hkdf::<Sha256>::from_prk(&self.0).expect("32 bytes is a valid PRK");
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        hk.expand(b"enc", &mut enc)
            .expect("32 bytes is a valid length");
        hk.expand(b"mac", &mut mac)
            .expect("32 bytes is a valid length");
        let key = SymmetricKey::aes_cbc_hmac(&enc, &mac);
        enc.zeroize();
        mac.zeroize();
        key
    }
}

/// `pbkdf2:<iterations>` or `argon2id:<iterations>:<memory MiB>:<parallelism>`,
/// the form lisette stores and accepts on the command line.
impl std::fmt::Display for Kdf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Kdf::Pbkdf2 { iterations } => write!(f, "pbkdf2:{iterations}"),
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                write!(f, "argon2id:{iterations}:{memory_mib}:{parallelism}")
            }
        }
    }
}

impl std::str::FromStr for Kdf {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        let n = |x: &str| {
            x.trim()
                .parse::<u32>()
                .map_err(|_| format!("not a number: {x:?}"))
        };
        let kdf = match parts.as_slice() {
            [name, it] if name.eq_ignore_ascii_case("pbkdf2") => Kdf::Pbkdf2 { iterations: n(it)? },
            [name, it, mem, par] if name.eq_ignore_ascii_case("argon2id") => Kdf::Argon2id {
                iterations: n(it)?,
                memory_mib: n(mem)?,
                parallelism: n(par)?,
            },
            _ => {
                return Err("expected pbkdf2:<iterations> or argon2id:<iterations>:<memory MiB>:<parallelism>".into());
            }
        };
        kdf.validate()
            .map_err(|_| "KDF settings are below Bitwarden's minimums".to_owned())?;
        Ok(kdf)
    }
}
