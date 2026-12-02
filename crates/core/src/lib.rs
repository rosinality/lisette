//! Bitwarden-compatible cryptography for lisette.
//!
//! This crate holds no network, file or UI code. It turns a master password
//! into keys, unwraps the user, private and organization keys, and encrypts
//! and decrypts Bitwarden's encrypted strings.
//!
//! Secret material lives in types that wipe themselves when dropped and that
//! neither `Clone` nor print through `Debug`.
//!
//! The key chain, as the official clients implement it:
//!
//! 1. master key = KDF(password, normalized email) — [`kdf`]
//! 2. stretched key = HKDF-Expand(master key, "enc" / "mac") — [`kdf::MasterKey::stretch`]
//! 3. user key = decrypt(protected key from the server) — [`unlock`]
//! 4. RSA private key = decrypt with the user key — [`rsa_key`]
//! 5. organization keys = RSA-OAEP unwrap with the private key — [`rsa_key`]
//! 6. per-item keys and fields = decrypt with the user, organization or item key
//!
//! Accounts migrated to Bitwarden's "v2" encryption hold a COSE user key and
//! type-7 strings. Those are detected and reported as
//! [`Error::Unsupported`], never misread.

pub mod enc_string;
pub mod error;
pub mod generator;
pub mod kdf;
pub mod keys;
pub mod rsa_key;
pub mod ssh_agent;
pub mod ssh_key;
pub mod totp;
pub mod unlock;

pub use enc_string::{EncString, SharedKey};
pub use error::{Error, Result};
pub use kdf::{Kdf, MasterKey};
pub use keys::{KeyFormat, SymmetricKey};
