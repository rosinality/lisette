//! Errors. None of them carries secret material.

/// What went wrong in a crypto operation.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The KDF settings are below Bitwarden's minimums, which a hostile
    /// server could send to make the master key cheap to brute-force.
    #[error("KDF parameters are below the minimum")]
    WeakKdf,
    /// The string is not in any encrypted-string format Bitwarden uses.
    #[error("unparseable encrypted string")]
    Unparseable,
    /// The MAC did not verify: wrong key, or the data was changed.
    #[error("MAC verification failed")]
    InvalidMac,
    /// Decryption failed after the MAC check (bad padding or length).
    #[error("decryption failed")]
    Decrypt,
    /// Key bytes of a length or encoding no format uses.
    #[error("invalid key")]
    InvalidKey,
    /// A format that is valid in Bitwarden but not implemented here, such as
    /// v2 (COSE) keys and type-7 strings.
    #[error("unsupported format: {0}")]
    Unsupported(&'static str),
    /// The format is known but not allowed for this use, for example an
    /// unauthenticated type-0 string as an item field.
    #[error("format not allowed here: {0}")]
    NotAllowed(&'static str),
    /// Decrypted bytes that should be text are not UTF-8.
    #[error("decrypted text is not UTF-8")]
    InvalidUtf8,
    /// The RSA private key or an RSA-wrapped key could not be used.
    #[error("RSA operation failed")]
    Rsa,
    /// The system random number generator failed.
    #[error("random number generator failed")]
    Random,
}

/// Result with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;
