//! Errors for elevate-crypto.

use core::fmt;

/// Crypto operation failure.
///
/// # Examples
///
/// ```
/// use elevate_crypto::{hash_password, verify_password, CryptoError};
///
/// let hash = hash_password("hunter2").unwrap();
/// match verify_password("hunter2", &hash) {
///     Ok(true) => println!("login ok"),
///     Ok(false) => println!("wrong password"),
///     Err(CryptoError::InvalidInput(why)) => println!("malformed hash: {why}"),
///     Err(e) => println!("verification could not run: {e}"),
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Invalid input (length, encoding, empty key, …).
    InvalidInput(&'static str),
    /// Algorithm / format not supported.
    Unsupported(&'static str),
    /// Verification failed (password or signature).
    VerificationFailed,
    /// Randomness unavailable.
    Random,
    /// Backend (OpenSSL / system crypt) error.
    Backend(alloc::string::String),
    /// Internal invariant broken.
    Internal(&'static str),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::VerificationFailed => write!(f, "verification failed"),
            Self::Random => write!(f, "random number generation failed"),
            Self::Backend(m) => write!(f, "backend: {m}"),
            Self::Internal(m) => write!(f, "internal: {m}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CryptoError {}

/// Result alias.
pub type CryptoResult<T> = core::result::Result<T, CryptoError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_messages() {
        assert_eq!(
            CryptoError::InvalidInput("bad salt").to_string(),
            "invalid input: bad salt"
        );
        assert_eq!(
            CryptoError::Unsupported("yescrypt").to_string(),
            "unsupported: yescrypt"
        );
        assert_eq!(
            CryptoError::VerificationFailed.to_string(),
            "verification failed"
        );
        assert_eq!(
            CryptoError::Random.to_string(),
            "random number generation failed"
        );
        assert_eq!(
            CryptoError::Backend(alloc::string::String::from("openssl down")).to_string(),
            "backend: openssl down"
        );
        assert_eq!(
            CryptoError::Internal("invariant").to_string(),
            "internal: invariant"
        );
    }

    #[test]
    fn equality_and_clone() {
        let e = CryptoError::InvalidInput("x");
        assert_eq!(e.clone(), e);
        assert_ne!(CryptoError::Random, CryptoError::VerificationFailed);
    }
}
