//! Errors for elevate-crypto.

use core::fmt;

/// Crypto operation failure.
///
/// This type itself has no feature requirement — every fallible function
/// in the crate returns it — so match on it instead of just `.unwrap()`
/// when you need to tell "wrong password" apart from "this hash is
/// malformed" or "this format isn't supported in this build".
///
/// # Examples
///
/// ```
/// use elevate_crypto::CryptoError;
///
/// let err = CryptoError::InvalidInput("malformed hash");
/// assert_eq!(err.to_string(), "invalid input: malformed hash");
///
/// match err {
///     CryptoError::InvalidInput(why) => println!("bad input: {why}"),
///     CryptoError::VerificationFailed => println!("wrong password or signature"),
///     other => println!("could not verify: {other}"),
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
    // Under std this is already in the prelude; under alloc-only no_std
    // builds it isn't, so `.to_string()` below needs it explicitly.
    use alloc::string::ToString;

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
