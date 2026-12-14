//! Legacy / alternative password formats (bcrypt, DES-marker, locked accounts).

use alloc::string::String;

use crate::common::ct_eq;
use crate::error::{CryptoError, CryptoResult};

/// bcrypt `$2a$` / `$2b$` / `$2y$`
pub fn verify_bcrypt(password: &str, hash: &str) -> CryptoResult<bool> {
    if !(hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$")) {
        return Err(CryptoError::Unsupported("not bcrypt"));
    }
    bcrypt::verify(password, hash).map_err(|_| CryptoError::InvalidInput("bcrypt verify"))
}

/// Hash with bcrypt (cost 12 default).
pub fn hash_bcrypt(password: &str, cost: u32) -> CryptoResult<String> {
    let cost = cost.clamp(4, 31);
    bcrypt::hash(password, cost).map_err(|_| CryptoError::Internal("bcrypt hash failed"))
}

/// Locked / disabled hash markers in shadow (`!`, `*`, `!!`).
///
/// # Examples
///
/// ```
/// use elevate_crypto::rust_backend::legacy::is_locked_hash;
///
/// assert!(is_locked_hash("!"));
/// assert!(is_locked_hash(""));
/// assert!(!is_locked_hash("$2b$12$abc"));
/// ```
pub fn is_locked_hash(hash: &str) -> bool {
    hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') || hash == "!!" || hash == "*"
}

/// Constant-time compare two password hash strings when algorithms recompute full string.
///
/// # Examples
///
/// ```
/// use elevate_crypto::rust_backend::legacy::hashes_equal;
///
/// assert!(hashes_equal("$2b$12$abc", "$2b$12$abc"));
/// assert!(!hashes_equal("$2b$12$abc", "$2b$12$xyz"));
/// ```
pub fn hashes_equal(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcrypt_roundtrip() {
        let hash = hash_bcrypt("hunter2", 4).unwrap();
        assert!(verify_bcrypt("hunter2", &hash).unwrap());
        assert!(!verify_bcrypt("wrong", &hash).unwrap());
    }

    #[test]
    fn bcrypt_cost_below_min_is_clamped_not_rejected() {
        // 1 is below the floor of 4 — clamp, don't error. Cost itself stays
        // cheap so the test doesn't pay for exponential bcrypt rounds.
        assert!(hash_bcrypt("pw", 1).is_ok());
    }

    #[test]
    fn verify_bcrypt_rejects_non_bcrypt_prefix() {
        assert!(verify_bcrypt("pw", "$argon2id$v=19$m=19$salt$hash").is_err());
    }

    #[test]
    fn locked_hash_markers() {
        assert!(is_locked_hash(""));
        assert!(is_locked_hash("!"));
        assert!(is_locked_hash("*"));
        assert!(is_locked_hash("!!"));
        assert!(!is_locked_hash("$2b$12$abc"));
    }

    #[test]
    fn hashes_equal_compares_bytes() {
        assert!(hashes_equal("same", "same"));
        assert!(!hashes_equal("same", "diff"));
    }
}
