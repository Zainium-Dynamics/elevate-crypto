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
///
/// bcrypt only uses the first 72 bytes of the password; anything past
/// that is silently ignored, so `"correct horse"` and
/// `"correct horse" + "anything else"` up to the 72-byte mark would hash
/// (and verify) identically. This is a limitation of the bcrypt
/// algorithm itself, not of this implementation — use [`crate::hash_password`]
/// (Argon2id, no length limit) for new passwords. bcrypt exists here
/// only for interop with hashes written by something else.
///
/// Both `legacy` (this module) and `hash_password` are gated behind
/// the same `password` feature, so this link always resolves.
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
    // `starts_with('!')` already covers "!!" (and any locked account
    // whose old hash is preserved as e.g. "!$6$salt$checksum" by
    // `passwd -l`), and `starts_with('*')` already covers "*" — the
    // separate `== "!!"` / `== "*"` checks were unreachable dead branches.
    hash.is_empty() || hash.starts_with('!') || hash.starts_with('*')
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
    fn locked_hash_preserves_passwd_dash_l_convention() {
        // `passwd -l` locks an account by prepending '!' to its existing
        // hash rather than discarding it, so the old hash can be restored
        // by `passwd -u`. That combined string must still read as locked.
        assert!(is_locked_hash("!$6$rounds=5000$salt$checksum"));
        assert!(is_locked_hash("!$argon2id$v=19$m=19456,t=2,p=1$salt$hash"));
    }

    #[test]
    fn hashes_equal_compares_bytes() {
        assert!(hashes_equal("same", "same"));
        assert!(!hashes_equal("same", "diff"));
    }

    #[test]
    fn bcrypt_silently_truncates_past_72_bytes() {
        // Documented, not accidental: this is bcrypt's own limitation.
        // Two passwords that agree on the first 72 bytes and differ only
        // after that hash — and verify — identically.
        let base = "a".repeat(72);
        let hash = hash_bcrypt(&base, 4).unwrap();
        assert!(verify_bcrypt(&(base.clone() + "tail one"), &hash).unwrap());
        assert!(verify_bcrypt(&(base + "a completely different tail"), &hash).unwrap());
    }

    #[test]
    fn bcrypt_empty_password_roundtrip() {
        let hash = hash_bcrypt("", 4).unwrap();
        assert!(verify_bcrypt("", &hash).unwrap());
        assert!(!verify_bcrypt("nonempty", &hash).unwrap());
    }
}
