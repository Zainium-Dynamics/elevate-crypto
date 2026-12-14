//! Argon2id password hashing (preferred new password algorithm).

use alloc::string::{String, ToString};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

use crate::error::{CryptoError, CryptoResult};

/// Hash password with Argon2id; returns PHC string (`$argon2id$...`).
pub fn hash_password(password: &str) -> CryptoResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon = Argon2::default();
    argon
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| CryptoError::Internal("argon2 hash failed"))
}

/// Verify password against Argon2 PHC hash.
pub fn verify_password(password: &str, hash: &str) -> CryptoResult<bool> {
    let parsed = PasswordHash::new(hash).map_err(|_| CryptoError::InvalidInput("argon2 hash"))?;
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_argon2id_phc_string() {
        let hash = hash_password("p@ssw0rd").unwrap();
        assert!(hash.starts_with("$argon2id$"));
    }

    #[test]
    fn distinct_hashes_for_same_password() {
        // Random salt per call means two hashes of the same password differ.
        let a = hash_password("same-password").unwrap();
        let b = hash_password("same-password").unwrap();
        assert_ne!(a, b);
        assert!(verify_password("same-password", &a).unwrap());
        assert!(verify_password("same-password", &b).unwrap());
    }

    #[test]
    fn verify_rejects_malformed_hash() {
        assert!(verify_password("x", "not-a-phc-string").is_err());
    }

    #[test]
    fn verify_rejects_wrong_password() {
        let hash = hash_password("right").unwrap();
        assert!(!verify_password("wrong", &hash).unwrap());
    }

    #[test]
    fn empty_password_roundtrip() {
        let hash = hash_password("").unwrap();
        assert!(verify_password("", &hash).unwrap());
    }

    #[test]
    fn long_password_is_not_truncated() {
        // Unlike bcrypt (see legacy::tests::bcrypt_silently_truncates_past_72_bytes),
        // Argon2id has no silent length cutoff: two passwords that only
        // differ after byte 72 must hash and verify differently.
        let base = "a".repeat(72);
        let hash = hash_password(&(base.clone() + "tail one")).unwrap();
        assert!(!verify_password(&(base + "a different tail"), &hash).unwrap());
    }
}
