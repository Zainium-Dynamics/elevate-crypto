//! Argon2id password hashing (preferred new password algorithm).

use alloc::string::{String, ToString};

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};

use crate::error::{CryptoError, CryptoResult};

/// Hash password with Argon2id using OWASP's recommended default cost
/// (19 MiB memory, 2 iterations, 1 degree of parallelism); returns PHC
/// string (`$argon2id$...`).
pub fn hash_password(password: &str) -> CryptoResult<String> {
    hash_password_with(password, Argon2::default())
}

/// Hash password with Argon2id using explicit cost parameters, for
/// callers who need to tune memory/time cost away from the OWASP
/// default — most importantly on a memory-constrained `alloc`-only
/// build, where 19 MiB per hash may not be affordable, but also for
/// a caller that wants a *higher* cost than the default.
///
/// `m_cost` is memory in KiB, `t_cost` is iteration count, `p_cost` is
/// parallelism degree; see [`argon2::Params::new`] for exact bounds.
/// Bogus parameters (e.g. `m_cost` too small for `p_cost`) are rejected
/// with `InvalidInput`, not silently clamped — unlike bcrypt's cost,
/// there's no single obviously-safe floor to clamp to here.
pub fn hash_password_with_params(
    password: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> CryptoResult<String> {
    let params = Params::new(m_cost, t_cost, p_cost, None)
        .map_err(|_| CryptoError::InvalidInput("argon2 params"))?;
    let argon = Argon2::new(Algorithm::default(), Version::default(), params);
    hash_password_with(password, argon)
}

fn hash_password_with(password: &str, argon: Argon2<'_>) -> CryptoResult<String> {
    let salt = SaltString::generate(&mut OsRng);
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
    fn custom_params_roundtrip() {
        let hash = hash_password_with_params("pw", 8 * 1024, 2, 1).unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(hash.contains("m=8192"));
        assert!(verify_password("pw", &hash).unwrap());
        assert!(!verify_password("wrong", &hash).unwrap());
    }

    #[test]
    fn custom_params_reject_memory_too_small_for_parallelism() {
        // m_cost must be at least 8 * p_cost KiB; this is below that floor.
        assert!(hash_password_with_params("pw", 1, 2, 1).is_err());
    }

    #[test]
    fn custom_params_reject_zero_time_cost() {
        assert!(hash_password_with_params("pw", 8 * 1024, 0, 1).is_err());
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
