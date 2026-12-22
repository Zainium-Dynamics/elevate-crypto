//! Unified password verify / hash (libxcrypt-class front door).

use alloc::string::String;

use crate::error::CryptoResult;

// CryptoError is used conditionally
#[cfg(not(feature = "system_crypt"))]
use crate::error::CryptoError;
use crate::rust_backend::{argon, legacy};

#[cfg(feature = "legacy_shadow")]
use crate::rust_backend::sha_crypt;

/// Detected password hash family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    /// Argon2 PHC.
    Argon2,
    /// bcrypt `$2?$`.
    Bcrypt,
    /// SHA-256-crypt `$5$` (legacy shadow only).
    Sha256Crypt,
    /// SHA-512-crypt `$6$` (legacy shadow only).
    Sha512Crypt,
    /// yescrypt `$y$` (system crypt if enabled).
    Yescrypt,
    /// Locked / invalid.
    Locked,
    /// Unknown prefix.
    Unknown,
}

/// Classify a stored hash string.
///
/// Also reachable as `elevate_crypto::classify_password_hash`.
///
/// # Examples
///
/// ```
/// use elevate_crypto::{classify_password_hash, HashKind};
///
/// assert_eq!(classify_password_hash("$argon2id$v=19$..."), HashKind::Argon2);
/// assert_eq!(classify_password_hash("$2b$12$..."), HashKind::Bcrypt);
/// assert_eq!(classify_password_hash("!"), HashKind::Locked);
/// assert_eq!(classify_password_hash("nonsense"), HashKind::Unknown);
/// ```
pub fn classify(hash: &str) -> HashKind {
    if legacy::is_locked_hash(hash) {
        return HashKind::Locked;
    }
    if hash.starts_with("$argon2") {
        return HashKind::Argon2;
    }
    if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        return HashKind::Bcrypt;
    }
    if hash.starts_with("$6$") {
        return HashKind::Sha512Crypt;
    }
    if hash.starts_with("$5$") {
        return HashKind::Sha256Crypt;
    }
    if hash.starts_with("$y$") {
        return HashKind::Yescrypt;
    }
    HashKind::Unknown
}

/// Verify `password` against modular-crypt / PHC `hash`.
pub fn verify_password(password: &str, hash: &str) -> CryptoResult<bool> {
    match classify(hash) {
        HashKind::Locked => Ok(false),
        HashKind::Argon2 => argon::verify_password(password, hash),
        HashKind::Bcrypt => legacy::verify_bcrypt(password, hash),
        #[cfg(feature = "legacy_shadow")]
        HashKind::Sha512Crypt | HashKind::Sha256Crypt => sha_crypt::verify(password, hash),
        #[cfg(not(feature = "legacy_shadow"))]
        HashKind::Sha512Crypt | HashKind::Sha256Crypt => {
            // Fall through to system crypt if enabled
            system_crypt_verify(password, hash)
        }
        HashKind::Yescrypt => system_crypt_verify(password, hash),
        HashKind::Unknown => system_crypt_verify(password, hash),
    }
}

/// Create a new password hash (Argon2id by default — preferred for elevate).
pub fn hash_password(password: &str) -> CryptoResult<String> {
    argon::hash_password(password)
}

/// Create a new Argon2id hash with explicit cost parameters, instead of
/// the OWASP default — see [`argon::hash_password_with_params`].
pub fn hash_password_with_params(
    password: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> CryptoResult<String> {
    argon::hash_password_with_params(password, m_cost, t_cost, p_cost)
}

/// Hash with bcrypt (interop).
pub fn hash_password_bcrypt(password: &str, cost: u32) -> CryptoResult<String> {
    legacy::hash_bcrypt(password, cost)
}

fn system_crypt_verify(password: &str, hash: &str) -> CryptoResult<bool> {
    #[cfg(feature = "system_crypt")]
    {
        crate::system_crypt::verify(password, hash)
    }
    #[cfg(not(feature = "system_crypt"))]
    {
        let _ = (password, hash);
        Err(CryptoError::Unsupported(
            "password hash format not available in pure-Rust build (enable system_crypt or legacy_shadow)",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_known_prefixes() {
        assert_eq!(
            classify("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"),
            HashKind::Argon2
        );
        assert_eq!(classify("$2b$12$abcdefghijklmnopqrstuv"), HashKind::Bcrypt);
        assert_eq!(
            classify("$6$rounds=5000$salt$checksum"),
            HashKind::Sha512Crypt
        );
        assert_eq!(classify("$5$salt$checksum"), HashKind::Sha256Crypt);
        assert_eq!(classify("$y$j9T$salt$checksum"), HashKind::Yescrypt);
        assert_eq!(classify("not-a-hash"), HashKind::Unknown);
    }

    #[test]
    fn classify_locked_markers() {
        assert_eq!(classify(""), HashKind::Locked);
        assert_eq!(classify("!"), HashKind::Locked);
        assert_eq!(classify("*"), HashKind::Locked);
        assert_eq!(classify("!!"), HashKind::Locked);
    }

    #[test]
    fn verify_password_locked_is_false_not_error() {
        assert!(!verify_password("anything", "!").unwrap());
    }

    #[test]
    fn argon2_hash_then_verify_roundtrip() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password("correct horse battery staple", &hash).unwrap());
        assert!(!verify_password("wrong password", &hash).unwrap());
    }

    #[test]
    fn bcrypt_hash_then_verify_roundtrip() {
        let hash = hash_password_bcrypt("hunter2", 4).unwrap();
        assert_eq!(classify(&hash), HashKind::Bcrypt);
        assert!(verify_password("hunter2", &hash).unwrap());
        assert!(!verify_password("wrong", &hash).unwrap());
    }

    #[test]
    fn malformed_argon2_hash_errors_not_panics() {
        // Classifies as Argon2 by prefix. A hash with no fields at all
        // fails PHC parsing outright (Err); one that parses but has
        // the wrong params/salt/output just fails to verify (Ok(false))
        // — both are safe outcomes, neither panics.
        assert!(verify_password("x", "$argon2id$").is_err());
        assert!(!verify_password("x", "$argon2id$not-actually-valid-phc").unwrap());
    }

    #[test]
    fn malformed_bcrypt_hash_errors_not_panics() {
        assert!(verify_password("x", "$2b$not-a-real-bcrypt-hash").is_err());
    }

    #[cfg(not(any(feature = "legacy_shadow", feature = "system_crypt")))]
    #[test]
    fn unsupported_format_without_legacy_or_system_crypt() {
        let err = verify_password("x", "$6$salt$checksum").unwrap_err();
        assert_eq!(
            err,
            CryptoError::Unsupported(
                "password hash format not available in pure-Rust build (enable system_crypt or legacy_shadow)"
            )
        );
    }

    proptest::proptest! {
        #[test]
        fn classify_never_panics(hash in ".*") {
            // Pure prefix matching — this one truly can't panic, but
            // asserting it costs nothing and documents the guarantee.
            let _ = classify(&hash);
        }

        #[test]
        fn verify_password_never_panics(password in ".*", hash in ".*") {
            // This is the one real entry point: it dispatches by prefix
            // to argon2's PHC parser, bcrypt's parser, sha-crypt's
            // parser, or (feature-gated) real libc crypt(3) by way of
            // system_crypt_verify — the only `unsafe` FFI boundary in
            // this crate. Fuzzing it here, through the same dispatch a
            // caller actually uses, covers that boundary too whenever
            // system_crypt is enabled, not just the pure-Rust backends.
            let _ = verify_password(&password, &hash);
        }
    }
}
