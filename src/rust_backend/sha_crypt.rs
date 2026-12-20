//! Legacy Unix shadow password hashes `$5$` (SHA-256-crypt) and `$6$` (SHA-512-crypt).
//!
//! **Password verification only** for existing `/etc/shadow` entries.
//! Do **not** use for message signatures — use Ed25519 instead.
//! Do **not** use for general hashing — use Blake3 instead.

use alloc::format;
use alloc::string::String;

use sha_crypt::{sha256_crypt_b64, sha512_crypt_b64, Sha256Params, Sha512Params};

use crate::common::ct_eq;
use crate::error::{CryptoError, CryptoResult};

/// Verify a password against a `$5$` or `$6$` modular crypt hash.
pub fn verify(password: &str, hash: &str) -> CryptoResult<bool> {
    if hash.starts_with("$6$") {
        verify_sha512(password, hash)
    } else if hash.starts_with("$5$") {
        verify_sha256(password, hash)
    } else {
        Err(CryptoError::Unsupported("not a $5$/$6$ sha-crypt hash"))
    }
}

fn verify_sha512(password: &str, hash: &str) -> CryptoResult<bool> {
    // hash form: $6$rounds=N$salt$checksum  or $6$salt$checksum
    let parts: alloc::vec::Vec<&str> = hash.split('$').collect();
    // ["", "6", salt_or_rounds, ...]
    if parts.len() < 4 {
        return Err(CryptoError::InvalidInput("malformed $6$ hash"));
    }
    let (rounds, salt, checksum) = parse_sha_parts(&parts[2..])?;
    let params = Sha512Params::new(rounds).map_err(|_| CryptoError::InvalidInput("rounds"))?;
    let out = sha512_crypt_b64(password.as_bytes(), salt.as_bytes(), &params)
        .map_err(|_| CryptoError::Internal("sha512_crypt failed"))?;
    Ok(ct_eq(out.as_bytes(), checksum.as_bytes()))
}

fn verify_sha256(password: &str, hash: &str) -> CryptoResult<bool> {
    let parts: alloc::vec::Vec<&str> = hash.split('$').collect();
    if parts.len() < 4 {
        return Err(CryptoError::InvalidInput("malformed $5$ hash"));
    }
    let (rounds, salt, checksum) = parse_sha_parts(&parts[2..])?;
    let params = Sha256Params::new(rounds).map_err(|_| CryptoError::InvalidInput("rounds"))?;
    let out = sha256_crypt_b64(password.as_bytes(), salt.as_bytes(), &params)
        .map_err(|_| CryptoError::Internal("sha256_crypt failed"))?;
    Ok(ct_eq(out.as_bytes(), checksum.as_bytes()))
}

fn parse_sha_parts(parts: &[&str]) -> CryptoResult<(usize, String, String)> {
    // parts after version: either [rounds=N, salt, checksum] or [salt, checksum]
    if parts.is_empty() {
        return Err(CryptoError::InvalidInput("empty sha-crypt body"));
    }
    if parts[0].starts_with("rounds=") {
        if parts.len() < 3 {
            return Err(CryptoError::InvalidInput("sha-crypt rounds form"));
        }
        let r: usize = parts[0]["rounds=".len()..]
            .parse()
            .map_err(|_| CryptoError::InvalidInput("rounds parse"))?;
        Ok((r, String::from(parts[1]), String::from(parts[2])))
    } else {
        if parts.len() < 2 {
            return Err(CryptoError::InvalidInput("sha-crypt salt form"));
        }
        Ok((5000, String::from(parts[0]), String::from(parts[1])))
    }
}

/// The modular-crypt salt alphabet: `./0-9A-Za-z`. Notably excludes `$`,
/// which `hash_sha512` must reject up front — it's the field separator
/// in the stored `$6$salt$checksum` string.
fn is_modular_crypt_byte(b: u8) -> bool {
    b == b'.' || b == b'/' || b.is_ascii_alphanumeric()
}

/// Hash with SHA-512-crypt (only for interop with old systems). Prefer Argon2id for new hashes.
///
/// There is no top-level `elevate_crypto` re-export for this: it exists
/// to let callers write or migrate `/etc/shadow` entries in the legacy
/// `$6$` format, not to create new password hashes.
///
/// `salt` must be a **fresh, random** string per call if it's ever used to
/// create a new entry rather than reproduce an existing one — crypt(3)'s
/// per-entry salting only does its job (stopping precomputed/shared
/// rainbow-table attacks across entries) when the salt isn't reused or
/// guessable. It must also only contain the modular-crypt alphabet
/// (`[./0-9A-Za-z]`): anything else, in particular `$`, would land inside
/// the stored `$6$salt$checksum` string and corrupt the field boundaries
/// [`verify`] parses it back by — rejected up front rather than producing
/// a hash nothing can verify.
///
/// # Examples
///
/// ```
/// use elevate_crypto::rust_backend::sha_crypt::{hash_sha512, verify};
///
/// // A fixed salt here only keeps the example reproducible — a real
/// // caller must generate one freshly per call (see above).
/// let hash = hash_sha512("hunter2", "saltsalt", 5000).unwrap();
/// assert!(hash.starts_with("$6$"));
/// assert!(verify("hunter2", &hash).unwrap());
/// assert!(!verify("wrong", &hash).unwrap());
/// ```
pub fn hash_sha512(password: &str, salt: &str, rounds: usize) -> CryptoResult<String> {
    if salt.is_empty() || !salt.bytes().all(is_modular_crypt_byte) {
        return Err(CryptoError::InvalidInput(
            "salt must be non-empty and use only [./0-9A-Za-z]",
        ));
    }
    let params = Sha512Params::new(rounds).map_err(|_| CryptoError::InvalidInput("rounds"))?;
    let out = sha512_crypt_b64(password.as_bytes(), salt.as_bytes(), &params)
        .map_err(|_| CryptoError::Internal("sha512_crypt failed"))?;
    if rounds == 5000 {
        Ok(format!("$6${salt}${out}"))
    } else {
        Ok(format!("$6$rounds={rounds}${salt}${out}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn sha512_hash_then_verify_roundtrip() {
        let hash = hash_sha512("hunter2", "saltsalt", 5000).unwrap();
        assert!(hash.starts_with("$6$"));
        assert!(verify("hunter2", &hash).unwrap());
        assert!(!verify("wrong", &hash).unwrap());
    }

    #[test]
    fn sha512_hash_with_explicit_rounds_roundtrip() {
        let hash = hash_sha512("hunter2", "saltsalt", 10000).unwrap();
        assert!(hash.starts_with("$6$rounds=10000$"));
        assert!(verify("hunter2", &hash).unwrap());
    }

    #[test]
    fn hash_rejects_dollar_sign_in_salt() {
        // A salt containing the field separator would corrupt the
        // stored $6$salt$checksum string: verify() would split it on
        // the wrong boundaries and silently recover a truncated salt
        // and a bogus checksum instead of erroring (see
        // parse_sha_parts) — reject it before that can happen.
        assert!(hash_sha512("pw", "has$dollar", 5000).is_err());
    }

    #[test]
    fn hash_rejects_empty_salt() {
        assert!(hash_sha512("pw", "", 5000).is_err());
    }

    #[test]
    fn verify_rejects_unknown_prefix() {
        assert!(verify("pw", "$2b$12$notashacrypt").is_err());
    }

    #[test]
    fn verify_rejects_malformed_hash() {
        assert!(verify("pw", "$6$toofewfields").is_err());
        assert!(verify("pw", "$5$toofewfields").is_err());
    }

    proptest! {
        // Default case count; most generated strings won't even reach
        // sha256_crypt_b64/sha512_crypt_b64 (they fail the `$N$` prefix
        // or field-count check first), so this stays fast.
        #[test]
        fn verify_never_panics_on_arbitrary_input(
            password in ".*",
            hash in ".*",
        ) {
            // The only contract under test: this returns, it doesn't panic.
            let _ = verify(&password, &hash);
        }
    }

    proptest! {
        // A lower case count than the default 256: this strategy is
        // biased to actually pass the `$5$`/`$6$` prefix check, so most
        // generated cases run a real (if cheap, ROUNDS_MIN-bounded)
        // SHA-crypt hash — 256 of those made this test take ~24s.
        #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]
        #[test]
        fn verify_never_panics_on_shadow_like_input(
            password in ".*",
            marker in "\\$[56]\\$",
            rest in "[a-zA-Z0-9$=./]*",
        ) {
            // Bias toward strings that actually pass the `$5$`/`$6$`
            // prefix check, to exercise parse_sha_parts and the rounds
            // parser specifically, not just the early prefix rejection.
            let hash = alloc::format!("{marker}{rest}");
            let _ = verify(&password, &hash);
        }
    }
}
