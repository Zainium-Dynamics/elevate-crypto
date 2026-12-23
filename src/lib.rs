//! # elevate-crypto
//!
//! **Pure Rust** cryptography for the elevate family.
//! **No C OpenSSL / libcrypto** — everything is implemented in Rust.
//!
//! | Purpose | Algorithm |
//! |---------|-----------|
//! | Hash | **Blake3** |
//! | Sign | **Ed25519** |
//! | Password | Argon2id / bcrypt / legacy shadow (`$5$`/`$6$`) |
//! | RNG | OS CSPRNG via `getrandom` |
//!
//! SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]
#![deny(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod common;
pub mod error;

#[cfg(any(feature = "hash", feature = "sign", feature = "password"))]
pub mod rust_backend;

/// Pure-Rust secure RNG (replaces OpenSSL `RAND_bytes`).
#[cfg(feature = "std")]
pub mod random;

#[cfg(feature = "system_crypt")]
pub mod system_crypt;

pub use error::{CryptoError, CryptoResult};

// ---- Blake3 ----

/// Hash data with Blake3 (32-byte digest).
///
/// # Examples
///
/// ```
/// use elevate_crypto::hash_blake3;
///
/// let digest = hash_blake3(b"/etc/passwd contents");
/// assert_eq!(digest.len(), 32);
/// assert_eq!(hash_blake3(b"same input"), hash_blake3(b"same input"));
/// ```
#[cfg(feature = "hash")]
pub fn hash_blake3(data: &[u8]) -> [u8; 32] {
    rust_backend::blake3_hash::hash(data)
}

/// Blake3 over multiple parts, equivalent to hashing them concatenated.
///
/// # Examples
///
/// ```
/// use elevate_crypto::{hash_blake3, hash_blake3_parts};
///
/// assert_eq!(hash_blake3_parts(&[b"ele", b"vate"]), hash_blake3(b"elevate"));
/// ```
#[cfg(feature = "hash")]
pub fn hash_blake3_parts(parts: &[&[u8]]) -> [u8; 32] {
    rust_backend::blake3_hash::hash_parts(parts)
}

/// Blake3 keyed MAC. Prefer Ed25519 (`sign_ed25519`, under the `sign`
/// feature) for signatures; this is for symmetric message authentication
/// only.
///
/// # Examples
///
/// ```
/// use elevate_crypto::mac_blake3;
///
/// let key = [0x42; 32];
/// let mac = mac_blake3(&key, b"message");
/// assert_eq!(mac, mac_blake3(&key, b"message"));
/// assert_ne!(mac, mac_blake3(&[0x43; 32], b"message"));
/// ```
#[cfg(feature = "hash")]
pub fn mac_blake3(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    rust_backend::blake3_hash::keyed_mac(key, data)
}

/// Derive a 32-byte key from a context string and input key material.
///
/// # Examples
///
/// ```
/// use elevate_crypto::derive_key_blake3;
///
/// let session_key = derive_key_blake3("elevate-umbra 2024-01-01 session", b"master secret");
/// assert_eq!(session_key.len(), 32);
/// ```
#[cfg(feature = "hash")]
pub fn derive_key_blake3(context: &str, ikm: &[u8]) -> [u8; 32] {
    rust_backend::blake3_hash::derive_key(context, ikm)
}

// ---- Ed25519 ----

/// Generate Ed25519 keypair → (public, secret seed).
///
/// # Examples
///
/// ```
/// use elevate_crypto::generate_ed25519_keypair;
///
/// let (public, secret) = generate_ed25519_keypair();
/// assert_eq!(public.len(), 32);
/// assert_eq!(secret.len(), 32);
/// ```
#[cfg(feature = "sign")]
pub fn generate_ed25519_keypair() -> ([u8; 32], [u8; 32]) {
    rust_backend::ed25519::generate_keypair()
}

/// Sign message with Ed25519 secret seed.
///
/// # Examples
///
/// ```
/// use elevate_crypto::{generate_ed25519_keypair, sign_ed25519, verify_ed25519};
///
/// let (public, secret) = generate_ed25519_keypair();
/// let signature = sign_ed25519(&secret, b"grant login").unwrap();
/// assert!(verify_ed25519(&public, b"grant login", &signature).is_ok());
/// ```
#[cfg(feature = "sign")]
pub fn sign_ed25519(secret: &[u8; 32], message: &[u8]) -> CryptoResult<[u8; 64]> {
    rust_backend::ed25519::sign(secret, message)
}

/// Verify Ed25519 signature. Returns `Err` for a tampered message, a
/// mismatched key, or a malformed public key — never a plain `bool`,
/// so a caller can't accidentally `if verify(...)` on a non-`Result`.
///
/// # Examples
///
/// ```
/// use elevate_crypto::{generate_ed25519_keypair, sign_ed25519, verify_ed25519};
///
/// let (public, secret) = generate_ed25519_keypair();
/// let signature = sign_ed25519(&secret, b"original").unwrap();
///
/// assert!(verify_ed25519(&public, b"original", &signature).is_ok());
/// assert!(verify_ed25519(&public, b"tampered", &signature).is_err());
/// ```
#[cfg(feature = "sign")]
pub fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> CryptoResult<()> {
    rust_backend::ed25519::verify(public, message, signature)
}

// ---- Password ----

/// Verify password against modular crypt / PHC hash string.
///
/// Dispatches on the hash's prefix (Argon2 PHC, bcrypt `$2?$`, SHA-crypt
/// `$5$`/`$6$`, …). A locked account marker (`!`, `*`) returns `Ok(false)`
/// rather than an error.
///
/// # Examples
///
/// ```
/// use elevate_crypto::{hash_password, verify_password};
///
/// let hash = hash_password("correct horse battery staple").unwrap();
/// assert!(verify_password("correct horse battery staple", &hash).unwrap());
/// assert!(!verify_password("wrong password", &hash).unwrap());
/// assert!(!verify_password("anything", "!").unwrap()); // locked account
/// ```
#[cfg(feature = "password")]
pub fn verify_password(password: &str, hash: &str) -> CryptoResult<bool> {
    rust_backend::password::verify_password(password, hash)
}

/// Hash password with Argon2id (preferred for new accounts).
///
/// # Examples
///
/// ```
/// use elevate_crypto::hash_password;
///
/// let hash = hash_password("correct horse battery staple").unwrap();
/// assert!(hash.starts_with("$argon2id$"));
/// ```
#[cfg(feature = "password")]
pub fn hash_password(password: &str) -> CryptoResult<alloc::string::String> {
    rust_backend::password::hash_password(password)
}

/// Hash password with Argon2id using explicit cost parameters instead of
/// the OWASP default [`hash_password`] uses. `m_cost` is memory in KiB,
/// `t_cost` is iterations, `p_cost` is parallelism degree.
///
/// Mainly for a memory-constrained `alloc`-only build, where the default's
/// 19 MiB working memory may not be affordable — lower `m_cost` there, at
/// the cost of weaker brute-force resistance. [`verify_password`] works
/// unchanged on the result: the parameters travel inside the PHC string.
///
/// # Examples
///
/// ```
/// use elevate_crypto::{hash_password_with_params, verify_password};
///
/// // A much lower memory cost than the 19 MiB default — only reasonable
/// // for a constrained target, not a general-purpose login path.
/// let hash = hash_password_with_params("correct horse battery staple", 1024, 2, 1).unwrap();
/// assert!(verify_password("correct horse battery staple", &hash).unwrap());
///
/// // m_cost below the minimum (8 * p_cost KiB) is rejected, not clamped.
/// assert!(hash_password_with_params("x", 1, 2, 1).is_err());
/// ```
#[cfg(feature = "password")]
pub fn hash_password_with_params(
    password: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> CryptoResult<alloc::string::String> {
    rust_backend::password::hash_password_with_params(password, m_cost, t_cost, p_cost)
}

/// Hash password with bcrypt (for interop with existing bcrypt stores).
/// `cost` is clamped to bcrypt's valid range of 4–31.
///
/// # Examples
///
/// ```
/// use elevate_crypto::hash_password_bcrypt;
///
/// let hash = hash_password_bcrypt("correct horse battery staple", 10).unwrap();
/// assert!(hash.starts_with("$2"));
/// ```
#[cfg(feature = "password")]
pub fn hash_password_bcrypt(password: &str, cost: u32) -> CryptoResult<alloc::string::String> {
    rust_backend::password::hash_password_bcrypt(password, cost)
}

/// Classify a password hash string.
#[cfg(feature = "password")]
pub use rust_backend::password::{classify as classify_password_hash, HashKind};

/// Fill buffer with CSPRNG bytes (pure Rust / OS getrandom).
///
/// # Examples
///
/// ```
/// use elevate_crypto::secure_random;
///
/// let mut salt = [0u8; 16];
/// secure_random(&mut salt).unwrap();
/// assert_ne!(salt, [0u8; 16]); // astronomically unlikely to stay all-zero
/// ```
#[cfg(feature = "std")]
pub fn secure_random(buf: &mut [u8]) -> CryptoResult<()> {
    random::fill(buf)
}

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Constant-time byte compare.
///
/// Use this instead of `==` whenever one side is secret (a password
/// hash, a MAC, a token) — `==` on slices short-circuits on the first
/// mismatching byte, which leaks how many leading bytes matched to
/// anyone who can measure timing.
///
/// # Examples
///
/// ```
/// use elevate_crypto::ct_eq;
///
/// assert!(ct_eq(b"same", b"same"));
/// assert!(!ct_eq(b"same", b"diff"));
/// assert!(!ct_eq(b"short", b"longer"));
/// ```
pub use common::ct_eq;
