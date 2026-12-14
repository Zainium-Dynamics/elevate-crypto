//! Pure-Rust crypto backend (default).
//!
//! - **Blake3** for hashing
//! - **Ed25519** for signatures
//! - Password: Argon2id, bcrypt, optional legacy SHA-crypt for shadow only
//!
//! Most callers should use the wrapper functions re-exported at the crate
//! root (`elevate_crypto::hash_password`, `elevate_crypto::sign_ed25519`,
//! …) rather than reaching into these modules directly. The modules here
//! are `pub` mainly so format-specific helpers — `password::classify`,
//! `legacy::is_locked_hash`, `sha_crypt::hash_sha512` — are available to
//! callers that need to inspect or migrate existing shadow entries.
//! (Plain text, not doc-links: each helper is only compiled under its
//! own feature, and linking across feature-gated modules here would
//! break depending on which features are enabled.)

#[cfg(feature = "hash")]
pub mod blake3_hash;

#[cfg(feature = "sign")]
pub mod ed25519;

#[cfg(feature = "password")]
pub mod password;

// SHA-crypt is password-only legacy.
#[cfg(feature = "legacy_shadow")]
pub mod sha_crypt;

#[cfg(feature = "password")]
pub mod argon;

#[cfg(feature = "password")]
pub mod legacy;
