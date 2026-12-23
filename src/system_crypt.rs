//! Optional `crypt(3)` via libcrypt (feature `system_crypt`).
//!
//! Covers formats pure-Rust may not implement yet (e.g. `$y$` yescrypt).
//!
//! This module is the crate's one deliberate exception to the crate-wide
//! `#![deny(unsafe_code)]` in lib.rs — it's the only place that talks to a
//! C FFI boundary.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::sync::Mutex;

use zeroize::Zeroize;

use crate::common::ct_eq;
use crate::error::{CryptoError, CryptoResult};

// crypt(3) is not thread-safe; serialize calls.
static CRYPT_LOCK: Mutex<()> = Mutex::new(());

unsafe extern "C" {
    fn crypt(key: *const libc::c_char, salt: *const libc::c_char) -> *mut libc::c_char;
}

/// Verify password with system crypt(3).
pub fn verify(password: &str, hash: &str) -> CryptoResult<bool> {
    let c_pass = CString::new(password).map_err(|_| CryptoError::InvalidInput("password NUL"))?;
    let c_hash = CString::new(hash).map_err(|_| CryptoError::InvalidInput("hash NUL"))?;

    let outcome = (|| -> CryptoResult<bool> {
        let _guard = CRYPT_LOCK
            .lock()
            .map_err(|_| CryptoError::Internal("crypt lock poisoned"))?;

        // SAFETY: crypt returns pointer into static/thread buffer; copy immediately.
        let result = unsafe { crypt(c_pass.as_ptr(), c_hash.as_ptr()) };
        if result.is_null() {
            return Ok(false);
        }
        let out = unsafe { CStr::from_ptr(result) }
            .to_string_lossy()
            .into_owned();
        if out.starts_with('*') || out.is_empty() {
            return Ok(false);
        }
        Ok(ct_eq(out.as_bytes(), hash.as_bytes()))
    })();

    // CString::new copied the plaintext password onto the heap; that copy
    // is this crate's own, not the caller's, so it's this crate's job to
    // wipe it before it's freed — same invariant Day 2 applied to
    // argon2's and ed25519-dalek's internal secret buffers.
    c_pass.into_bytes_with_nul().zeroize();

    outcome
}
