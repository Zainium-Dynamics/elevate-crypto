//! Shared helpers (constant-time compare, encoding, wipe).

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Constant-time equality for equal-length slices.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Wipe a mutable byte buffer.
///
/// # Examples
///
/// ```
/// use elevate_crypto::common::wipe;
///
/// let mut secret = [1u8, 2, 3, 4];
/// wipe(&mut secret);
/// assert_eq!(secret, [0u8; 4]);
/// ```
#[inline]
pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}

/// Secure buffer wiped on drop.
///
/// # Examples
///
/// ```
/// use elevate_crypto::common::SecretBytes;
///
/// let secret = SecretBytes::new(vec![1, 2, 3]);
/// assert_eq!(secret.as_slice(), &[1, 2, 3]);
/// assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])"); // Debug never leaks bytes
/// ```
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SecretBytes(pub alloc::vec::Vec<u8>);

impl SecretBytes {
    /// From vector.
    pub fn new(v: alloc::vec::Vec<u8>) -> Self {
        Self(v)
    }

    /// Expose.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Crypt output max (libxcrypt `CRYPT_OUTPUT_SIZE`).
pub const CRYPT_OUTPUT_SIZE: usize = 384;
/// Max passphrase (libxcrypt).
pub const CRYPT_MAX_PASSPHRASE_SIZE: usize = 512;
/// Gensalt output max.
pub const CRYPT_GENSALT_OUTPUT_SIZE: usize = 192;

/// Encode bytes as lowercase hex into `out` (must be 2× len).
///
/// Errors only on an undersized `out` buffer; a dedicated error type would
/// be strictly more ceremony than this single bounds check warrants.
///
/// # Examples
///
/// ```
/// use elevate_crypto::common::hex_encode;
///
/// let mut out = [0u8; 6];
/// hex_encode(&[0xde, 0xad, 0xbe], &mut out).unwrap();
/// assert_eq!(&out, b"deadbe");
///
/// let mut too_small = [0u8; 1];
/// assert!(hex_encode(&[0xde, 0xad], &mut too_small).is_err());
/// ```
#[allow(clippy::result_unit_err)]
pub fn hex_encode(bytes: &[u8], out: &mut [u8]) -> Result<(), ()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if out.len() < bytes.len() * 2 {
        return Err(());
    }
    for (i, b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0xf) as usize];
    }
    Ok(())
}

/// Hex string (alloc).
///
/// # Examples
///
/// ```
/// use elevate_crypto::common::hex_encode_string;
///
/// assert_eq!(hex_encode_string(&[0x00, 0xff]), "00ff");
/// ```
#[cfg(feature = "alloc")]
pub fn hex_encode_string(bytes: &[u8]) -> alloc::string::String {
    use alloc::string::String;
    let mut s = String::with_capacity(bytes.len() * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_equal_and_unequal() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn wipe_zeroes_buffer() {
        let mut buf = [1u8, 2, 3, 4];
        wipe(&mut buf);
        assert_eq!(buf, [0u8; 4]);
    }

    #[test]
    fn secret_bytes_debug_redacted() {
        let s = SecretBytes::new(alloc::vec![1, 2, 3]);
        assert_eq!(s.as_slice(), &[1, 2, 3]);
        assert_eq!(alloc::format!("{:?}", s), "SecretBytes([REDACTED])");
    }

    #[test]
    fn hex_encode_roundtrip() {
        let mut out = [0u8; 6];
        hex_encode(&[0xde, 0xad, 0xbe], &mut out).unwrap();
        assert_eq!(&out, b"deadbe");
    }

    #[test]
    fn hex_encode_undersized_buffer_errors() {
        let mut out = [0u8; 1];
        assert!(hex_encode(&[0xde, 0xad], &mut out).is_err());
    }

    #[test]
    fn hex_encode_empty_input_ok() {
        let mut out: [u8; 0] = [];
        assert!(hex_encode(&[], &mut out).is_ok());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn hex_encode_string_matches() {
        assert_eq!(hex_encode_string(&[0x00, 0xff]), "00ff");
    }
}
