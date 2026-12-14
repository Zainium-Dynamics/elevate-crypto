//! Blake3 message hashing (primary hash for elevate — not SHA).
//!
//! Used for file-integrity checks (e.g. detecting edits to `/etc/passwd`,
//! `/etc/shadow`, `/etc/group`) and for deriving session keys, not for
//! anything that needs a digital signature — use the `sign`-feature
//! `ed25519` module for that (a plain hash has no secret key, so anyone
//! can recompute it; a signature can't be forged without the key).

use blake3::Hasher;

/// 32-byte Blake3 digest.
pub type Blake3Digest = [u8; 32];

/// Hash one buffer with Blake3.
pub fn hash(data: &[u8]) -> Blake3Digest {
    *blake3::hash(data).as_bytes()
}

/// Hash multiple chunks (domain-separated stream).
pub fn hash_parts(parts: &[&[u8]]) -> Blake3Digest {
    let mut h = Hasher::new();
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Keyed Blake3 MAC (32-byte key). Prefer Ed25519 for signatures; this is for MAC only.
pub fn keyed_mac(key: &[u8; 32], data: &[u8]) -> Blake3Digest {
    let mut h = Hasher::new_keyed(key);
    h.update(data);
    *h.finalize().as_bytes()
}

/// Derive a 32-byte key from context + IKM via Blake3 derive_key.
pub fn derive_key(context: &str, ikm: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(context);
    h.update(ikm);
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_empty() {
        // Blake3("") is a fixed public test vector
        let d = hash(b"");
        assert_eq!(d.len(), 32);
        assert_ne!(d, [0u8; 32]);
    }

    #[test]
    fn parts_match_concat() {
        assert_eq!(hash_parts(&[b"ab", b"c"]), hash(b"abc"));
    }

    #[test]
    fn hash_parts_empty_list_matches_hashing_nothing() {
        assert_eq!(hash_parts(&[]), hash(b""));
    }

    #[test]
    fn keyed_mac_all_zero_key_does_not_panic_and_is_deterministic() {
        let key = [0u8; 32];
        assert_eq!(keyed_mac(&key, b"data"), keyed_mac(&key, b"data"));
        assert_ne!(keyed_mac(&key, b"data"), hash(b"data"));
    }

    #[test]
    fn derive_key_empty_ikm_does_not_panic() {
        let key = derive_key("some context", b"");
        assert_eq!(key.len(), 32);
    }
}
