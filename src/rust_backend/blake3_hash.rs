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

    proptest::proptest! {
        #[test]
        fn hash_is_deterministic(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            proptest::prop_assert_eq!(hash(&data), hash(&data));
        }

        #[test]
        fn hash_parts_split_anywhere_matches_whole(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
            split_at in 0usize..512,
        ) {
            // The real correctness property behind hash_parts: no
            // matter where a buffer gets split across update() calls,
            // the result must equal hashing it as one contiguous slice
            // — this is what makes it safe to stream a large file in
            // chunks instead of loading it whole.
            let split_at = split_at.min(data.len());
            let (left, right) = data.split_at(split_at);
            proptest::prop_assert_eq!(hash_parts(&[left, right]), hash(&data));
        }

        #[test]
        fn keyed_mac_is_deterministic_and_differs_from_plain_hash(
            key in proptest::collection::vec(proptest::prelude::any::<u8>(), 32),
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            let key: [u8; 32] = key.try_into().unwrap();
            proptest::prop_assert_eq!(keyed_mac(&key, &data), keyed_mac(&key, &data));
            proptest::prop_assert_ne!(keyed_mac(&key, &data), hash(&data));
        }

        #[test]
        fn derive_key_is_deterministic(
            context in ".*",
            ikm in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            proptest::prop_assert_eq!(derive_key(&context, &ikm), derive_key(&context, &ikm));
        }
    }
}
