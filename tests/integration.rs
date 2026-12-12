//! Integration tests exercising the public API as a downstream crate would.

use elevate_crypto::{
    classify_password_hash, derive_key_blake3, generate_ed25519_keypair, hash_blake3,
    hash_blake3_parts, hash_password, hash_password_bcrypt, mac_blake3, sign_ed25519,
    verify_ed25519, verify_password, HashKind,
};

#[test]
fn blake3_hash_is_deterministic() {
    let a = hash_blake3(b"elevate");
    let b = hash_blake3(b"elevate");
    assert_eq!(a, b);
    assert_ne!(a, hash_blake3(b"different"));
}

#[test]
fn blake3_parts_match_single_buffer() {
    assert_eq!(
        hash_blake3_parts(&[b"ele", b"vate"]),
        hash_blake3(b"elevate")
    );
}

#[test]
fn blake3_mac_and_derive_key_differ_by_key_and_context() {
    let key_a = [1u8; 32];
    let key_b = [2u8; 32];
    assert_ne!(mac_blake3(&key_a, b"msg"), mac_blake3(&key_b, b"msg"));

    let dk_a = derive_key_blake3("elevate-crypto context A", b"ikm");
    let dk_b = derive_key_blake3("elevate-crypto context B", b"ikm");
    assert_ne!(dk_a, dk_b);
}

#[test]
fn ed25519_full_roundtrip_through_public_api() {
    let (public, secret) = generate_ed25519_keypair();
    let message = b"elevate-pam auth token";
    let sig = sign_ed25519(&secret, message).unwrap();

    assert!(verify_ed25519(&public, message, &sig).is_ok());
    assert!(verify_ed25519(&public, b"forged message", &sig).is_err());

    let (other_public, _) = generate_ed25519_keypair();
    assert!(verify_ed25519(&other_public, message, &sig).is_err());
}

#[test]
fn password_hash_and_verify_through_public_api() {
    let hash = hash_password("correct horse battery staple").unwrap();
    assert_eq!(classify_password_hash(&hash), HashKind::Argon2);
    assert!(verify_password("correct horse battery staple", &hash).unwrap());
    assert!(!verify_password("wrong password", &hash).unwrap());
}

#[test]
fn bcrypt_hash_and_verify_through_public_api() {
    let hash = hash_password_bcrypt("hunter2", 4).unwrap();
    assert_eq!(classify_password_hash(&hash), HashKind::Bcrypt);
    assert!(verify_password("hunter2", &hash).unwrap());
    assert!(!verify_password("wrong", &hash).unwrap());
}

#[test]
fn locked_account_hash_verifies_false_without_error() {
    assert!(!verify_password("anything", "!").unwrap());
    assert!(!verify_password("anything", "*").unwrap());
}

#[test]
fn version_constant_is_nonempty() {
    assert!(!elevate_crypto::VERSION.is_empty());
}
