//! Ed25519 signatures (primary signatures for elevate — not SHA-based schemes).
//!
//! Use this, not a Blake3 MAC, when the verifier should not be able to
//! forge new valid messages: a MAC key can both create and check a tag,
//! while an Ed25519 public key can only check, never sign.

use alloc::vec::Vec;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;

use crate::error::{CryptoError, CryptoResult};

/// 32-byte Ed25519 public key.
pub type PublicKey = [u8; 32];
/// 32-byte Ed25519 secret seed.
pub type SecretKey = [u8; 32];
/// 64-byte Ed25519 signature.
pub type SignatureBytes = [u8; 64];

/// Generate a new Ed25519 keypair (seed, public).
pub fn generate_keypair() -> (PublicKey, SecretKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key();
    (*pk.as_bytes(), sk.to_bytes())
}

/// Sign a message with a 32-byte secret seed.
pub fn sign(secret: &SecretKey, message: &[u8]) -> CryptoResult<SignatureBytes> {
    let sk = SigningKey::from_bytes(secret);
    let sig = sk.sign(message);
    Ok(sig.to_bytes())
}

/// Verify an Ed25519 signature.
pub fn verify(public: &PublicKey, message: &[u8], signature: &SignatureBytes) -> CryptoResult<()> {
    let pk = VerifyingKey::from_bytes(public)
        .map_err(|_| CryptoError::InvalidInput("invalid ed25519 public key"))?;
    let sig = Signature::from_bytes(signature);
    pk.verify(message, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Sign and return signature as Vec.
pub fn sign_vec(secret: &SecretKey, message: &[u8]) -> CryptoResult<Vec<u8>> {
    Ok(sign(secret, message)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let (pk, sk) = generate_keypair();
        let msg = b"elevate-crypto ed25519";
        let sig = sign(&sk, msg).unwrap();
        assert!(verify(&pk, msg, &sig).is_ok());
        assert!(verify(&pk, b"tampered", &sig).is_err());
    }

    #[test]
    fn empty_message_roundtrip() {
        let (pk, sk) = generate_keypair();
        let sig = sign(&sk, b"").unwrap();
        assert!(verify(&pk, b"", &sig).is_ok());
        assert!(verify(&pk, b"not empty", &sig).is_err());
    }

    #[test]
    fn all_zero_seed_does_not_panic() {
        // Not a realistic key (it's not from the CSPRNG), but a 32-byte
        // seed of any value is RFC 8032 input — this must not panic.
        let sk = [0u8; 32];
        let sig = sign(&sk, b"msg").expect("signing never fails for a well-formed seed");
        let sk_obj = SigningKey::from_bytes(&sk);
        assert!(verify(sk_obj.verifying_key().as_bytes(), b"msg", &sig).is_ok());
    }

    #[test]
    fn garbage_public_key_bytes_error_not_panic() {
        // Not every 32-byte string is a valid curve point; this must
        // return Err, not panic, and not report success.
        let garbage_pk = [0xFFu8; 32];
        let sig = [0u8; 64];
        assert!(verify(&garbage_pk, b"msg", &sig).is_err());
    }

    #[test]
    fn garbage_signature_bytes_rejected() {
        let (pk, _) = generate_keypair();
        let garbage_sig = [0x42u8; 64];
        assert!(verify(&pk, b"msg", &garbage_sig).is_err());
    }

    proptest::proptest! {
        #[test]
        fn sign_never_panics_on_arbitrary_seed(
            seed in proptest::collection::vec(proptest::prelude::any::<u8>(), 32),
            message in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
        ) {
            // Every 32-byte string is valid RFC 8032 seed input — must
            // always succeed, never panic.
            let seed: SecretKey = seed.try_into().unwrap();
            sign(&seed, &message).expect("signing never fails for a well-formed seed");
        }

        #[test]
        fn verify_never_panics_on_arbitrary_input(
            public in proptest::collection::vec(proptest::prelude::any::<u8>(), 32),
            message in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
            signature in proptest::collection::vec(proptest::prelude::any::<u8>(), 64),
        ) {
            // Not every 32-byte string is a valid curve point, and not
            // every 64-byte string is a valid signature — this must
            // return Err for those, and must never panic.
            let public: PublicKey = public.try_into().unwrap();
            let signature: SignatureBytes = signature.try_into().unwrap();
            let _ = verify(&public, &message, &signature);
        }
    }
}
