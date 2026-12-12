//! Generate an Ed25519 keypair, sign a message, and verify it — plus
//! show that a tampered message or wrong key fails verification.
//!
//! Run with: `cargo run --example sign_verify`

use elevate_crypto::{generate_ed25519_keypair, sign_ed25519, verify_ed25519};

fn main() {
    let (public, secret) = generate_ed25519_keypair();
    let message = b"elevate-umbra: grant privilege escalation to user `deploy`";

    let signature = sign_ed25519(&secret, message).expect("signing should not fail");
    println!(
        "Signature verifies: {}",
        verify_ed25519(&public, message, &signature).is_ok()
    );

    let tampered = b"elevate-umbra: grant privilege escalation to user `attacker`";
    println!(
        "Tampered message verifies: {}",
        verify_ed25519(&public, tampered, &signature).is_ok()
    );

    let (other_public, _) = generate_ed25519_keypair();
    println!(
        "Wrong public key verifies: {}",
        verify_ed25519(&other_public, message, &signature).is_ok()
    );
}
