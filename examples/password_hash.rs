//! Hash a new password and verify a login attempt against it.
//!
//! Run with: `cargo run --example password_hash`

use elevate_crypto::{classify_password_hash, hash_password, verify_password, HashKind};

fn main() {
    let password = "correct horse battery staple";

    let hash = hash_password(password).expect("argon2id hashing should not fail");
    println!("Argon2id hash: {hash}");
    println!("Hash kind: {:?}", classify_password_hash(&hash));

    let login_attempt_ok = verify_password(password, &hash).unwrap();
    let login_attempt_bad = verify_password("wrong password", &hash).unwrap();
    println!("Correct password verifies: {login_attempt_ok}");
    println!("Wrong password verifies: {login_attempt_bad}");

    // A disabled/locked shadow entry verifies as `false`, never an error.
    let locked = verify_password(password, "!").unwrap();
    println!("Locked account hash verifies: {locked}");
    assert_eq!(classify_password_hash("!"), HashKind::Locked);
}
