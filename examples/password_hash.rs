//! Hash a new password and verify a login attempt against it.
//!
//! Run with: `cargo run --example password_hash`

use elevate_crypto::{
    classify_password_hash, hash_password, hash_password_with_params, verify_password, HashKind,
};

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

    // hash_password's 19 MiB default cost may not be affordable on a
    // memory-constrained target. hash_password_with_params lets a caller
    // tune memory (KiB) / time / parallelism explicitly; verify_password
    // works unchanged on the result, since the cost travels inside the
    // PHC string itself.
    let low_memory_hash = hash_password_with_params(password, 8 * 1024, 2, 1)
        .expect("8 MiB is still a valid argon2id cost");
    println!("Low-memory Argon2id hash: {low_memory_hash}");
    assert!(verify_password(password, &low_memory_hash).unwrap());
}
