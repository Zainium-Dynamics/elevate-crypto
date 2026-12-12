//! Detect whether a sensitive file (e.g. `/etc/passwd`) changed, by
//! comparing a stored Blake3 digest against the file's current contents.
//!
//! Run with: `cargo run --example file_integrity`

use std::io::Write;

use elevate_crypto::hash_blake3;

fn main() {
    let mut file = tempfile::NamedTempFile::new().expect("create temp file");
    file.write_all(b"root:x:0:0:root:/root:/bin/bash\n")
        .unwrap();
    file.flush().unwrap();
    let path = file.path().to_path_buf();

    let baseline = hash_blake3(&std::fs::read(&path).unwrap());
    println!("Baseline digest: {}", hex(&baseline));

    // Unmodified: digest matches.
    let unmodified = hash_blake3(&std::fs::read(&path).unwrap());
    println!(
        "Unmodified file matches baseline: {}",
        unmodified == baseline
    );

    // Someone appends a new user — the digest changes, flagging tampering.
    file.write_all(b"intruder:x:1000:1000::/home/intruder:/bin/bash\n")
        .unwrap();
    file.flush().unwrap();

    let after_append = hash_blake3(&std::fs::read(&path).unwrap());
    println!(
        "Modified file matches baseline: {}",
        after_append == baseline
    );
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
