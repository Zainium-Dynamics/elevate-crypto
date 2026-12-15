# elevate-crypto

[![CI](https://github.com/Zainium-Dynamics/elevate-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/Zainium-Dynamics/elevate-crypto/actions/workflows/ci.yml)

Pure-Rust crypto for the elevate tools: password hashing, file hashing and
signature checks. There's no OpenSSL dependency. The one exception is the
optional `system_crypt` feature, which calls the system `crypt(3)` for old
`/etc/shadow` hash formats that the Rust crates don't handle.

- **Argon2id** for password hashing, with salts from `getrandom`. bcrypt and
  SHA-crypt verification are there for existing shadow files.
- **Blake3** for hashing files, e.g. to notice changes to `/etc/passwd`,
  `/etc/shadow` and `/etc/group`.
- **Ed25519** for signing and verifying data.

## Usage

```rust
use elevate_crypto::{hash_password, verify_password};

let hash = hash_password("SecretPassword123!").unwrap();
assert!(verify_password("SecretPassword123!", &hash).unwrap_or(false));
```

Add it as a git dependency:

```toml
elevate-crypto = { git = "https://github.com/Zainium-Dynamics/elevate-crypto", tag = "v1.0.1" }
```

Features are `hash`, `sign`, `password`, `legacy_shadow` and `system_crypt`
(all on by default), plus `std` / `alloc`. Turn off `system_crypt` if you
don't want to link libcrypt.

Used by [elevate-pam](https://github.com/Zainium-Dynamics/elevate-privilege)
and elevate-umbra.

## Development

```sh
cargo test --all-features          # unit + integration tests
cargo test --doc --all-features    # the examples in the API docs
cargo doc --all-features --open    # browse the docs locally
cargo bench                        # hash/sign/password-hash timings
cargo run --example password_hash  # also: file_integrity, sign_verify
```

CI builds and tests every feature combination separately (`hash`, `sign`,
`password`, `legacy_shadow` each in isolation, plus a no_std + alloc
build), not just the default `--all-features` set, since the whole point
of the feature flags is that each one works standalone.

See [CONTRIBUTING.md](CONTRIBUTING.md) before sending a change.

## Security

See [SECURITY.md](SECURITY.md) for what's zeroized on drop, constant-time
guarantees, known limitations (bcrypt's 72-byte truncation), and how to
report a vulnerability.

## License

MIT OR Apache-2.0, see [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE).
