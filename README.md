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

Add it as a git dependency, pinned to a commit so a later push to `main`
can't change what you build against (no tags are cut yet, so `tag = ...`
isn't an option):

```toml
elevate-crypto = { git = "https://github.com/Zainium-Dynamics/elevate-crypto", rev = "<commit-sha>" }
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

## Performance

Measured with `cargo bench` (criterion, release profile) on the machine
this was written on — treat these as representative, not a guarantee on
every target. Re-run locally with `cargo bench` for your own numbers.

| Operation | Time |
|---|---|
| Blake3 hash, 64 B | ~109 ns |
| Blake3 hash, 4 KiB | ~2.5 µs |
| Blake3 hash, 1 MiB | ~383 µs |
| Ed25519 sign | ~100 µs |
| Ed25519 verify | ~57 µs |
| Argon2id hash (OWASP default cost) | ~44 ms |
| Argon2id verify | ~43 ms |
| bcrypt hash (cost 10) | ~80 ms |
| bcrypt verify (cost 10) | ~81 ms |

Argon2id and bcrypt are slow on purpose — that's the point of a
password-hashing KDF, not a bug to fix. If `hash_password`'s default
cost is too slow for a particular deployment, `hash_password_with_params`
lets you tune it down (at the cost of weaker brute-force resistance);
if it's too *fast* for your threat model, tune it up.

**On Blake3's `rayon` feature**: considered enabling it for large-file
hashing, but didn't. blake3's own docs say `update_rayon` is *slower*
than the plain single-threaded `update` for inputs under 128 KiB — and
this crate's documented use (file-integrity checks on files like
`/etc/passwd`) is well below that, confirmed by the 1 MiB benchmark
above already running well under a millisecond single-threaded. Adding
a `rayon` dependency would cost more (binary size, a thread pool) than
it could win on the workload this crate actually serves.

## Security

See [SECURITY.md](SECURITY.md) for what's zeroized on drop, constant-time
guarantees, known limitations (bcrypt's 72-byte truncation), and how to
report a vulnerability.

## License

MIT OR Apache-2.0, see [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE).
