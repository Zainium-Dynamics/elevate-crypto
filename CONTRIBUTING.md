# Contributing

## Before you push

```sh
cargo fmt --all
cargo clippy --all-features --all-targets -- -D warnings
cargo test --all-features
```

CI runs clippy and fmt as hard failures (`-D warnings`), not advisory —
match that locally instead of finding out after pushing.

## Feature flags: test them in isolation, not just together

`hash`, `sign`, `password`, and `legacy_shadow` are documented as
independently selectable. That claim is only true if someone actually
checks it, so when you touch a feature-gated path, build (and ideally
test) it alone:

```sh
cargo test --no-default-features --features std,hash
cargo test --no-default-features --features std,sign
cargo test --no-default-features --features std,password
cargo test --no-default-features --features std,legacy_shadow
cargo test --no-default-features --features alloc,hash,sign,password  # no_std + alloc
```

This has caught real bugs that `--all-features` alone hid: a missing
`alloc` dependency on three features, `ToString` only being in scope
via std's prelude, and an example/test/bench that unconditionally
called a function gated behind a feature it didn't declare. If you add
a new `tests/`, `examples/`, or `benches/` file that needs a specific
feature, declare it with `required-features` in `Cargo.toml` — don't
rely on it only ever being built under `--all-features`.

## New public functions get a doctest, not just a one-line comment

`cargo test --doc --all-features` should grow by at least one test for
anything new and public. Show the thing being used, not just what it
returns — `# Examples` with a real call, not a restatement of the
signature in prose.

## Untrusted input gets a test for "doesn't panic", not just "returns the right answer"

Every `verify_*`/`classify` function here is expected to survive a
corrupted `/etc/shadow` line, a truncated hash, or a public key that
isn't a valid curve point — by returning `Err` or `Ok(false)`, never by
panicking. For a new parser or dispatch function, add a `proptest!`
case throwing arbitrary strings or byte arrays at it alongside the
example-based tests. (Real `cargo-fuzz` needs a nightly toolchain;
`proptest` runs on stable and covers the same "never panics on
attacker input" property well enough for this crate's size.)

## Security-relevant changes

If you touch secret handling (anything that holds a password, a
private key, or key material) or a comparison against one of those:

- Check whether the dependency's `zeroize` feature is actually enabled
  — it's often gated behind the dependency's own optional feature, and
  `default-features = false` silently drops it. (`cargo tree -e
  features` shows what's actually active.)
- Any comparison against secret-derived data goes through
  `common::ct_eq` (or confirm the library you're calling already uses
  `subtle::ConstantTimeEq` internally — check its source, not just its
  docs).
- Update [SECURITY.md](SECURITY.md) if the change affects what's
  zeroized, what's constant-time, or a known limitation like bcrypt's
  72-byte truncation.

## Commit messages

Explain *why*, especially when a change fixes something non-obvious —
a future reader (including you) benefits more from "this was dead code
that doubled the hashing cost on every failed login" than from "clean
up verify_sha512".
