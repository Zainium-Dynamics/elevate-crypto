# Security

## Scope

elevate-crypto provides password hashing (Argon2id, bcrypt, legacy
SHA-crypt), file/data hashing (Blake3), and signing (Ed25519) for
elevate-pam and elevate-umbra. It does not implement network protocols,
key exchange, or transport security — just the primitives above.

## What's zeroized on drop, and what isn't

- **Ed25519 secret keys**: `ed25519-dalek`'s `SigningKey` wipes its
  internal copy of the secret seed when dropped — but only because we
  enable its `zeroize` feature in `Cargo.toml`. Without that feature
  (which is how this crate built until the security pass that added
  this file), the wipe silently doesn't happen. If you vendor or patch
  the dependency versions, check this didn't regress.
- **Argon2id working memory**: same story — `argon2`'s `zeroize`
  feature wipes the memory-hard hashing buffer (which holds
  password-derived state) after use. Also explicitly enabled.
- **bcrypt**: zeroizes by default; we don't disable its defaults, so no
  extra feature flag was needed here.
- **What this crate does *not* zeroize for you**: `generate_ed25519_keypair`
  and the password/sign functions take and return plain `&str` / `[u8; 32]`
  values, not a wrapping type with `Drop`. Once a secret seed or password
  crosses this crate's API boundary back to your code, zeroing it is on
  you — use [`elevate_crypto::common::wipe`](src/common.rs) on it when
  you're done, especially before the buffer is freed or reused.
  `common::SecretBytes` exists as a zeroize-on-drop wrapper if you want
  to hold a secret for longer and not worry about this. Its inner
  buffer is a private field for exactly this reason — it used to be
  `pub`, which let `let SecretBytes(vec) = secret;` move the `Vec` out
  and skip the zeroize-on-drop entirely; `as_slice()` is the only way
  to read it now.
- **`system_crypt::verify` (the `crypt(3)` FFI path)**: this one makes its
  *own* heap copy of the plaintext password — `CString::new` has to, to
  hand libc a NUL-terminated buffer. That copy belongs to this crate, not
  the caller, so it's wiped before it's freed, same as the Ed25519/Argon2id
  cases above. Found and fixed during the 2026-12-15 review below; it had
  been missed in the first zeroize pass because it's the one place this
  crate allocates a secret copy of its own rather than just borrowing the
  caller's.

## Salt handling (SHA-crypt `$5$`/`$6$`)

`hash_sha512` takes the salt as a parameter instead of generating one,
because its real job is reproducing or migrating an *existing* shadow
entry, not minting new ones. If it's ever used to create a new entry
anyway, the salt must be freshly random per call — crypt(3)'s per-entry
salting only stops precomputed/shared attacks across entries when the
salt isn't reused or guessable. It must also stick to the modular-crypt
alphabet (`[./0-9A-Za-z]`); in particular, a stray `$` would land inside
the stored `$6$salt$checksum` string and shift the field boundaries
`verify` splits on. Both are now rejected up front with `InvalidInput`
rather than silently producing a hash that can't be verified back.

## Constant-time comparison

Any place a stored hash gets compared against a freshly computed one,
the comparison needs to be constant-time, or a timing side-channel can
leak how many leading bytes matched. Verified, not assumed:

- bcrypt and Argon2id/password-hash both use `subtle::ConstantTimeEq`
  internally for their final checksum comparison (checked their source,
  not just trusted the docs).
- SHA-crypt (`$5$`/`$6$`) and bcrypt dispatch in this crate's own code
  go through [`common::ct_eq`](src/common.rs), also `subtle`-backed.
- `common::ct_eq` is what you should reach for too, any time one side
  of a byte comparison is secret.

## Unsafe code

`unsafe` exists in exactly one place: the `crypt(3)` FFI call in
[`system_crypt.rs`](src/system_crypt.rs), behind the optional
`system_crypt` feature. Everything else is safe Rust, and
`#![deny(unsafe_code)]` in `lib.rs` makes that a build failure to
violate by accident — `system_crypt.rs` is the one module with an
explicit, visible `#![allow(unsafe_code)]` opt-out. A new `unsafe`
block anywhere else won't compile.

## Known limitation: bcrypt truncates at 72 bytes

This is bcrypt the algorithm, not this implementation: only the first
72 bytes of a password are hashed, so two passwords that agree on
those 72 bytes and differ only after hash (and verify) identically.
Argon2id, the default for new passwords, has no such limit. bcrypt
exists here for interop with hashes written by something else — don't
pick it for new accounts without accounting for this.

## Malformed input

Every `verify_*`/`classify` function is expected to handle attacker-
or corruption-controlled input (a tampered `/etc/shadow` line, a
truncated hash, a public key that isn't a valid curve point) by
returning `Err` or `Ok(false)` — never panicking, never a false
"verified". This is covered by tests across `rust_backend/`, not just
asserted here; see `garbage_public_key_bytes_error_not_panic`,
`malformed_argon2_hash_errors_not_panics`, and similar.

## Dependency audit

CI runs `cargo audit` against the RustSec advisory database on every
push (see `.github/workflows/ci.yml`'s `security-audit` job). Reviewed,
not-applicable advisories are suppressed in `.cargo/audit.toml` with a
dated justification in a comment — never silently.

As of the 2026-12-15 review of this crate's then-pinned dependency
versions:

- `bcrypt` 0.16.0: checked against RUSTSEC-2026-0199 (panic on
  non-ASCII hash input in `bcrypt::verify`). That advisory's affected
  range starts at 0.19.0; 0.16.0 is below it and unaffected.
- `curve25519-dalek` 4.1.3 (pulled in via `ed25519-dalek`): checked
  against RUSTSEC-2026-0620 (scalar-multiplication bug in the AVX-512
  backend). Reachable only when built on nightly with that backend
  explicitly selected. This crate only ever builds on stable (see the
  `msrv`/CI jobs) and never opts into that backend, so it's suppressed
  in `.cargo/audit.toml` rather than treated as a live issue — revisit
  if that build configuration ever changes.
- No other pinned dependency in this review had a matching advisory
  for its exact pinned version.

This was a manual, point-in-time check of the dependency set as it
stood that day; the CI job is what actually keeps this current going
forward, including for new advisories published after this review.

## Scope of past audits (read this before trusting any section above)

This file accumulates findings from each review as it happens, most
recently a scoped pass using a `security-audit`-style methodology
(crypto/secrets checklist, the FFI boundary in `system_crypt.rs`,
memory-safety basics) plus the dependency check above. None of these
passes were a full, independent, multi-reviewer audit of the whole
crate — they were done by the same person/process that writes the
code, which is a real limitation, not a formality. Treat this file as
"issues found and fixed so far," not as a certification that nothing
else is wrong.

## Reporting a vulnerability

Open an issue on this repo, or email alizain@zainiumdynamics.tech. This
is a small library behind two other projects (elevate-pam,
elevate-umbra), not a high-traffic target — there's no formal
disclosure SLA, but a real report will get looked at promptly.
