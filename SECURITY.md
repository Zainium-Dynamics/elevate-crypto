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
  to hold a secret for longer and not worry about this.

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

## Reporting a vulnerability

Open an issue on this repo, or email alizain@zainiumdynamics.tech. This
is a small library behind two other projects (elevate-pam,
elevate-umbra), not a high-traffic target — there's no formal
disclosure SLA, but a real report will get looked at promptly.
