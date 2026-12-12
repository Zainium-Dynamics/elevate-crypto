//! Benchmarks for the primitives elevate-pam / elevate-umbra call on
//! every login or file-integrity check: Blake3 hashing, Ed25519
//! signing/verification, and password hashing (Argon2id, bcrypt).

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use elevate_crypto::{
    generate_ed25519_keypair, hash_blake3, hash_password, hash_password_bcrypt, sign_ed25519,
    verify_ed25519, verify_password,
};

fn bench_blake3(c: &mut Criterion) {
    let mut group = c.benchmark_group("blake3_hash");
    for size in [64usize, 4096, 1_048_576] {
        let data = vec![0xABu8; size];
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, data| {
            b.iter(|| hash_blake3(data));
        });
    }
    group.finish();
}

fn bench_ed25519(c: &mut Criterion) {
    let (public, secret) = generate_ed25519_keypair();
    let message = b"elevate-pam auth token payload";

    c.bench_function("ed25519_sign", |b| {
        b.iter(|| sign_ed25519(&secret, message).unwrap());
    });

    let signature = sign_ed25519(&secret, message).unwrap();
    c.bench_function("ed25519_verify", |b| {
        b.iter(|| verify_ed25519(&public, message, &signature).unwrap());
    });
}

fn bench_argon2id(c: &mut Criterion) {
    // Default Argon2id params are intentionally expensive; keep the
    // benchmark's sample count low so the suite still finishes quickly.
    let mut group = c.benchmark_group("argon2id");
    group.sample_size(10);

    group.bench_function("hash", |b| {
        b.iter(|| hash_password("correct horse battery staple").unwrap());
    });

    let hash = hash_password("correct horse battery staple").unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| verify_password("correct horse battery staple", &hash).unwrap());
    });
    group.finish();
}

fn bench_bcrypt(c: &mut Criterion) {
    let mut group = c.benchmark_group("bcrypt_cost_10");
    group.sample_size(10);

    group.bench_function("hash", |b| {
        b.iter(|| hash_password_bcrypt("correct horse battery staple", 10).unwrap());
    });

    let hash = hash_password_bcrypt("correct horse battery staple", 10).unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| verify_password("correct horse battery staple", &hash).unwrap());
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_blake3,
    bench_ed25519,
    bench_argon2id,
    bench_bcrypt
);
criterion_main!(benches);
