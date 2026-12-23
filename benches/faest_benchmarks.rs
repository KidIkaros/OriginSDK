// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Head-to-head signature benchmarks: FAEST (VOLE-in-the-head, Tier C /
//! experimental) vs SLH-DSA (FIPS 205, the conservative archival default).
//!
//! Both are compared at NIST security level 1 in their compact (`128s`) and
//! fast-signing (`128f`) parameter sets, so the trade-off is apples-to-apples:
//!
//! | scheme          | public key | secret key | signature |
//! |-----------------|-----------:|-----------:|----------:|
//! | FAEST-128s      |       32 B |       32 B |   4,506 B |
//! | FAEST-128f      |       32 B |       32 B |   5,924 B |
//! | SLH-DSA-128s    |       32 B |       64 B |   7,856 B |
//! | SLH-DSA-128f    |       32 B |       64 B |  17,088 B |
//!
//! FAEST is **unstandardized and unaudited**; these numbers are an engineering
//! data point, not a recommendation to replace SLH-DSA in the archival slot.
//!
//! Run with:
//! ```sh
//! cargo bench --features faest,slh-dsa,test-utils --bench faest_benchmarks
//! ```

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use origin_crypto_sdk::pqc::{faest, slhdsa};

const SEED: [u8; 32] = [42u8; 32];
const MESSAGE: &[u8] = b"origin-crypto-sdk head-to-head benchmark message";

fn bench_faest_128s(c: &mut Criterion) {
    let mut group = c.benchmark_group("faest-128s");
    group.bench_function("keygen", |b| {
        b.iter(|| faest::generate_128s_from_seed(black_box(&SEED)).unwrap())
    });
    let (pk, sk) = faest::generate_128s_from_seed(&SEED).unwrap();
    group.bench_function("sign", |b| {
        b.iter(|| faest::sign_128s(black_box(MESSAGE), black_box(&sk)).unwrap())
    });
    let sig = faest::sign_128s(MESSAGE, &sk).unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| faest::verify_128s(black_box(MESSAGE), black_box(&sig), black_box(&pk)).is_ok())
    });
    group.finish();
}

fn bench_faest_128f(c: &mut Criterion) {
    let mut group = c.benchmark_group("faest-128f");
    group.bench_function("keygen", |b| {
        b.iter(|| faest::generate_128f_from_seed(black_box(&SEED)).unwrap())
    });
    let (pk, sk) = faest::generate_128f_from_seed(&SEED).unwrap();
    group.bench_function("sign", |b| {
        b.iter(|| faest::sign_128f(black_box(MESSAGE), black_box(&sk)).unwrap())
    });
    let sig = faest::sign_128f(MESSAGE, &sk).unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| faest::verify_128f(black_box(MESSAGE), black_box(&sig), black_box(&pk)).is_ok())
    });
    group.finish();
}

fn bench_slhdsa_128s(c: &mut Criterion) {
    let mut group = c.benchmark_group("slh-dsa-128s");
    group.bench_function("keygen", |b| {
        b.iter(|| slhdsa::generate_keypair_128s_from_seed(black_box(&SEED)).unwrap())
    });
    let (pk, sk) = slhdsa::generate_keypair_128s_from_seed(&SEED).unwrap();
    group.bench_function("sign", |b| {
        b.iter(|| slhdsa::sign_128s(black_box(MESSAGE), black_box(&sk)).unwrap())
    });
    let sig = slhdsa::sign_128s(MESSAGE, &sk).unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| slhdsa::verify_128s(black_box(MESSAGE), black_box(&sig), black_box(&pk)).is_ok())
    });
    group.finish();
}

fn bench_slhdsa_128f(c: &mut Criterion) {
    let mut group = c.benchmark_group("slh-dsa-128f");
    group.bench_function("keygen", |b| {
        b.iter(|| slhdsa::generate_keypair_from_seed(black_box(&SEED)).unwrap())
    });
    let (pk, sk) = slhdsa::generate_keypair_from_seed(&SEED).unwrap();
    group.bench_function("sign", |b| {
        b.iter(|| slhdsa::sign(black_box(MESSAGE), black_box(&sk)).unwrap())
    });
    let sig = slhdsa::sign(MESSAGE, &sk).unwrap();
    group.bench_function("verify", |b| {
        b.iter(|| slhdsa::verify(black_box(MESSAGE), black_box(&sig), black_box(&pk)).is_ok())
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_faest_128s,
    bench_faest_128f,
    bench_slhdsa_128s,
    bench_slhdsa_128f,
);
criterion_main!(benches);
