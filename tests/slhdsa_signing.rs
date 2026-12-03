// SPDX-License-Identifier: Apache-2.0

//! SLH-DSA (FIPS 205) signing roundtrip tests.
//!
//! These tests live in the integration suite — not in lib unit tests —
//! because SLH-DSA key generation and signing are intrinsically expensive
//! (pure-Rust SHAKE-128s signing is ~2.4s even fully optimized) and the
//! RustCrypto implementation is generic-heavy: its hot loops monomorphize
//! into this crate's codegen units, which means the coverage job's llvm
//! instrumentation taxes them inside the instrumented binary. Measured in
//! CI (4-core runners): no SLH-DSA test — not even keygen-only — finished
//! within 900 seconds instrumented, killing the coverage job. Uninstrumented
//! the same operations cost seconds, which is what this suite runs under in
//! the standard `Test` CI job.
//!
//! Coverage of the thin wrapper code in `src/pqc/slhdsa.rs` is not meaningfully
//! reduced by this: the instrumented run's cost was orthogonal to what the
//! wrapper lines need, and verify-side paths remain exercisable cheaply.

#![cfg(feature = "slh-dsa")]

use origin_crypto_sdk::drbg::ChaCha20Rng;
use origin_crypto_sdk::pqc::slhdsa::{
    generate_keypair_128s_from_seed, generate_keypair_from_seed, sign, sign_128s, sign_128s_hedged,
    sign_hedged, sizes, verify, verify_128s,
};

#[test]
fn test_slhdsa_keypair_deterministic() {
    let seed = [42u8; 32];
    let (pk1, sk1) = generate_keypair_from_seed(&seed).unwrap();
    let (pk2, sk2) = generate_keypair_from_seed(&seed).unwrap();
    assert_eq!(pk1.as_bytes(), pk2.as_bytes());
    assert_eq!(sk1.as_bytes(), sk2.as_bytes());
}

#[test]
fn test_slhdsa_sign_verify() {
    let seed = [0xabu8; 32];
    let (pk, sk) = generate_keypair_from_seed(&seed).unwrap();
    let msg = b"hello slh-dsa";
    let sig = sign(msg, &sk).unwrap();
    assert!(verify(msg, &sig, &pk).is_ok());
}

#[test]
fn test_slhdsa_verify_wrong_message() {
    let seed = [0xabu8; 32];
    let (pk, sk) = generate_keypair_from_seed(&seed).unwrap();
    let sig = sign(b"original", &sk).unwrap();
    assert!(verify(b"tampered", &sig, &pk).is_err());
}

#[test]
fn test_slhdsa_verify_wrong_key() {
    let seed1 = [0xabu8; 32];
    let seed2 = [0xcd_u8; 32];
    let (_, sk) = generate_keypair_from_seed(&seed1).unwrap();
    let (pk2, _) = generate_keypair_from_seed(&seed2).unwrap();
    let sig = sign(b"message", &sk).unwrap();
    assert!(verify(b"message", &sig, &pk2).is_err());
}

#[test]
fn test_slhdsa_128f_size_and_hedged() {
    let seed = [0x55u8; 32];
    let (pk, sk) = generate_keypair_from_seed(&seed).unwrap();
    let msg = b"hedged slh-dsa 128f";

    let det_sig = sign(msg, &sk).unwrap();
    assert_eq!(det_sig.len(), sizes::SIGNATURE_128F);
    assert_eq!(sizes::SIGNATURE, 17_088);

    let mut rng = ChaCha20Rng::from_seed([0x11u8; 32]);
    let h1 = sign_hedged(msg, &sk, &mut rng).unwrap();
    let h2 = sign_hedged(msg, &sk, &mut rng).unwrap();
    assert_eq!(h1.len(), sizes::SIGNATURE_128F);
    assert_ne!(h1, h2);
    assert!(verify(msg, &h1, &pk).is_ok());
    assert!(verify(msg, &h2, &pk).is_ok());
}

#[test]
fn test_slhdsa_128s_keygen_deterministic() {
    let seed = [0x77u8; 32];
    let (pk1, _) = generate_keypair_128s_from_seed(&seed).unwrap();
    let (pk2, _) = generate_keypair_128s_from_seed(&seed).unwrap();
    assert_eq!(pk1.as_bytes(), pk2.as_bytes());
}

#[test]
fn test_slhdsa_128s_sign_verify_roundtrip() {
    let seed = [0x77u8; 32];
    let (pk1, sk1) = generate_keypair_128s_from_seed(&seed).unwrap();

    let msg = b"compact slh-dsa 128s";
    let sig = sign_128s(msg, &sk1).unwrap();
    assert_eq!(sig.len(), sizes::SIGNATURE_128S);
    assert!(verify_128s(msg, &sig, &pk1).is_ok());
    assert!(verify_128s(b"tampered", &sig, &pk1).is_err());
}

#[test]
fn test_slhdsa_128s_hedged_distinct_signatures() {
    let seed = [0x77u8; 32];
    let (pk1, sk1) = generate_keypair_128s_from_seed(&seed).unwrap();

    let msg = b"compact slh-dsa 128s";
    let mut rng = ChaCha20Rng::from_seed([0x22u8; 32]);
    let h1 = sign_128s_hedged(msg, &sk1, &mut rng).unwrap();
    let h2 = sign_128s_hedged(msg, &sk1, &mut rng).unwrap();
    assert_eq!(h1.len(), sizes::SIGNATURE_128S);
    assert_ne!(h1, h2);
    assert!(verify_128s(msg, &h1, &pk1).is_ok());
    assert!(verify_128s(msg, &h2, &pk1).is_ok());
}
