// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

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
    generate_keypair_128s_from_seed, generate_keypair_192f_from_seed,
    generate_keypair_192s_from_seed, generate_keypair_256f_from_seed,
    generate_keypair_256s_from_seed, generate_keypair_from_seed, sign, sign_128s, sign_128s_hedged,
    sign_128s_hedged_with_entropy, sign_192f, sign_192f_hedged, sign_192s, sign_192s_hedged,
    sign_192s_hedged_with_entropy, sign_256f, sign_256f_hedged, sign_256s, sign_256s_hedged,
    sign_256s_hedged_with_entropy, sign_hedged, sign_hedged_with_entropy, sizes, verify,
    verify_128s, verify_192f, verify_192s, verify_256f, verify_256s,
};
use rand::RngCore as _;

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

// ──────────────────────────────────────────────────────────────────────
// Category-3 / category-5 SHAKE parameter sets (192s/192f/256s/256f).
// Same wrapper contract as the 128 sets; per-set key/signature sizes and
// n-byte hedged randomizer width. Signing costs grow with the category
// (multiple seconds for the s-variants) — these tests are slow by design.
// ──────────────────────────────────────────────────────────────────────

#[test]
fn test_slhdsa_192s_keygen_deterministic() {
    let seed = [0x91u8; 32];
    let (pk1, _) = generate_keypair_192s_from_seed(&seed).unwrap();
    let (pk2, _) = generate_keypair_192s_from_seed(&seed).unwrap();
    assert_eq!(pk1.as_bytes(), pk2.as_bytes());
    assert_eq!(pk1.as_bytes().len(), sizes::PUBLIC_KEY_192);
}

#[test]
fn test_slhdsa_192s_sign_verify_roundtrip() {
    let seed = [0x91u8; 32];
    let (pk, sk) = generate_keypair_192s_from_seed(&seed).unwrap();
    let (pk2, _) = generate_keypair_192s_from_seed(&[0x92u8; 32]).unwrap();

    let msg = b"category 3 archival slh-dsa 192s";
    let sig = sign_192s(msg, &sk).unwrap();
    assert_eq!(sig.len(), sizes::SIGNATURE_192S);
    assert!(verify_192s(msg, &sig, &pk).is_ok());
    assert!(verify_192s(b"tampered", &sig, &pk).is_err());
    assert!(verify_192s(msg, &sig, &pk2).is_err());
}

#[test]
fn test_slhdsa_192s_hedged_distinct_signatures() {
    let seed = [0x91u8; 32];
    let (pk, sk) = generate_keypair_192s_from_seed(&seed).unwrap();

    let msg = b"category 3 archival slh-dsa 192s";
    let mut rng = ChaCha20Rng::from_seed([0x33u8; 32]);
    let h1 = sign_192s_hedged(msg, &sk, &mut rng).unwrap();
    let h2 = sign_192s_hedged(msg, &sk, &mut rng).unwrap();
    assert_eq!(h1.len(), sizes::SIGNATURE_192S);
    assert_ne!(h1, h2);
    assert!(verify_192s(msg, &h1, &pk).is_ok());
    assert!(verify_192s(msg, &h2, &pk).is_ok());
}

#[test]
fn test_slhdsa_192f_sign_verify_roundtrip() {
    let seed = [0x93u8; 32];
    let (pk, sk) = generate_keypair_192f_from_seed(&seed).unwrap();
    let (pk2, _) = generate_keypair_192f_from_seed(&[0x94u8; 32]).unwrap();

    let msg = b"category 3 fast slh-dsa 192f";
    let sig = sign_192f(msg, &sk).unwrap();
    assert_eq!(sig.len(), sizes::SIGNATURE_192F);
    assert!(verify_192f(msg, &sig, &pk).is_ok());
    assert!(verify_192f(b"tampered", &sig, &pk).is_err());
    assert!(verify_192f(msg, &sig, &pk2).is_err());
}

#[test]
fn test_slhdsa_192f_hedged_distinct_signatures() {
    let seed = [0x93u8; 32];
    let (pk, sk) = generate_keypair_192f_from_seed(&seed).unwrap();

    let msg = b"category 3 fast slh-dsa 192f";
    let mut rng = ChaCha20Rng::from_seed([0x34u8; 32]);
    let h1 = sign_192f_hedged(msg, &sk, &mut rng).unwrap();
    let h2 = sign_192f_hedged(msg, &sk, &mut rng).unwrap();
    assert_eq!(h1.len(), sizes::SIGNATURE_192F);
    assert_ne!(h1, h2);
    assert!(verify_192f(msg, &h1, &pk).is_ok());
    assert!(verify_192f(msg, &h2, &pk).is_ok());
}

#[test]
fn test_slhdsa_256s_keygen_deterministic() {
    let seed = [0x95u8; 32];
    let (pk1, _) = generate_keypair_256s_from_seed(&seed).unwrap();
    let (pk2, _) = generate_keypair_256s_from_seed(&seed).unwrap();
    assert_eq!(pk1.as_bytes(), pk2.as_bytes());
    assert_eq!(pk1.as_bytes().len(), sizes::PUBLIC_KEY_256);
}

#[test]
fn test_slhdsa_256s_sign_verify_roundtrip() {
    let seed = [0x95u8; 32];
    let (pk, sk) = generate_keypair_256s_from_seed(&seed).unwrap();
    let (pk2, _) = generate_keypair_256s_from_seed(&[0x96u8; 32]).unwrap();

    let msg = b"category 5 root of trust slh-dsa 256s";
    let sig = sign_256s(msg, &sk).unwrap();
    assert_eq!(sig.len(), sizes::SIGNATURE_256S);
    assert!(verify_256s(msg, &sig, &pk).is_ok());
    assert!(verify_256s(b"tampered", &sig, &pk).is_err());
    assert!(verify_256s(msg, &sig, &pk2).is_err());
}

#[test]
fn test_slhdsa_256s_hedged_distinct_signatures() {
    let seed = [0x95u8; 32];
    let (pk, sk) = generate_keypair_256s_from_seed(&seed).unwrap();

    let msg = b"category 5 root of trust slh-dsa 256s";
    let mut rng = ChaCha20Rng::from_seed([0x35u8; 32]);
    let h1 = sign_256s_hedged(msg, &sk, &mut rng).unwrap();
    let h2 = sign_256s_hedged(msg, &sk, &mut rng).unwrap();
    assert_eq!(h1.len(), sizes::SIGNATURE_256S);
    assert_ne!(h1, h2);
    assert!(verify_256s(msg, &h1, &pk).is_ok());
    assert!(verify_256s(msg, &h2, &pk).is_ok());
}

#[test]
fn test_slhdsa_256f_sign_verify_roundtrip() {
    let seed = [0x97u8; 32];
    let (pk, sk) = generate_keypair_256f_from_seed(&seed).unwrap();
    let (pk2, _) = generate_keypair_256f_from_seed(&[0x98u8; 32]).unwrap();

    let msg = b"category 5 fast slh-dsa 256f";
    let sig = sign_256f(msg, &sk).unwrap();
    assert_eq!(sig.len(), sizes::SIGNATURE_256F);
    assert!(verify_256f(msg, &sig, &pk).is_ok());
    assert!(verify_256f(b"tampered", &sig, &pk).is_err());
    assert!(verify_256f(msg, &sig, &pk2).is_err());
}

#[test]
fn test_slhdsa_256f_hedged_distinct_signatures() {
    let seed = [0x97u8; 32];
    let (pk, sk) = generate_keypair_256f_from_seed(&seed).unwrap();

    let msg = b"category 5 fast slh-dsa 256f";
    let mut rng = ChaCha20Rng::from_seed([0x36u8; 32]);
    let h1 = sign_256f_hedged(msg, &sk, &mut rng).unwrap();
    let h2 = sign_256f_hedged(msg, &sk, &mut rng).unwrap();
    assert_eq!(h1.len(), sizes::SIGNATURE_256F);
    assert_ne!(h1, h2);
    assert!(verify_256f(msg, &h1, &pk).is_ok());
    assert!(verify_256f(msg, &h2, &pk).is_ok());
}

#[test]
fn test_slhdsa_set_sizes_match_fips_205_table_2() {
    // Cross-checked against FIPS 205 §11 Table 2 and the LAMPS
    // draft-ietf-lamps-x509-slhdsa signature-size table.
    assert_eq!(sizes::PUBLIC_KEY_192, 48);
    assert_eq!(sizes::PRIVATE_KEY_192, 96);
    assert_eq!(sizes::SIGNATURE_192S, 16_224);
    assert_eq!(sizes::SIGNATURE_192F, 35_664);
    assert_eq!(sizes::PUBLIC_KEY_256, 64);
    assert_eq!(sizes::PRIVATE_KEY_256, 128);
    assert_eq!(sizes::SIGNATURE_256S, 29_792);
    assert_eq!(sizes::SIGNATURE_256F, 49_856);
}

// ── Entropy-explicit hedged signing (v0.20.0) ─────────────────────────

#[test]
fn test_entropy_rng_equivalence_128f() {
    // The rng wrapper must be byte-exact equivalent to the entropy variant fed
    // with the same bytes the rng would have produced.
    let seed = [0x55u8; 32];
    let (_, sk) = generate_keypair_from_seed(&seed).unwrap();
    let msg = b"entropy-equivalence";

    let mut probe = ChaCha20Rng::from_seed([0x11u8; 32]);
    let mut ent = [0u8; 16];
    probe.fill_bytes(&mut ent);
    let sig_entropy = sign_hedged_with_entropy(msg, &sk, &ent).unwrap();

    let mut rng = ChaCha20Rng::from_seed([0x11u8; 32]);
    let sig_rng = sign_hedged(msg, &sk, &mut rng).unwrap();

    assert_eq!(sig_entropy, sig_rng);
}

#[test]
fn test_entropy_determinism_and_distinctness() {
    let seed = [0x55u8; 32];
    let (pk, sk) = generate_keypair_from_seed(&seed).unwrap();
    let msg = b"entropy-determinism";

    let ent_a = [0x01u8; 16];
    let ent_b = [0x02u8; 16];
    let s1 = sign_hedged_with_entropy(msg, &sk, &ent_a).unwrap();
    let s2 = sign_hedged_with_entropy(msg, &sk, &ent_a).unwrap();
    let s3 = sign_hedged_with_entropy(msg, &sk, &ent_b).unwrap();

    assert_eq!(s1, s2, "same entropy must yield identical signatures");
    assert_ne!(s1, s3, "distinct entropy must randomize the signature");
    assert!(verify(msg, &s1, &pk).is_ok());
    assert!(verify(msg, &s3, &pk).is_ok());
}

#[test]
fn test_entropy_zero_still_valid() {
    // Documented degradation: constant entropy loses the fault-injection hedge
    // but the signature must remain valid (deterministic-equivalent signing).
    let seed = [0x55u8; 32];
    let (pk, sk) = generate_keypair_from_seed(&seed).unwrap();
    let msg = b"zero-entropy";
    let sig = sign_hedged_with_entropy(msg, &sk, &[0u8; 16]).unwrap();
    assert!(verify(msg, &sig, &pk).is_ok());
}

#[test]
fn test_entropy_param_set_sizes_compile_and_verify() {
    // One sign per entropy size class (16/24/32) proves the per-parameter-set
    // widths are wired correctly. `s` variants chosen because downstream
    // (origin-passport) consumes exactly these.
    let seed = [0x77u8; 32];
    let (pk128, sk128) = generate_keypair_128s_from_seed(&seed).unwrap();
    let (pk192, sk192) = generate_keypair_192s_from_seed(&seed).unwrap();
    let (pk256, sk256) = generate_keypair_256s_from_seed(&seed).unwrap();
    let msg = b"size-class";

    let s128 = sign_128s_hedged_with_entropy(msg, &sk128, &[7u8; 16]).unwrap();
    assert_eq!(s128.len(), sizes::SIGNATURE_128S);
    assert!(verify_128s(msg, &s128, &pk128).is_ok());

    let s192 = sign_192s_hedged_with_entropy(msg, &sk192, &[7u8; 24]).unwrap();
    assert_eq!(s192.len(), sizes::SIGNATURE_192S);
    assert!(verify_192s(msg, &s192, &pk192).is_ok());

    let s256 = sign_256s_hedged_with_entropy(msg, &sk256, &[7u8; 32]).unwrap();
    assert_eq!(s256.len(), sizes::SIGNATURE_256S);
    assert!(verify_256s(msg, &s256, &pk256).is_ok());
}
