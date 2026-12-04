// SPDX-License-Identifier: Apache-2.0

//! Ed448 + SLH-DSA-SHAKE-128s zero-lattice hybrid signature tests.
//!
//! Integration suite (not lib unit tests) for the same reason as
//! `slhdsa_signing.rs`: pure-Rust SHAKE-128s signing costs seconds per
//! operation, and these tests exercise multiple sign operations each.
//!
//! Security contract under test:
//! - AND-composition: both legs must verify — a hybrid with exactly one
//!   valid leg is a forgery, in either direction.
//! - H-1 cross-context replay resistance: the Ed448 component is signed
//!   over the domain-separated hybrid payload, so it must NOT verify as a
//!   standalone Ed448 signature over the bare message.
//! - deterministic signing is bit-reproducible; hedged signing is not.

#![cfg(feature = "slh-dsa")]

use origin_crypto_sdk::drbg::ChaCha20Rng;
use origin_crypto_sdk::pqc::ed448::SigningKey as Ed448SigningKey;
use origin_crypto_sdk::pqc::slhdsa::{
    generate_keypair_128s_from_seed, generate_keypair_from_seed, sizes,
};
use origin_crypto_sdk::signing::hybrid::{Ed448SlhDsa128f, Ed448SlhDsa128s};

fn ed448_key(tag: u8) -> Ed448SigningKey {
    let mut bytes = [0u8; 57];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = tag ^ (i as u8);
    }
    Ed448SigningKey::from_bytes(&bytes).expect("valid ed448 key bytes")
}

fn keys(
    seed: u8,
) -> (
    Ed448SigningKey,
    origin_crypto_sdk::pqc::slhdsa::SlhDsa128sPublicKey,
    origin_crypto_sdk::pqc::slhdsa::SlhDsa128sPrivateKey,
) {
    let ed = ed448_key(seed);
    let (pk, sk) = generate_keypair_128s_from_seed(&[seed; 32]).expect("slh keygen");
    (ed, pk, sk)
}

#[test]
fn test_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"zero-lattice root of trust";
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &sig).expect("valid hybrid must verify");
}

#[test]
fn test_deterministic_bit_reproducible() {
    let (ed_sk, _, slh_sk) = keys(0x42);
    let msg = b"reproducible artifact signing";
    let s1 = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    let s2 = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    assert_eq!(s1.ed448_sig.to_bytes(), s2.ed448_sig.to_bytes());
    assert_eq!(s1.slh_dsa_sig, s2.slh_dsa_sig);
}

#[test]
fn test_sizes() {
    let (ed_sk, _, slh_sk) = keys(0x42);
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, b"sizing");
    assert_eq!(sig.ed448_sig.to_bytes().len(), 114);
    assert_eq!(sig.slh_dsa_sig.len(), sizes::SIGNATURE_128S);
    assert_eq!(sig.to_bytes().len(), 114 + sizes::SIGNATURE_128S);
}

#[test]
fn test_rejects_tampered_message() {
    let (ed_sk, slh_pk, slh_sk) = keys(0x42);
    let ed_pk = ed_sk.verifying_key();
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, b"original");
    assert!(Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, b"tampered", &sig).is_err());
}

#[test]
fn test_rejects_when_only_slh_dsa_leg_valid() {
    // Corrupt exactly one byte of the Ed448 leg. The SLH-DSA leg remains
    // bit-valid — AND-composition must still reject.
    let (ed_sk, slh_pk, slh_sk) = keys(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    let mut ed_bytes = sig.ed448_sig.to_bytes();
    ed_bytes[0] ^= 0x01;
    let corrupted_ed = origin_crypto_sdk::pqc::ed448::Signature::from_bytes(&ed_bytes)
        .expect("corrupted bytes still parse as a signature");
    let forged = Ed448SlhDsa128s {
        ed448_sig: corrupted_ed,
        slh_dsa_sig: sig.slh_dsa_sig.clone(),
    };
    assert!(Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_rejects_when_only_ed448_leg_valid() {
    // Corrupt exactly one byte of the SLH-DSA leg. The Ed448 leg remains
    // bit-valid — AND-composition must still reject.
    let (ed_sk, slh_pk, slh_sk) = keys(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    let mut slh_bytes = sig.slh_dsa_sig.clone();
    slh_bytes[100] ^= 0x01;
    let forged = Ed448SlhDsa128s {
        ed448_sig: sig.ed448_sig.clone(),
        slh_dsa_sig: slh_bytes,
    };
    assert!(Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_rejects_wrong_keys() {
    let (ed_sk, _, slh_sk) = keys(0x42);
    let (ed_sk2, slh_pk2, _) = keys(0xcd);
    let msg = b"message";
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    // Correct ed448 key, wrong slh key
    let ed_pk = ed_sk.verifying_key();
    assert!(Ed448SlhDsa128s::verify(&ed_pk, &slh_pk2, msg, &sig).is_err());
    // Wrong ed448 key, correct slh key
    let (_, slh_pk, _) = keys(0x42);
    let ed_pk2 = ed_sk2.verifying_key();
    assert!(Ed448SlhDsa128s::verify(&ed_pk2, &slh_pk, msg, &sig).is_err());
}

#[test]
fn test_cross_context_replay_resistance() {
    // The Ed448 component is signed over the domain-separated payload, so
    // extracting it must not yield a valid standalone Ed448 signature over
    // the bare message (H-1).
    let (ed_sk, _, slh_sk) = keys(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"replay target";
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    assert!(ed_pk.verify(msg, &sig.ed448_sig).is_err());
}

#[test]
fn test_hedged_signing_verifies_and_differs() {
    let (ed_sk, slh_pk, slh_sk) = keys(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"hedged hybrid";
    let mut rng = ChaCha20Rng::from_seed([0x11u8; 32]);
    let h1 = Ed448SlhDsa128s::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    let h2 = Ed448SlhDsa128s::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    // SLH-DSA leg randomizes; Ed448 leg stays deterministic.
    assert_ne!(h1.slh_dsa_sig, h2.slh_dsa_sig);
    assert_eq!(h1.ed448_sig.to_bytes(), h2.ed448_sig.to_bytes());
    Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &h1).expect("hedged verifies");
    Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &h2).expect("hedged verifies");
}

#[test]
fn test_serialization_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"wire roundtrip";
    let sig = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk, msg);
    let bytes = sig.to_bytes();
    let back = Ed448SlhDsa128s::from_bytes(&bytes).expect("decodes");
    Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &back).expect("roundtripped verifies");
    // Wrong length must refuse, not panic.
    assert!(Ed448SlhDsa128s::from_bytes(&bytes[..100]).is_err());
    assert!(Ed448SlhDsa128s::from_bytes(&[]).is_err());
}

// ──────────────────────────────────────────────────────────────────────
// Ed448 + SLH-DSA-SHAKE-128f — the fast-signing variant.
// Same security contract; only the parameter set (and therefore the
// size/speed shape) differs. Security level is identical (NIST category 1);
// f/s is a performance tradeoff, not a security distinction.
// ──────────────────────────────────────────────────────────────────────

fn keys_128f(
    seed: u8,
) -> (
    Ed448SigningKey,
    origin_crypto_sdk::pqc::slhdsa::SlhDsaPublicKey,
    origin_crypto_sdk::pqc::slhdsa::SlhDsaPrivateKey,
) {
    let ed = ed448_key(seed);
    let (pk, sk) = generate_keypair_from_seed(&[seed; 32]).expect("slh keygen");
    (ed, pk, sk)
}

#[test]
fn test_128f_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys_128f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"zero-lattice fast variant";
    let sig = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, msg);
    Ed448SlhDsa128f::verify(&ed_pk, &slh_pk, msg, &sig).expect("valid hybrid must verify");
}

#[test]
fn test_128f_deterministic_bit_reproducible() {
    let (ed_sk, _, slh_sk) = keys_128f(0x42);
    let msg = b"reproducible";
    let s1 = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, msg);
    let s2 = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, msg);
    assert_eq!(s1.ed448_sig.to_bytes(), s2.ed448_sig.to_bytes());
    assert_eq!(s1.slh_dsa_sig, s2.slh_dsa_sig);
}

#[test]
fn test_128f_sizes() {
    let (ed_sk, _, slh_sk) = keys_128f(0x42);
    let sig = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, b"sizing");
    assert_eq!(sig.ed448_sig.to_bytes().len(), 114);
    assert_eq!(sig.slh_dsa_sig.len(), sizes::SIGNATURE_128F);
    assert_eq!(sig.to_bytes().len(), 114 + sizes::SIGNATURE_128F);
}

#[test]
fn test_128f_rejects_tampered_message() {
    let (ed_sk, slh_pk, slh_sk) = keys_128f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let sig = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, b"original");
    assert!(Ed448SlhDsa128f::verify(&ed_pk, &slh_pk, b"tampered", &sig).is_err());
}

#[test]
fn test_128f_rejects_when_only_slh_dsa_leg_valid() {
    let (ed_sk, slh_pk, slh_sk) = keys_128f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, msg);
    let mut ed_bytes = sig.ed448_sig.to_bytes();
    ed_bytes[0] ^= 0x01;
    let corrupted_ed = origin_crypto_sdk::pqc::ed448::Signature::from_bytes(&ed_bytes)
        .expect("corrupted bytes still parse");
    let forged = Ed448SlhDsa128f {
        ed448_sig: corrupted_ed,
        slh_dsa_sig: sig.slh_dsa_sig.clone(),
    };
    assert!(Ed448SlhDsa128f::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_128f_rejects_when_only_ed448_leg_valid() {
    let (ed_sk, slh_pk, slh_sk) = keys_128f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, msg);
    let mut slh_bytes = sig.slh_dsa_sig.clone();
    slh_bytes[100] ^= 0x01;
    let forged = Ed448SlhDsa128f {
        ed448_sig: sig.ed448_sig.clone(),
        slh_dsa_sig: slh_bytes,
    };
    assert!(Ed448SlhDsa128f::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_128f_cross_context_replay_resistance() {
    let (ed_sk, _, slh_sk) = keys_128f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"replay target";
    let sig = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, msg);
    assert!(ed_pk.verify(msg, &sig.ed448_sig).is_err());
}

#[test]
fn test_128f_hedged_signing_verifies_and_differs() {
    let (ed_sk, slh_pk, slh_sk) = keys_128f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"hedged hybrid";
    let mut rng = ChaCha20Rng::from_seed([0x11u8; 32]);
    let h1 = Ed448SlhDsa128f::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    let h2 = Ed448SlhDsa128f::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    assert_ne!(h1.slh_dsa_sig, h2.slh_dsa_sig);
    assert_eq!(h1.ed448_sig.to_bytes(), h2.ed448_sig.to_bytes());
    Ed448SlhDsa128f::verify(&ed_pk, &slh_pk, msg, &h1).expect("hedged verifies");
    Ed448SlhDsa128f::verify(&ed_pk, &slh_pk, msg, &h2).expect("hedged verifies");
}

#[test]
fn test_128f_serialization_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys_128f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"wire roundtrip";
    let sig = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk, msg);
    let bytes = sig.to_bytes();
    let back = Ed448SlhDsa128f::from_bytes(&bytes).expect("decodes");
    Ed448SlhDsa128f::verify(&ed_pk, &slh_pk, msg, &back).expect("roundtripped verifies");
    assert!(Ed448SlhDsa128f::from_bytes(&bytes[..100]).is_err());
    assert!(Ed448SlhDsa128f::from_bytes(&[]).is_err());
}

#[test]
fn test_variants_do_not_interoperate() {
    // Same seed bytes feed both keygens, but the parameter sets differ —
    // a 128s signature must never verify against 128f keys or vice versa,
    // and the serialized sizes differ so even the wire forms can't confuse.
    let (ed_sk, _, slh_sk_s) = keys(0x42);
    let (_, _, slh_sk_f) = keys_128f(0x42);
    let sig_s = Ed448SlhDsa128s::sign(&ed_sk, &slh_sk_s, b"m");
    let sig_f = Ed448SlhDsa128f::sign(&ed_sk, &slh_sk_f, b"m");
    assert_ne!(sig_s.to_bytes().len(), sig_f.to_bytes().len());
    assert!(Ed448SlhDsa128f::from_bytes(&sig_s.to_bytes()).is_err());
    assert!(Ed448SlhDsa128s::from_bytes(&sig_f.to_bytes()).is_err());
}
