// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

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
    generate_keypair_128s_from_seed, generate_keypair_192f_from_seed,
    generate_keypair_192s_from_seed, generate_keypair_256f_from_seed,
    generate_keypair_256s_from_seed, generate_keypair_from_seed, sizes, SlhDsa192fPrivateKey,
    SlhDsa192fPublicKey, SlhDsa192sPrivateKey, SlhDsa192sPublicKey, SlhDsa256fPrivateKey,
    SlhDsa256fPublicKey, SlhDsa256sPrivateKey, SlhDsa256sPublicKey,
};
use origin_crypto_sdk::signing::hybrid::{
    Ed448SlhDsa128f, Ed448SlhDsa128s, Ed448SlhDsa192f, Ed448SlhDsa192s, Ed448SlhDsa256f,
    Ed448SlhDsa256s,
};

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

// ──────────────────────────────────────────────────────────────────────
// Ed448 + SLH-DSA-SHAKE-192s/192f/256s/256f — the category-3/5
// escalations of the same zero-lattice construction. Same security
// contract (AND-composition, H-1 replay resistance, deterministic and
// hedged modes); only the parameter set — and therefore the size, speed,
// and security-category shape — differs. The s-variant signing costs
// multiple seconds per operation; these tests are slow by design.
// ──────────────────────────────────────────────────────────────────────

fn keys_192s(seed: u8) -> (Ed448SigningKey, SlhDsa192sPublicKey, SlhDsa192sPrivateKey) {
    let ed = ed448_key(seed);
    let (pk, sk) = generate_keypair_192s_from_seed(&[seed; 32]).expect("slh keygen");
    (ed, pk, sk)
}

fn keys_192f(seed: u8) -> (Ed448SigningKey, SlhDsa192fPublicKey, SlhDsa192fPrivateKey) {
    let ed = ed448_key(seed);
    let (pk, sk) = generate_keypair_192f_from_seed(&[seed; 32]).expect("slh keygen");
    (ed, pk, sk)
}

fn keys_256s(seed: u8) -> (Ed448SigningKey, SlhDsa256sPublicKey, SlhDsa256sPrivateKey) {
    let ed = ed448_key(seed);
    let (pk, sk) = generate_keypair_256s_from_seed(&[seed; 32]).expect("slh keygen");
    (ed, pk, sk)
}

fn keys_256f(seed: u8) -> (Ed448SigningKey, SlhDsa256fPublicKey, SlhDsa256fPrivateKey) {
    let ed = ed448_key(seed);
    let (pk, sk) = generate_keypair_256f_from_seed(&[seed; 32]).expect("slh keygen");
    (ed, pk, sk)
}

#[test]
fn test_192s_roundtrip_and_sizes() {
    let (ed_sk, slh_pk, slh_sk) = keys_192s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"category-3 zero-lattice root of trust";
    let sig = Ed448SlhDsa192s::sign(&ed_sk, &slh_sk, msg);
    assert_eq!(sig.ed448_sig.to_bytes().len(), 114);
    assert_eq!(sig.slh_dsa_sig.len(), sizes::SIGNATURE_192S);
    assert_eq!(sig.to_bytes().len(), Ed448SlhDsa192s::BYTE_SIZE);
    Ed448SlhDsa192s::verify(&ed_pk, &slh_pk, msg, &sig).expect("valid hybrid must verify");
    assert!(Ed448SlhDsa192s::verify(&ed_pk, &slh_pk, b"tampered", &sig).is_err());
}

#[test]
fn test_192s_rejects_when_only_ed448_leg_valid() {
    // Corrupt exactly one byte of the SLH-DSA leg. The Ed448 leg remains
    // bit-valid — AND-composition must still reject.
    let (ed_sk, slh_pk, slh_sk) = keys_192s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa192s::sign(&ed_sk, &slh_sk, msg);
    let mut slh_bytes = sig.slh_dsa_sig.clone();
    slh_bytes[100] ^= 0x01;
    let forged = Ed448SlhDsa192s {
        ed448_sig: sig.ed448_sig.clone(),
        slh_dsa_sig: slh_bytes,
    };
    assert!(Ed448SlhDsa192s::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_192s_cross_context_replay_resistance() {
    // The Ed448 component is signed over the domain-separated payload, so
    // extracting it must not yield a valid standalone Ed448 signature over
    // the bare message (H-1) — on the new 192s domain string.
    let (ed_sk, _, slh_sk) = keys_192s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"replay target";
    let sig = Ed448SlhDsa192s::sign(&ed_sk, &slh_sk, msg);
    assert!(ed_pk.verify(msg, &sig.ed448_sig).is_err());
}

#[test]
fn test_192s_hedged_signing_verifies_and_differs() {
    let (ed_sk, slh_pk, slh_sk) = keys_192s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"hedged hybrid 192s";
    let mut rng = ChaCha20Rng::from_seed([0x44u8; 32]);
    let h1 = Ed448SlhDsa192s::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    let h2 = Ed448SlhDsa192s::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    // SLH-DSA leg randomizes; Ed448 leg stays deterministic.
    assert_ne!(h1.slh_dsa_sig, h2.slh_dsa_sig);
    assert_eq!(h1.ed448_sig.to_bytes(), h2.ed448_sig.to_bytes());
    Ed448SlhDsa192s::verify(&ed_pk, &slh_pk, msg, &h1).expect("hedged verifies");
    Ed448SlhDsa192s::verify(&ed_pk, &slh_pk, msg, &h2).expect("hedged verifies");
}

#[test]
fn test_192s_serialization_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys_192s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"wire roundtrip 192s";
    let sig = Ed448SlhDsa192s::sign(&ed_sk, &slh_sk, msg);
    let bytes = sig.to_bytes();
    let back = Ed448SlhDsa192s::from_bytes(&bytes).expect("decodes");
    Ed448SlhDsa192s::verify(&ed_pk, &slh_pk, msg, &back).expect("roundtripped verifies");
    // Wrong length must refuse, not panic.
    assert!(Ed448SlhDsa192s::from_bytes(&bytes[..100]).is_err());
    assert!(Ed448SlhDsa192s::from_bytes(&[]).is_err());
}

#[test]
fn test_192f_roundtrip_and_sizes() {
    let (ed_sk, slh_pk, slh_sk) = keys_192f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"category-3 zero-lattice fast variant";
    let sig = Ed448SlhDsa192f::sign(&ed_sk, &slh_sk, msg);
    assert_eq!(sig.ed448_sig.to_bytes().len(), 114);
    assert_eq!(sig.slh_dsa_sig.len(), sizes::SIGNATURE_192F);
    assert_eq!(sig.to_bytes().len(), Ed448SlhDsa192f::BYTE_SIZE);
    Ed448SlhDsa192f::verify(&ed_pk, &slh_pk, msg, &sig).expect("valid hybrid must verify");
    assert!(Ed448SlhDsa192f::verify(&ed_pk, &slh_pk, b"tampered", &sig).is_err());
}

#[test]
fn test_192f_rejects_when_only_ed448_leg_valid() {
    let (ed_sk, slh_pk, slh_sk) = keys_192f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa192f::sign(&ed_sk, &slh_sk, msg);
    let mut slh_bytes = sig.slh_dsa_sig.clone();
    slh_bytes[100] ^= 0x01;
    let forged = Ed448SlhDsa192f {
        ed448_sig: sig.ed448_sig.clone(),
        slh_dsa_sig: slh_bytes,
    };
    assert!(Ed448SlhDsa192f::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_192f_cross_context_replay_resistance() {
    let (ed_sk, _, slh_sk) = keys_192f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"replay target";
    let sig = Ed448SlhDsa192f::sign(&ed_sk, &slh_sk, msg);
    assert!(ed_pk.verify(msg, &sig.ed448_sig).is_err());
}

#[test]
fn test_192f_hedged_signing_verifies_and_differs() {
    let (ed_sk, slh_pk, slh_sk) = keys_192f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"hedged hybrid 192f";
    let mut rng = ChaCha20Rng::from_seed([0x45u8; 32]);
    let h1 = Ed448SlhDsa192f::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    let h2 = Ed448SlhDsa192f::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    assert_ne!(h1.slh_dsa_sig, h2.slh_dsa_sig);
    assert_eq!(h1.ed448_sig.to_bytes(), h2.ed448_sig.to_bytes());
    Ed448SlhDsa192f::verify(&ed_pk, &slh_pk, msg, &h1).expect("hedged verifies");
    Ed448SlhDsa192f::verify(&ed_pk, &slh_pk, msg, &h2).expect("hedged verifies");
}

#[test]
fn test_192f_serialization_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys_192f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"wire roundtrip 192f";
    let sig = Ed448SlhDsa192f::sign(&ed_sk, &slh_sk, msg);
    let bytes = sig.to_bytes();
    let back = Ed448SlhDsa192f::from_bytes(&bytes).expect("decodes");
    Ed448SlhDsa192f::verify(&ed_pk, &slh_pk, msg, &back).expect("roundtripped verifies");
    assert!(Ed448SlhDsa192f::from_bytes(&bytes[..100]).is_err());
    assert!(Ed448SlhDsa192f::from_bytes(&[]).is_err());
}

#[test]
fn test_256s_roundtrip_and_sizes() {
    let (ed_sk, slh_pk, slh_sk) = keys_256s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"category-5 zero-lattice root of trust";
    let sig = Ed448SlhDsa256s::sign(&ed_sk, &slh_sk, msg);
    assert_eq!(sig.ed448_sig.to_bytes().len(), 114);
    assert_eq!(sig.slh_dsa_sig.len(), sizes::SIGNATURE_256S);
    assert_eq!(sig.to_bytes().len(), Ed448SlhDsa256s::BYTE_SIZE);
    Ed448SlhDsa256s::verify(&ed_pk, &slh_pk, msg, &sig).expect("valid hybrid must verify");
    assert!(Ed448SlhDsa256s::verify(&ed_pk, &slh_pk, b"tampered", &sig).is_err());
}

#[test]
fn test_256s_rejects_when_only_ed448_leg_valid() {
    let (ed_sk, slh_pk, slh_sk) = keys_256s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa256s::sign(&ed_sk, &slh_sk, msg);
    let mut slh_bytes = sig.slh_dsa_sig.clone();
    slh_bytes[100] ^= 0x01;
    let forged = Ed448SlhDsa256s {
        ed448_sig: sig.ed448_sig.clone(),
        slh_dsa_sig: slh_bytes,
    };
    assert!(Ed448SlhDsa256s::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_256s_serialization_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys_256s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"wire roundtrip 256s";
    let sig = Ed448SlhDsa256s::sign(&ed_sk, &slh_sk, msg);
    let bytes = sig.to_bytes();
    let back = Ed448SlhDsa256s::from_bytes(&bytes).expect("decodes");
    Ed448SlhDsa256s::verify(&ed_pk, &slh_pk, msg, &back).expect("roundtripped verifies");
    assert!(Ed448SlhDsa256s::from_bytes(&bytes[..100]).is_err());
    assert!(Ed448SlhDsa256s::from_bytes(&[]).is_err());
}

#[test]
fn test_256s_cross_context_replay_resistance() {
    let (ed_sk, _, slh_sk) = keys_256s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"replay target";
    let sig = Ed448SlhDsa256s::sign(&ed_sk, &slh_sk, msg);
    assert!(ed_pk.verify(msg, &sig.ed448_sig).is_err());
}

#[test]
fn test_256s_hedged_signing_verifies_and_differs() {
    let (ed_sk, slh_pk, slh_sk) = keys_256s(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"hedged hybrid 256s";
    let mut rng = ChaCha20Rng::from_seed([0x47u8; 32]);
    let h1 = Ed448SlhDsa256s::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    let h2 = Ed448SlhDsa256s::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    assert_ne!(h1.slh_dsa_sig, h2.slh_dsa_sig);
    assert_eq!(h1.ed448_sig.to_bytes(), h2.ed448_sig.to_bytes());
    Ed448SlhDsa256s::verify(&ed_pk, &slh_pk, msg, &h1).expect("hedged verifies");
    Ed448SlhDsa256s::verify(&ed_pk, &slh_pk, msg, &h2).expect("hedged verifies");
}

#[test]
fn test_256f_roundtrip_and_sizes() {
    let (ed_sk, slh_pk, slh_sk) = keys_256f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"category-5 zero-lattice fast variant";
    let sig = Ed448SlhDsa256f::sign(&ed_sk, &slh_sk, msg);
    assert_eq!(sig.ed448_sig.to_bytes().len(), 114);
    assert_eq!(sig.slh_dsa_sig.len(), sizes::SIGNATURE_256F);
    assert_eq!(sig.to_bytes().len(), Ed448SlhDsa256f::BYTE_SIZE);
    Ed448SlhDsa256f::verify(&ed_pk, &slh_pk, msg, &sig).expect("valid hybrid must verify");
    assert!(Ed448SlhDsa256f::verify(&ed_pk, &slh_pk, b"tampered", &sig).is_err());
}

#[test]
fn test_256f_hedged_signing_verifies_and_differs() {
    let (ed_sk, slh_pk, slh_sk) = keys_256f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"hedged hybrid 256f";
    let mut rng = ChaCha20Rng::from_seed([0x46u8; 32]);
    let h1 = Ed448SlhDsa256f::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    let h2 = Ed448SlhDsa256f::sign_hedged(&ed_sk, &slh_sk, msg, &mut rng);
    assert_ne!(h1.slh_dsa_sig, h2.slh_dsa_sig);
    assert_eq!(h1.ed448_sig.to_bytes(), h2.ed448_sig.to_bytes());
    Ed448SlhDsa256f::verify(&ed_pk, &slh_pk, msg, &h1).expect("hedged verifies");
    Ed448SlhDsa256f::verify(&ed_pk, &slh_pk, msg, &h2).expect("hedged verifies");
}

#[test]
fn test_256f_rejects_when_only_ed448_leg_valid() {
    let (ed_sk, slh_pk, slh_sk) = keys_256f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"message";
    let sig = Ed448SlhDsa256f::sign(&ed_sk, &slh_sk, msg);
    let mut slh_bytes = sig.slh_dsa_sig.clone();
    slh_bytes[100] ^= 0x01;
    let forged = Ed448SlhDsa256f {
        ed448_sig: sig.ed448_sig.clone(),
        slh_dsa_sig: slh_bytes,
    };
    assert!(Ed448SlhDsa256f::verify(&ed_pk, &slh_pk, msg, &forged).is_err());
}

#[test]
fn test_256f_cross_context_replay_resistance() {
    let (ed_sk, _, slh_sk) = keys_256f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"replay target";
    let sig = Ed448SlhDsa256f::sign(&ed_sk, &slh_sk, msg);
    assert!(ed_pk.verify(msg, &sig.ed448_sig).is_err());
}

#[test]
fn test_256f_serialization_roundtrip() {
    let (ed_sk, slh_pk, slh_sk) = keys_256f(0x42);
    let ed_pk = ed_sk.verifying_key();
    let msg = b"wire roundtrip 256f";
    let sig = Ed448SlhDsa256f::sign(&ed_sk, &slh_sk, msg);
    let bytes = sig.to_bytes();
    let back = Ed448SlhDsa256f::from_bytes(&bytes).expect("decodes");
    Ed448SlhDsa256f::verify(&ed_pk, &slh_pk, msg, &back).expect("roundtripped verifies");
    assert!(Ed448SlhDsa256f::from_bytes(&bytes[..100]).is_err());
    assert!(Ed448SlhDsa256f::from_bytes(&[]).is_err());
}

#[test]
fn test_high_level_variants_do_not_interoperate() {
    // Same seed bytes feed both keygens, but the category-3 parameter sets
    // differ — a 192s hybrid must never decode as 192f: the fixed
    // serialized sizes differ, so the wire forms cannot be confused.
    let (ed_sk, _, slh_sk_s) = keys_192s(0x42);
    let (_, _, slh_sk_f) = keys_192f(0x42);
    let sig_s = Ed448SlhDsa192s::sign(&ed_sk, &slh_sk_s, b"m");
    let sig_f = Ed448SlhDsa192f::sign(&ed_sk, &slh_sk_f, b"m");
    assert_ne!(sig_s.to_bytes().len(), sig_f.to_bytes().len());
    assert!(Ed448SlhDsa192f::from_bytes(&sig_s.to_bytes()).is_err());
    assert!(Ed448SlhDsa192s::from_bytes(&sig_f.to_bytes()).is_err());
    // The 256s wire form is a third distinct length.
    let (_, _, slh_sk_256) = keys_256s(0x42);
    let sig_256 = Ed448SlhDsa256s::sign(&ed_sk, &slh_sk_256, b"m");
    assert_ne!(sig_256.to_bytes().len(), sig_s.to_bytes().len());
    assert_ne!(sig_256.to_bytes().len(), sig_f.to_bytes().len());
    assert!(Ed448SlhDsa192s::from_bytes(&sig_256.to_bytes()).is_err());
}

// ── Entropy-explicit hybrid hedged signing (v0.20.0) ──────────────────

#[test]
fn test_entropy_hybrid_roundtrip_128s() {
    let ed_sk = ed448_key(0x42);
    let ed_pk = ed_sk.verifying_key();
    let (slh_pk, slh_sk) = generate_keypair_128s_from_seed(&[0x77u8; 32]).unwrap();
    let msg = b"hybrid entropy roundtrip";

    let sig = Ed448SlhDsa128s::try_sign_hedged_with_entropy(&ed_sk, &slh_sk, msg, &[9u8; 16])
        .expect("entropy sign");
    Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &sig).expect("verify");

    // Same inputs + same entropy must be byte-identical (Ed448 deterministic +
    // SLH-DSA entropy deterministic).
    let sig2 = Ed448SlhDsa128s::try_sign_hedged_with_entropy(&ed_sk, &slh_sk, msg, &[9u8; 16])
        .expect("entropy sign");
    assert_eq!(sig.to_bytes(), sig2.to_bytes());

    // Distinct entropy randomizes only the SLH-DSA leg; both verify.
    let sig3 = Ed448SlhDsa128s::try_sign_hedged_with_entropy(&ed_sk, &slh_sk, msg, &[8u8; 16])
        .expect("entropy sign");
    assert_ne!(sig.to_bytes(), sig3.to_bytes());
    Ed448SlhDsa128s::verify(&ed_pk, &slh_pk, msg, &sig3).expect("verify");
}

#[test]
fn test_entropy_hybrid_sizes_compile() {
    // Compile-time width proof for the remaining entropy size classes: 192 → 24
    // bytes, 256 → 32 bytes. A wrong-width array simply does not typecheck.
    let ed_sk = ed448_key(0x43);
    let ed_pk = ed_sk.verifying_key();
    let (slh192_pk, slh192_sk) = generate_keypair_192s_from_seed(&[0x66u8; 32]).unwrap();
    let (slh256_pk, slh256_sk) = generate_keypair_256s_from_seed(&[0x55u8; 32]).unwrap();
    let msg = b"width classes";

    let sig192 = Ed448SlhDsa192s::try_sign_hedged_with_entropy(&ed_sk, &slh192_sk, msg, &[3u8; 24])
        .expect("sign 192");
    Ed448SlhDsa192s::verify(&ed_pk, &slh192_pk, msg, &sig192).expect("verify 192");

    let sig256 = Ed448SlhDsa256s::try_sign_hedged_with_entropy(&ed_sk, &slh256_sk, msg, &[4u8; 32])
        .expect("sign 256");
    Ed448SlhDsa256s::verify(&ed_pk, &slh256_pk, msg, &sig256).expect("verify 256");
}
