// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! CMT-1..CMT-4 commitment games against the SDK's committing AEAD.
//!
//! Note 32 (immediate fix #3) prescribed these games: the commitment
//! hierarchy runs CMT-1 (ciphertext binds the key) through CMT-4 (full
//! context commitment: key, nonce, associated data, and message), with
//! CMT-4 as the target grade for the messaging and notary surfaces where
//! sealed messages must be non-repudiable. Each game is an adversarial
//! search for two distinct input tuples producing the same ciphertext+tag;
//! these tests pin the observable structural binding of
//! ChaCha20-BLAKE3 (whose tag is a BLAKE3 keyed hash over the full context)
//! and the cross-opening rejection on every dimension.
//!
//! Motivation (note 32, sources [21][22][23][24]): generic
//! ChaCha20-Poly1305 fails key commitment at roughly 2^32 work in ideal
//! models — a computational attack no structural test can reproduce —
//! which is exactly why the SDK's AEAD doctrine prefers the committing
//! construction. NIST IR 8552 names key commitment as a security property
//! derived functions should provide beyond GCM. The 2020 "bolt key
//! commitment onto a nonce-based AEAD" constructions change privacy bounds,
//! so the commitment must be (and here is) folded into the construction's
//! own keyed hash rather than assumed free.
//!
//! Scope honesty: these games establish the structural commitment evidence
//! (distinct contexts → distinct tags; wrong-context opens fail). They do
//! not — and cannot — run a computationally bounded adversary; the grade
//! claim for ChaCha20-BLAKE3 rests on upstream's construction plus these
//! pinned observations.

use origin_crypto_sdk::chacha20_blake3::ChaCha20Blake3;

const KEY_A: [u8; 32] = [0x42; 32];
const KEY_B: [u8; 32] = [0x43; 32];
const NONCE_A: [u8; 24] = [0x11; 24];
const NONCE_B: [u8; 24] = [0x12; 24];
const AD_A: &[u8] = b"associated-data-a";
const AD_B: &[u8] = b"associated-data-b";
const MSG_A: &[u8] = b"plaintext-a";
const MSG_B: &[u8] = b"plaintext-b";

fn enc(key: &[u8; 32], nonce: &[u8; 24], ad: &[u8], msg: &[u8]) -> Vec<u8> {
    ChaCha20Blake3::encrypt(key, nonce, msg, ad).expect("encrypt")
}

/// CMT-1 — ciphertext binds the key.
///
/// Adversary goal: find two distinct keys whose ciphertext+tag collide on
/// the same (nonce, ad, msg), or open one key's artifact under the other.
/// Both must fail.
#[test]
fn game_1_key_commitment() {
    let ct_a = enc(&KEY_A, &NONCE_A, AD_A, MSG_A);
    let ct_b = enc(&KEY_B, &NONCE_A, AD_A, MSG_A);
    assert_ne!(ct_a, ct_b, "CMT-1: distinct keys must not collide");

    // The artifact from KEY_A must not open under KEY_B (and vice versa),
    // on every nonce/ad combination tried.
    assert!(ChaCha20Blake3::decrypt(&KEY_B, &NONCE_A, &ct_a, AD_A).is_err());
    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_B, &ct_b, AD_A).is_err());

    // Key binding holds even for the empty-plaintext edge (tag-only
    // encryption): the tag is still a keyed hash of the full context.
    let ct_a_empty = enc(&KEY_A, &NONCE_A, AD_A, b"");
    let ct_b_empty = enc(&KEY_B, &NONCE_A, AD_A, b"");
    assert_ne!(
        ct_a_empty, ct_b_empty,
        "CMT-1: empty-plaintext edge must also bind the key"
    );
}

/// CMT-2 — key + nonce commitment.
///
/// Same as CMT-1 plus the adversary may vary the nonce: distinct
/// (key, nonce) tuples must not collide, and artifacts must not open under
/// a substituted nonce.
#[test]
fn game_2_nonce_binding() {
    let ct_a = enc(&KEY_A, &NONCE_A, AD_A, MSG_A);
    let ct_nonce_b = enc(&KEY_A, &NONCE_B, AD_A, MSG_A);
    assert_ne!(
        ct_a, ct_nonce_b,
        "CMT-2: nonce substitution must change the artifact"
    );

    // Same key, same everything except nonce: opening under the wrong
    // nonce fails (the tag is bound to the nonce).
    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_B, &ct_a, AD_A).is_err());
    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_A, &ct_nonce_b, AD_A).is_err());
}

/// CMT-3 — associated-data commitment.
///
/// Distinct (key, nonce, ad) tuples must not collide, and an artifact must
/// not open under substituted associated data.
#[test]
fn game_3_ad_binding() {
    let ct_a = enc(&KEY_A, &NONCE_A, AD_A, MSG_A);
    let ct_ad_b = enc(&KEY_A, &NONCE_A, AD_B, MSG_A);
    assert_ne!(
        ct_a, ct_ad_b,
        "CMT-3: AD substitution must change the artifact"
    );

    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_A, &ct_a, AD_B).is_err());
    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_A, &ct_ad_b, AD_A).is_err());
}

/// CMT-4 — full context commitment (the target grade for messaging and
/// notary surfaces): key, nonce, AD, and message must jointly bind the
/// artifact; no single-dimension substitution may collide or re-open.
#[test]
fn game_4_full_context_commitment() {
    let base = enc(&KEY_A, &NONCE_A, AD_A, MSG_A);

    // Every single-dimension substitution produces a distinct artifact.
    let variants = [
        ("key", enc(&KEY_B, &NONCE_A, AD_A, MSG_A)),
        ("nonce", enc(&KEY_A, &NONCE_B, AD_A, MSG_A)),
        ("ad", enc(&KEY_A, &NONCE_A, AD_B, MSG_A)),
        ("msg", enc(&KEY_A, &NONCE_A, AD_A, MSG_B)),
    ];
    for (name, v) in &variants {
        assert_ne!(
            base, *v,
            "CMT-4: {name} substitution must change the artifact"
        );
    }

    // Pairwise distinct across the full grid of tried tuples.
    let grid = [
        enc(&KEY_A, &NONCE_A, AD_A, MSG_A),
        enc(&KEY_B, &NONCE_A, AD_A, MSG_A),
        enc(&KEY_A, &NONCE_B, AD_A, MSG_A),
        enc(&KEY_A, &NONCE_A, AD_B, MSG_A),
        enc(&KEY_A, &NONCE_A, AD_A, MSG_B),
        enc(&KEY_B, &NONCE_B, AD_B, MSG_B),
    ];
    for (i, a) in grid.iter().enumerate() {
        for (j, b) in grid.iter().enumerate() {
            if i < j {
                assert_ne!(a, b, "CMT-4: grid entries {i},{j} collided");
            }
        }
    }

    // Cross-opening fails on every dimension for the base artifact.
    assert!(ChaCha20Blake3::decrypt(&KEY_B, &NONCE_A, &base, AD_A).is_err());
    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_B, &base, AD_A).is_err());
    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_A, &base, AD_B).is_err());
    // Message dimension: raw message bytes are not a valid artifact —
    // decrypt must reject them (the tag binds the message, so no valid
    // artifact exists for a substituted message under the base tuple).
    assert!(ChaCha20Blake3::decrypt(&KEY_A, &NONCE_A, MSG_B, AD_A).is_err());
}

/// Determinism pin — the same tuple always reproduces the identical
/// artifact. This is what makes deterministic (non-hedged) sealing usable
/// for bit-reproducible notary records; the commitment games above are
/// meaningless without it.
#[test]
fn deterministic_reproducibility() {
    let a = enc(&KEY_A, &NONCE_A, AD_A, MSG_A);
    let b = enc(&KEY_A, &NONCE_A, AD_A, MSG_A);
    assert_eq!(a, b, "same tuple must reproduce the identical artifact");
}
