// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Tests for RFC 9496 `decaf448`, `HybridEd448Sig`, and Suite `0x0007` (`Decaf448NtruHqcDualKem`).

use origin_crypto_sdk::algorithm_id::AlgorithmId;
use origin_crypto_sdk::decaf448::{
    Decaf448KeyPair, Decaf448Point, Decaf448PublicKey, Decaf448Scalar, ALGORITHM_ID,
    PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SHARED_SECRET_SIZE, UNIFORM_BYTES_SIZE,
};
use origin_crypto_sdk::signing::hybrid::HybridSigningKeyBundle;
use origin_crypto_sdk::signing::wire::HybridEd448Sig;

#[cfg(feature = "hqc")]
use origin_crypto_sdk::drbg::ChaCha20Rng;
#[cfg(feature = "hqc")]
use origin_crypto_sdk::kem::hybrid::{
    Decaf448NtruHqcDualKem, SUITE_DECAF448_SNTRUP761_HQC128_DUAL,
};

#[test]
fn constants_and_algorithm_id_match_spec() {
    assert_eq!(SECRET_KEY_SIZE, 56);
    assert_eq!(PUBLIC_KEY_SIZE, 56);
    assert_eq!(SHARED_SECRET_SIZE, 56);
    assert_eq!(UNIFORM_BYTES_SIZE, 112);
    assert_eq!(ALGORITHM_ID, AlgorithmId::Decaf448);
    assert_eq!(AlgorithmId::Decaf448 as u16, 0x0609);
    assert_eq!(AlgorithmId::Decaf448NtruPrimeHqc128 as u16, 0x060A);
}

#[test]
fn point_canonical_encoding_and_rejection() {
    // Identity point decodes as Decaf448Point::identity(), but is rejected as a DH public key.
    let id_bytes = Decaf448Point::identity().to_bytes();
    assert_eq!(id_bytes, [0u8; PUBLIC_KEY_SIZE]);
    let decoded_id = Decaf448Point::from_bytes(&id_bytes).expect("identity point valid in group");
    assert!(decoded_id.is_identity());
    assert!(Decaf448PublicKey::from_bytes(id_bytes).is_err());

    // Generator round-trips through compressed form and is accepted as a DH public key.
    let gen_bytes = Decaf448Point::generator().to_bytes();
    let gen_pt = Decaf448Point::from_bytes(&gen_bytes).expect("generator valid");
    assert_eq!(gen_pt, Decaf448Point::generator());
    assert!(Decaf448PublicKey::from_bytes(gen_bytes).is_ok());

    // RFC 9496 rejects points with LSB = 1 (bit 0) or non-square encodings.
    let mut bad_lsb = gen_bytes;
    bad_lsb[0] |= 1;
    assert!(Decaf448Point::from_bytes(&bad_lsb).is_err());
    assert!(Decaf448PublicKey::from_bytes(bad_lsb).is_err());

    // All-0xFF exceeds field prime p and must be rejected as non-canonical.
    assert!(Decaf448Point::from_bytes(&[0xffu8; PUBLIC_KEY_SIZE]).is_err());
    assert!(Decaf448PublicKey::from_bytes([0xffu8; PUBLIC_KEY_SIZE]).is_err());
}

#[test]
fn scalar_arithmetic_and_group_laws_hold() {
    let a = Decaf448Scalar::from_seed(b"scalar-seed-a", "test-a").expect("a");
    let b = Decaf448Scalar::from_seed(b"scalar-seed-b", "test-b").expect("b");

    // Non-canonical scalar (>= group order l) and zero scalar inversion must fail.
    assert!(Decaf448Scalar::from_canonical_bytes(&[0xffu8; SECRET_KEY_SIZE]).is_err());
    let zero =
        Decaf448Scalar::from_canonical_bytes(&[0u8; SECRET_KEY_SIZE]).expect("zero canonical");
    assert!(zero.is_zero());
    assert!(zero.invert().is_err());

    // Invert round-trip: (a * a^-1) * G == G.
    let a_inv = a.invert().expect("non-zero scalar invert");
    let one = a.mul(&a_inv);
    let g = Decaf448Point::generator();
    assert_eq!(g.mul_scalar(&one), g);

    // Commutativity / distributivity: (a + b) * G == a * G + b * G, and (a + b) - b == a.
    let sum = a.add(&b);
    assert_eq!(sum.sub(&b), a);
    assert_eq!(g.mul_scalar(&sum), g.mul_scalar(&a).add(&g.mul_scalar(&b)));
    assert_eq!(
        g.mul_scalar(&a).sub(&g.mul_scalar(&a)),
        Decaf448Point::identity()
    );
}

#[test]
fn hash_to_point_and_from_uniform_bytes_are_deterministic_and_valid() {
    let uniform = [0x42u8; UNIFORM_BYTES_SIZE];
    let p1 = Decaf448Point::from_uniform_bytes(&uniform);
    let p2 = Decaf448Point::from_bytes(&p1.to_bytes()).expect("re-decode uniform point");
    assert_eq!(p1, p2);
    assert!(!p1.is_identity());

    let h1 = Decaf448Point::hash_to_point(b"domain-a", b"input").expect("h1");
    let h2 = Decaf448Point::hash_to_point(b"domain-a", b"input").expect("h2");
    let h3 = Decaf448Point::hash_to_point(b"domain-b", b"input").expect("h3");
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
}

#[test]
fn dh_round_trip_and_seed_determinism() {
    let alice1 = Decaf448KeyPair::from_seed(b"alice-master-seed", "host-a").expect("alice1");
    let alice2 = Decaf448KeyPair::from_seed(b"alice-master-seed", "host-a").expect("alice2");
    assert_eq!(alice1.public_key(), alice2.public_key());
    assert_eq!(alice1.secret_key_bytes(), alice2.secret_key_bytes());

    let bob = Decaf448KeyPair::from_seed(b"bob-master-seed", "host-b").expect("bob");
    let ss_ab = alice1.diffie_hellman(&bob.public_key()).expect("dh ab");
    let ss_ba = bob.diffie_hellman(&alice1.public_key()).expect("dh ba");
    assert_eq!(ss_ab.as_bytes(), ss_ba.as_bytes());
    assert_ne!(ss_ab.as_bytes(), &[0u8; SHARED_SECRET_SIZE]);
}

#[test]
fn hybrid_ed448_falcon1024_requires_both_halves() {
    let bundle = HybridSigningKeyBundle::from_seed(&[0x77u8; 32], "ed448-test").expect("bundle");
    let msg = b"hybrid-ed448-falcon1024-payload";
    let sig = bundle.try_sign_ed448_hybrid(msg).expect("sign");
    let wire = HybridEd448Sig::from_sig(&sig);

    let mut encoded = Vec::new();
    wire.encode(&mut encoded).expect("encode");
    let mut pos = 0;
    let decoded = HybridEd448Sig::decode(&encoded, &mut pos).expect("decode");
    assert_eq!(pos, encoded.len());

    decoded
        .verify(
            &bundle.ed448_pk().to_bytes(),
            bundle.falcon1024_pk().as_bytes(),
            msg,
        )
        .expect("valid signature verifies");

    // Flip bit in Ed448 component.
    let mut ed_broken = decoded.clone();
    ed_broken.ed448[10] ^= 0x80;
    assert!(ed_broken
        .verify(
            &bundle.ed448_pk().to_bytes(),
            bundle.falcon1024_pk().as_bytes(),
            msg,
        )
        .is_err());

    // Flip bit in Falcon component.
    let mut falcon_broken = decoded;
    falcon_broken.falcon[8] ^= 0x80;
    assert!(falcon_broken
        .verify(
            &bundle.ed448_pk().to_bytes(),
            bundle.falcon1024_pk().as_bytes(),
            msg,
        )
        .is_err());
}

#[cfg(feature = "hqc")]
#[test]
fn suite_0x0007_decaf448_ntru_hqc_dual_round_trip_and_tamper() {
    assert_eq!(SUITE_DECAF448_SNTRUP761_HQC128_DUAL, 0x0007);

    let seed = [0x99u8; 32];
    let (pk1, sk1) = Decaf448NtruHqcDualKem::generate_keypair_from_seed(&seed).expect("keygen 1");
    let (pk2, _) = Decaf448NtruHqcDualKem::generate_keypair_from_seed(&seed).expect("keygen 2");
    assert_eq!(pk1, pk2);

    let mut rng = ChaCha20Rng::from_seed([0x21u8; 32]);
    let ctx = b"transcript-context";
    let psk = b"preshared-secret";

    let (ct, ss_enc) = Decaf448NtruHqcDualKem::encapsulate_with_psk(&pk1, ctx, Some(psk), &mut rng)
        .expect("encapsulate");
    let ss_dec = Decaf448NtruHqcDualKem::decapsulate_with_psk(&sk1, &ct, ctx, Some(psk))
        .expect("decapsulate");
    assert_eq!(ss_enc, ss_dec);

    // Context & PSK binding.
    let wrong_ctx =
        Decaf448NtruHqcDualKem::decapsulate_with_psk(&sk1, &ct, b"wrong-ctx", Some(psk))
            .expect("decaps wrong ctx");
    assert_ne!(ss_enc, wrong_ctx);
    let wrong_psk = Decaf448NtruHqcDualKem::decapsulate_with_psk(&sk1, &ct, ctx, Some(b"other"))
        .expect("decaps wrong psk");
    assert_ne!(ss_enc, wrong_psk);

    // Ciphertext tamper in decaf448 component is rejected (non-canonical) or alters key.
    let mut bad_ct = ct;
    bad_ct.decaf448[0] ^= 0x01;
    if let Ok(other_key) =
        Decaf448NtruHqcDualKem::decapsulate_with_psk(&sk1, &bad_ct, ctx, Some(psk))
    {
        assert_ne!(ss_enc, other_key);
    }
}
