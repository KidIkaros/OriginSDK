// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Byte-exact golden vectors for SDK-owned persistent formats.
//!
//! Regression fixtures for formats flagged in `FORMAT_REGISTRY.md`:
//! Falcon-512/1024, Ed448, Ed41417, recovery phrase, Reed-Solomon.
//! (sntrup761 is covered by the official NIST KATs in
//! `tests/ntru_prime_kat.rs` — stronger than a self-generated golden.)
//!
//! Large artifacts (Falcon keys/signatures) are pinned by SHA3-256 digest —
//! any drift in wire format or algorithm changes the digest. Small artifacts
//! (Ed448/Ed41417 keys and signatures, phrase words, RS output) are pinned
//! byte-exact.

use origin_crypto_sdk::error_correction::ReedSolomonCodec;
use origin_crypto_sdk::pqc::{curve41417::ed41417, ed448, falcon1024, falcon512};
use origin_crypto_sdk::recovery::unicode_cipher::{encode_phrase, PhraseLength, UnicodeWordlist};
use sha3::{Digest, Sha3_256};

#[cfg(feature = "slh-dsa")]
use origin_crypto_sdk::pqc::slhdsa::{
    generate_keypair_128s_from_seed, generate_keypair_192f_from_seed,
    generate_keypair_192s_from_seed, generate_keypair_256f_from_seed,
    generate_keypair_256s_from_seed, generate_keypair_from_seed,
};
#[cfg(feature = "slh-dsa")]
use origin_crypto_sdk::signing::hybrid::{
    Ed448SlhDsa128f, Ed448SlhDsa128s, Ed448SlhDsa192f, Ed448SlhDsa192s, Ed448SlhDsa256f,
    Ed448SlhDsa256s,
};

fn sha3_hex(data: &[u8]) -> String {
    let mut h = Sha3_256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Regenerate the constants below if the format intentionally changes:
/// `cargo test --test format_golden_vectors print_vectors -- --ignored --nocapture`
#[test]
#[ignore]
fn print_vectors() {
    let (sk512, pk512) = falcon512::generate_keypair([0x42; 32]);
    let sig512 = falcon512::sign_deterministic(b"golden", &sk512, &[0xAA; 32]).unwrap();
    eprintln!("F512_PK={}", sha3_hex(&pk512.0));
    eprintln!("F512_SK={}", sha3_hex(sk512.as_bytes()));
    eprintln!("F512_SIG={}", sha3_hex(&sig512.0));

    let (pk1024, sk1024) = falcon1024::generate_keypair_from_seed(&[0x99; 32]).unwrap();
    let sig1024 = falcon1024::sign_deterministic(b"golden", &sk1024, &[0xBB; 32]).unwrap();
    eprintln!("F1024_PK={}", sha3_hex(pk1024.as_bytes()));
    eprintln!("F1024_SK={}", sha3_hex(sk1024.as_bytes()));
    eprintln!("F1024_SIG={}", sha3_hex(sig1024.as_bytes()));

    let ed_sk = ed448::SigningKey::from_bytes(&[0x11; 57]).unwrap();
    let ed_sig = ed_sk.sign(b"golden");
    eprintln!("ED448_PK={}", hex::encode(ed_sk.verifying_key().to_bytes()));
    eprintln!("ED448_SIG={}", hex::encode(ed_sig.to_bytes()));

    let c_sk = ed41417::SigningKey::from_bytes_mod_order([0x33; 52]);
    let c_sig = c_sk.sign(b"golden");
    eprintln!(
        "ED41417_PK={}",
        hex::encode(c_sk.verifying_key().as_bytes())
    );
    eprintln!("ED41417_SIG={}", hex::encode(c_sig.to_bytes()));

    let list = UnicodeWordlist::default();
    let p12 = encode_phrase(&[0x5Au8; 16], &list, PhraseLength::Words12).unwrap();
    let p24 = encode_phrase(&[0xA5u8; 32], &list, PhraseLength::Words24).unwrap();
    eprintln!("PHRASE12={}", p12.iter().collect::<String>());
    eprintln!("PHRASE24={}", p24.iter().collect::<String>());

    let rs = ReedSolomonCodec::new(4, 2);
    let enc = rs.encode(b"golden-rs-input!").unwrap();
    eprintln!("RS_ENC={}", hex::encode(&enc));

    // Zero-lattice hybrid wire forms (ed448_sig ‖ slh_sig), deterministic mode.
    #[cfg(feature = "slh-dsa")]
    {
        let mut ed_bytes = [0u8; 57];
        for (i, b) in ed_bytes.iter_mut().enumerate() {
            *b = 0x61 ^ (i as u8);
        }
        let ed_sk = ed448::SigningKey::from_bytes(&ed_bytes).unwrap();

        let (_, sk) = generate_keypair_from_seed(&[0x21; 32]).unwrap();
        eprintln!(
            "HYB128F={}",
            sha3_hex(&Ed448SlhDsa128f::sign(&ed_sk, &sk, b"golden").to_bytes())
        );

        let (_, sk) = generate_keypair_128s_from_seed(&[0x22; 32]).unwrap();
        eprintln!(
            "HYB128S={}",
            sha3_hex(&Ed448SlhDsa128s::sign(&ed_sk, &sk, b"golden").to_bytes())
        );

        let (_, sk) = generate_keypair_192s_from_seed(&[0x23; 32]).unwrap();
        eprintln!(
            "HYB192S={}",
            sha3_hex(&Ed448SlhDsa192s::sign(&ed_sk, &sk, b"golden").to_bytes())
        );

        let (_, sk) = generate_keypair_192f_from_seed(&[0x24; 32]).unwrap();
        eprintln!(
            "HYB192F={}",
            sha3_hex(&Ed448SlhDsa192f::sign(&ed_sk, &sk, b"golden").to_bytes())
        );

        let (_, sk) = generate_keypair_256s_from_seed(&[0x25; 32]).unwrap();
        eprintln!(
            "HYB256S={}",
            sha3_hex(&Ed448SlhDsa256s::sign(&ed_sk, &sk, b"golden").to_bytes())
        );

        let (_, sk) = generate_keypair_256f_from_seed(&[0x26; 32]).unwrap();
        eprintln!(
            "HYB256F={}",
            sha3_hex(&Ed448SlhDsa256f::sign(&ed_sk, &sk, b"golden").to_bytes())
        );
    }
}

// ============================================================================
// Pinned vectors (generated by print_vectors; Falcon digests regenerated under
// falcon-rs 0.4.0 — the c-fn-dsa format break changed SK encoding and signature
// format vs pre-0.4; Ed448/Ed41417/phrase/RS vectors untouched)
// ============================================================================

const F512_PK_SHA3: &str = "a6ac9043463f0b48afb7834350af1dc6cb808fceab31463f407808ace0476e41";
const F512_SK_SHA3: &str = "02ba85a6e46cede1c3d2fffa3d523ee80404f7ee45970af22abfe65b8383c5c7";
const F512_SIG_SHA3: &str = "275b7a573059a1fc2217a5abd04b8c10f0ee5c27a3dbc46392fef134bd642c8a";

const F1024_PK_SHA3: &str = "405e29f0a6c779085631134af307e5544069cd428745609ffdbb3f4899732b37";
const F1024_SK_SHA3: &str = "1424cc37e0f463c556eb6439556d67eb2df3af910092c01844852c1d2acc9c7c";
const F1024_SIG_SHA3: &str = "88442d1f2656a0e9a08a6d7bd592cebb5b66c152ebe361ac4390ebd761d1ec8e";

const ED448_PK: &str = "5cb54f740b213877746f89b5542b13f2ecce171086e7d91254d5645ee99c257c50631039b3daee2da92065f5fa9ce53e00d090f2ecf795e380";
const ED448_SIG: &str = "5e1f3dc183712490e426a6fbaf2bf0f593fdf91b5850c7bfdfd5f1f4fbfc49d9bd7b7057c3598b69e408052be5147accbd3e8e0efd0600ad808764cfb867fab0b401414ee773c39a0d9732161f2b316d900067a0e224d87a157f3d46976cca1de9b0de02b5f9ba5d93d3ad4ba3e466632e00";

const ED41417_PK: &str = "48e164dc86505d34e5e56c618055ebe2ecfee3cdd0054d13d645a36918c980a865cf20982c28b2c19046c95cbfc685045559c582";
const ED41417_SIG: &str = "34e0605cd103bed898e1781a79ee421c1c8c6a03d633243a93a09aeee21cb35883227296f5c1c2dba08f5b82c16b2be00a3565281d0c8c988ef9dfcb5fec70fd4d6df55b1b01c10a1ca82a97b9abfdb2922a2c41ef85d37b46731bfe2c515192f8237443f2ef5704";

const PHRASE12: &str = "↢⏯⨈⫾⪅♩⤛❚↢⏯⨈⌂";
const PHRASE24: &str = "⪅♩⤛❚↢⏯⨈⫾⪅♩⤛❚↢⏯⨈⫾⪅♩⤛❚↢⏯⨈⪉";

const RS_ENC: &str = "10000000676f6c64656e2d72732d696e7075742101595c59e30b46b6";

#[test]
fn falcon512_keygen_and_sign_golden() {
    let (sk, pk) = falcon512::generate_keypair([0x42; 32]);
    assert_eq!(sha3_hex(&pk.0), F512_PK_SHA3, "pk wire format drifted");
    assert_eq!(
        sha3_hex(sk.as_bytes()),
        F512_SK_SHA3,
        "sk wire format drifted"
    );

    let sig = falcon512::sign_deterministic(b"golden", &sk, &[0xAA; 32]).unwrap();
    assert_eq!(sha3_hex(&sig.0), F512_SIG_SHA3, "sig format drifted");
    assert!(falcon512::verify(b"golden", &sig, &pk));
}

#[test]
fn falcon1024_keygen_and_sign_golden() {
    let (pk, sk) = falcon1024::generate_keypair_from_seed(&[0x99; 32]).unwrap();
    assert_eq!(
        sha3_hex(pk.as_bytes()),
        F1024_PK_SHA3,
        "pk wire format drifted"
    );
    assert_eq!(
        sha3_hex(sk.as_bytes()),
        F1024_SK_SHA3,
        "sk wire format drifted"
    );

    let sig = falcon1024::sign_deterministic(b"golden", &sk, &[0xBB; 32]).unwrap();
    assert_eq!(
        sha3_hex(sig.as_bytes()),
        F1024_SIG_SHA3,
        "sig format drifted"
    );
    falcon1024::verify(b"golden", &sig, &pk).unwrap();
}

#[test]
fn ed448_key_and_signature_golden() {
    let sk = ed448::SigningKey::from_bytes(&[0x11; 57]).unwrap();
    assert_eq!(
        hex::encode(sk.verifying_key().to_bytes()),
        ED448_PK,
        "pk derivation drifted"
    );
    let sig = sk.sign(b"golden");
    assert_eq!(hex::encode(sig.to_bytes()), ED448_SIG, "signature drifted");
    sk.verifying_key().verify(b"golden", &sig).unwrap();
}

#[test]
fn ed41417_key_and_signature_golden() {
    let sk = ed41417::SigningKey::from_bytes_mod_order([0x33; 52]);
    assert_eq!(
        hex::encode(sk.verifying_key().as_bytes()),
        ED41417_PK,
        "pk derivation drifted"
    );
    let sig = sk.sign(b"golden");
    assert_eq!(
        hex::encode(sig.to_bytes()),
        ED41417_SIG,
        "signature drifted"
    );
    sk.verifying_key().verify(b"golden", &sig).unwrap();
}

#[test]
fn recovery_phrase_golden() {
    let list = UnicodeWordlist::default();
    let p12 = encode_phrase(&[0x5Au8; 16], &list, PhraseLength::Words12).unwrap();
    assert_eq!(
        p12.iter().collect::<String>(),
        PHRASE12,
        "12-word encoding drifted"
    );
    let p24 = encode_phrase(&[0xA5u8; 32], &list, PhraseLength::Words24).unwrap();
    assert_eq!(
        p24.iter().collect::<String>(),
        PHRASE24,
        "24-word encoding drifted"
    );
}

#[test]
fn reed_solomon_encode_golden() {
    let rs = ReedSolomonCodec::new(4, 2);
    let enc = rs.encode(b"golden-rs-input!").unwrap();
    assert_eq!(hex::encode(&enc), RS_ENC, "RS encoding drifted");
    assert_eq!(rs.decode(&enc).unwrap(), b"golden-rs-input!");
}

// ============================================================================
// Zero-lattice hybrid wire golden vectors (feature `slh-dsa`)
//
// Pins the deterministic-mode serialization of all six zero-lattice hybrid
// constructions (ed448_sig ‖ slh_sig, fixed size per construction).
// Regenerate with:
//   cargo test --features slh-dsa --test format_golden_vectors print_vectors -- --ignored --nocapture
// ============================================================================

#[cfg(feature = "slh-dsa")]
const HYB_SLHDSA_128F_SHA3: &str =
    "ea55021d6cbd456a84d2d94f099d369f34687d9339628b148ea4e169c2ee34dc";
#[cfg(feature = "slh-dsa")]
const HYB_SLHDSA_128S_SHA3: &str =
    "84d2b4211d1ddec3b9972ed1d7837ffd6c88958d0d48f5fb2b5d69574f6c72b6";
#[cfg(feature = "slh-dsa")]
const HYB_SLHDSA_192S_SHA3: &str =
    "4cfa12f0dc8473848a42b8ad00cbd76b0dd7549d217fbfab4313920d1017380b";
#[cfg(feature = "slh-dsa")]
const HYB_SLHDSA_192F_SHA3: &str =
    "ed8d662e0c543a17be2e87d6c08d9fd56d71f14fa330e919a443e59064171074";
#[cfg(feature = "slh-dsa")]
const HYB_SLHDSA_256S_SHA3: &str =
    "6f0ce7fd6c06ff691ca36bd7b40406005ff4a4e93f2c381c78a1c8dc5f339d85";
#[cfg(feature = "slh-dsa")]
const HYB_SLHDSA_256F_SHA3: &str =
    "3f81aefa20aa60da2bc0613776cbd80893df64788ef4835b80f94b886e075832";

#[cfg(feature = "slh-dsa")]
#[test]
fn zero_lattice_hybrid_wire_golden() {
    let mut ed_bytes = [0u8; 57];
    for (i, b) in ed_bytes.iter_mut().enumerate() {
        *b = 0x61 ^ (i as u8);
    }
    let ed_sk = ed448::SigningKey::from_bytes(&ed_bytes).unwrap();

    // Ed448SlhDsa128f
    let (_, sk) = generate_keypair_from_seed(&[0x21; 32]).unwrap();
    assert_eq!(
        sha3_hex(&Ed448SlhDsa128f::sign(&ed_sk, &sk, b"golden").to_bytes()),
        HYB_SLHDSA_128F_SHA3,
        "Ed448SlhDsa128f wire drifted"
    );

    // Ed448SlhDsa128s
    let (_, sk) = generate_keypair_128s_from_seed(&[0x22; 32]).unwrap();
    assert_eq!(
        sha3_hex(&Ed448SlhDsa128s::sign(&ed_sk, &sk, b"golden").to_bytes()),
        HYB_SLHDSA_128S_SHA3,
        "Ed448SlhDsa128s wire drifted"
    );

    // Ed448SlhDsa192s
    let (_, sk) = generate_keypair_192s_from_seed(&[0x23; 32]).unwrap();
    assert_eq!(
        sha3_hex(&Ed448SlhDsa192s::sign(&ed_sk, &sk, b"golden").to_bytes()),
        HYB_SLHDSA_192S_SHA3,
        "Ed448SlhDsa192s wire drifted"
    );

    // Ed448SlhDsa192f
    let (_, sk) = generate_keypair_192f_from_seed(&[0x24; 32]).unwrap();
    assert_eq!(
        sha3_hex(&Ed448SlhDsa192f::sign(&ed_sk, &sk, b"golden").to_bytes()),
        HYB_SLHDSA_192F_SHA3,
        "Ed448SlhDsa192f wire drifted"
    );

    // Ed448SlhDsa256s
    let (_, sk) = generate_keypair_256s_from_seed(&[0x25; 32]).unwrap();
    assert_eq!(
        sha3_hex(&Ed448SlhDsa256s::sign(&ed_sk, &sk, b"golden").to_bytes()),
        HYB_SLHDSA_256S_SHA3,
        "Ed448SlhDsa256s wire drifted"
    );

    // Ed448SlhDsa256f
    let (_, sk) = generate_keypair_256f_from_seed(&[0x26; 32]).unwrap();
    assert_eq!(
        sha3_hex(&Ed448SlhDsa256f::sign(&ed_sk, &sk, b"golden").to_bytes()),
        HYB_SLHDSA_256F_SHA3,
        "Ed448SlhDsa256f wire drifted"
    );
}
