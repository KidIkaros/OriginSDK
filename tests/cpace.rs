// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! draft-irtf-cfrg-cpace-21 Appendix B.4 known-answer tests for
//! CPace-decaf448/SHAKE-256.

use origin_crypto_sdk::cpace::{
    calculate_generator, derive_isk_ir, derive_isk_oc, derive_session_id_ir, derive_session_id_oc,
    generator_string, lv_cat, o_cat, prepend_len, scalar_from_le_bytes_mod_order, scalar_mult,
    scalar_mult_vfy, transcript_ir, transcript_oc, CPaceRole, CPaceSession, ISK_SIZE,
    PUBLIC_SHARE_SIZE,
};
use origin_crypto_sdk::CryptoError;

fn hex_bytes(input: &str) -> Vec<u8> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(compact).expect("test hex must decode")
}

fn hex_array<const N: usize>(input: &str) -> [u8; N] {
    let bytes = hex_bytes(input);
    bytes
        .try_into()
        .expect("test vector must have the expected length")
}

const PRS: &[u8] = b"Password";
const CI_HEX: &str = "0b415f696e69746961746f720b425f726573706f6e646572";
const SID_HEX: &str = "5223e0cdc45d6575668d64c552004124";
const GENERATOR_STRING_HEX: &str = "
    0d435061636544656361663434380850617373776f7264700000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000180b415f696e69746961746f720b425f726573706f6e6465
    72105223e0cdc45d6575668d64c552004124";
const GENERATOR_HEX: &str = "
    b47b2c3e328ea9f318ca695af65dc838ba5a58bdb8087ae6c6ab486a
    8bfcb13d35b301dddca91d1540a4106d38ba1bf152e5bba104193c7e";
const YA_SCALAR_HEX: &str = "
    33d561f13cfc0dca279c30e8cde895175dc25483892819eba132d58c
    13c0462a8eb0d73fda941950594bef5191d8394691f86edffcad6c1e";
const YA_HEX: &str = "
    d2926adf737d8dfe46ae47cdd0a56bbcdad96958512d39f9865ad1b6
    4b5304d4d1696983cd6d38d57e3cdb1080262198b5d4c497c64926a5";
const YB_SCALAR_HEX: &str = "
    2523c969f68fa2b2aea294c2539ef36eb1e0558abd14712a7828f16a
    85ed2c7e77e2bdd418994405fb1b57b6bbaadd66849892aac9d81402";
const YB_HEX: &str = "
    2e620e5d0bc4637f1ff97ddccb015141b2c3241b4abcb5931a7e22a9
    9fe256ae543733ce4e4c41826dda142fbfeb2639727a5233f8f0a42a";
const K_HEX: &str = "
    ee0c0ead075ed5637e167cd3e16415c114aee6e21adaddc0de9151b2
    930833e2862f4e4ec30c91de5c5249a724d9114860f2bcbbb6ca83fd";
const TRANSCRIPT_IR_HEX: &str = "
    38d2926adf737d8dfe46ae47cdd0a56bbcdad96958512d39f9865ad1
    b64b5304d4d1696983cd6d38d57e3cdb1080262198b5d4c497c64926
    a503414461382e620e5d0bc4637f1ff97ddccb015141b2c3241b4abc
    b5931a7e22a99fe256ae543733ce4e4c41826dda142fbfeb2639727a
    5233f8f0a42a03414462";
const TRANSCRIPT_OC_HEX: &str = "
    6f6338d2926adf737d8dfe46ae47cdd0a56bbcdad96958512d39f986
    5ad1b64b5304d4d1696983cd6d38d57e3cdb1080262198b5d4c497c6
    4926a503414461382e620e5d0bc4637f1ff97ddccb015141b2c3241b
    4abcb5931a7e22a99fe256ae543733ce4e4c41826dda142fbfeb2639
    727a5233f8f0a42a03414462";
const ISK_IR_HEX: &str = "
    6f3a66ce20e1bad279d32d65844cd66b7352eb61a9eb37631168fe80
    3c83c6601c6a3e0867f4b2dbe2b0cb1b530912892d2b5eb9af2e3ab3
    d8682a33e178d1d2";
const ISK_OC_HEX: &str = "
    59012b30b7a4050d1e83f7157da6cdd5baf77bf432f545e7baa1a2a1
    0bc29ef1345f9cfe2fb448bfe8a48a470d90d94cd73e4c99fc1c8b65
    1d43fb3ebed3a88f";
const SID_OUTPUT_IR_HEX: &str = "
    9b3fb936e2b9d00da70841392bf012f3d0c1bcf0a8861020f7882b0d
    7f1e54eaf6e4d850ea4ed3169e630f2968d69e19338ae23d74febf00
    3b41600b0de91ad6";
const SID_OUTPUT_OC_HEX: &str = "
    dfdf19db27b99dbf0a8943ee6a5395b48664e3930bdb0cf5a4e79646
    52e2ceafaee3645ee668a047f3fb259affac4eaec76014c2a01d2064
    9e96a19abde0cd22";
const VALID_S_HEX: &str = "
    dd1bc7015daabb7672129cc35a3ba815486b139deff9bdeca7a4fc61
    34323d34658761e90ff079972a7ca8aa5606498f4f4f0ebc0933a819";
const VALID_X_HEX: &str = "
    601431d5e51f43d422a92d3fb2373bde28217aab42524c341aa404ea
    ba5aa5541f7042dbb3253ce4c90f772b038a413dcb3a0f6bf3ae9e21";
const VALID_SX_HEX: &str = "
    388b35c60eb41b66085a2118316218681d78979d667702de105fdc1f
    21ffe884a577d795f45691781390a229a3bd7b527e831380f2f585a4";
const INVALID_Y1_HEX: &str = "
    5f1431d5e51f43d422a92d3fb2373bde28217aab42524c341aa404ea
    ba5aa5541f7042dbb3253ce4c90f772b038a413dcb3a0f6bf3ae9e21";

fn vector_inputs() -> (Vec<u8>, Vec<u8>) {
    (hex_bytes(CI_HEX), hex_bytes(SID_HEX))
}

#[test]
fn prepend_len_matches_appendix_a_vectors() {
    assert_eq!(prepend_len(b""), vec![0x00]);
    assert_eq!(prepend_len(b"1234"), hex_bytes("0431323334"));

    let input127: Vec<u8> = (0u8..127).collect();
    let encoded127 = prepend_len(&input127);
    assert_eq!(encoded127.len(), 128);
    assert_eq!(encoded127[0], 0x7f);
    assert_eq!(&encoded127[1..], input127.as_slice());

    let input128: Vec<u8> = (0u8..128).collect();
    let encoded128 = prepend_len(&input128);
    assert_eq!(encoded128.len(), 130);
    assert_eq!(&encoded128[..2], &[0x80, 0x01]);
    assert_eq!(&encoded128[2..], input128.as_slice());
}

#[test]
fn lv_cat_matches_appendix_a_vector() {
    assert_eq!(
        lv_cat(&[b"1234", b"5", b"", b"678"]),
        hex_bytes("043132333401350003363738")
    );
}

#[test]
fn o_cat_and_transcripts_match_appendix_a_vectors() {
    assert_eq!(o_cat(b"ABCD", b"BCD"), hex_bytes("6f6342434441424344"));
    assert_eq!(o_cat(b"BCD", b"ABCDE"), hex_bytes("6f634243444142434445"));

    assert_eq!(
        transcript_ir(b"123", b"PartyA", b"234", b"PartyB"),
        hex_bytes("03313233065061727479410332333406506172747942")
    );
    assert_eq!(
        transcript_ir(b"3456", b"PartyA", b"2345", b"PartyB"),
        hex_bytes("043334353606506172747941043233343506506172747942")
    );
    assert_eq!(
        transcript_oc(b"123", b"PartyA", b"234", b"PartyB"),
        hex_bytes("6f6303323334065061727479420331323306506172747941")
    );
    assert_eq!(
        transcript_oc(b"3456", b"PartyA", b"2345", b"PartyB"),
        hex_bytes("6f63043334353606506172747941043233343506506172747942")
    );
}

#[test]
fn generator_string_matches_b41_vector() {
    let (ci, sid) = vector_inputs();
    let actual = generator_string(PRS, &ci, &sid);
    assert_eq!(actual, hex_bytes(GENERATOR_STRING_HEX));
    assert_eq!(actual.len(), 178);
}

#[test]
fn calculate_generator_matches_b41_vector() {
    let (ci, sid) = vector_inputs();
    let generator = calculate_generator(PRS, &ci, &sid);
    assert_eq!(
        generator.to_bytes(),
        hex_array::<PUBLIC_SHARE_SIZE>(GENERATOR_HEX)
    );
}

#[test]
fn scalar_mult_and_vfy_match_b410_vector() {
    let scalar = scalar_from_le_bytes_mod_order(&hex_array(VALID_S_HEX));
    let x_bytes = hex_array::<PUBLIC_SHARE_SIZE>(VALID_X_HEX);
    let x = origin_crypto_sdk::Decaf448Point::from_bytes(&x_bytes).expect("valid test point");
    let expected = hex_array::<PUBLIC_SHARE_SIZE>(VALID_SX_HEX);

    assert_eq!(scalar_mult(&scalar, &x), expected);
    assert_eq!(scalar_mult_vfy(&scalar, &x_bytes), expected);
}

#[test]
fn scalar_mult_vfy_returns_identity_for_b411_invalid_inputs() {
    let scalar = scalar_from_le_bytes_mod_order(&hex_array(VALID_S_HEX));
    let invalid = hex_array::<PUBLIC_SHARE_SIZE>(INVALID_Y1_HEX);
    let identity = [0u8; PUBLIC_SHARE_SIZE];

    assert_eq!(scalar_mult_vfy(&scalar, &invalid), identity);
    assert_eq!(scalar_mult_vfy(&scalar, &identity), identity);
}

#[test]
fn full_b4_vector_matches_messages_secret_points_and_isks() {
    let (ci, sid) = vector_inputs();
    let generator = calculate_generator(PRS, &ci, &sid);
    let ya_scalar = scalar_from_le_bytes_mod_order(&hex_array(YA_SCALAR_HEX));
    let yb_scalar = scalar_from_le_bytes_mod_order(&hex_array(YB_SCALAR_HEX));
    let ya = hex_array::<PUBLIC_SHARE_SIZE>(YA_HEX);
    let yb = hex_array::<PUBLIC_SHARE_SIZE>(YB_HEX);
    let k = hex_array::<PUBLIC_SHARE_SIZE>(K_HEX);

    assert_eq!(scalar_mult(&ya_scalar, &generator), ya);
    assert_eq!(scalar_mult(&yb_scalar, &generator), yb);
    assert_eq!(scalar_mult_vfy(&ya_scalar, &yb), k);
    assert_eq!(scalar_mult_vfy(&yb_scalar, &ya), k);

    assert_eq!(
        transcript_ir(&ya, b"ADa", &yb, b"ADb"),
        hex_bytes(TRANSCRIPT_IR_HEX)
    );
    assert_eq!(
        transcript_oc(&ya, b"ADa", &yb, b"ADb"),
        hex_bytes(TRANSCRIPT_OC_HEX)
    );

    assert_eq!(
        derive_isk_ir(&sid, &k, &ya, b"ADa", &yb, b"ADb"),
        hex_array::<ISK_SIZE>(ISK_IR_HEX)
    );
    assert_eq!(
        derive_isk_oc(&sid, &k, &ya, b"ADa", &yb, b"ADb"),
        hex_array::<ISK_SIZE>(ISK_OC_HEX)
    );
    assert_eq!(
        derive_session_id_ir(&ya, b"ADa", &yb, b"ADb"),
        hex_array::<ISK_SIZE>(SID_OUTPUT_IR_HEX)
    );
    assert_eq!(
        derive_session_id_oc(&ya, b"ADa", &yb, b"ADb"),
        hex_array::<ISK_SIZE>(SID_OUTPUT_OC_HEX)
    );
}

#[test]
fn session_state_machine_reproduces_b41_through_b45() {
    let (ci, sid) = vector_inputs();
    let ya_scalar = scalar_from_le_bytes_mod_order(&hex_array(YA_SCALAR_HEX));
    let yb_scalar = scalar_from_le_bytes_mod_order(&hex_array(YB_SCALAR_HEX));
    let ya = hex_array::<PUBLIC_SHARE_SIZE>(YA_HEX);
    let yb = hex_array::<PUBLIC_SHARE_SIZE>(YB_HEX);
    let expected_isk = hex_array::<ISK_SIZE>(ISK_IR_HEX);

    let initiator =
        CPaceSession::start_with_scalar(CPaceRole::Initiator, PRS, &ci, &sid, &ya_scalar);
    let responder =
        CPaceSession::start_with_scalar(CPaceRole::Responder, PRS, &ci, &sid, &yb_scalar);

    assert_eq!(initiator.public_share(), ya);
    assert_eq!(responder.public_share(), yb);

    let initiator_isk = initiator
        .complete(&yb, b"ADa", b"ADb")
        .expect("initiator completion");
    let responder_isk = responder
        .complete(&ya, b"ADb", b"ADa")
        .expect("responder completion");

    assert_eq!(initiator_isk.as_bytes(), &expected_isk);
    assert_eq!(responder_isk.as_bytes(), &expected_isk);
}

#[test]
fn random_session_roundtrip_produces_matching_keys() {
    let (ci, sid) = vector_inputs();
    let initiator =
        CPaceSession::start(CPaceRole::Initiator, PRS, &ci, &sid).expect("initiator start");
    let responder =
        CPaceSession::start(CPaceRole::Responder, PRS, &ci, &sid).expect("responder start");
    let ya = initiator.public_share();
    let yb = responder.public_share();

    let initiator_isk = initiator
        .complete(&yb, b"ADa", b"ADb")
        .expect("initiator completion");
    let responder_isk = responder
        .complete(&ya, b"ADb", b"ADa")
        .expect("responder completion");

    assert_eq!(initiator_isk.as_bytes(), responder_isk.as_bytes());
}

#[test]
fn wrong_password_does_not_abort_but_produces_different_keys() {
    let (ci, sid) = vector_inputs();
    let ya_scalar = scalar_from_le_bytes_mod_order(&hex_array(YA_SCALAR_HEX));
    let yb_scalar = scalar_from_le_bytes_mod_order(&hex_array(YB_SCALAR_HEX));

    let initiator =
        CPaceSession::start_with_scalar(CPaceRole::Initiator, PRS, &ci, &sid, &ya_scalar);
    let wrong_responder =
        CPaceSession::start_with_scalar(CPaceRole::Responder, b"Passwore", &ci, &sid, &yb_scalar);
    let ya = initiator.public_share();
    let wrong_yb = wrong_responder.public_share();

    let initiator_isk = initiator
        .complete(&wrong_yb, b"ADa", b"ADb")
        .expect("wrong password must not create an online oracle");
    let responder_isk = wrong_responder
        .complete(&ya, b"ADb", b"ADa")
        .expect("wrong password must not create an online oracle");

    assert_ne!(initiator_isk.as_bytes(), responder_isk.as_bytes());
}

#[test]
fn invalid_and_identity_peer_shares_have_identical_error_shape() {
    let (ci, sid) = vector_inputs();
    let ya_scalar = scalar_from_le_bytes_mod_order(&hex_array(YA_SCALAR_HEX));
    let invalid = hex_array::<PUBLIC_SHARE_SIZE>(INVALID_Y1_HEX);
    let identity = [0u8; PUBLIC_SHARE_SIZE];

    let invalid_result =
        CPaceSession::start_with_scalar(CPaceRole::Initiator, PRS, &ci, &sid, &ya_scalar)
            .complete(&invalid, b"ADa", b"ADb");
    let identity_result =
        CPaceSession::start_with_scalar(CPaceRole::Initiator, PRS, &ci, &sid, &ya_scalar)
            .complete(&identity, b"ADa", b"ADb");

    assert!(matches!(
        invalid_result,
        Err(CryptoError::AuthenticationFailed)
    ));
    assert!(matches!(
        identity_result,
        Err(CryptoError::AuthenticationFailed)
    ));
}
