// SPDX-License-Identifier: Apache-2.0

//! CPace password-authenticated key exchange over RFC 9496 `decaf448` with SHAKE-256.
//!
//! This module implements the `CPACE-DECAF448-SHAKE256` cipher-suite-specific
//! operations from draft-irtf-cfrg-cpace-21. It is a balanced PAKE: both sides
//! derive the same intermediate session key (`ISK`) exactly when they use the
//! same password-related string (`PRS`), channel identifier (`CI`), session
//! identifier (`sid`), and transcript.
//!
//! # Roles and transcripts
//!
//! [`CPaceSession`](crate::cpace::CPaceSession) implements the initiator/responder transcript
//! (`transcript_ir`). Vallum-style protocols with clear client/server or
//! offerer/joiner roles should use it. Applications without ordered roles can
//! compose the lower-level [`scalar_mult_vfy`](crate::cpace::scalar_mult_vfy) and
//! [`derive_isk_oc`](crate::cpace::derive_isk_oc) functions
//! instead.
//!
//! # Security notes
//!
//! - There is deliberately no cipher-suite negotiation in this API.
//! - Invalid peer encodings and identity shared points produce the same
//!   [`CryptoError::AuthenticationFailed`] shape to avoid correctness-oracle
//!   behavior (Dragonblood-style attacks).
//! - A wrong `PRS` does **not** abort the exchange; it yields a different key.
//!   This is essential to CPace's offline-dictionary-attack resistance.
//! - The ephemeral scalar and final `ISK` are zeroized on drop.
//!
//! draft-irtf-cfrg-cpace is not yet an RFC. This implementation is pinned to
//! draft version 21 and carries the SDK's usual pre-audit evidence posture.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use subtle::ConstantTimeEq;

use crate::decaf448::{Decaf448Point, Decaf448Scalar, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE};
use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;

/// Domain-separation identifier for CPace over decaf448.
pub const DSI: &[u8] = b"CPaceDecaf448";
/// Domain-separation identifier used for the final ISK derivation.
pub const DSI_ISK: &[u8] = b"CPaceDecaf448_ISK";
/// SHAKE-256 input block size used by `generator_string` padding.
pub const SHAKE256_INPUT_BLOCK_SIZE: usize = 136;
/// Size in bytes of a CPace scalar input encoding.
pub const SCALAR_SIZE: usize = SECRET_KEY_SIZE;
/// Size in bytes of an encoded CPace public share or shared point.
pub const PUBLIC_SHARE_SIZE: usize = PUBLIC_KEY_SIZE;
/// Default CPace ISK and session-id output size for SHAKE-256 (`H.b_in_bytes`).
pub const ISK_SIZE: usize = 64;
/// CPace-decaf448 group-size parameter from the draft.
pub const GROUP_SIZE_BITS: usize = 445;

const UNIFORM_SIZE: usize = crate::decaf448::UNIFORM_BYTES_SIZE;

fn leb128_len(mut value: usize) -> usize {
    let mut len = 0;
    loop {
        len += 1;
        value >>= 7;
        if value == 0 {
            return len;
        }
    }
}

fn prepend_len_encoded_len(data_len: usize) -> usize {
    data_len + leb128_len(data_len)
}

/// Encode `data` as `LEB128(len(data)) || data`, as specified in Appendix A.1.
pub fn prepend_len(data: &[u8]) -> Vec<u8> {
    let mut length = data.len();
    let mut out = Vec::with_capacity(data.len() + leb128_len(length));
    loop {
        if length < 128 {
            out.push(length as u8);
        } else {
            out.push(((length & 0x7f) as u8) + 0x80);
        }
        length >>= 7;
        if length == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
    out
}

/// Length-value concatenation: `prepend_len(a0) || prepend_len(a1) || ...`.
pub fn lv_cat(parts: &[&[u8]]) -> Vec<u8> {
    let capacity = parts.iter().map(|p| prepend_len_encoded_len(p.len())).sum();
    let mut out = Vec::with_capacity(capacity);
    for part in parts {
        out.extend_from_slice(&prepend_len(part));
    }
    out
}

fn lexicographically_larger(bytes1: &[u8], bytes2: &[u8]) -> bool {
    matches!(bytes1.cmp(bytes2), std::cmp::Ordering::Greater)
}

/// Ordered concatenation from Appendix A.3: place the lexicographically larger
/// byte string first and prepend `b"oc"`.
pub fn o_cat(bytes1: &[u8], bytes2: &[u8]) -> Vec<u8> {
    let (first, second) = if lexicographically_larger(bytes1, bytes2) {
        (bytes1, bytes2)
    } else {
        (bytes2, bytes1)
    };
    let mut out = Vec::with_capacity(2 + first.len() + second.len());
    out.extend_from_slice(b"oc");
    out.extend_from_slice(first);
    out.extend_from_slice(second);
    out
}

/// Initiator/responder transcript: `lv_cat(Ya,ADa) || lv_cat(Yb,ADb)`.
pub fn transcript_ir(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    let mut out = lv_cat(&[ya, ada]);
    out.extend_from_slice(&lv_cat(&[yb, adb]));
    out
}

/// Ordered-composition transcript for applications without initiator/responder roles.
pub fn transcript_oc(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    o_cat(&lv_cat(&[ya, ada]), &lv_cat(&[yb, adb]))
}

/// Build the padded generator input string for CPACE-DECAF448-SHAKE256.
///
/// This is the §8.1 construction with `DSI`, `H.s_in_bytes = 136`, and
/// `len_zpad = max(0, s_in_bytes - 1 - len(prepend_len(PRS)) - len(prepend_len(DSI)))`.
pub fn generator_string(prs: &[u8], ci: &[u8], sid: &[u8]) -> Vec<u8> {
    let len_zpad = SHAKE256_INPUT_BLOCK_SIZE.saturating_sub(
        1 + prepend_len_encoded_len(prs.len()) + prepend_len_encoded_len(DSI.len()),
    );
    let zpad = vec![0u8; len_zpad];
    lv_cat(&[DSI, prs, zpad.as_slice(), ci, sid])
}

fn shake256(input: &[u8], out: &mut [u8]) {
    let mut hasher = Shake256::default();
    hasher.update(input);
    let mut reader = hasher.finalize_xof();
    reader.read(out);
}

/// Calculate the password-dependent CPace generator as a decoded decaf448 point.
///
/// Implements §8.3: `SHAKE256(generator_string, 112)` followed by RFC 9496
/// `decaf448` element derivation (`Decaf448Point::from_uniform_bytes`).
pub fn calculate_generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> Decaf448Point {
    let mut gen_str = generator_string(prs, ci, sid);
    let mut uniform = [0u8; UNIFORM_SIZE];
    shake256(&gen_str, &mut uniform);
    gen_str.zeroize();
    let generator = Decaf448Point::from_uniform_bytes(&uniform);
    uniform.zeroize();
    generator
}

/// Interpret a 56-byte little-endian integer as a decaf448 scalar modulo the group order.
///
/// This is the scalar input form used by the CPace draft's test vectors and by
/// the recommended masked-random sampler. Production sessions should normally
/// use [`sample_scalar`] rather than constructing scalars directly.
pub fn scalar_from_le_bytes_mod_order(bytes: &[u8; SCALAR_SIZE]) -> Decaf448Scalar {
    let mut wide = [0u8; crate::decaf448::UNIFORM_BYTES_SIZE];
    wide[..SCALAR_SIZE].copy_from_slice(bytes);
    let scalar = Decaf448Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    scalar
}

fn mask_random_scalar_bytes(bytes: &mut [u8; SCALAR_SIZE]) {
    // decaf448 group_size_bits is 445. Bits are counted little-endian from
    // zero; bits #446 and #447 are the two most significant bits of byte 55.
    // Clearing them yields a 446-bit little-endian integer, as §8.3 specifies.
    bytes[SCALAR_SIZE - 1] &= 0x3f;
}

/// Sample an ephemeral CPace scalar using the draft's recommended procedure.
///
/// The sampler draws 56 random bytes, clears the bits above the decaf448
/// `group_size_bits` parameter, interprets the result little-endian, and
/// resamples only in the negligible-probability case that reduction modulo the
/// group order yields zero.
pub fn sample_scalar() -> Result<Decaf448Scalar> {
    loop {
        let mut bytes = [0u8; SCALAR_SIZE];
        crate::fill_random(&mut bytes)?;
        mask_random_scalar_bytes(&mut bytes);
        let scalar = scalar_from_le_bytes_mod_order(&bytes);
        bytes.zeroize();
        if !scalar.is_zero() {
            return Ok(scalar);
        }
    }
}

/// CPace `G.scalar_mult(y,_g)`: multiply a decoded point and return its public encoding.
pub fn scalar_mult(scalar: &Decaf448Scalar, point: &Decaf448Point) -> [u8; PUBLIC_SHARE_SIZE] {
    point.mul_scalar(scalar).to_bytes()
}

/// CPace `G.scalar_mult_vfy(y,X)`: decode a public encoding, multiply, and encode.
///
/// If decoding fails this returns the public identity encoding, exactly as the
/// draft requires. The caller must compare the result against the identity and
/// abort; [`CPaceSession::complete`] performs that check.
pub fn scalar_mult_vfy(
    scalar: &Decaf448Scalar,
    encoded: &[u8; PUBLIC_SHARE_SIZE],
) -> [u8; PUBLIC_SHARE_SIZE] {
    match Decaf448Point::from_bytes(encoded) {
        Ok(point) => scalar_mult(scalar, &point),
        Err(_) => Decaf448Point::identity().to_bytes(),
    }
}

fn hash_to_isk(input: &[u8]) -> [u8; ISK_SIZE] {
    let mut out = [0u8; ISK_SIZE];
    shake256(input, &mut out);
    out
}

fn isk_input(sid: &[u8], k: &[u8; PUBLIC_SHARE_SIZE]) -> Vec<u8> {
    lv_cat(&[DSI_ISK, sid, k])
}

/// Derive the 64-byte CPace ISK using the initiator/responder transcript.
pub fn derive_isk_ir(
    sid: &[u8],
    k: &[u8; PUBLIC_SHARE_SIZE],
    ya: &[u8],
    ada: &[u8],
    yb: &[u8],
    adb: &[u8],
) -> [u8; ISK_SIZE] {
    let mut input = isk_input(sid, k);
    input.extend_from_slice(&transcript_ir(ya, ada, yb, adb));
    let isk = hash_to_isk(&input);
    input.zeroize();
    isk
}

/// Derive the 64-byte CPace ISK using the ordered-composition transcript.
pub fn derive_isk_oc(
    sid: &[u8],
    k: &[u8; PUBLIC_SHARE_SIZE],
    ya: &[u8],
    ada: &[u8],
    yb: &[u8],
    adb: &[u8],
) -> [u8; ISK_SIZE] {
    let mut input = isk_input(sid, k);
    input.extend_from_slice(&transcript_oc(ya, ada, yb, adb));
    let isk = hash_to_isk(&input);
    input.zeroize();
    isk
}

/// Optional CPace session-id output for the initiator/responder transcript.
pub fn derive_session_id_ir(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> [u8; ISK_SIZE] {
    let mut input = b"CPaceSidOutput".to_vec();
    input.extend_from_slice(&transcript_ir(ya, ada, yb, adb));
    hash_to_isk(&input)
}

/// Optional CPace session-id output for the ordered-composition transcript.
pub fn derive_session_id_oc(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> [u8; ISK_SIZE] {
    let mut input = b"CPaceSidOutput".to_vec();
    input.extend_from_slice(&transcript_oc(ya, ada, yb, adb));
    hash_to_isk(&input)
}

/// The role a CPace party plays in the initiator/responder transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CPaceRole {
    /// The party whose share and associated data appear first in `transcript_ir`.
    Initiator,
    /// The party whose share and associated data appear second in `transcript_ir`.
    Responder,
}

/// A one-round CPace-decaf448/SHAKE-256 session.
///
/// `start` samples a fresh ephemeral scalar. [`CPaceSession::complete`] consumes
/// the session, so an ephemeral scalar cannot be reused by mistake.
pub struct CPaceSession {
    role: CPaceRole,
    scalar: Decaf448Scalar,
    sid: Vec<u8>,
    public_share: [u8; PUBLIC_SHARE_SIZE],
}

impl CPaceSession {
    /// Start a CPace session with a freshly sampled ephemeral scalar.
    pub fn start(role: CPaceRole, prs: &[u8], ci: &[u8], sid: &[u8]) -> Result<Self> {
        let scalar = sample_scalar()?;
        Ok(Self::start_with_scalar(role, prs, ci, sid, &scalar))
    }

    /// Start a CPace session with a caller-supplied scalar.
    ///
    /// This constructor exists for test vectors, deterministic interoperability
    /// harnesses, and integrations that already enforce ephemeral-scalar hygiene.
    /// Production callers should use [`CPaceSession::start`]; reuse or prediction
    /// of CPace scalars destroys the PAKE's security.
    pub fn start_with_scalar(
        role: CPaceRole,
        prs: &[u8],
        ci: &[u8],
        sid: &[u8],
        scalar: &Decaf448Scalar,
    ) -> Self {
        let generator = calculate_generator(prs, ci, sid);
        let public_share = scalar_mult(scalar, &generator);
        Self {
            role,
            scalar: scalar.clone(),
            sid: sid.to_vec(),
            public_share,
        }
    }

    /// The 56-byte encoded public share to send to the peer.
    pub fn public_share(&self) -> [u8; PUBLIC_SHARE_SIZE] {
        self.public_share
    }

    /// Complete the exchange and derive the 64-byte ISK.
    ///
    /// `own_ad` and `peer_ad` are the associated-data values carried alongside
    /// the two CPace shares. The initiator/responder ordering is supplied from
    /// the role fixed at construction; callers do not need to reorder them.
    ///
    /// Invalid peer encodings and identity shared points both fail with
    /// [`CryptoError::AuthenticationFailed`].
    pub fn complete(
        self,
        peer_share: &[u8; PUBLIC_SHARE_SIZE],
        own_ad: &[u8],
        peer_ad: &[u8],
    ) -> Result<CPaceSessionKey> {
        let mut k = scalar_mult_vfy(&self.scalar, peer_share);
        if bool::from(k.ct_eq(&Decaf448Point::identity().to_bytes())) {
            k.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }

        let isk = match self.role {
            CPaceRole::Initiator => derive_isk_ir(
                &self.sid,
                &k,
                &self.public_share,
                own_ad,
                peer_share,
                peer_ad,
            ),
            CPaceRole::Responder => derive_isk_ir(
                &self.sid,
                &k,
                peer_share,
                peer_ad,
                &self.public_share,
                own_ad,
            ),
        };
        k.zeroize();
        Ok(CPaceSessionKey(isk))
    }
}

impl std::fmt::Debug for CPaceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CPaceSession")
            .field("role", &self.role)
            .field("public_share", &"56-byte share")
            .finish_non_exhaustive()
    }
}

/// A 64-byte CPace intermediate session key. Zeroized on drop.
#[derive(Clone)]
pub struct CPaceSessionKey([u8; ISK_SIZE]);

impl CPaceSessionKey {
    /// The raw ISK bytes. Feed them through an application-domain-separated KDF
    /// before using them as protocol keys.
    pub fn as_bytes(&self) -> &[u8; ISK_SIZE] {
        &self.0
    }
}

impl Drop for CPaceSessionKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for CPaceSessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CPaceSessionKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_boundaries_are_canonical() {
        assert_eq!(prepend_len(&[0u8; 127])[0], 0x7f);
        assert_eq!(&prepend_len(&[0u8; 128])[..2], &[0x80, 0x01]);
        assert_eq!(&prepend_len(&[0u8; 16_384])[..3], &[0x80, 0x80, 0x01]);
    }

    #[test]
    fn scalar_mask_keeps_bit_445_and_clears_bits_446_and_447() {
        let mut bytes = [0xffu8; SCALAR_SIZE];
        mask_random_scalar_bytes(&mut bytes);
        assert_eq!(bytes[SCALAR_SIZE - 1], 0x3f);
    }

    #[test]
    fn lexicographic_order_matches_appendix_a_cases() {
        assert!(!lexicographically_larger(b"\0", b"\0\0"));
        assert!(lexicographically_larger(b"\x01", b"\0\0"));
        assert!(lexicographically_larger(b"\0\0", b"\0"));
        assert!(!lexicographically_larger(b"\0\0", b"\x01"));
        assert!(!lexicographically_larger(b"\0\x01", b"\x01"));
        assert!(!lexicographically_larger(b"ABCD", b"BCD"));
    }
}
