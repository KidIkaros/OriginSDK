// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! The hybrid constructions.
//!
//! Every construction is a unit struct of named component fields — the
//! field names are the public record of *which* primitive produced each
//! part — over the shared combinators in [`super::combinators`], which
//! encode the security contract once:
//!
//! - non-KDF constructions: `verify = signature check ∧ ct_eq(recomputed digest)`
//! - signature hybrids: `verify = both_must_verify(component_a, component_b)`
//! - KDF construction: derive subkeys, then `signature check ∧ ct_eq × 2`
//!
//! `sign`/`try_sign` pairs follow the crate convention: the infallible
//! `sign` delegates to the fallible `try_sign` and documents its panic.

use ed25519_dalek::{Signer, Verifier};

use crate::error::{CryptoError, Result};
use crate::pqc::ed448::{
    Signature as Ed448Signature, SigningKey as Ed448SigningKey, VerifyingKey as Ed448VerifyingKey,
};
#[cfg(feature = "faest")]
use crate::pqc::faest::{
    sign_128f as faest128f_sign, sign_128f_randomized as faest128f_sign_randomized,
    sign_128s as faest128s_sign, sign_128s_randomized as faest128s_sign_randomized,
    sizes as faest_sizes, verify_128f as faest128f_verify, verify_128s as faest128s_verify,
    Faest128fPrivateKey, Faest128fPublicKey, Faest128sPrivateKey, Faest128sPublicKey,
};
use crate::pqc::falcon1024::{
    sign as falcon_sign, verify as falcon_verify, FalconPrivateKey, FalconPublicKey,
    FalconSignature,
};
use crate::pqc::falcon512::{
    sign as falcon512_sign, verify as falcon512_verify, Falcon512PrivateKey, Falcon512PublicKey,
    Falcon512Signature,
};
#[cfg(feature = "slh-dsa")]
use crate::pqc::slhdsa::{
    sign as slhdsa128f_sign, sign_128s, sign_128s_hedged, sign_128s_hedged_with_entropy, sign_192f,
    sign_192f_hedged, sign_192f_hedged_with_entropy, sign_192s, sign_192s_hedged,
    sign_192s_hedged_with_entropy, sign_256f, sign_256f_hedged, sign_256f_hedged_with_entropy,
    sign_256s, sign_256s_hedged, sign_256s_hedged_with_entropy,
    sign_hedged as slhdsa128f_sign_hedged,
    sign_hedged_with_entropy as slhdsa128f_sign_hedged_with_entropy, sizes as slhdsa_sizes,
    verify as slhdsa128f_verify, verify_128s, verify_192f, verify_192s, verify_256f, verify_256s,
    SlhDsa128sPrivateKey, SlhDsa128sPublicKey, SlhDsa192fPrivateKey, SlhDsa192fPublicKey,
    SlhDsa192sPrivateKey, SlhDsa192sPublicKey, SlhDsa256fPrivateKey, SlhDsa256fPublicKey,
    SlhDsa256sPrivateKey, SlhDsa256sPublicKey, SlhDsaPrivateKey, SlhDsaPublicKey,
};
#[cfg(any(feature = "slh-dsa", feature = "faest"))]
use rand::{CryptoRng, RngCore};

use crate::primitives::{blake3, sha3_256};

use super::combinators::{
    both_must_verify, ct_eq_or_failed, shake256_output, skein512, verify_sig_and_digest,
};
use super::kdf::derive_hybrid_keys;

// Ed25519 signature types — re-exported at `signing::hybrid` via `mod.rs`.
use super::{Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey};

// ============================================================================
// Component checks — normalize each primitive's verify shape to `Result<()>`
// ============================================================================

fn ed25519_check(pk: &Ed25519VerifyingKey, msg: &[u8], sig: &Ed25519Signature) -> Result<()> {
    pk.verify(msg, sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

fn ed448_check(pk: &Ed448VerifyingKey, msg: &[u8], sig: &Ed448Signature) -> Result<()> {
    pk.verify(msg, sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

fn falcon1024_check(pk: &FalconPublicKey, msg: &[u8], sig: &FalconSignature) -> Result<()> {
    falcon_verify(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

fn falcon512_check(pk: &Falcon512PublicKey, msg: &[u8], sig: &Falcon512Signature) -> Result<()> {
    if falcon512_verify(msg, sig, pk) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

#[cfg(feature = "slh-dsa")]
fn slhdsa128s_check(pk: &SlhDsa128sPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    verify_128s(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "slh-dsa")]
fn slhdsa128f_check(pk: &SlhDsaPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    slhdsa128f_verify(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "slh-dsa")]
fn slhdsa192s_check(pk: &SlhDsa192sPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    verify_192s(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "slh-dsa")]
fn slhdsa192f_check(pk: &SlhDsa192fPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    verify_192f(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "slh-dsa")]
fn slhdsa256s_check(pk: &SlhDsa256sPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    verify_256s(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "slh-dsa")]
fn slhdsa256f_check(pk: &SlhDsa256fPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    verify_256f(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "faest")]
fn faest128s_check(pk: &Faest128sPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    faest128s_verify(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(feature = "faest")]
fn faest128f_check(pk: &Faest128fPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    faest128f_verify(msg, sig, pk).map_err(|_| CryptoError::AuthenticationFailed)
}

// ============================================================================
// Non-KDF constructions: signature + message digest, both must verify
// ============================================================================

/// Ed25519 + BLAKE3 hash combiner (non-KDF)
/// Domain-separated signing payload: `domain ‖ message`.
///
/// H-1 remediation: component signatures must not be byte-identical to
/// standalone signatures over the same message — otherwise the Ed25519 half
/// of a hybrid signature is extractable and replayable as a standalone
/// Ed25519 signature (cross-context replay). Binding the construction
/// identity into the signed payload makes hybrid component signatures
/// invalid outside their hybrid context. Wire-format breaking change.
fn hybrid_payload(domain: &[u8], message: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(domain.len() + message.len());
    v.extend_from_slice(domain);
    v.extend_from_slice(message);
    v
}

#[derive(Clone, Debug)]
pub struct Ed25519Blake3 {
    /// The Ed25519 signature.
    pub ed25519_sig: Ed25519Signature,
    /// The BLAKE3 hash of the message.
    pub blake3_hash: blake3::Hash,
}

impl Ed25519Blake3 {
    /// Sign message with Ed25519 and compute BLAKE3 hash of message
    pub fn sign(signing_key: &Ed25519SigningKey, message: &[u8]) -> Self {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-blake3-v1", message);
        let message = __hybrid_payload.as_slice();
        Self {
            ed25519_sig: signing_key.sign(message),
            blake3_hash: blake3::hash(message),
        }
    }

    /// Verify Ed25519 signature and check BLAKE3 hash matches message
    pub fn verify(verifying_key: &Ed25519VerifyingKey, message: &[u8], sig: &Self) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-blake3-v1", message);
        let message = __hybrid_payload.as_slice();
        verify_sig_and_digest(
            ed25519_check(verifying_key, message, &sig.ed25519_sig),
            message,
            sig.blake3_hash.as_bytes(),
            |m| blake3::hash(m).as_bytes().to_vec(),
        )
    }
}

/// Ed25519 + SHAKE256 combiner (non-KDF)
#[derive(Clone, Debug)]
pub struct Ed25519Shake256 {
    /// The Ed25519 signature.
    pub ed25519_sig: Ed25519Signature,
    /// The SHAKE256 output of the message.
    pub shake_output: Vec<u8>,
}

impl Ed25519Shake256 {
    /// Sign message with Ed25519 and compute SHAKE256 output of message
    pub fn sign(signing_key: &Ed25519SigningKey, message: &[u8], shake_len: usize) -> Self {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-shake256-v1", message);
        let message = __hybrid_payload.as_slice();
        Self {
            ed25519_sig: signing_key.sign(message),
            shake_output: shake256_output(message, shake_len),
        }
    }

    /// Verify Ed25519 signature and check SHAKE256 output matches message
    pub fn verify(verifying_key: &Ed25519VerifyingKey, message: &[u8], sig: &Self) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-shake256-v1", message);
        let message = __hybrid_payload.as_slice();
        verify_sig_and_digest(
            ed25519_check(verifying_key, message, &sig.ed25519_sig),
            message,
            &sig.shake_output,
            |m| shake256_output(m, sig.shake_output.len()),
        )
    }
}

/// Ed25519 + Skein-512 hash combiner (non-KDF)
#[derive(Clone, Debug)]
pub struct Ed25519Skein512 {
    /// The Ed25519 signature.
    pub ed25519_sig: Ed25519Signature,
    /// The Skein-512 hash of the message.
    pub skein512_hash: [u8; 64],
}

impl Ed25519Skein512 {
    /// Sign message with Ed25519 and compute Skein-512 hash
    pub fn sign(signing_key: &Ed25519SigningKey, message: &[u8]) -> Self {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-skein512-v1", message);
        let message = __hybrid_payload.as_slice();
        Self {
            ed25519_sig: signing_key.sign(message),
            skein512_hash: skein512(message),
        }
    }

    /// Verify Ed25519 signature and check Skein-512 hash matches message
    pub fn verify(verifying_key: &Ed25519VerifyingKey, message: &[u8], sig: &Self) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-skein512-v1", message);
        let message = __hybrid_payload.as_slice();
        verify_sig_and_digest(
            ed25519_check(verifying_key, message, &sig.ed25519_sig),
            message,
            &sig.skein512_hash,
            |m| skein512(m).to_vec(),
        )
    }
}

/// Ed448 + SHAKE256 combiner (non-KDF)
#[derive(Clone, Debug)]
pub struct Ed448Shake256 {
    /// The Ed448 signature.
    pub ed448_sig: Ed448Signature,
    /// The SHAKE256 output of the message.
    pub shake_output: Vec<u8>,
}

impl Ed448Shake256 {
    /// Sign message with Ed448 and compute SHAKE256 output
    pub fn sign(signing_key: &Ed448SigningKey, message: &[u8], shake_len: usize) -> Self {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-shake256-v1", message);
        let message = __hybrid_payload.as_slice();
        Self {
            ed448_sig: signing_key.sign(message),
            shake_output: shake256_output(message, shake_len),
        }
    }

    /// Verify Ed448 signature and check SHAKE256 output
    pub fn verify(verifying_key: &Ed448VerifyingKey, message: &[u8], sig: &Self) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-shake256-v1", message);
        let message = __hybrid_payload.as_slice();
        verify_sig_and_digest(
            ed448_check(verifying_key, message, &sig.ed448_sig),
            message,
            &sig.shake_output,
            |m| shake256_output(m, sig.shake_output.len()),
        )
    }
}

/// Ed448 + Skein-512 hash combiner (non-KDF)
#[derive(Clone, Debug)]
pub struct Ed448Skein512 {
    /// The Ed448 signature.
    pub ed448_sig: Ed448Signature,
    /// The Skein-512 hash of the message.
    pub skein512_hash: [u8; 64],
}

impl Ed448Skein512 {
    /// Sign message with Ed448 and compute Skein-512 hash
    pub fn sign(signing_key: &Ed448SigningKey, message: &[u8]) -> Self {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-skein512-v1", message);
        let message = __hybrid_payload.as_slice();
        Self {
            ed448_sig: signing_key.sign(message),
            skein512_hash: skein512(message),
        }
    }

    /// Verify Ed448 signature and check Skein-512 hash
    pub fn verify(verifying_key: &Ed448VerifyingKey, message: &[u8], sig: &Self) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-skein512-v1", message);
        let message = __hybrid_payload.as_slice();
        verify_sig_and_digest(
            ed448_check(verifying_key, message, &sig.ed448_sig),
            message,
            &sig.skein512_hash,
            |m| skein512(m).to_vec(),
        )
    }
}

/// Ed448 + SHA3-256 hash combiner (non-KDF)
#[derive(Clone, Debug)]
pub struct Ed448Sha3_256 {
    /// The Ed448 signature.
    pub ed448_sig: Ed448Signature,
    /// The SHA3-256 hash of the message.
    pub sha3_hash: [u8; 32],
}

impl Ed448Sha3_256 {
    /// Sign message with Ed448 and compute SHA3-256 hash
    pub fn sign(signing_key: &Ed448SigningKey, message: &[u8]) -> Self {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-sha3-256-v1", message);
        let message = __hybrid_payload.as_slice();
        Self {
            ed448_sig: signing_key.sign(message),
            sha3_hash: sha3_256(message),
        }
    }

    /// Verify Ed448 signature and check SHA3-256 hash
    pub fn verify(verifying_key: &Ed448VerifyingKey, message: &[u8], sig: &Self) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-sha3-256-v1", message);
        let message = __hybrid_payload.as_slice();
        verify_sig_and_digest(
            ed448_check(verifying_key, message, &sig.ed448_sig),
            message,
            &sig.sha3_hash,
            |m| sha3_256(m).to_vec(),
        )
    }
}

// ============================================================================
// Signature hybrids: two full signatures, both must verify
// ============================================================================

/// Ed25519 + Falcon-1024 hybrid signature (both must verify)
#[derive(Clone, Debug)]
pub struct Ed25519Falcon1024 {
    /// The Ed25519 signature.
    pub ed25519_sig: Ed25519Signature,
    /// The Falcon-1024 signature.
    pub falcon_sig: FalconSignature,
}

impl Ed25519Falcon1024 {
    /// Sign with both Ed25519 and Falcon-1024 keys
    ///
    /// # Panics
    /// Panics if Falcon signing fails (e.g. malformed private key).
    /// Use [`Ed25519Falcon1024::try_sign`] for a fallible variant.
    pub fn sign(
        ed25519_sk: &Ed25519SigningKey,
        falcon_sk: &FalconPrivateKey,
        message: &[u8],
    ) -> Self {
        Self::try_sign(ed25519_sk, falcon_sk, message).expect("Falcon signing failed")
    }

    /// Sign with both Ed25519 and Falcon-1024 keys, returning an error on failure.
    pub fn try_sign(
        ed25519_sk: &Ed25519SigningKey,
        falcon_sk: &FalconPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-falcon1024-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed25519_sig: ed25519_sk.sign(message),
            falcon_sig: falcon_sign(message, falcon_sk)?,
        })
    }

    /// Verify both signatures - both MUST be valid
    pub fn verify(
        ed25519_pk: &Ed25519VerifyingKey,
        falcon_pk: &FalconPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-falcon1024-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed25519_check(ed25519_pk, message, &sig.ed25519_sig),
            || falcon1024_check(falcon_pk, message, &sig.falcon_sig),
        )
    }
}

/// Ed25519 + Falcon-512 hybrid signature (both must verify)
#[derive(Clone, Debug)]
pub struct Ed25519Falcon512 {
    /// The Ed25519 signature.
    pub ed25519_sig: Ed25519Signature,
    /// The Falcon-512 signature.
    pub falcon_sig: Falcon512Signature,
}

impl Ed25519Falcon512 {
    /// Sign with both Ed25519 and Falcon-512 keys
    ///
    /// # Panics
    /// Panics if Falcon-512 signing fails (e.g. malformed private key).
    /// Use [`Ed25519Falcon512::try_sign`] for a fallible variant.
    pub fn sign(
        ed25519_sk: &Ed25519SigningKey,
        falcon_sk: &Falcon512PrivateKey,
        message: &[u8],
    ) -> Self {
        Self::try_sign(ed25519_sk, falcon_sk, message).expect("Falcon-512 signing failed")
    }

    /// Sign with both Ed25519 and Falcon-512 keys, returning an error on failure.
    pub fn try_sign(
        ed25519_sk: &Ed25519SigningKey,
        falcon_sk: &Falcon512PrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-falcon512-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed25519_sig: ed25519_sk.sign(message),
            falcon_sig: falcon512_sign(message, falcon_sk)?,
        })
    }

    /// Verify both signatures - both MUST be valid
    pub fn verify(
        ed25519_pk: &Ed25519VerifyingKey,
        falcon_pk: &Falcon512PublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed25519-falcon512-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed25519_check(ed25519_pk, message, &sig.ed25519_sig),
            || falcon512_check(falcon_pk, message, &sig.falcon_sig),
        )
    }
}

/// Ed448 + Falcon-1024 hybrid signature (both must verify)
#[derive(Clone, Debug)]
pub struct Ed448Falcon1024 {
    /// The Ed448 signature.
    pub ed448_sig: Ed448Signature,
    /// The Falcon-1024 signature.
    pub falcon_sig: FalconSignature,
}

impl Ed448Falcon1024 {
    /// Sign with both Ed448 and Falcon-1024 keys
    ///
    /// # Panics
    /// Panics if Falcon signing fails (e.g. malformed private key).
    /// Use [`Ed448Falcon1024::try_sign`] for a fallible variant.
    pub fn sign(ed448_sk: &Ed448SigningKey, falcon_sk: &FalconPrivateKey, message: &[u8]) -> Self {
        Self::try_sign(ed448_sk, falcon_sk, message).expect("Falcon signing failed")
    }

    /// Sign with both Ed448 and Falcon-1024 keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        falcon_sk: &FalconPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-falcon1024-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            falcon_sig: falcon_sign(message, falcon_sk)?,
        })
    }

    /// Verify both signatures - both MUST be valid
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        falcon_pk: &FalconPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-falcon1024-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || falcon1024_check(falcon_pk, message, &sig.falcon_sig),
        )
    }
}

/// Ed448 + SLH-DSA-SHAKE-128s hybrid signature (both must verify).
///
/// The zero-lattice hybrid: classical Ed448 margin (~223-bit) plus
/// hash-based post-quantum security, with no component resting on any
/// lattice assumption. Intended for root-of-trust positions — release
/// signing, vault root keys, high-value low-volume artifacts — where the
/// ~8 KB signature and multi-second signing cost are irrelevant and the
/// multi-decade verification horizon is the point. For high-volume
/// operational signing, prefer [`Ed25519Falcon1024`].
///
/// Signing is offered in two modes, mirroring the `pqc::slhdsa` posture:
/// deterministic (bit-reproducible artifacts) and hedged `OptRand`
/// (fault/side-channel defense — the recommended production default).
#[cfg(feature = "slh-dsa")]
#[derive(Clone, Debug)]
pub struct Ed448SlhDsa128s {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The SLH-DSA-SHAKE-128s signature (7,856 bytes).
    pub slh_dsa_sig: Vec<u8>,
}

#[cfg(feature = "slh-dsa")]
impl Ed448SlhDsa128s {
    /// Fixed serialized size: Ed448 signature (114) ‖ SLH-DSA-128s signature (7,856).
    pub const BYTE_SIZE: usize = 114 + slhdsa_sizes::SIGNATURE_128S;

    /// Sign deterministically with both Ed448 and SLH-DSA-128s keys.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails (e.g. malformed private key).
    /// Use [`Ed448SlhDsa128s::try_sign`] for a fallible variant.
    pub fn sign(ed448_sk: &Ed448SigningKey, slh_sk: &SlhDsa128sPrivateKey, message: &[u8]) -> Self {
        Self::try_sign(ed448_sk, slh_sk, message).expect("SLH-DSA signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa128sPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_128s(message, slh_sk)?,
        })
    }

    /// Sign with hedged `OptRand` randomization on the SLH-DSA leg.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails. Use [`Ed448SlhDsa128s::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa128sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, slh_sk, message, rng).expect("SLH-DSA signing failed")
    }

    /// Sign with hedged `OptRand` randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the SLH-DSA leg
    /// randomizes. This is the recommended production signing mode per the
    /// crate's hedged-signing posture.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa128sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_128s_hedged(message, slh_sk, rng)?,
        })
    }

    /// Sign with caller-supplied hedged `OptRand` entropy on the SLH-DSA leg
    /// (entropy-explicit form of [`Self::try_sign_hedged`]). `opt_rand` MUST be
    /// freshly generated uniform randomness (e.g. from [`crate::fill_random`]);
    /// reused or constant entropy degrades the hedge toward deterministic
    /// signing. The Ed448 leg is always deterministic (RFC 8032). The caller
    /// retains ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn try_sign_hedged_with_entropy(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa128sPrivateKey,
        message: &[u8],
        opt_rand: &[u8; 16],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_128s_hedged_with_entropy(message, slh_sk, opt_rand)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first: it is orders of magnitude cheaper
    /// than SLH-DSA verification, so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        slh_pk: &SlhDsa128sPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128s-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || slhdsa128s_check(slh_pk, message, &sig.slh_dsa_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ slh_dsa_sig (7,856)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.slh_dsa_sig);
        out
    }

    /// Decode exactly [`Ed448SlhDsa128s::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+SLH-DSA-128s hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            slh_dsa_sig: bytes[114..].to_vec(),
        })
    }
}

/// Ed448 + SLH-DSA-SHAKE-128f hybrid signature (both must verify).
///
/// The fast-signing sibling of [`Ed448SlhDsa128s`]: identical security
/// contract and identical NIST category-1 security level — the f/s
/// distinction is a performance tradeoff, not a security one. Measured on
/// the crate's reference machine (see `docs/BENCHMARKS.md`): signing is
/// ~10× faster than the 128s variant, verification ~6× slower, signatures
/// ~2.2× larger (17,202 vs 7,970 bytes). Choose per position:
///
/// - **128s** (compact) — root-of-trust positions: signatures are rare,
///   stored long, and verification is the hot path (write-once,
///   verify-everywhere). The default choice.
/// - **128f** (this construction) — positions that sign frequently enough
///   for multi-second signing to matter and can tolerate 17 KB signatures
///   and slower verification.
#[cfg(feature = "slh-dsa")]
#[derive(Clone, Debug)]
pub struct Ed448SlhDsa128f {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The SLH-DSA-SHAKE-128f signature (17,088 bytes).
    pub slh_dsa_sig: Vec<u8>,
}

#[cfg(feature = "slh-dsa")]
impl Ed448SlhDsa128f {
    /// Fixed serialized size: Ed448 signature (114) ‖ SLH-DSA-128f signature (17,088).
    pub const BYTE_SIZE: usize = 114 + slhdsa_sizes::SIGNATURE_128F;

    /// Sign deterministically with both Ed448 and SLH-DSA-128f keys.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails (e.g. malformed private key).
    /// Use [`Ed448SlhDsa128f::try_sign`] for a fallible variant.
    pub fn sign(ed448_sk: &Ed448SigningKey, slh_sk: &SlhDsaPrivateKey, message: &[u8]) -> Self {
        Self::try_sign(ed448_sk, slh_sk, message).expect("SLH-DSA signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsaPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: slhdsa128f_sign(message, slh_sk)?,
        })
    }

    /// Sign with hedged `OptRand` randomization on the SLH-DSA leg.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails. Use [`Ed448SlhDsa128f::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsaPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, slh_sk, message, rng).expect("SLH-DSA signing failed")
    }

    /// Sign with hedged `OptRand` randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the SLH-DSA leg
    /// randomizes. Recommended production signing mode.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsaPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: slhdsa128f_sign_hedged(message, slh_sk, rng)?,
        })
    }

    /// Sign with caller-supplied hedged `OptRand` entropy on the SLH-DSA leg
    /// (entropy-explicit form of [`Self::try_sign_hedged`]). `opt_rand` MUST be
    /// freshly generated uniform randomness (e.g. from [`crate::fill_random`]);
    /// reused or constant entropy degrades the hedge toward deterministic
    /// signing. The Ed448 leg is always deterministic (RFC 8032). The caller
    /// retains ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn try_sign_hedged_with_entropy(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsaPrivateKey,
        message: &[u8],
        opt_rand: &[u8; 16],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: slhdsa128f_sign_hedged_with_entropy(message, slh_sk, opt_rand)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first: it is ~5× cheaper than 128f
    /// verification, so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        slh_pk: &SlhDsaPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-128f-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || slhdsa128f_check(slh_pk, message, &sig.slh_dsa_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ slh_dsa_sig (17,088)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.slh_dsa_sig);
        out
    }

    /// Decode exactly [`Ed448SlhDsa128f::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+SLH-DSA-128f hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            slh_dsa_sig: bytes[114..].to_vec(),
        })
    }
}

/// Ed448 + SLH-DSA-SHAKE-192s hybrid signature (both must verify).
///
/// The category-3 escalation of [`Ed448SlhDsa128s`]: classical Ed448 margin
/// (~223-bit) plus NIST category-3 hash-based post-quantum security, still
/// with no component resting on any lattice assumption. This is the tier
/// BSI TR-02102-1's 2035 horizon is written for — artifacts whose
/// verification must outlive the "quantum-safe signatures only, and only
/// alongside classical" deadline. Signatures are 16,338 bytes (114 Ed448 +
/// 16,224 SLH-DSA-192s) and signing costs multiple seconds; intended for
/// identity keys, notary records, and release-signing roots — never the
/// transport path.
///
/// Signing is offered in two modes, mirroring the `pqc::slhdsa` posture:
/// deterministic (bit-reproducible artifacts) and hedged `OptRand`
/// (fault/side-channel defense — the recommended production default).
#[cfg(feature = "slh-dsa")]
#[derive(Clone, Debug)]
pub struct Ed448SlhDsa192s {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The SLH-DSA-SHAKE-192s signature (16,224 bytes).
    pub slh_dsa_sig: Vec<u8>,
}

#[cfg(feature = "slh-dsa")]
impl Ed448SlhDsa192s {
    /// Fixed serialized size: Ed448 signature (114) ‖ SLH-DSA-192s signature (16,224).
    pub const BYTE_SIZE: usize = 114 + slhdsa_sizes::SIGNATURE_192S;

    /// Sign deterministically with both Ed448 and SLH-DSA-192s keys.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails (e.g. malformed private key).
    /// Use [`Ed448SlhDsa192s::try_sign`] for a fallible variant.
    pub fn sign(ed448_sk: &Ed448SigningKey, slh_sk: &SlhDsa192sPrivateKey, message: &[u8]) -> Self {
        Self::try_sign(ed448_sk, slh_sk, message).expect("SLH-DSA signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192sPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_192s(message, slh_sk)?,
        })
    }

    /// Sign with hedged `OptRand` randomization on the SLH-DSA leg.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails. Use [`Ed448SlhDsa192s::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, slh_sk, message, rng).expect("SLH-DSA signing failed")
    }

    /// Sign with hedged `OptRand` randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the SLH-DSA leg
    /// randomizes. This is the recommended production signing mode per the
    /// crate's hedged-signing posture.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_192s_hedged(message, slh_sk, rng)?,
        })
    }

    /// Sign with caller-supplied hedged `OptRand` entropy on the SLH-DSA leg
    /// (entropy-explicit form of [`Self::try_sign_hedged`]). `opt_rand` MUST be
    /// freshly generated uniform randomness (e.g. from [`crate::fill_random`]);
    /// reused or constant entropy degrades the hedge toward deterministic
    /// signing. The Ed448 leg is always deterministic (RFC 8032). The caller
    /// retains ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn try_sign_hedged_with_entropy(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192sPrivateKey,
        message: &[u8],
        opt_rand: &[u8; 24],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_192s_hedged_with_entropy(message, slh_sk, opt_rand)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first: it is orders of magnitude cheaper
    /// than SLH-DSA verification, so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        slh_pk: &SlhDsa192sPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192s-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || slhdsa192s_check(slh_pk, message, &sig.slh_dsa_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ slh_dsa_sig (16,224)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.slh_dsa_sig);
        out
    }

    /// Decode exactly [`Ed448SlhDsa192s::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+SLH-DSA-192s hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            slh_dsa_sig: bytes[114..].to_vec(),
        })
    }
}

/// Ed448 + SLH-DSA-SHAKE-192f hybrid signature (both must verify).
///
/// The fast-signing sibling of [`Ed448SlhDsa192s`]: identical security
/// contract and identical NIST category-3 security level — the f/s
/// distinction is a performance tradeoff, not a security one. Choose per
/// position: **192s** when signatures are stored long and verification is
/// the hot path; **192f** (this construction) when signing happens often
/// enough for multi-second signing to matter and 35,778-byte signatures are
/// tolerable.
#[cfg(feature = "slh-dsa")]
#[derive(Clone, Debug)]
pub struct Ed448SlhDsa192f {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The SLH-DSA-SHAKE-192f signature (35,664 bytes).
    pub slh_dsa_sig: Vec<u8>,
}

#[cfg(feature = "slh-dsa")]
impl Ed448SlhDsa192f {
    /// Fixed serialized size: Ed448 signature (114) ‖ SLH-DSA-192f signature (35,664).
    pub const BYTE_SIZE: usize = 114 + slhdsa_sizes::SIGNATURE_192F;

    /// Sign deterministically with both Ed448 and SLH-DSA-192f keys.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails (e.g. malformed private key).
    /// Use [`Ed448SlhDsa192f::try_sign`] for a fallible variant.
    pub fn sign(ed448_sk: &Ed448SigningKey, slh_sk: &SlhDsa192fPrivateKey, message: &[u8]) -> Self {
        Self::try_sign(ed448_sk, slh_sk, message).expect("SLH-DSA signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192fPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_192f(message, slh_sk)?,
        })
    }

    /// Sign with hedged `OptRand` randomization on the SLH-DSA leg.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails. Use [`Ed448SlhDsa192f::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192fPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, slh_sk, message, rng).expect("SLH-DSA signing failed")
    }

    /// Sign with hedged `OptRand` randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the SLH-DSA leg
    /// randomizes. Recommended production signing mode.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192fPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_192f_hedged(message, slh_sk, rng)?,
        })
    }

    /// Sign with caller-supplied hedged `OptRand` entropy on the SLH-DSA leg
    /// (entropy-explicit form of [`Self::try_sign_hedged`]). `opt_rand` MUST be
    /// freshly generated uniform randomness (e.g. from [`crate::fill_random`]);
    /// reused or constant entropy degrades the hedge toward deterministic
    /// signing. The Ed448 leg is always deterministic (RFC 8032). The caller
    /// retains ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn try_sign_hedged_with_entropy(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa192fPrivateKey,
        message: &[u8],
        opt_rand: &[u8; 24],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_192f_hedged_with_entropy(message, slh_sk, opt_rand)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        slh_pk: &SlhDsa192fPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-192f-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || slhdsa192f_check(slh_pk, message, &sig.slh_dsa_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ slh_dsa_sig (35,664)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.slh_dsa_sig);
        out
    }

    /// Decode exactly [`Ed448SlhDsa192f::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+SLH-DSA-192f hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            slh_dsa_sig: bytes[114..].to_vec(),
        })
    }
}

/// Ed448 + SLH-DSA-SHAKE-256s hybrid signature (both must verify).
///
/// The category-5 top of the zero-lattice ladder: classical Ed448 margin
/// (~223-bit) plus NIST category-5 hash-based post-quantum security — the
/// strongest signature assumption family the SDK exposes, and the natural
/// root-of-trust tier for release-signing roots and long-horizon notary
/// records that want maximum margin against both a quantum adversary and
/// future cryptanalysis of any single assumption. Signatures are 29,906
/// bytes (114 Ed448 + 29,792 SLH-DSA-256s) and signing costs multiple
/// seconds — write-once, verify-for-decades positions only.
///
/// Signing is offered in two modes, mirroring the `pqc::slhdsa` posture:
/// deterministic (bit-reproducible artifacts) and hedged `OptRand`
/// (fault/side-channel defense — the recommended production default).
#[cfg(feature = "slh-dsa")]
#[derive(Clone, Debug)]
pub struct Ed448SlhDsa256s {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The SLH-DSA-SHAKE-256s signature (29,792 bytes).
    pub slh_dsa_sig: Vec<u8>,
}

#[cfg(feature = "slh-dsa")]
impl Ed448SlhDsa256s {
    /// Fixed serialized size: Ed448 signature (114) ‖ SLH-DSA-256s signature (29,792).
    pub const BYTE_SIZE: usize = 114 + slhdsa_sizes::SIGNATURE_256S;

    /// Sign deterministically with both Ed448 and SLH-DSA-256s keys.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails (e.g. malformed private key).
    /// Use [`Ed448SlhDsa256s::try_sign`] for a fallible variant.
    pub fn sign(ed448_sk: &Ed448SigningKey, slh_sk: &SlhDsa256sPrivateKey, message: &[u8]) -> Self {
        Self::try_sign(ed448_sk, slh_sk, message).expect("SLH-DSA signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256sPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_256s(message, slh_sk)?,
        })
    }

    /// Sign with hedged `OptRand` randomization on the SLH-DSA leg.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails. Use [`Ed448SlhDsa256s::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, slh_sk, message, rng).expect("SLH-DSA signing failed")
    }

    /// Sign with hedged `OptRand` randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the SLH-DSA leg
    /// randomizes. This is the recommended production signing mode per the
    /// crate's hedged-signing posture.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_256s_hedged(message, slh_sk, rng)?,
        })
    }

    /// Sign with caller-supplied hedged `OptRand` entropy on the SLH-DSA leg
    /// (entropy-explicit form of [`Self::try_sign_hedged`]). `opt_rand` MUST be
    /// freshly generated uniform randomness (e.g. from [`crate::fill_random`]);
    /// reused or constant entropy degrades the hedge toward deterministic
    /// signing. The Ed448 leg is always deterministic (RFC 8032). The caller
    /// retains ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn try_sign_hedged_with_entropy(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256sPrivateKey,
        message: &[u8],
        opt_rand: &[u8; 32],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_256s_hedged_with_entropy(message, slh_sk, opt_rand)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first: it is orders of magnitude cheaper
    /// than SLH-DSA verification, so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        slh_pk: &SlhDsa256sPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256s-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || slhdsa256s_check(slh_pk, message, &sig.slh_dsa_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ slh_dsa_sig (29,792)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.slh_dsa_sig);
        out
    }

    /// Decode exactly [`Ed448SlhDsa256s::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+SLH-DSA-256s hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            slh_dsa_sig: bytes[114..].to_vec(),
        })
    }
}

/// Ed448 + SLH-DSA-SHAKE-256f hybrid signature (both must verify).
///
/// The fast-signing sibling of [`Ed448SlhDsa256s`]: identical security
/// contract and identical NIST category-5 security level — the f/s
/// distinction is a performance tradeoff, not a security one. Choose per
/// position: **256s** when signatures are stored long and verification is
/// the hot path; **256f** (this construction) when signing happens often
/// enough for multi-second signing to matter and 49,970-byte signatures
/// are tolerable.
#[cfg(feature = "slh-dsa")]
#[derive(Clone, Debug)]
pub struct Ed448SlhDsa256f {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The SLH-DSA-SHAKE-256f signature (49,856 bytes).
    pub slh_dsa_sig: Vec<u8>,
}

#[cfg(feature = "slh-dsa")]
impl Ed448SlhDsa256f {
    /// Fixed serialized size: Ed448 signature (114) ‖ SLH-DSA-256f signature (49,856).
    pub const BYTE_SIZE: usize = 114 + slhdsa_sizes::SIGNATURE_256F;

    /// Sign deterministically with both Ed448 and SLH-DSA-256f keys.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails (e.g. malformed private key).
    /// Use [`Ed448SlhDsa256f::try_sign`] for a fallible variant.
    pub fn sign(ed448_sk: &Ed448SigningKey, slh_sk: &SlhDsa256fPrivateKey, message: &[u8]) -> Self {
        Self::try_sign(ed448_sk, slh_sk, message).expect("SLH-DSA signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256fPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_256f(message, slh_sk)?,
        })
    }

    /// Sign with hedged `OptRand` randomization on the SLH-DSA leg.
    ///
    /// # Panics
    /// Panics if SLH-DSA signing fails. Use [`Ed448SlhDsa256f::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256fPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, slh_sk, message, rng).expect("SLH-DSA signing failed")
    }

    /// Sign with hedged `OptRand` randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the SLH-DSA leg
    /// randomizes. Recommended production signing mode.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256fPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_256f_hedged(message, slh_sk, rng)?,
        })
    }

    /// Sign with caller-supplied hedged `OptRand` entropy on the SLH-DSA leg
    /// (entropy-explicit form of [`Self::try_sign_hedged`]). `opt_rand` MUST be
    /// freshly generated uniform randomness (e.g. from [`crate::fill_random`]);
    /// reused or constant entropy degrades the hedge toward deterministic
    /// signing. The Ed448 leg is always deterministic (RFC 8032). The caller
    /// retains ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn try_sign_hedged_with_entropy(
        ed448_sk: &Ed448SigningKey,
        slh_sk: &SlhDsa256fPrivateKey,
        message: &[u8],
        opt_rand: &[u8; 32],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            slh_dsa_sig: sign_256f_hedged_with_entropy(message, slh_sk, opt_rand)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        slh_pk: &SlhDsa256fPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-slh-dsa-256f-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || slhdsa256f_check(slh_pk, message, &sig.slh_dsa_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ slh_dsa_sig (49,856)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.slh_dsa_sig);
        out
    }

    /// Decode exactly [`Ed448SlhDsa256f::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+SLH-DSA-256f hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            slh_dsa_sig: bytes[114..].to_vec(),
        })
    }
}

/// Ed448 + FAEST-128s hybrid signature (both must verify).
///
/// The experimental **Tier C** sibling of the zero-lattice `Ed448SlhDsa128s`:
/// classical Ed448 margin (~223-bit) plus a VOLE-in-the-head post-quantum
/// leg. FAEST is a NIST additional-signatures round-2 candidate — NOT
/// standardized, resting on a newer assumption surface than hash-based
/// SLH-DSA, and this integration has no independent audit. It is an additive
/// option alongside the SLH-DSA hybrid, never a replacement for the
/// conservative/archival slot: it trades evidence tier for much smaller
/// signatures (4,506 vs 7,856 bytes) and faster signing.
///
/// Signing is offered in two modes, mirroring the `pqc::faest` posture:
/// deterministic (bit-reproducible artifacts) and hedged rho-randomization
/// (fault/side-channel defense — the recommended production default).
#[cfg(feature = "faest")]
#[derive(Clone, Debug)]
pub struct Ed448Faest128s {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The FAEST-128s signature (4,506 bytes).
    pub faest_sig: Vec<u8>,
}

#[cfg(feature = "faest")]
impl Ed448Faest128s {
    /// Fixed serialized size: Ed448 signature (114) ‖ FAEST-128s signature (4,506).
    pub const BYTE_SIZE: usize = 114 + faest_sizes::SIGNATURE_128S;

    /// Sign deterministically with both Ed448 and FAEST-128s keys.
    ///
    /// # Panics
    /// Panics if FAEST signing fails (e.g. malformed private key).
    /// Use [`Ed448Faest128s::try_sign`] for a fallible variant.
    pub fn sign(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128sPrivateKey,
        message: &[u8],
    ) -> Self {
        Self::try_sign(ed448_sk, faest_sk, message).expect("FAEST signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128sPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-faest-128s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            faest_sig: faest128s_sign(message, faest_sk)?,
        })
    }

    /// Sign with hedged rho randomization on the FAEST leg.
    ///
    /// # Panics
    /// Panics if FAEST signing fails. Use [`Ed448Faest128s::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, faest_sk, message, rng).expect("FAEST signing failed")
    }

    /// Sign with hedged rho randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the FAEST leg
    /// randomizes. This is the recommended production signing mode per the
    /// crate's hedged-signing posture.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128sPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-faest-128s-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            faest_sig: faest128s_sign_randomized(message, faest_sk, rng)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        faest_pk: &Faest128sPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-faest-128s-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || faest128s_check(faest_pk, message, &sig.faest_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ faest_sig (4,506)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.faest_sig);
        out
    }

    /// Decode exactly [`Ed448Faest128s::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+FAEST-128s hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            faest_sig: bytes[114..].to_vec(),
        })
    }
}

/// Ed448 + FAEST-128f hybrid signature (both must verify).
///
/// The fast-signing sibling of `Ed448Faest128s`: identical security contract
/// and identical NIST category-1 security level — the f/s distinction is a
/// performance tradeoff, not a security one. Same experimental **Tier C**
/// caveat as the 128s variant: FAEST is NOT standardized, rests on a newer
/// assumption surface than hash-based SLH-DSA, and has no independent audit;
/// an additive option alongside `Ed448SlhDsa128f`, never a replacement.
/// Signatures are 5,924 bytes (vs 4,506 for 128s).
#[cfg(feature = "faest")]
#[derive(Clone, Debug)]
pub struct Ed448Faest128f {
    /// The Ed448 signature (114 bytes).
    pub ed448_sig: Ed448Signature,
    /// The FAEST-128f signature (5,924 bytes).
    pub faest_sig: Vec<u8>,
}

#[cfg(feature = "faest")]
impl Ed448Faest128f {
    /// Fixed serialized size: Ed448 signature (114) ‖ FAEST-128f signature (5,924).
    pub const BYTE_SIZE: usize = 114 + faest_sizes::SIGNATURE_128F;

    /// Sign deterministically with both Ed448 and FAEST-128f keys.
    ///
    /// # Panics
    /// Panics if FAEST signing fails (e.g. malformed private key).
    /// Use [`Ed448Faest128f::try_sign`] for a fallible variant.
    pub fn sign(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128fPrivateKey,
        message: &[u8],
    ) -> Self {
        Self::try_sign(ed448_sk, faest_sk, message).expect("FAEST signing failed")
    }

    /// Sign deterministically with both keys, returning an error on failure.
    pub fn try_sign(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128fPrivateKey,
        message: &[u8],
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-faest-128f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            faest_sig: faest128f_sign(message, faest_sk)?,
        })
    }

    /// Sign with hedged rho randomization on the FAEST leg.
    ///
    /// # Panics
    /// Panics if FAEST signing fails. Use [`Ed448Faest128f::try_sign_hedged`]
    /// for a fallible variant.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128fPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Self {
        Self::try_sign_hedged(ed448_sk, faest_sk, message, rng).expect("FAEST signing failed")
    }

    /// Sign with hedged rho randomization, returning an error on failure.
    ///
    /// The Ed448 leg remains deterministic (RFC 8032); only the FAEST leg
    /// randomizes. Recommended production signing mode.
    pub fn try_sign_hedged<R: RngCore + CryptoRng>(
        ed448_sk: &Ed448SigningKey,
        faest_sk: &Faest128fPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Self> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-faest-128f-v1", message);
        let message = __hybrid_payload.as_slice();
        Ok(Self {
            ed448_sig: ed448_sk.sign(message),
            faest_sig: faest128f_sign_randomized(message, faest_sk, rng)?,
        })
    }

    /// Verify both signatures - both MUST be valid.
    ///
    /// The Ed448 leg is checked first so single-leg forgeries fail fast.
    pub fn verify(
        ed448_pk: &Ed448VerifyingKey,
        faest_pk: &Faest128fPublicKey,
        message: &[u8],
        sig: &Self,
    ) -> Result<()> {
        let __hybrid_payload = hybrid_payload(b"origin-hybrid-ed448-faest-128f-v1", message);
        let message = __hybrid_payload.as_slice();
        both_must_verify(
            || ed448_check(ed448_pk, message, &sig.ed448_sig),
            || faest128f_check(faest_pk, message, &sig.faest_sig),
        )
    }

    /// Serialize as `ed448_sig (114) ‖ faest_sig (5,924)` — fixed-size,
    /// length-prefix-free.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_SIZE);
        out.extend_from_slice(&self.ed448_sig.to_bytes());
        out.extend_from_slice(&self.faest_sig);
        out
    }

    /// Decode exactly [`Ed448Faest128f::BYTE_SIZE`] bytes; any other length
    /// is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::BYTE_SIZE {
            return Err(CryptoError::InvalidKey(format!(
                "Ed448+FAEST-128f hybrid signature must be {} bytes, got {}",
                Self::BYTE_SIZE,
                bytes.len()
            )));
        }
        let mut ed_bytes = [0u8; 114];
        ed_bytes.copy_from_slice(&bytes[..114]);
        let ed448_sig = Ed448Signature::from_bytes(&ed_bytes)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed448 component: {e}")))?;
        Ok(Self {
            ed448_sig,
            faest_sig: bytes[114..].to_vec(),
        })
    }
}

// ============================================================================
// KDF construction: Ed25519 + ChaCha20-Blake3 + SHA3-256
// ============================================================================

/// Ed25519 + ChaCha20-Blake3 + SHA3-256 (KDF construction, derived from master seed)
#[derive(Clone, Debug)]
pub struct Ed25519ChaCha20Blake3Sha3_256 {
    /// The Ed25519 signature over the derived key.
    pub ed25519_sig: Ed25519Signature,
    /// The BLAKE3 keyed hash of the message.
    pub blake3_keyed: blake3::Hash,
    /// The HMAC-SHA3-256 of the message.
    pub sha3_keyed: [u8; 32],
}

impl Ed25519ChaCha20Blake3Sha3_256 {
    /// Derive the component keys for `domain` from `master_seed`.
    /// Shared by `sign` and `verify` so the two can never drift apart.
    fn derive_component_keys(
        master_seed: &[u8],
        domain: &str,
    ) -> Result<(Ed25519SigningKey, [u8; blake3::KEY_LEN], [u8; 32])> {
        let sub = derive_hybrid_keys(master_seed, domain)?;
        Ok((
            Ed25519SigningKey::from_bytes(&sub.ed25519),
            sub.chacha20,
            sub.hash,
        ))
    }

    /// Sign with derived keys using HKDF
    pub fn sign(master_seed: &[u8], domain: &str, message: &[u8]) -> Result<Self> {
        let __hybrid_domain = format!("origin-hybrid-ed25519-chacha20-blake3-sha3-256-v1:{domain}");
        let __hybrid_payload = hybrid_payload(__hybrid_domain.as_bytes(), message);
        let message = __hybrid_payload.as_slice();
        let (ed_sk, chacha_key, hash_key) = Self::derive_component_keys(master_seed, domain)?;
        Ok(Self {
            ed25519_sig: ed_sk.sign(message),
            blake3_keyed: blake3::keyed_hash(&chacha_key, message),
            sha3_keyed: crate::internal::hmac::hmac_sha3_256(&hash_key, message),
        })
    }

    /// Verify all three components
    pub fn verify(master_seed: &[u8], domain: &str, message: &[u8], sig: &Self) -> Result<()> {
        let __hybrid_domain = format!("origin-hybrid-ed25519-chacha20-blake3-sha3-256-v1:{domain}");
        let __hybrid_payload = hybrid_payload(__hybrid_domain.as_bytes(), message);
        let message = __hybrid_payload.as_slice();
        let (ed_sk, chacha_key, hash_key) = Self::derive_component_keys(master_seed, domain)?;
        ed25519_check(&ed_sk.verifying_key(), message, &sig.ed25519_sig)?;
        ct_eq_or_failed(
            sig.blake3_keyed.as_bytes(),
            blake3::keyed_hash(&chacha_key, message).as_bytes(),
        )?;
        ct_eq_or_failed(
            &sig.sha3_keyed,
            &crate::internal::hmac::hmac_sha3_256(&hash_key, message),
        )
    }
}
