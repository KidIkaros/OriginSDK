// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! FAEST (VOLE-in-the-head) wrapper for Origin SDK — **EXPERIMENTAL, Tier C**.
//!
//! FAEST is a post-quantum signature candidate from the NIST *additional*
//! signatures process (not the main FIPS track). It builds a signature from a
//! VOLE-in-the-head zero-knowledge proof over an AES-based one-way function,
//! with SHAKE random oracles. This module wraps the `faest` crate for the
//! NIST level-1 parameter sets:
//!
//! - `FAEST-128s` (compact): 32 B pk, 32 B sk, **4,506 B** signature.
//! - `FAEST-128f` (fast):    32 B pk, 32 B sk, **5,924 B** signature.
//!
//! # Maturity / trust boundary
//!
//! FAEST is **unstandardized and unaudited**. It is offered here strictly as an
//! *optional* alternative alongside SLH-DSA (FIPS 205), never as a replacement
//! for the conservative archival slot. Enable it only behind the `faest` Cargo
//! feature and treat its output as experimental. The OWF is AES/Rijndael-based;
//! the proof system is not interchangeable with a ChaCha20 OWF.
//!
//! # RNG
//!
//! The SDK's RNG stack (`rand` 0.8 / `rand_core` 0.6) is left untouched. `faest`
//! 0.3 consumes `rand_core` 0.10 traits, so a thin zero-copy adapter
//! (`FaestRng`) bridges the two. No SipHash involvement.
//!
//! Signing is deterministic by default; `sign_*_randomized` adds caller-supplied
//! randomness (rho randomization) as a fault/side-channel hedge, mirroring the
//! SLH-DSA hedged path.

use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;

use faest::signature::{Keypair, RandomizedSigner, Signer, Verifier};
use faest::{
    ByteEncoding, FAEST128fSignature, FAEST128fSigningKey, FAEST128fVerificationKey,
    FAEST128sSignature, FAEST128sSigningKey, FAEST128sVerificationKey, KeypairGenerator,
};
use rand::{CryptoRng, RngCore};

use crate::drbg::ChaCha20Rng;

pub mod sizes {
    /// Public key size in bytes (both 128s and 128f: `owf_input ‖ owf_output = 32` B).
    pub const PUBLIC_KEY_BYTES: usize = 32;
    /// Private key size in bytes (both 128s and 128f: `owf_key ‖ owf_input = 32` B).
    pub const PRIVATE_KEY_BYTES: usize = 32;
    /// Signature size in bytes for `FAEST-128s` (compact).
    pub const SIGNATURE_128S: usize = 4_506;
    /// Signature size in bytes for `FAEST-128f` (fast signing).
    pub const SIGNATURE_128F: usize = 5_924;
    /// Default signature size (compact `FAEST-128s`).
    pub const SIGNATURE: usize = SIGNATURE_128S;
}

// ──────────────────────────────────────────────────────────────────────
// RNG adapter: rand 0.8 (rand_core 0.6) → rand_core 0.10 (faest 0.3)
// ──────────────────────────────────────────────────────────────────────

/// Zero-copy bridge from the SDK's `rand` 0.8 RNGs to the `rand_core` 0.10
/// traits that `faest` 0.3 requires. The SDK RNG itself is never modified.
struct FaestRng<'a, R>(&'a mut R);

impl<R: RngCore> rand_core_010::TryRng for FaestRng<'_, R> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

// `rand_core` 0.10 provides blanket `Rng`/`CryptoRng` impls for infallible
// `TryRng`/`TryCryptoRng`, so this marker is all that is needed to satisfy
// `KeypairGenerator::generate` (CryptoRng) and `try_sign_with_rng` (TryCryptoRng).
impl<R: RngCore + CryptoRng> rand_core_010::TryCryptoRng for FaestRng<'_, R> {}

// ──────────────────────────────────────────────────────────────────────
// FAEST-128s (compact, 4,506-byte signatures)
// ──────────────────────────────────────────────────────────────────────

/// FAEST-128s public key (32 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Faest128sPublicKey(pub(crate) Vec<u8>);

/// FAEST-128s private key (32 bytes, zeroized on drop).
#[derive(Clone)]
pub struct Faest128sPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for Faest128sPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Faest128sPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for Faest128sPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Faest128sPrivateKey [REDACTED]")
    }
}

impl Drop for Faest128sPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Faest128sPublicKey {
    /// Create from raw bytes (must be 32 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY_BYTES {
            return Err(CryptoError::InvalidKey(format!(
                "FAEST-128s public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY_BYTES,
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key size in bytes.
    pub const fn size() -> usize {
        sizes::PUBLIC_KEY_BYTES
    }
}

impl Faest128sPrivateKey {
    /// Create from raw bytes (must be 32 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY_BYTES {
            return Err(CryptoError::InvalidKey(format!(
                "FAEST-128s private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY_BYTES,
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes (sensitive!).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key size in bytes.
    pub const fn size() -> usize {
        sizes::PRIVATE_KEY_BYTES
    }

    /// Sign a message deterministically.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_128s(message, self)
    }

    /// Sign with caller-supplied randomness (rho randomization hedge).
    pub fn sign_randomized<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_128s_randomized(message, self, rng)
    }
}

/// Generate a FAEST-128s keypair from the SDK RNG.
pub fn generate_128s<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> Result<(Faest128sPublicKey, Faest128sPrivateKey)> {
    let sk = FAEST128sSigningKey::generate(&mut FaestRng(rng));
    let vk = sk.verifying_key();
    Ok((
        Faest128sPublicKey(vk.to_bytes().as_slice().to_vec()),
        Faest128sPrivateKey(sk.to_bytes().as_slice().to_vec()),
    ))
}

/// Deterministic FAEST-128s keygen from a 32-byte seed (reproducible).
pub fn generate_128s_from_seed(
    seed: &[u8; 32],
) -> Result<(Faest128sPublicKey, Faest128sPrivateKey)> {
    let mut rng = ChaCha20Rng::from_seed(*seed);
    generate_128s(&mut rng)
}

/// Sign a message deterministically with a FAEST-128s private key.
pub fn sign_128s(message: &[u8], private_key: &Faest128sPrivateKey) -> Result<Vec<u8>> {
    let sk = FAEST128sSigningKey::try_from(private_key.as_bytes())
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128s secret key".into()))?;
    let sig: FAEST128sSignature = sk
        .try_sign(message)
        .map_err(|_| CryptoError::Pqc("FAEST-128s signing failed".into()))?;
    Ok(sig.as_ref().to_vec())
}

/// Sign with caller-supplied randomness (rho randomization hedge).
pub fn sign_128s_randomized<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &Faest128sPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let sk = FAEST128sSigningKey::try_from(private_key.as_bytes())
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128s secret key".into()))?;
    let sig: FAEST128sSignature = sk
        .try_sign_with_rng(&mut FaestRng(rng), message)
        .map_err(|_| CryptoError::Pqc("FAEST-128s randomized signing failed".into()))?;
    Ok(sig.as_ref().to_vec())
}

/// Verify a FAEST-128s signature.
pub fn verify_128s(
    message: &[u8],
    signature: &[u8],
    public_key: &Faest128sPublicKey,
) -> Result<()> {
    let vk = FAEST128sVerificationKey::try_from(public_key.as_bytes())
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128s public key".into()))?;
    let sig = FAEST128sSignature::try_from(signature)
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128s signature".into()))?;
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

// ──────────────────────────────────────────────────────────────────────
// FAEST-128f (fast, 5,924-byte signatures)
// ──────────────────────────────────────────────────────────────────────

/// FAEST-128f public key (32 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Faest128fPublicKey(pub(crate) Vec<u8>);

/// FAEST-128f private key (32 bytes, zeroized on drop).
#[derive(Clone)]
pub struct Faest128fPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for Faest128fPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Faest128fPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for Faest128fPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Faest128fPrivateKey [REDACTED]")
    }
}

impl Drop for Faest128fPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Faest128fPublicKey {
    /// Create from raw bytes (must be 32 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY_BYTES {
            return Err(CryptoError::InvalidKey(format!(
                "FAEST-128f public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY_BYTES,
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key size in bytes.
    pub const fn size() -> usize {
        sizes::PUBLIC_KEY_BYTES
    }
}

impl Faest128fPrivateKey {
    /// Create from raw bytes (must be 32 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY_BYTES {
            return Err(CryptoError::InvalidKey(format!(
                "FAEST-128f private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY_BYTES,
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes (sensitive!).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key size in bytes.
    pub const fn size() -> usize {
        sizes::PRIVATE_KEY_BYTES
    }

    /// Sign a message deterministically.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_128f(message, self)
    }

    /// Sign with caller-supplied randomness (rho randomization hedge).
    pub fn sign_randomized<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_128f_randomized(message, self, rng)
    }
}

/// Generate a FAEST-128f keypair from the SDK RNG.
pub fn generate_128f<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> Result<(Faest128fPublicKey, Faest128fPrivateKey)> {
    let sk = FAEST128fSigningKey::generate(&mut FaestRng(rng));
    let vk = sk.verifying_key();
    Ok((
        Faest128fPublicKey(vk.to_bytes().as_slice().to_vec()),
        Faest128fPrivateKey(sk.to_bytes().as_slice().to_vec()),
    ))
}

/// Deterministic FAEST-128f keygen from a 32-byte seed (reproducible).
pub fn generate_128f_from_seed(
    seed: &[u8; 32],
) -> Result<(Faest128fPublicKey, Faest128fPrivateKey)> {
    let mut rng = ChaCha20Rng::from_seed(*seed);
    generate_128f(&mut rng)
}

/// Sign a message deterministically with a FAEST-128f private key.
pub fn sign_128f(message: &[u8], private_key: &Faest128fPrivateKey) -> Result<Vec<u8>> {
    let sk = FAEST128fSigningKey::try_from(private_key.as_bytes())
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128f secret key".into()))?;
    let sig: FAEST128fSignature = sk
        .try_sign(message)
        .map_err(|_| CryptoError::Pqc("FAEST-128f signing failed".into()))?;
    Ok(sig.as_ref().to_vec())
}

/// Sign with caller-supplied randomness (rho randomization hedge).
pub fn sign_128f_randomized<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &Faest128fPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let sk = FAEST128fSigningKey::try_from(private_key.as_bytes())
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128f secret key".into()))?;
    let sig: FAEST128fSignature = sk
        .try_sign_with_rng(&mut FaestRng(rng), message)
        .map_err(|_| CryptoError::Pqc("FAEST-128f randomized signing failed".into()))?;
    Ok(sig.as_ref().to_vec())
}

/// Verify a FAEST-128f signature.
pub fn verify_128f(
    message: &[u8],
    signature: &[u8],
    public_key: &Faest128fPublicKey,
) -> Result<()> {
    let vk = FAEST128fVerificationKey::try_from(public_key.as_bytes())
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128f public key".into()))?;
    let sig = FAEST128fSignature::try_from(signature)
        .map_err(|_| CryptoError::InvalidKey("invalid FAEST-128f signature".into()))?;
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(test)]
mod kat;

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];
    const MSG: &[u8] = b"origin faest known-answer message";

    #[test]
    fn roundtrip_128s() {
        let (pk, sk) = generate_128s_from_seed(&SEED).unwrap();
        let sig = sign_128s(MSG, &sk).unwrap();
        assert_eq!(sig.len(), sizes::SIGNATURE_128S);
        verify_128s(MSG, &sig, &pk).unwrap();
    }

    #[test]
    fn roundtrip_128f() {
        let (pk, sk) = generate_128f_from_seed(&SEED).unwrap();
        let sig = sign_128f(MSG, &sk).unwrap();
        assert_eq!(sig.len(), sizes::SIGNATURE_128F);
        verify_128f(MSG, &sig, &pk).unwrap();
    }

    #[test]
    fn wrong_message_fails_128f() {
        let (pk, sk) = generate_128f_from_seed(&SEED).unwrap();
        let sig = sign_128f(MSG, &sk).unwrap();
        assert!(verify_128f(b"different message", &sig, &pk).is_err());
    }

    #[test]
    fn wrong_key_fails_128f() {
        let (_pk, sk) = generate_128f_from_seed(&SEED).unwrap();
        let (pk_other, _) = generate_128f_from_seed(&[9u8; 32]).unwrap();
        let sig = sign_128f(MSG, &sk).unwrap();
        assert!(verify_128f(MSG, &sig, &pk_other).is_err());
    }

    #[test]
    fn tampered_signature_fails_128f() {
        let (pk, sk) = generate_128f_from_seed(&SEED).unwrap();
        let mut sig = sign_128f(MSG, &sk).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        assert!(verify_128f(MSG, &sig, &pk).is_err());
    }

    #[test]
    fn deterministic_128s() {
        let (_pk, sk) = generate_128s_from_seed(&SEED).unwrap();
        let a = sign_128s(MSG, &sk).unwrap();
        let b = sign_128s(MSG, &sk).unwrap();
        assert_eq!(a, b, "FAEST deterministic signing must be reproducible");
    }

    #[test]
    fn from_seed_reproducible_128s() {
        let (pk1, sk1) = generate_128s_from_seed(&SEED).unwrap();
        let (pk2, sk2) = generate_128s_from_seed(&SEED).unwrap();
        assert_eq!(pk1.as_bytes(), pk2.as_bytes());
        assert_eq!(sk1.as_bytes(), sk2.as_bytes());
    }

    #[test]
    fn empty_message_128s() {
        let (pk, sk) = generate_128s_from_seed(&SEED).unwrap();
        let sig = sign_128s(b"", &sk).unwrap();
        verify_128s(b"", &sig, &pk).unwrap();
        assert!(verify_128s(MSG, &sig, &pk).is_err());
    }

    #[test]
    fn wrong_message_fails_128s() {
        let (pk, sk) = generate_128s_from_seed(&SEED).unwrap();
        let sig = sign_128s(MSG, &sk).unwrap();
        assert!(verify_128s(b"different message", &sig, &pk).is_err());
    }

    #[test]
    fn wrong_key_fails_128s() {
        let (_pk, sk) = generate_128s_from_seed(&SEED).unwrap();
        let (pk_other, _) = generate_128s_from_seed(&[9u8; 32]).unwrap();
        let sig = sign_128s(MSG, &sk).unwrap();
        assert!(verify_128s(MSG, &sig, &pk_other).is_err());
    }

    #[test]
    fn tampered_signature_fails_128s() {
        let (pk, sk) = generate_128s_from_seed(&SEED).unwrap();
        let mut sig = sign_128s(MSG, &sk).unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        assert!(verify_128s(MSG, &sig, &pk).is_err());
    }

    #[test]
    fn randomized_verifies_128s() {
        let (pk, sk) = generate_128s_from_seed(&SEED).unwrap();
        let mut rng = ChaCha20Rng::from_seed([0xA5u8; 32]);
        let sig = sign_128s_randomized(MSG, &sk, &mut rng).unwrap();
        verify_128s(MSG, &sig, &pk).unwrap();
    }

    #[test]
    fn bad_lengths_rejected() {
        assert!(Faest128sPublicKey::from_bytes(&[0u8; 31]).is_err());
        assert!(Faest128sPrivateKey::from_bytes(&[0u8; 33]).is_err());
        let (pk, _sk) = generate_128s_from_seed(&SEED).unwrap();
        assert!(verify_128s(MSG, &[0u8; 10], &pk).is_err());
    }

    /// Emits golden known-answer vectors (self-generated, pinned to faest 0.3.0).
    /// Run with: `cargo test --features faest faest::tests::emit_kat -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn emit_kat() {
        let (pk_s, sk_s) = generate_128s_from_seed(&SEED).unwrap();
        let sig_s = sign_128s(MSG, &sk_s).unwrap();
        println!("GOLDEN_128S_PUB={}", hex::encode(pk_s.as_bytes()));
        println!("GOLDEN_128S_PRIV={}", hex::encode(sk_s.as_bytes()));
        println!("GOLDEN_128S_SIG={}", hex::encode(&sig_s));
        let (pk_f, sk_f) = generate_128f_from_seed(&SEED).unwrap();
        let sig_f = sign_128f(MSG, &sk_f).unwrap();
        println!("GOLDEN_128F_PUB={}", hex::encode(pk_f.as_bytes()));
        println!("GOLDEN_128F_PRIV={}", hex::encode(sk_f.as_bytes()));
        println!("GOLDEN_128F_SIG={}", hex::encode(&sig_f));
    }
}
