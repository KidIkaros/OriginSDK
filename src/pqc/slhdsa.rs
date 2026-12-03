// SPDX-License-Identifier: Apache-2.0

//! SLH-DSA (FIPS 205) wrapper for Origin SDK.
//!
//! SLH-DSA is a stateless hash-based signature scheme with inherent SCA resistance.
//! This module wraps the RustCrypto `slh-dsa` crate for both fast (`Shake128f`,
//! 17,088-byte signatures) and compact (`Shake128s`, 7,856-byte signatures)
//! parameter sets, supporting both deterministic and hedged (`OptRand`) signing.

use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;

use rand::{CryptoRng, RngCore};
use slh_dsa::signature::{Keypair, Signer, Verifier};
use slh_dsa::{Shake128f, Shake128s, SigningKey, VerifyingKey};

pub mod sizes {
    /// Public key size in bytes (`Shake128f` / `Shake128s`: `pk_seed + pk_root = 32` B).
    pub const PUBLIC_KEY: usize = 32;
    /// Private key size in bytes (`Shake128f` / `Shake128s`: `sk_seed + sk_prf + vk = 64` B).
    pub const PRIVATE_KEY: usize = 64;
    /// Signature size in bytes for `Shake128f` (fast signing).
    pub const SIGNATURE_128F: usize = 17_088;
    /// Signature size in bytes for `Shake128s` (compact signatures).
    pub const SIGNATURE_128S: usize = 7_856;
    /// Signature size in bytes for the default `Shake128f` parameter set
    /// (corrected from the historical 7,856 typo, which is `SIGNATURE_128S`).
    pub const SIGNATURE: usize = SIGNATURE_128F;
}

/// SLH-DSA public key (serialized VerifyingKey bytes)
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsaPublicKey(pub(crate) Vec<u8>);

/// SLH-DSA private key (serialized SigningKey bytes)
#[derive(Clone)]
pub struct SlhDsaPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for SlhDsaPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsaPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for SlhDsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsaPrivateKey [REDACTED]")
    }
}

impl Drop for SlhDsaPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SlhDsaPublicKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY,
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key size in bytes
    pub const fn size() -> usize {
        sizes::PUBLIC_KEY
    }
}

impl SlhDsaPrivateKey {
    /// Create from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY,
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes (sensitive!)
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Key size in bytes
    pub const fn size() -> usize {
        sizes::PRIVATE_KEY
    }

    /// Sign a message deterministically.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign(message, self)
    }

    /// Sign a message with hedged `OptRand` randomization to defend against fault
    /// and side-channel attacks during signing.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_hedged(message, self, rng)
    }
}

/// Deterministic key generation from a 32-byte seed.
/// Derives three 16-byte seeds (sk_seed, sk_prf, pk_seed) via SHA3-256 and
/// uses `slh_keygen_internal` for fully deterministic key generation.
pub fn generate_keypair_from_seed(seed: &[u8; 32]) -> Result<(SlhDsaPublicKey, SlhDsaPrivateKey)> {
    // Derive three 16-byte seeds from the 32-byte input using SHA3-256
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    hasher.update(b"slh-dsa-sk-seed");
    let sk_seed = &hasher.finalize_reset()[..16];

    hasher.update(seed);
    hasher.update(b"slh-dsa-sk-prf");
    let sk_prf = &hasher.finalize_reset()[..16];

    hasher.update(seed);
    hasher.update(b"slh-dsa-pk-seed");
    let pk_seed = &hasher.finalize()[..16];

    let sk = SigningKey::<Shake128f>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    let vk = sk.verifying_key();

    let pk_bytes = vk.to_vec();
    let sk_bytes = sk.to_vec();

    Ok((SlhDsaPublicKey(pk_bytes), SlhDsaPrivateKey(sk_bytes)))
}

/// Sign a message with an SLH-DSA private key.
pub fn sign(message: &[u8], private_key: &SlhDsaPrivateKey) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA private key length mismatch".into()))?;

    let sk = SigningKey::<Shake128f>::try_from(&sk_bytes[..])
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA secret key: {:?}", e)))?;

    let sig = sk
        .try_sign(message)
        .map_err(|e| CryptoError::Pqc(format!("SLH-DSA signing failed: {:?}", e)))?;

    Ok(sig.to_bytes().to_vec())
}

/// Sign a message with `SLH-DSA-SHAKE-128f` using hedged `OptRand` randomization.
pub fn sign_hedged<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &SlhDsaPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA private key length mismatch".into()))?;

    let sk = SigningKey::<Shake128f>::try_from(&sk_bytes[..])
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA secret key: {:?}", e)))?;

    let mut opt_rand = [0u8; 16];
    rng.fill_bytes(&mut opt_rand);
    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand));
    opt_rand.zeroize();

    let sig = sig_res.map_err(|e| CryptoError::Pqc(format!("SLH-DSA signing failed: {:?}", e)))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify an SLH-DSA signature.
pub fn verify(message: &[u8], signature: &[u8], public_key: &SlhDsaPublicKey) -> Result<()> {
    let pk_bytes: [u8; sizes::PUBLIC_KEY] = public_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA public key length mismatch".into()))?;

    let vk = VerifyingKey::<Shake128f>::try_from(&pk_bytes[..])
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA public key: {:?}", e)))?;

    let sig = slh_dsa::Signature::<Shake128f>::try_from(signature)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA signature: {:?}", e)))?;

    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

// ──────────────────────────────────────────────────────────────────────
// SLH-DSA-SHAKE-128s (compact 7,856-byte signatures)
// ──────────────────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-128s public key (32 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsa128sPublicKey(pub(crate) Vec<u8>);

/// SLH-DSA-SHAKE-128s private key (64 bytes, zeroized on drop).
#[derive(Clone)]
pub struct SlhDsa128sPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for SlhDsa128sPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsa128sPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for SlhDsa128sPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsa128sPrivateKey [REDACTED]")
    }
}

impl Drop for SlhDsa128sPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SlhDsa128sPublicKey {
    /// Create from raw bytes (must be 32 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-128s public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY,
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
        sizes::PUBLIC_KEY
    }
}

impl SlhDsa128sPrivateKey {
    /// Create from raw bytes (must be 64 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-128s private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY,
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
        sizes::PRIVATE_KEY
    }

    /// Sign a message deterministically with `SLH-DSA-SHAKE-128s`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_128s(message, self)
    }

    /// Sign a message with `SLH-DSA-SHAKE-128s` using hedged `OptRand` randomization.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_128s_hedged(message, self, rng)
    }
}

/// Deterministic `SLH-DSA-SHAKE-128s` key generation from a 32-byte seed.
pub fn generate_keypair_128s_from_seed(
    seed: &[u8; 32],
) -> Result<(SlhDsa128sPublicKey, SlhDsa128sPrivateKey)> {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    hasher.update(b"slh-dsa-128s-sk-seed");
    let mut sk_seed = [0u8; 16];
    sk_seed.copy_from_slice(&hasher.finalize_reset()[..16]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-128s-sk-prf");
    let mut sk_prf = [0u8; 16];
    sk_prf.copy_from_slice(&hasher.finalize_reset()[..16]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-128s-pk-seed");
    let mut pk_seed = [0u8; 16];
    pk_seed.copy_from_slice(&hasher.finalize()[..16]);

    let sk = SigningKey::<Shake128s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    sk_seed.zeroize();
    sk_prf.zeroize();
    pk_seed.zeroize();

    let vk = sk.verifying_key();
    Ok((
        SlhDsa128sPublicKey(vk.to_vec()),
        SlhDsa128sPrivateKey(sk.to_vec()),
    ))
}

/// Sign a message deterministically with `SLH-DSA-SHAKE-128s` (7,856-byte signature).
pub fn sign_128s(message: &[u8], private_key: &SlhDsa128sPrivateKey) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-128s private key length mismatch".into()))?;

    let sk = SigningKey::<Shake128s>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-128s secret key: {:?}", e))
    })?;

    let sig = sk
        .try_sign(message)
        .map_err(|e| CryptoError::Pqc(format!("SLH-DSA-128s signing failed: {:?}", e)))?;

    Ok(sig.to_bytes().to_vec())
}

/// Sign a message with `SLH-DSA-SHAKE-128s` using hedged `OptRand` randomization.
pub fn sign_128s_hedged<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &SlhDsa128sPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-128s private key length mismatch".into()))?;

    let sk = SigningKey::<Shake128s>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-128s secret key: {:?}", e))
    })?;

    let mut opt_rand = [0u8; 16];
    rng.fill_bytes(&mut opt_rand);
    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand));
    opt_rand.zeroize();

    let sig =
        sig_res.map_err(|e| CryptoError::Pqc(format!("SLH-DSA-128s signing failed: {:?}", e)))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify an `SLH-DSA-SHAKE-128s` signature.
pub fn verify_128s(
    message: &[u8],
    signature: &[u8],
    public_key: &SlhDsa128sPublicKey,
) -> Result<()> {
    let pk_bytes: [u8; sizes::PUBLIC_KEY] = public_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-128s public key length mismatch".into()))?;

    let vk = VerifyingKey::<Shake128s>::try_from(&pk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-128s public key: {:?}", e))
    })?;

    let sig = slh_dsa::Signature::<Shake128s>::try_from(signature)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA-128s signature: {:?}", e)))?;

    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let mut rng = crate::drbg::ChaCha20Rng::from_seed([0x11u8; 32]);
        let h1 = sign_hedged(msg, &sk, &mut rng).unwrap();
        let h2 = sign_hedged(msg, &sk, &mut rng).unwrap();
        assert_eq!(h1.len(), sizes::SIGNATURE_128F);
        assert_ne!(h1, h2);
        assert!(verify(msg, &h1, &pk).is_ok());
        assert!(verify(msg, &h2, &pk).is_ok());
    }

    // The SHAKE-128s signing operation is intrinsically expensive (~2.4s
    // optimized, ~5.6s in the test profile) and the coverage instrumented
    // build multiplies that further. These tests are deliberately split into
    // fine-grained units — one signing operation per test at most — so the
    // harness parallelizes them across cores instead of serializing several
    // signs into a single long-running test. A single multi-sign test pushed
    // the coverage job past its silence timeout on 4-core CI runners.
    // Every assertion from the original monolithic test is preserved.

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
        let mut rng = crate::drbg::ChaCha20Rng::from_seed([0x22u8; 32]);
        let h1 = sign_128s_hedged(msg, &sk1, &mut rng).unwrap();
        let h2 = sign_128s_hedged(msg, &sk1, &mut rng).unwrap();
        assert_eq!(h1.len(), sizes::SIGNATURE_128S);
        assert_ne!(h1, h2);
        assert!(verify_128s(msg, &h1, &pk1).is_ok());
        assert!(verify_128s(msg, &h2, &pk1).is_ok());
    }
}
