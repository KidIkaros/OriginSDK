// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! SLH-DSA (FIPS 205) wrapper for Origin SDK.
//!
//! SLH-DSA is a stateless hash-based signature scheme with inherent SCA resistance.
//! This module wraps the RustCrypto `slh-dsa` crate for all six SHAKE
//! parameter sets: the category-1 fast (`Shake128f`, 17,088-byte
//! signatures) and compact (`Shake128s`, 7,856-byte signatures) sets, plus
//! the category-3 (`Shake192s`/`Shake192f`, 16,224 / 35,664-byte
//! signatures) and category-5 (`Shake256s`/`Shake256f`, 29,792 / 49,856-byte
//! signatures) sets for long-horizon root-of-trust positions, supporting
//! both deterministic and hedged (`OptRand`) signing. The 192/256 sets are
//! the tier BSI TR-02102-1's 2035 horizon is written for: signatures that
//! must stay verifiable when sole-classical stops being acceptable and
//! category-1 margins no longer suffice.

use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;

use rand::{CryptoRng, RngCore};
use slh_dsa::signature::{Keypair, Signer, Verifier};
use slh_dsa::{
    Shake128f, Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, SigningKey, VerifyingKey,
};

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
    /// Public key size in bytes for the category-3 parameter sets (`n = 24`).
    pub const PUBLIC_KEY_192: usize = 48;
    /// Private key size in bytes for the category-3 parameter sets (`n = 24`).
    pub const PRIVATE_KEY_192: usize = 96;
    /// Signature size in bytes for `Shake192s` (compact, NIST category 3).
    pub const SIGNATURE_192S: usize = 16_224;
    /// Signature size in bytes for `Shake192f` (fast signing, NIST category 3).
    pub const SIGNATURE_192F: usize = 35_664;
    /// Public key size in bytes for the category-5 parameter sets (`n = 32`).
    pub const PUBLIC_KEY_256: usize = 64;
    /// Private key size in bytes for the category-5 parameter sets (`n = 32`).
    pub const PRIVATE_KEY_256: usize = 128;
    /// Signature size in bytes for `Shake256s` (compact, NIST category 5).
    pub const SIGNATURE_256S: usize = 29_792;
    /// Signature size in bytes for `Shake256f` (fast signing, NIST category 5).
    pub const SIGNATURE_256F: usize = 49_856;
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

    /// Sign with caller-supplied hedged `OptRand` entropy (entropy-explicit
    /// form of [`Self::sign_hedged`]). `opt_rand` MUST be freshly generated uniform
    /// randomness (e.g. from [`crate::fill_random`]); reused or constant entropy
    /// degrades the hedge toward deterministic signing. The caller retains
    /// ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn sign_hedged_with_entropy(&self, message: &[u8], opt_rand: &[u8; 16]) -> Result<Vec<u8>> {
        sign_hedged_with_entropy(message, self, opt_rand)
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
    let mut opt_rand = [0u8; 16];
    rng.fill_bytes(&mut opt_rand);
    let out = sign_hedged_with_entropy(message, private_key, &opt_rand);
    opt_rand.zeroize();
    out
}

/// Sign a message with caller-supplied hedged `OptRand` entropy (entropy-explicit
/// form of [`sign_hedged`]). `opt_rand` MUST be freshly generated uniform randomness
/// (e.g. from [`crate::fill_random`]). Reused or constant entropy degrades the
/// hedge toward deterministic-plus-constant signing: signatures remain valid
/// and unforgeable, but fault-injection resistance is reduced. The caller
/// retains ownership of `opt_rand` and is responsible for zeroizing it.
pub fn sign_hedged_with_entropy(
    message: &[u8],
    private_key: &SlhDsaPrivateKey,
    opt_rand: &[u8; 16],
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA private key length mismatch".into()))?;

    let sk = SigningKey::<Shake128f>::try_from(&sk_bytes[..])
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA secret key: {:?}", e)))?;

    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand[..]));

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

    /// Sign with caller-supplied hedged `OptRand` entropy (entropy-explicit
    /// form of [`Self::sign_hedged`]). `opt_rand` MUST be freshly generated uniform
    /// randomness (e.g. from [`crate::fill_random`]); reused or constant entropy
    /// degrades the hedge toward deterministic signing. The caller retains
    /// ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn sign_hedged_with_entropy(&self, message: &[u8], opt_rand: &[u8; 16]) -> Result<Vec<u8>> {
        sign_128s_hedged_with_entropy(message, self, opt_rand)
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
    let mut opt_rand = [0u8; 16];
    rng.fill_bytes(&mut opt_rand);
    let out = sign_128s_hedged_with_entropy(message, private_key, &opt_rand);
    opt_rand.zeroize();
    out
}

/// Sign a message with caller-supplied hedged `OptRand` entropy (entropy-explicit
/// form of [`sign_128s_hedged`]). `opt_rand` MUST be freshly generated uniform randomness
/// (e.g. from [`crate::fill_random`]). Reused or constant entropy degrades the
/// hedge toward deterministic-plus-constant signing: signatures remain valid
/// and unforgeable, but fault-injection resistance is reduced. The caller
/// retains ownership of `opt_rand` and is responsible for zeroizing it.
pub fn sign_128s_hedged_with_entropy(
    message: &[u8],
    private_key: &SlhDsa128sPrivateKey,
    opt_rand: &[u8; 16],
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-128s private key length mismatch".into()))?;

    let sk = SigningKey::<Shake128s>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-128s secret key: {:?}", e))
    })?;

    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand[..]));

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

// ──────────────────────────────────────────────────────────────────────
// SLH-DSA-SHAKE-192s (NIST category 3, compact 16,224-byte signatures)
// ──────────────────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-192s public key (48 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsa192sPublicKey(pub(crate) Vec<u8>);

/// SLH-DSA-SHAKE-192s private key (96 bytes, zeroized on drop).
#[derive(Clone)]
pub struct SlhDsa192sPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for SlhDsa192sPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsa192sPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for SlhDsa192sPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsa192sPrivateKey [REDACTED]")
    }
}

impl Drop for SlhDsa192sPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SlhDsa192sPublicKey {
    /// Create from raw bytes (must be 48 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY_192 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-192s public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY_192,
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
        sizes::PUBLIC_KEY_192
    }
}

impl SlhDsa192sPrivateKey {
    /// Create from raw bytes (must be 96 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY_192 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-192s private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY_192,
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
        sizes::PRIVATE_KEY_192
    }

    /// Sign a message deterministically with `SLH-DSA-SHAKE-192s`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_192s(message, self)
    }

    /// Sign a message with `SLH-DSA-SHAKE-192s` using hedged `OptRand` randomization.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_192s_hedged(message, self, rng)
    }

    /// Sign with caller-supplied hedged `OptRand` entropy (entropy-explicit
    /// form of [`Self::sign_hedged`]). `opt_rand` MUST be freshly generated uniform
    /// randomness (e.g. from [`crate::fill_random`]); reused or constant entropy
    /// degrades the hedge toward deterministic signing. The caller retains
    /// ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn sign_hedged_with_entropy(&self, message: &[u8], opt_rand: &[u8; 24]) -> Result<Vec<u8>> {
        sign_192s_hedged_with_entropy(message, self, opt_rand)
    }
}

/// Deterministic `SLH-DSA-SHAKE-192s` key generation from a 32-byte seed.
pub fn generate_keypair_192s_from_seed(
    seed: &[u8; 32],
) -> Result<(SlhDsa192sPublicKey, SlhDsa192sPrivateKey)> {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    hasher.update(b"slh-dsa-192s-sk-seed");
    let mut sk_seed = [0u8; 24];
    sk_seed.copy_from_slice(&hasher.finalize_reset()[..24]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-192s-sk-prf");
    let mut sk_prf = [0u8; 24];
    sk_prf.copy_from_slice(&hasher.finalize_reset()[..24]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-192s-pk-seed");
    let mut pk_seed = [0u8; 24];
    pk_seed.copy_from_slice(&hasher.finalize()[..24]);

    let sk = SigningKey::<Shake192s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    sk_seed.zeroize();
    sk_prf.zeroize();
    pk_seed.zeroize();

    let vk = sk.verifying_key();
    Ok((
        SlhDsa192sPublicKey(vk.to_vec()),
        SlhDsa192sPrivateKey(sk.to_vec()),
    ))
}

/// Sign a message deterministically with `SLH-DSA-SHAKE-192s` (16,224-byte signature).
pub fn sign_192s(message: &[u8], private_key: &SlhDsa192sPrivateKey) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_192] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-192s private key length mismatch".into()))?;

    let sk = SigningKey::<Shake192s>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-192s secret key: {:?}", e))
    })?;

    let sig = sk
        .try_sign(message)
        .map_err(|e| CryptoError::Pqc(format!("SLH-DSA-192s signing failed: {:?}", e)))?;

    Ok(sig.to_bytes().to_vec())
}

/// Sign a message with `SLH-DSA-SHAKE-192s` using hedged `OptRand` randomization.
///
/// The randomizer is exactly n = 24 bytes — the `PRF_msg` input width for the
/// category-3 parameter sets; the upstream API requires that exact length.
pub fn sign_192s_hedged<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &SlhDsa192sPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let mut opt_rand = [0u8; 24];
    rng.fill_bytes(&mut opt_rand);
    let out = sign_192s_hedged_with_entropy(message, private_key, &opt_rand);
    opt_rand.zeroize();
    out
}

/// Sign a message with caller-supplied hedged `OptRand` entropy (entropy-explicit
/// form of [`sign_192s_hedged`]). `opt_rand` MUST be freshly generated uniform randomness
/// (e.g. from [`crate::fill_random`]). Reused or constant entropy degrades the
/// hedge toward deterministic-plus-constant signing: signatures remain valid
/// and unforgeable, but fault-injection resistance is reduced. The caller
/// retains ownership of `opt_rand` and is responsible for zeroizing it.
pub fn sign_192s_hedged_with_entropy(
    message: &[u8],
    private_key: &SlhDsa192sPrivateKey,
    opt_rand: &[u8; 24],
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_192] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-192s private key length mismatch".into()))?;

    let sk = SigningKey::<Shake192s>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-192s secret key: {:?}", e))
    })?;

    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand[..]));

    let sig =
        sig_res.map_err(|e| CryptoError::Pqc(format!("SLH-DSA-192s signing failed: {:?}", e)))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify an `SLH-DSA-SHAKE-192s` signature.
pub fn verify_192s(
    message: &[u8],
    signature: &[u8],
    public_key: &SlhDsa192sPublicKey,
) -> Result<()> {
    let pk_bytes: [u8; sizes::PUBLIC_KEY_192] = public_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-192s public key length mismatch".into()))?;

    let vk = VerifyingKey::<Shake192s>::try_from(&pk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-192s public key: {:?}", e))
    })?;

    let sig = slh_dsa::Signature::<Shake192s>::try_from(signature)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA-192s signature: {:?}", e)))?;

    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

// ──────────────────────────────────────────────────────────────────────
// SLH-DSA-SHAKE-192f (NIST category 3, fast 35,664-byte signatures)
// ──────────────────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-192f public key (48 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsa192fPublicKey(pub(crate) Vec<u8>);

/// SLH-DSA-SHAKE-192f private key (96 bytes, zeroized on drop).
#[derive(Clone)]
pub struct SlhDsa192fPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for SlhDsa192fPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsa192fPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for SlhDsa192fPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsa192fPrivateKey [REDACTED]")
    }
}

impl Drop for SlhDsa192fPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SlhDsa192fPublicKey {
    /// Create from raw bytes (must be 48 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY_192 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-192f public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY_192,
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
        sizes::PUBLIC_KEY_192
    }
}

impl SlhDsa192fPrivateKey {
    /// Create from raw bytes (must be 96 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY_192 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-192f private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY_192,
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
        sizes::PRIVATE_KEY_192
    }

    /// Sign a message deterministically with `SLH-DSA-SHAKE-192f`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_192f(message, self)
    }

    /// Sign a message with `SLH-DSA-SHAKE-192f` using hedged `OptRand` randomization.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_192f_hedged(message, self, rng)
    }

    /// Sign with caller-supplied hedged `OptRand` entropy (entropy-explicit
    /// form of [`Self::sign_hedged`]). `opt_rand` MUST be freshly generated uniform
    /// randomness (e.g. from [`crate::fill_random`]); reused or constant entropy
    /// degrades the hedge toward deterministic signing. The caller retains
    /// ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn sign_hedged_with_entropy(&self, message: &[u8], opt_rand: &[u8; 24]) -> Result<Vec<u8>> {
        sign_192f_hedged_with_entropy(message, self, opt_rand)
    }
}

/// Deterministic `SLH-DSA-SHAKE-192f` key generation from a 32-byte seed.
pub fn generate_keypair_192f_from_seed(
    seed: &[u8; 32],
) -> Result<(SlhDsa192fPublicKey, SlhDsa192fPrivateKey)> {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    hasher.update(b"slh-dsa-192f-sk-seed");
    let mut sk_seed = [0u8; 24];
    sk_seed.copy_from_slice(&hasher.finalize_reset()[..24]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-192f-sk-prf");
    let mut sk_prf = [0u8; 24];
    sk_prf.copy_from_slice(&hasher.finalize_reset()[..24]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-192f-pk-seed");
    let mut pk_seed = [0u8; 24];
    pk_seed.copy_from_slice(&hasher.finalize()[..24]);

    let sk = SigningKey::<Shake192f>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    sk_seed.zeroize();
    sk_prf.zeroize();
    pk_seed.zeroize();

    let vk = sk.verifying_key();
    Ok((
        SlhDsa192fPublicKey(vk.to_vec()),
        SlhDsa192fPrivateKey(sk.to_vec()),
    ))
}

/// Sign a message deterministically with `SLH-DSA-SHAKE-192f` (35,664-byte signature).
pub fn sign_192f(message: &[u8], private_key: &SlhDsa192fPrivateKey) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_192] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-192f private key length mismatch".into()))?;

    let sk = SigningKey::<Shake192f>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-192f secret key: {:?}", e))
    })?;

    let sig = sk
        .try_sign(message)
        .map_err(|e| CryptoError::Pqc(format!("SLH-DSA-192f signing failed: {:?}", e)))?;

    Ok(sig.to_bytes().to_vec())
}

/// Sign a message with `SLH-DSA-SHAKE-192f` using hedged `OptRand` randomization.
///
/// The randomizer is exactly n = 24 bytes — the `PRF_msg` input width for the
/// category-3 parameter sets; the upstream API requires that exact length.
pub fn sign_192f_hedged<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &SlhDsa192fPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let mut opt_rand = [0u8; 24];
    rng.fill_bytes(&mut opt_rand);
    let out = sign_192f_hedged_with_entropy(message, private_key, &opt_rand);
    opt_rand.zeroize();
    out
}

/// Sign a message with caller-supplied hedged `OptRand` entropy (entropy-explicit
/// form of [`sign_192f_hedged`]). `opt_rand` MUST be freshly generated uniform randomness
/// (e.g. from [`crate::fill_random`]). Reused or constant entropy degrades the
/// hedge toward deterministic-plus-constant signing: signatures remain valid
/// and unforgeable, but fault-injection resistance is reduced. The caller
/// retains ownership of `opt_rand` and is responsible for zeroizing it.
pub fn sign_192f_hedged_with_entropy(
    message: &[u8],
    private_key: &SlhDsa192fPrivateKey,
    opt_rand: &[u8; 24],
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_192] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-192f private key length mismatch".into()))?;

    let sk = SigningKey::<Shake192f>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-192f secret key: {:?}", e))
    })?;

    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand[..]));

    let sig =
        sig_res.map_err(|e| CryptoError::Pqc(format!("SLH-DSA-192f signing failed: {:?}", e)))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify an `SLH-DSA-SHAKE-192f` signature.
pub fn verify_192f(
    message: &[u8],
    signature: &[u8],
    public_key: &SlhDsa192fPublicKey,
) -> Result<()> {
    let pk_bytes: [u8; sizes::PUBLIC_KEY_192] = public_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-192f public key length mismatch".into()))?;

    let vk = VerifyingKey::<Shake192f>::try_from(&pk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-192f public key: {:?}", e))
    })?;

    let sig = slh_dsa::Signature::<Shake192f>::try_from(signature)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA-192f signature: {:?}", e)))?;

    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

// ──────────────────────────────────────────────────────────────────────
// SLH-DSA-SHAKE-256s (NIST category 5, compact 29,792-byte signatures)
// ──────────────────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-256s public key (64 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsa256sPublicKey(pub(crate) Vec<u8>);

/// SLH-DSA-SHAKE-256s private key (128 bytes, zeroized on drop).
#[derive(Clone)]
pub struct SlhDsa256sPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for SlhDsa256sPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsa256sPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for SlhDsa256sPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsa256sPrivateKey [REDACTED]")
    }
}

impl Drop for SlhDsa256sPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SlhDsa256sPublicKey {
    /// Create from raw bytes (must be 64 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY_256 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-256s public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY_256,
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
        sizes::PUBLIC_KEY_256
    }
}

impl SlhDsa256sPrivateKey {
    /// Create from raw bytes (must be 128 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY_256 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-256s private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY_256,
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
        sizes::PRIVATE_KEY_256
    }

    /// Sign a message deterministically with `SLH-DSA-SHAKE-256s`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_256s(message, self)
    }

    /// Sign a message with `SLH-DSA-SHAKE-256s` using hedged `OptRand` randomization.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_256s_hedged(message, self, rng)
    }

    /// Sign with caller-supplied hedged `OptRand` entropy (entropy-explicit
    /// form of [`Self::sign_hedged`]). `opt_rand` MUST be freshly generated uniform
    /// randomness (e.g. from [`crate::fill_random`]); reused or constant entropy
    /// degrades the hedge toward deterministic signing. The caller retains
    /// ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn sign_hedged_with_entropy(&self, message: &[u8], opt_rand: &[u8; 32]) -> Result<Vec<u8>> {
        sign_256s_hedged_with_entropy(message, self, opt_rand)
    }
}

/// Deterministic `SLH-DSA-SHAKE-256s` key generation from a 32-byte seed.
pub fn generate_keypair_256s_from_seed(
    seed: &[u8; 32],
) -> Result<(SlhDsa256sPublicKey, SlhDsa256sPrivateKey)> {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    hasher.update(b"slh-dsa-256s-sk-seed");
    let mut sk_seed = [0u8; 32];
    sk_seed.copy_from_slice(&hasher.finalize_reset()[..32]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-256s-sk-prf");
    let mut sk_prf = [0u8; 32];
    sk_prf.copy_from_slice(&hasher.finalize_reset()[..32]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-256s-pk-seed");
    let mut pk_seed = [0u8; 32];
    pk_seed.copy_from_slice(&hasher.finalize()[..32]);

    let sk = SigningKey::<Shake256s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    sk_seed.zeroize();
    sk_prf.zeroize();
    pk_seed.zeroize();

    let vk = sk.verifying_key();
    Ok((
        SlhDsa256sPublicKey(vk.to_vec()),
        SlhDsa256sPrivateKey(sk.to_vec()),
    ))
}

/// Sign a message deterministically with `SLH-DSA-SHAKE-256s` (29,792-byte signature).
pub fn sign_256s(message: &[u8], private_key: &SlhDsa256sPrivateKey) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_256] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-256s private key length mismatch".into()))?;

    let sk = SigningKey::<Shake256s>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-256s secret key: {:?}", e))
    })?;

    let sig = sk
        .try_sign(message)
        .map_err(|e| CryptoError::Pqc(format!("SLH-DSA-256s signing failed: {:?}", e)))?;

    Ok(sig.to_bytes().to_vec())
}

/// Sign a message with `SLH-DSA-SHAKE-256s` using hedged `OptRand` randomization.
///
/// The randomizer is exactly n = 32 bytes — the `PRF_msg` input width for the
/// category-5 parameter sets; the upstream API requires that exact length.
pub fn sign_256s_hedged<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &SlhDsa256sPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let mut opt_rand = [0u8; 32];
    rng.fill_bytes(&mut opt_rand);
    let out = sign_256s_hedged_with_entropy(message, private_key, &opt_rand);
    opt_rand.zeroize();
    out
}

/// Sign a message with caller-supplied hedged `OptRand` entropy (entropy-explicit
/// form of [`sign_256s_hedged`]). `opt_rand` MUST be freshly generated uniform randomness
/// (e.g. from [`crate::fill_random`]). Reused or constant entropy degrades the
/// hedge toward deterministic-plus-constant signing: signatures remain valid
/// and unforgeable, but fault-injection resistance is reduced. The caller
/// retains ownership of `opt_rand` and is responsible for zeroizing it.
pub fn sign_256s_hedged_with_entropy(
    message: &[u8],
    private_key: &SlhDsa256sPrivateKey,
    opt_rand: &[u8; 32],
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_256] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-256s private key length mismatch".into()))?;

    let sk = SigningKey::<Shake256s>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-256s secret key: {:?}", e))
    })?;

    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand[..]));

    let sig =
        sig_res.map_err(|e| CryptoError::Pqc(format!("SLH-DSA-256s signing failed: {:?}", e)))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify an `SLH-DSA-SHAKE-256s` signature.
pub fn verify_256s(
    message: &[u8],
    signature: &[u8],
    public_key: &SlhDsa256sPublicKey,
) -> Result<()> {
    let pk_bytes: [u8; sizes::PUBLIC_KEY_256] = public_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-256s public key length mismatch".into()))?;

    let vk = VerifyingKey::<Shake256s>::try_from(&pk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-256s public key: {:?}", e))
    })?;

    let sig = slh_dsa::Signature::<Shake256s>::try_from(signature)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA-256s signature: {:?}", e)))?;

    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

// ──────────────────────────────────────────────────────────────────────
// SLH-DSA-SHAKE-256f (NIST category 5, fast 49,856-byte signatures)
// ──────────────────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-256f public key (64 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsa256fPublicKey(pub(crate) Vec<u8>);

/// SLH-DSA-SHAKE-256f private key (128 bytes, zeroized on drop).
#[derive(Clone)]
pub struct SlhDsa256fPrivateKey(pub(crate) Vec<u8>);

impl std::fmt::Debug for SlhDsa256fPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlhDsa256fPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for SlhDsa256fPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsa256fPrivateKey [REDACTED]")
    }
}

impl Drop for SlhDsa256fPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SlhDsa256fPublicKey {
    /// Create from raw bytes (must be 64 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PUBLIC_KEY_256 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-256f public key must be {} bytes, got {}",
                sizes::PUBLIC_KEY_256,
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
        sizes::PUBLIC_KEY_256
    }
}

impl SlhDsa256fPrivateKey {
    /// Create from raw bytes (must be 128 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != sizes::PRIVATE_KEY_256 {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA-256f private key must be {} bytes, got {}",
                sizes::PRIVATE_KEY_256,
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
        sizes::PRIVATE_KEY_256
    }

    /// Sign a message deterministically with `SLH-DSA-SHAKE-256f`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_256f(message, self)
    }

    /// Sign a message with `SLH-DSA-SHAKE-256f` using hedged `OptRand` randomization.
    pub fn sign_hedged<R: RngCore + CryptoRng>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        sign_256f_hedged(message, self, rng)
    }

    /// Sign with caller-supplied hedged `OptRand` entropy (entropy-explicit
    /// form of [`Self::sign_hedged`]). `opt_rand` MUST be freshly generated uniform
    /// randomness (e.g. from [`crate::fill_random`]); reused or constant entropy
    /// degrades the hedge toward deterministic signing. The caller retains
    /// ownership of `opt_rand` and is responsible for zeroizing it.
    pub fn sign_hedged_with_entropy(&self, message: &[u8], opt_rand: &[u8; 32]) -> Result<Vec<u8>> {
        sign_256f_hedged_with_entropy(message, self, opt_rand)
    }
}

/// Deterministic `SLH-DSA-SHAKE-256f` key generation from a 32-byte seed.
pub fn generate_keypair_256f_from_seed(
    seed: &[u8; 32],
) -> Result<(SlhDsa256fPublicKey, SlhDsa256fPrivateKey)> {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    hasher.update(b"slh-dsa-256f-sk-seed");
    let mut sk_seed = [0u8; 32];
    sk_seed.copy_from_slice(&hasher.finalize_reset()[..32]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-256f-sk-prf");
    let mut sk_prf = [0u8; 32];
    sk_prf.copy_from_slice(&hasher.finalize_reset()[..32]);

    hasher.update(seed);
    hasher.update(b"slh-dsa-256f-pk-seed");
    let mut pk_seed = [0u8; 32];
    pk_seed.copy_from_slice(&hasher.finalize()[..32]);

    let sk = SigningKey::<Shake256f>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    sk_seed.zeroize();
    sk_prf.zeroize();
    pk_seed.zeroize();

    let vk = sk.verifying_key();
    Ok((
        SlhDsa256fPublicKey(vk.to_vec()),
        SlhDsa256fPrivateKey(sk.to_vec()),
    ))
}

/// Sign a message deterministically with `SLH-DSA-SHAKE-256f` (49,856-byte signature).
pub fn sign_256f(message: &[u8], private_key: &SlhDsa256fPrivateKey) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_256] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-256f private key length mismatch".into()))?;

    let sk = SigningKey::<Shake256f>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-256f secret key: {:?}", e))
    })?;

    let sig = sk
        .try_sign(message)
        .map_err(|e| CryptoError::Pqc(format!("SLH-DSA-256f signing failed: {:?}", e)))?;

    Ok(sig.to_bytes().to_vec())
}

/// Sign a message with `SLH-DSA-SHAKE-256f` using hedged `OptRand` randomization.
///
/// The randomizer is exactly n = 32 bytes — the `PRF_msg` input width for the
/// category-5 parameter sets; the upstream API requires that exact length.
pub fn sign_256f_hedged<R: RngCore + CryptoRng>(
    message: &[u8],
    private_key: &SlhDsa256fPrivateKey,
    rng: &mut R,
) -> Result<Vec<u8>> {
    let mut opt_rand = [0u8; 32];
    rng.fill_bytes(&mut opt_rand);
    let out = sign_256f_hedged_with_entropy(message, private_key, &opt_rand);
    opt_rand.zeroize();
    out
}

/// Sign a message with caller-supplied hedged `OptRand` entropy (entropy-explicit
/// form of [`sign_256f_hedged`]). `opt_rand` MUST be freshly generated uniform randomness
/// (e.g. from [`crate::fill_random`]). Reused or constant entropy degrades the
/// hedge toward deterministic-plus-constant signing: signatures remain valid
/// and unforgeable, but fault-injection resistance is reduced. The caller
/// retains ownership of `opt_rand` and is responsible for zeroizing it.
pub fn sign_256f_hedged_with_entropy(
    message: &[u8],
    private_key: &SlhDsa256fPrivateKey,
    opt_rand: &[u8; 32],
) -> Result<Vec<u8>> {
    let sk_bytes: [u8; sizes::PRIVATE_KEY_256] = private_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-256f private key length mismatch".into()))?;

    let sk = SigningKey::<Shake256f>::try_from(&sk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-256f secret key: {:?}", e))
    })?;

    let sig_res = sk.try_sign_with_context(message, &[], Some(&opt_rand[..]));

    let sig =
        sig_res.map_err(|e| CryptoError::Pqc(format!("SLH-DSA-256f signing failed: {:?}", e)))?;
    Ok(sig.to_bytes().to_vec())
}

/// Verify an `SLH-DSA-SHAKE-256f` signature.
pub fn verify_256f(
    message: &[u8],
    signature: &[u8],
    public_key: &SlhDsa256fPublicKey,
) -> Result<()> {
    let pk_bytes: [u8; sizes::PUBLIC_KEY_256] = public_key
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA-256f public key length mismatch".into()))?;

    let vk = VerifyingKey::<Shake256f>::try_from(&pk_bytes[..]).map_err(|e| {
        CryptoError::InvalidKey(format!("Invalid SLH-DSA-256f public key: {:?}", e))
    })?;

    let sig = slh_dsa::Signature::<Shake256f>::try_from(signature)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid SLH-DSA-256f signature: {:?}", e)))?;

    vk.verify(message, &sig)
        .map_err(|_| CryptoError::AuthenticationFailed)
}
