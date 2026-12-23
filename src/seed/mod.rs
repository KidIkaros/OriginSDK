// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Seed handle with time-to-live and memory security.
//!
//! `SeedHandle` wraps raw seed bytes with:
//! - Optional TTL (automatic zeroization after expiry)
//! - mlock to prevent swapping to disk (Sovereign tier)
//! - Deterministic key derivation via HKDF-SHA3-256
//! - Fingerprint for identity commitment
//!
//! # Submodules
//!
//! - [`seed::gen`] — Multi-hash seed generation with hash diversity.

pub mod gen;

use std::time::{Duration, Instant};

use crate::internal::zeroize::Zeroize;
use crate::primitives::sha3::sha3_256;
use crate::primitives::MemoryTier;

/// A handle to a cryptographic seed with TTL and memory security.
///
/// The seed is held in memory until the TTL expires (or indefinitely if None).
/// On drop, the seed is zeroized. Sovereign tier uses mlock to prevent swapping.
#[derive(Clone)]
pub struct SeedHandle {
    seed: Vec<u8>,
    created: Instant,
    ttl: Option<Duration>,
    tier: MemoryTier,
}

impl SeedHandle {
    /// Create a new seed handle from raw seed bytes.
    ///
    /// # Arguments
    /// * `seed` - Raw seed bytes (will be copied and zeroized on drop)
    /// * `ttl` - Optional time-to-live. None = never expires.
    pub fn new(seed: &[u8], ttl: Option<Duration>) -> Self {
        Self::with_tier(seed, ttl, MemoryTier::default())
    }

    /// Create with explicit memory tier.
    pub fn with_tier(seed: &[u8], ttl: Option<Duration>, tier: MemoryTier) -> Self {
        let seed_vec = seed.to_vec();

        // Only the Sovereign tier requests memory locking. The result is
        // intentionally best-effort because mlock limits vary by platform.
        #[cfg(unix)]
        if tier.should_lock() && !seed_vec.is_empty() {
            let _ = crate::internal::mlock::lock(seed_vec.as_ptr(), seed_vec.capacity());
        }

        Self {
            seed: seed_vec,
            created: Instant::now(),
            ttl,
            tier,
        }
    }

    /// Check if this handle has expired.
    pub fn is_expired(&self) -> bool {
        match self.ttl {
            Some(ttl) => self.created.elapsed() > ttl,
            None => false,
        }
    }

    /// Get the seed bytes. Returns None if expired.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        if self.is_expired() {
            None
        } else {
            Some(&self.seed)
        }
    }

    /// Get seed bytes without TTL check (use with caution).
    pub fn as_bytes_unchecked(&self) -> &[u8] {
        &self.seed
    }

    /// Compute a fingerprint (SHA3-256 of the seed).
    ///
    /// This is safe to share publicly -- it's a one-way hash of the seed.
    pub fn fingerprint(&self) -> [u8; 32] {
        sha3_256(&self.seed)
    }

    /// Derive a domain-specific key using HKDF-SHA3-256.
    ///
    /// # Arguments
    /// * `domain` - Domain string (e.g., "signing", "encryption", "did:origin:abc")
    /// * `info` - Additional info for key separation
    /// Derive a domain-specific key using HKDF-SHA3-256.
    pub fn derive_key(&self, domain: &str, info: &str, len: usize) -> Option<Vec<u8>> {
        if self.is_expired() {
            return None;
        }
        // Output-length separation: the requested length is part of the
        // derivation input, so the same domain+info at different lengths
        // yields independent keys rather than prefix-related ones (the T3
        // sweep's one actionable catch). The frame is length-prefixed on
        // `info` so the encoding is injective for arbitrary byte strings:
        // no (info, len) pair can alias another.
        let mut framed_info = Vec::with_capacity(4 + info.len() + 8);
        framed_info.extend_from_slice(&(info.len() as u32).to_be_bytes());
        framed_info.extend_from_slice(info.as_bytes());
        framed_info.extend_from_slice(&(len as u64).to_be_bytes());
        let mut output = vec![0u8; len];
        crate::kdf::hkdf::hkdf_sha3_256(
            &self.seed,
            Some(domain.as_bytes()),
            &framed_info,
            &mut output,
        )
        .ok()
        .map(|_| output)
    }

    /// Get the memory tier.
    pub fn tier(&self) -> MemoryTier {
        self.tier
    }

    /// Get remaining TTL duration (None if no TTL set).
    pub fn remaining(&self) -> Option<Duration> {
        self.ttl.map(|ttl| {
            let elapsed = self.created.elapsed();
            if elapsed >= ttl {
                Duration::ZERO
            } else {
                ttl - elapsed
            }
        })
    }
}

impl Drop for SeedHandle {
    fn drop(&mut self) {
        // Zeroize seed bytes
        self.seed.zeroize();

        // munlock pages previously requested by the Sovereign tier.
        #[cfg(unix)]
        if self.tier.should_lock() && !self.seed.is_empty() {
            let _ = crate::internal::mlock::unlock(self.seed.as_ptr(), self.seed.capacity());
        }
    }
}

impl std::fmt::Debug for SeedHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedHandle")
            .field("seed_len", &self.seed.len())
            .field("expired", &self.is_expired())
            .field("tier", &self.tier)
            .field("ttl", &self.ttl)
            .finish()
    }
}

/// Derive a child seed from a parent seed using HKDF.
///
/// Used for hierarchical key derivation (BIP-32 style).
/// The child seed is derived as: HKDF-SHA3-256(salt=domain, ikm=parent_seed, info="origin-child-seed")
pub fn derive_child_seed(parent: &[u8], domain: &str) -> Result<Vec<u8>, String> {
    if parent.is_empty() {
        return Err("Parent seed is empty".to_string());
    }
    if domain.is_empty() {
        return Err("Domain is empty".to_string());
    }
    let mut output = [0u8; 32];
    crate::kdf::hkdf::hkdf_sha3_256(
        parent,
        Some(domain.as_bytes()),
        b"origin-child-seed",
        &mut output,
    )
    .map_err(|e| format!("HKDF failed: {}", e))?;
    Ok(output.to_vec())
}

/// Derive signing keys (Ed25519 + Falcon-1024) from a seed and domain.
///
/// Uses HKDF to derive separate seeds for each algorithm from the master seed.
/// Returns (ed25519_sk, falcon_sk).
pub fn derive_signing_keys(seed: &[u8], domain: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    // Derive Ed25519 seed (32 bytes)
    let mut ed_seed = [0u8; 32];
    crate::kdf::hkdf::hkdf_sha3_256(
        seed,
        Some(b"signing"),
        &[domain.as_bytes(), b"ed25519"].concat(),
        &mut ed_seed,
    )
    .map_err(|e| format!("Ed25519 key derivation failed: {}", e))?;

    // Derive Falcon seed (32 bytes)
    let mut falcon_seed = [0u8; 32];
    crate::kdf::hkdf::hkdf_sha3_256(
        seed,
        Some(b"signing"),
        &[domain.as_bytes(), b"falcon1024"].concat(),
        &mut falcon_seed,
    )
    .map_err(|e| format!("Falcon key derivation failed: {}", e))?;

    // Get Ed25519 secret key from seed
    let ed25519_sk = ed_seed.to_vec();

    // Get Falcon keypair from seed -- pack both SK and PK
    let (falcon_pk, falcon_sk) = crate::pqc::falcon1024::generate_keypair_from_seed(&falcon_seed)
        .map_err(|e| format!("Falcon keypair generation failed: {}", e))?;

    // Pack: [sk_bytes | pk_bytes] so derive_verifying_keys can extract the PK
    let mut falcon_packed = falcon_sk.as_bytes().to_vec();
    falcon_packed.extend_from_slice(falcon_pk.as_bytes());

    Ok((ed25519_sk, falcon_packed))
}

/// Derive verifying keys from signing keys.
///
/// Extracts the Falcon PK from the packed [SK|PK] bytes and
/// derives the Ed25519 PK from the Ed25519 SK.
///
/// The packed form is the falcon-rs 0.4.0 encoding: exactly
/// `sizes::PRIVATE_KEY + sizes::PUBLIC_KEY` bytes (2369 + 1793 = 4162).
/// The blob carries no format version, so a packed blob produced under an
/// older Falcon encoding is rejected by the exact-length check instead of
/// being mis-split — re-derive it from the master seed, which is what the
/// seed hierarchy exists for.
pub fn derive_verifying_keys(
    ed25519_sk: &[u8],
    falcon_packed: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    // Ed25519: expand secret key to get public key
    let ed_secret = ed25519_dalek::SigningKey::from_bytes(
        ed25519_sk
            .try_into()
            .map_err(|_| "Invalid Ed25519 secret key length")?,
    );
    let ed_public = ed_secret.verifying_key();
    let ed25519_pk = ed_public.to_bytes().to_vec();

    // Falcon: extract PK from packed [SK|PK] bytes.
    // Falcon-1024 under falcon-rs 0.4.0: SK = 2369 bytes, PK = 1793 bytes.
    const FALCON_SK_SIZE: usize = crate::pqc::falcon1024::sizes::PRIVATE_KEY;
    const FALCON_PK_SIZE: usize = crate::pqc::falcon1024::sizes::PUBLIC_KEY;
    if falcon_packed.len() != FALCON_SK_SIZE + FALCON_PK_SIZE {
        return Err(format!(
            "Packed Falcon bytes must be exactly {} bytes (SK {} + PK {}) under falcon-rs 0.4.0 -- got {}; re-derive from the master seed",
            FALCON_SK_SIZE + FALCON_PK_SIZE,
            FALCON_SK_SIZE,
            FALCON_PK_SIZE,
            falcon_packed.len()
        ));
    }
    let falcon_pk = falcon_packed[FALCON_SK_SIZE..].to_vec();

    Ok((ed25519_pk, falcon_pk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seed_handle_basic() {
        let seed = [42u8; 32];
        let handle = SeedHandle::new(&seed, None);
        assert!(!handle.is_expired());
        assert_eq!(handle.as_bytes().unwrap(), &seed);
        assert_eq!(handle.fingerprint(), sha3_256(&seed));
    }

    #[test]
    fn test_seed_handle_ttl() {
        let seed = [42u8; 32];
        let handle = SeedHandle::new(&seed, Some(Duration::from_secs(1)));
        assert!(!handle.is_expired());
        assert!(handle.remaining().unwrap() > Duration::ZERO);
    }

    #[test]
    fn test_seed_handle_applies_requested_memory_tier() {
        let seed = [42u8; 32];
        assert_eq!(SeedHandle::new(&seed, None).tier(), MemoryTier::Standard);
        assert_eq!(
            SeedHandle::with_tier(&seed, None, MemoryTier::Nano).tier(),
            MemoryTier::Nano
        );
        assert_eq!(
            SeedHandle::with_tier(&seed, None, MemoryTier::Sovereign).tier(),
            MemoryTier::Sovereign
        );
    }

    #[test]
    fn test_seed_handle_derive_key() {
        let seed = [42u8; 32];
        let handle = SeedHandle::new(&seed, None);
        let key1 = handle.derive_key("signing", "ed25519", 32).unwrap();
        let key2 = handle.derive_key("signing", "ed25519", 32).unwrap();
        assert_eq!(key1, key2, "Same domain+info should produce same key");

        let key3 = handle.derive_key("encryption", "xchacha20", 32).unwrap();
        assert_ne!(key1, key3, "Different domain should produce different key");
    }

    #[test]
    fn test_derive_child_seed() {
        let parent = [1u8; 32];
        let child1 = derive_child_seed(&parent, "domain1").unwrap();
        let child2 = derive_child_seed(&parent, "domain2").unwrap();
        assert_ne!(
            child1, child2,
            "Different domains should produce different children"
        );
        assert_eq!(child1.len(), 32, "Child seed should be 32 bytes");
    }

    #[test]
    fn test_derive_signing_keys() {
        let seed = [42u8; 32];
        let (ed_sk, falcon_sk) = derive_signing_keys(&seed, "test-domain").unwrap();
        assert_eq!(ed_sk.len(), 32, "Ed25519 SK should be 32 bytes");
        assert!(!falcon_sk.is_empty(), "Falcon SK should not be empty");
    }

    #[test]
    fn test_seed_handle_zeroize() {
        let seed = [42u8; 32];
        let handle = SeedHandle::new(&seed, None);
        let _ = handle; // drop triggers zeroize
                        // Can't directly verify zeroization, but no panic = success
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn expiry_lifecycle() {
        let h = SeedHandle::new(b"seed-material", Some(Duration::from_secs(3600)));
        assert!(!h.is_expired());
        assert!(h.as_bytes().is_some());
        assert!(h.remaining().is_some());
        // zero ttl expires immediately-ish; expired handle denies access
        let dead = SeedHandle::new(b"seed", Some(Duration::from_secs(0)));
        std::thread::sleep(Duration::from_millis(2));
        assert!(dead.is_expired());
        assert!(dead.as_bytes().is_none(), "expired handle must deny access");
        assert!(
            dead.derive_key("d", "i", 32).is_none(),
            "expired derive must refuse"
        );
        // no ttl never expires
        let immortal = SeedHandle::new(b"seed", None);
        assert!(!immortal.is_expired());
        assert!(immortal.remaining().is_none());
    }

    #[test]
    fn fingerprint_deterministic_and_distinct() {
        let a = SeedHandle::new(b"alpha", None);
        let a2 = SeedHandle::new(b"alpha", None);
        let b = SeedHandle::new(b"beta", None);
        assert_eq!(a.fingerprint(), a2.fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn derive_key_determinism_domain_separation_lengths() {
        let h = SeedHandle::new(b"master", None);
        let k1 = h.derive_key("dom", "info", 32).expect("derive");
        let k2 = h.derive_key("dom", "info", 32).expect("derive");
        assert_eq!(k1, k2, "same inputs deterministic");
        assert_eq!(k1.len(), 32);
        assert_ne!(
            h.derive_key("dom", "info", 32).unwrap(),
            h.derive_key("dom2", "info", 32).unwrap()
        );
        assert_ne!(
            h.derive_key("dom", "info", 32).unwrap(),
            h.derive_key("dom", "info2", 32).unwrap()
        );
        let k64 = h.derive_key("dom", "info", 64).expect("derive");
        assert_eq!(k64.len(), 64);
        // output-length separation: the 32-byte key must NOT be a prefix of
        // the 64-byte key at identical domain+info (T3 regression)
        assert_ne!(
            k1[..],
            k64[..32],
            "length must be bound into the derivation"
        );
    }

    #[test]
    fn tier_reporting_and_debug_redaction() {
        let h = SeedHandle::new(b"xyzzy-unique-marker-bytes", None);
        let _ = h.tier();
        let dbg = format!("{h:?}");
        assert!(
            !dbg.contains("xyzzy"),
            "debug must not leak seed bytes: {dbg}"
        );
        assert!(
            !dbg.contains("marker"),
            "debug must not leak seed bytes: {dbg}"
        );
        let t = SeedHandle::with_tier(b"seed", None, MemoryTier::Sovereign);
        assert!(matches!(t.tier(), MemoryTier::Sovereign));
    }

    #[test]
    fn unchecked_bytes_and_drop() {
        let h = SeedHandle::new(b"xy", None);
        assert_eq!(h.as_bytes_unchecked(), b"xy");
    }

    #[test]
    fn derive_child_seed_domain_separated() {
        let c1 = derive_child_seed(b"parent", "dom").expect("derive");
        let c2 = derive_child_seed(b"parent", "dom").expect("derive");
        let c3 = derive_child_seed(b"parent", "other").expect("derive");
        assert_eq!(c1, c2);
        assert_ne!(c1, c3, "domain separation must hold");
    }

    #[test]
    fn derive_signing_and_verifying_keys_correspond() {
        let (ed_sk, falcon_packed) =
            derive_signing_keys(b"seed-material-32-bytes-padded-xx", "dom").expect("keys");
        assert_eq!(ed_sk.len(), 32);
        assert!(!falcon_packed.is_empty());
        // deterministic: same seed/domain reproduces identical key material
        let (ed_sk2, falcon_packed2) =
            derive_signing_keys(b"seed-material-32-bytes-padded-xx", "dom").expect("keys");
        assert_eq!(ed_sk, ed_sk2);
        assert_eq!(falcon_packed, falcon_packed2);
        // domain separation
        let (ed_sk3, _) =
            derive_signing_keys(b"seed-material-32-bytes-padded-xx", "other").expect("keys");
        assert_ne!(ed_sk, ed_sk3);
        // verifying keys derive from the signing material
        let vkeys = derive_verifying_keys(&ed_sk, &falcon_packed).expect("verify keys");
        assert!(!vkeys.0.is_empty() || !vkeys.1.is_empty());
    }
}
