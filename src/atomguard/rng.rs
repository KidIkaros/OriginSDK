// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Atomguard RNG — key-erasing CSPRNG, rebuilt native to the suite.
//!
//! This is the entropy design that descends from the `cryp` prototype lineage,
//! previously incubated as `origin-rng` in origin-tools. Per the workspace
//! constitution ("no crypto outside the SDK"), the design lives here now;
//! origin-tools can slim to a shell over it.
//!
//! # Architecture
//!
//! ```text
//!   OS CSPRNG / caller seed
//!            │
//!   ┌────────▼─────────┐
//!   │  EntropyPool     │  512-bit state, HKDF-SHA3-256 ⊕ BLAKE3 hedge
//!   │  ratcheting      │  — survives a break in either hash family
//!   └────────┬─────────┘
//!            │ extract (domain-separated, ratchets the pool)
//!   ┌────────▼─────────┐
//!   │ KeyErasingCore   │  ChaCha20 (256-bit) or ChaCha40 (512-bit, 40 rounds)
//!   │  rekey + wipe    │  key erased after every 64 KiB of output —
//!   └────────┬─────────┘   compromise of current key cannot reach backwards
//!            │
//!        fill_bytes / next_u64
//! ```
//!
//! # Why this answers the keyed-wipe injection problem
//!
//! `Rng` is a first-class, ownable, *seedable* object. Secret-holding types
//! can generate their wipe keys at construction time — when a caller exists
//! to supply or share an `Rng` — so `Drop` needs no entropy at all. And
//! because `from_seed` is deterministic, the entire key-generation path is
//! KAT-testable end to end, not just the deterministic wipe core.
//!
//! # Relationship to the origin-rng implementation
//!
//! Native rebuild, not a byte-copy: domain-separation strings are
//! atomguard-native (`atomguard/rng/...`), so output is **not** bit-compatible
//! with the origin-tools crate. The construction — pool combiner, hedge XOR,
//! key-erasure cadence, rekey derivation — is faithful. Health tests and the
//! reseeding policy layer are operational policy and remain an origin-tools
//! concern for now.

use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::blake3;
use crate::chacha20::chacha20_block;
use crate::chacha40::chacha40_block;
use crate::internal::zeroize::secure_zero_memory;
use crate::kdf::hkdf::hkdf_sha3_256;

use super::AtomguardError;

const STATE_LEN: usize = 64;
const TAG_RATCHET: u8 = 0x80;
/// Minimum real entropy required before a seed may be extracted.
pub const MIN_SEED_ENTROPY: u64 = 32;
/// Output produced under one key before it is erased and replaced.
pub const REKEY_INTERVAL: usize = 64 * 1024;

fn wipe(buf: &mut [u8]) {
    secure_zero_memory(buf);
}

/// XOR the dual BLAKE3 hedge into `target`: the first 32 bytes against
/// `hedge_a`, the remainder against `hedge_b`. This combiner is a
/// security-relevant invariant of the suite — it is what makes the
/// construction survive a break in either hash family — so it exists
/// exactly once, here.
fn xor_dual_hedge(target: &mut [u8], hedge_a: &[u8; 32], hedge_b: &[u8; 32]) {
    for (i, byte) in target.iter_mut().enumerate() {
        *byte ^= if i < 32 { hedge_a[i] } else { hedge_b[i - 32] };
    }
}

/// Derive a 12-byte nonce: HKDF-SHA3-256 extraction XORed with a BLAKE3
/// hedge, same combiner discipline as the key material.
fn derive_hedged_nonce(
    hkdf_ikm: &[u8],
    hkdf_salt: Option<&[u8]>,
    hedge_context: &str,
    hedge_input: &[u8],
) -> Result<[u8; 12], AtomguardError> {
    let mut nonce = [0u8; 12];
    hkdf_sha3_256(
        hkdf_ikm,
        hkdf_salt,
        b"atomguard/rng/core/nonce/v1",
        &mut nonce,
    )
    .map_err(|_| AtomguardError::Derivation)?;
    let mut hedge = blake3::derive_key(hedge_context, hedge_input);
    for i in 0..12 {
        nonce[i] ^= hedge[i];
    }
    wipe(&mut hedge);
    Ok(nonce)
}

// ============================================================================
// Entropy pool — multi-source accumulator with dual-hash combiner
// ============================================================================

/// Where absorbed bytes came from. Tags provide domain separation between
/// sources; only non-`Context` input counts toward the entropy floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropySource {
    /// Primary OS CSPRNG sample.
    Os,
    /// Secondary OS CSPRNG sample.
    OsSecondary,
    /// Post-fork OS resample.
    Fork,
    /// Caller-supplied additional entropy.
    Additional,
    /// Deterministic seed material.
    Seed,
    /// Non-secret diversifiers (pid, time, ASLR). Mixed in, never counted.
    Context,
}

impl EntropySource {
    fn tag(self) -> u8 {
        match self {
            Self::Os => 0x01,
            Self::OsSecondary => 0x02,
            Self::Fork => 0x03,
            Self::Additional => 0x04,
            Self::Seed => 0x05,
            Self::Context => 0x06,
        }
    }

    fn counts_as_entropy(self) -> bool {
        !matches!(self, Self::Context)
    }
}

/// 512-bit accumulating entropy pool.
///
/// Every absorption transforms the state as
/// `HKDF-SHA3-256(salt = old, IKM = tag || len || input)` XOR two
/// BLAKE3 derives — the state stays unpredictable if *either* HMAC-SHA3
/// or BLAKE3 remains a secure PRF. Extraction is domain-separated and
/// ratchets the pool, so two extractions without new entropy never
/// yield the same seed.
pub struct EntropyPool {
    state: [u8; STATE_LEN],
    epoch: u64,
    entropy_bytes: u64,
}

impl EntropyPool {
    pub fn new() -> Self {
        Self {
            state: [0u8; STATE_LEN],
            epoch: 0,
            entropy_bytes: 0,
        }
    }

    /// Absorb bytes from `source`. Empty input is a no-op.
    pub fn absorb(&mut self, source: EntropySource, data: &[u8]) -> Result<(), AtomguardError> {
        if data.is_empty() {
            return Ok(());
        }
        self.mix(source.tag(), data)?;
        if source.counts_as_entropy() {
            self.entropy_bytes = self.entropy_bytes.saturating_add(data.len() as u64);
        }
        Ok(())
    }

    /// Extract a seed from the pool, then ratchet the pool forward.
    ///
    /// # Errors
    /// `AtomguardError::InsufficientEntropy` if fewer than [`MIN_SEED_ENTROPY`]
    /// bytes of real entropy have been absorbed.
    pub fn extract(&mut self, out: &mut [u8]) -> Result<(), AtomguardError> {
        if self.entropy_bytes < MIN_SEED_ENTROPY {
            return Err(AtomguardError::InsufficientEntropy);
        }

        let mut info = Vec::with_capacity(48);
        info.extend_from_slice(b"atomguard/rng/pool/extract/v1");
        info.extend_from_slice(&self.epoch.to_le_bytes());
        hkdf_sha3_256(&self.state, None, &info, out).map_err(|_| AtomguardError::Derivation)?;
        wipe(&mut info);

        // Ratchet so a second extraction without new entropy is independent.
        self.mix(TAG_RATCHET, out)?;
        Ok(())
    }

    /// Total bytes absorbed that count as real entropy.
    pub fn entropy_absorbed(&self) -> u64 {
        self.entropy_bytes
    }

    fn mix(&mut self, tag: u8, data: &[u8]) -> Result<(), AtomguardError> {
        let mut input = Vec::with_capacity(9 + data.len());
        input.push(tag);
        input.extend_from_slice(&(data.len() as u64).to_le_bytes());
        input.extend_from_slice(data);

        let mut mixed = [0u8; STATE_LEN];
        hkdf_sha3_256(
            &input,
            Some(&self.state),
            b"atomguard/rng/pool/hkdf/v1",
            &mut mixed,
        )
        .map_err(|_| AtomguardError::Derivation)?;

        let mut blake_input = Vec::with_capacity(STATE_LEN + input.len());
        blake_input.extend_from_slice(&self.state);
        blake_input.extend_from_slice(&input);

        let mut hedge_a = blake3::derive_key("atomguard/rng/pool/blake3-a/v1", &blake_input);
        let mut hedge_b = blake3::derive_key("atomguard/rng/pool/blake3-b/v1", &blake_input);
        xor_dual_hedge(&mut mixed, &hedge_a, &hedge_b);

        self.state = mixed;
        self.epoch = self.epoch.wrapping_add(1);

        wipe(&mut mixed);
        wipe(&mut hedge_a);
        wipe(&mut hedge_b);
        wipe(&mut input);
        wipe(&mut blake_input);
        Ok(())
    }
}

impl Default for EntropyPool {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EntropyPool {
    fn drop(&mut self) {
        wipe(&mut self.state);
    }
}

impl core::fmt::Debug for EntropyPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntropyPool")
            .field("epoch", &self.epoch)
            .field("entropy_bytes", &self.entropy_bytes)
            .finish_non_exhaustive()
    }
}

// ============================================================================
// Key-erasing core — ChaCha keystream with forward-secret rekeying
// ============================================================================

/// Stream cipher used for the keystream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cipher {
    /// RFC 8439 ChaCha20 with a 256-bit key.
    #[default]
    ChaCha20,
    /// The SDK's post-quantum hardened ChaCha40: 512-bit key, 40 rounds,
    /// dual-state construction.
    ChaCha40,
}

impl Cipher {
    fn key_len(self) -> usize {
        match self {
            Self::ChaCha20 => 32,
            Self::ChaCha40 => 64,
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::ChaCha20 => 0x20,
            Self::ChaCha40 => 0x40,
        }
    }
}

/// Keystream generator with per-interval key erasure.
pub struct KeyErasingCore {
    cipher: Cipher,
    key: [u8; 64],
    nonce: [u8; 12],
    counter: u32,
    rekeys: u64,
}

impl KeyErasingCore {
    pub fn from_seed(cipher: Cipher, seed: &[u8]) -> Result<Self, AtomguardError> {
        if seed.is_empty() {
            return Err(AtomguardError::InsufficientEntropy);
        }

        let key_len = cipher.key_len();
        let mut material = [0u8; 64];

        hkdf_sha3_256(
            seed,
            Some(b"atomguard/rng/core/seed-salt/v1"),
            b"atomguard/rng/core/key/v1",
            &mut material[..key_len],
        )
        .map_err(|_| AtomguardError::Derivation)?;

        let mut hedge_input = Vec::with_capacity(seed.len() + 1);
        hedge_input.extend_from_slice(seed);
        hedge_input.push(cipher.tag());

        let mut hedge_a = blake3::derive_key("atomguard/rng/core/key-a/v1", &hedge_input);
        let mut hedge_b = blake3::derive_key("atomguard/rng/core/key-b/v1", &hedge_input);
        xor_dual_hedge(&mut material[..key_len], &hedge_a, &hedge_b);

        let mut nonce = derive_hedged_nonce(
            &material[..key_len],
            None,
            "atomguard/rng/core/nonce-a/v1",
            &hedge_input,
        )?;

        let core = Self {
            cipher,
            key: material,
            nonce,
            counter: 0,
            rekeys: 0,
        };

        wipe(&mut material);
        wipe(&mut nonce);
        wipe(&mut hedge_a);
        wipe(&mut hedge_b);
        wipe(&mut hedge_input);
        Ok(core)
    }

    /// Fill `dest` with keystream bytes, rekeying at least every 64 KiB.
    /// Mirrors the origin-rng behavior exactly: a rekey follows every fill
    /// chunk, so small fills also rekey — forward secrecy at call
    /// granularity, stricter than the documented 64 KiB cadence.
    pub fn fill(&mut self, dest: &mut [u8]) -> Result<(), AtomguardError> {
        let mut offset = 0;
        while offset < dest.len() {
            let take = core::cmp::min(REKEY_INTERVAL, dest.len() - offset);
            let blocks = self.fill_chunk(&mut dest[offset..offset + take])?;
            self.counter = self
                .counter
                .checked_add(blocks)
                .ok_or(AtomguardError::OutputTooLarge)?;

            let mut material = self.next_block()?;
            self.rekey(&material)?;
            wipe(&mut material);

            offset += take;
        }
        Ok(())
    }

    /// Number of key erasures performed over this core's lifetime.
    pub fn rekeys(&self) -> u64 {
        self.rekeys
    }

    fn fill_chunk(&self, dest: &mut [u8]) -> Result<u32, AtomguardError> {
        let mut blocks = 0u32;

        match self.cipher {
            Cipher::ChaCha20 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&self.key[..32]);
                for (i, chunk) in dest.chunks_mut(64).enumerate() {
                    let counter = self
                        .counter
                        .checked_add(i as u32)
                        .ok_or(AtomguardError::OutputTooLarge)?;
                    let keystream = chacha20_block(&key, counter, &self.nonce);
                    chunk.copy_from_slice(&keystream[..chunk.len()]);
                    blocks += 1;
                }
                wipe(&mut key);
            }
            Cipher::ChaCha40 => {
                let mut key = [0u8; 64];
                key.copy_from_slice(&self.key);
                for (i, chunk) in dest.chunks_mut(64).enumerate() {
                    let counter = self
                        .counter
                        .checked_add(i as u32)
                        .ok_or(AtomguardError::OutputTooLarge)?;
                    let keystream = chacha40_block(&key, counter, &self.nonce);
                    chunk.copy_from_slice(&keystream[..chunk.len()]);
                    blocks += 1;
                }
                wipe(&mut key);
            }
        }

        Ok(blocks)
    }

    fn next_block(&mut self) -> Result<[u8; 64], AtomguardError> {
        let mut block = [0u8; 64];
        let _ = self.fill_chunk(&mut block)?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(AtomguardError::OutputTooLarge)?;
        Ok(block)
    }

    fn rekey(&mut self, material: &[u8; 64]) -> Result<(), AtomguardError> {
        let key_len = self.cipher.key_len();

        let mut mac_input = Vec::with_capacity(key_len + 64 + 5);
        mac_input.extend_from_slice(&self.key[..key_len]);
        mac_input.extend_from_slice(material);
        mac_input.push(self.cipher.tag());
        mac_input.extend_from_slice(&self.counter.to_le_bytes());

        let mut next_key = [0u8; 64];
        hkdf_sha3_256(
            &self.key[..key_len],
            Some(material),
            b"atomguard/rng/core/rekey/v1",
            &mut next_key[..key_len],
        )
        .map_err(|_| AtomguardError::Derivation)?;

        let mut hedge_a = blake3::derive_key("atomguard/rng/core/rekey-a/v1", &mac_input);
        let mut hedge_b = blake3::derive_key("atomguard/rng/core/rekey-b/v1", &mac_input);
        xor_dual_hedge(&mut next_key[..key_len], &hedge_a, &hedge_b);

        let mut next_nonce = derive_hedged_nonce(
            &next_key[..key_len],
            Some(material),
            "atomguard/rng/core/nonce-h/v1",
            &mac_input,
        )?;

        // Ordering is deliberate, do not "optimize": all fallible allocation
        // in `rekey` happens above this point, so no panic can leave a
        // zeroed key in a live core. The explicit volatile wipe before
        // assignment is required because plain assignment is not guaranteed
        // to survive compiler optimization for secret erasure.
        wipe(&mut self.key);
        wipe(&mut self.nonce);

        self.key = next_key;
        self.nonce = next_nonce;
        self.counter = 0;
        self.rekeys = self.rekeys.wrapping_add(1);

        wipe(&mut next_key);
        wipe(&mut next_nonce);
        wipe(&mut mac_input);
        wipe(&mut hedge_a);
        wipe(&mut hedge_b);
        Ok(())
    }
}

impl Drop for KeyErasingCore {
    fn drop(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.nonce);
    }
}

impl core::fmt::Debug for KeyErasingCore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyErasingCore")
            .field("cipher", &self.cipher)
            .field("rekeys", &self.rekeys)
            .finish_non_exhaustive()
    }
}

// ============================================================================
// Rng — the first-class object
// ============================================================================

/// The Atomguard random generator: hedged entropy pool feeding a key-erasing
/// ChaCha core. Ownable, seedable, testable.
///
/// `from_seed` is fully deterministic — two instances built from the same
/// seed produce identical output, which is what makes the keyed-wipe path
/// KAT-testable end to end.
pub struct Rng {
    pool: EntropyPool,
    core: KeyErasingCore,
}

impl Rng {
    /// Deterministic construction from seed material. The seed is absorbed
    /// into the pool, extraction ratchets it, and the core derives from the
    /// extracted material.
    ///
    /// # Errors
    /// `AtomguardError::InsufficientEntropy` for seeds shorter than
    /// [`MIN_SEED_ENTROPY`] bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self, AtomguardError> {
        Self::from_seed_with_cipher(seed, Cipher::ChaCha20)
    }

    /// Deterministic construction with an explicit cipher choice.
    pub fn from_seed_with_cipher(seed: &[u8], cipher: Cipher) -> Result<Self, AtomguardError> {
        let mut pool = EntropyPool::new();
        pool.absorb(EntropySource::Seed, seed)?;
        Self::finish(pool, cipher)
    }

    /// Shared constructor tail: extract seed material from the pool, build
    /// the core, wipe the intermediate.
    fn finish(mut pool: EntropyPool, cipher: Cipher) -> Result<Self, AtomguardError> {
        let mut material = [0u8; 64];
        pool.extract(&mut material)?;
        let core = KeyErasingCore::from_seed(cipher, &material)?;
        wipe(&mut material);

        Ok(Self { pool, core })
    }

    /// Construction from OS entropy (32 + 32 bytes, primary + secondary).
    ///
    /// # Errors
    /// `AtomguardError::Rng` if the OS entropy source fails.
    pub fn try_from_entropy() -> Result<Self, AtomguardError> {
        Self::try_from_entropy_with_cipher(Cipher::ChaCha20)
    }

    /// OS-entropy construction with an explicit cipher choice.
    pub fn try_from_entropy_with_cipher(cipher: Cipher) -> Result<Self, AtomguardError> {
        let mut pool = EntropyPool::new();

        let mut primary = [0u8; 32];
        crate::internal::getrandom::fill(&mut primary).map_err(|_| AtomguardError::Rng)?;
        pool.absorb(EntropySource::Os, &primary)?;
        wipe(&mut primary);

        let mut secondary = [0u8; 32];
        crate::internal::getrandom::fill(&mut secondary).map_err(|_| AtomguardError::Rng)?;
        pool.absorb(EntropySource::OsSecondary, &secondary)?;
        wipe(&mut secondary);

        Self::finish(pool, cipher)
    }

    /// Fill `dest` with keystream bytes.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), AtomguardError> {
        self.core.fill(dest)
    }

    /// Next 64 bits of keystream as a `u64` (little-endian).
    pub fn next_u64(&mut self) -> Result<u64, AtomguardError> {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Absorb additional caller-supplied entropy into the pool.
    pub fn absorb_additional(&mut self, data: &[u8]) -> Result<(), AtomguardError> {
        self.pool.absorb(EntropySource::Additional, data)
    }

    /// Number of key erasures performed over this instance's lifetime.
    pub fn rekeys(&self) -> u64 {
        self.core.rekeys()
    }
}

impl core::fmt::Debug for Rng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rng")
            .field("pool", &self.pool)
            .field("core", &self.core)
            .finish()
    }
}

// ============================================================================
// Process-global instance — the explicit Drop-time fallback
// ============================================================================

static GLOBAL_RNG: OnceLock<Mutex<Option<Rng>>> = OnceLock::new();

fn global_cell() -> &'static Mutex<Option<Rng>> {
    GLOBAL_RNG.get_or_init(|| Mutex::new(None))
}

fn lock_global() -> Result<MutexGuard<'static, Option<Rng>>, AtomguardError> {
    match global_cell().lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => Ok(poisoned.into_inner()),
    }
}

/// Fill `dest` from the process-global instance, initializing it from OS
/// entropy on first use.
///
/// This is the documented fallback for contexts where no caller can supply
/// an `Rng` — end-of-life `Drop` paths being the canonical case. Prefer
/// injecting an `Rng` at construction where a caller exists.
///
/// # Errors
/// `AtomguardError::Rng` if OS entropy fails during lazy initialization.
pub fn global_fill(dest: &mut [u8]) -> Result<(), AtomguardError> {
    let mut guard = lock_global()?;
    if guard.is_none() {
        *guard = Some(Rng::try_from_entropy()?);
    }
    match guard.as_mut() {
        Some(rng) => rng.fill_bytes(dest),
        None => Err(AtomguardError::Rng),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_rng_is_deterministic() {
        let mut a = Rng::from_seed(&[0x42u8; 32]).expect("seed");
        let mut b = Rng::from_seed(&[0x42u8; 32]).expect("seed");
        let mut x = [0u8; 64];
        let mut y = [0u8; 64];
        a.fill_bytes(&mut x).expect("fill");
        b.fill_bytes(&mut y).expect("fill");
        assert_eq!(x, y);
        assert_ne!(x, [0u8; 64]);
    }

    #[test]
    fn different_seeds_diverge() {
        let mut a = Rng::from_seed(&[0x42u8; 32]).expect("seed");
        let mut b = Rng::from_seed(&[0x43u8; 32]).expect("seed");
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        a.fill_bytes(&mut x).expect("fill");
        b.fill_bytes(&mut y).expect("fill");
        assert_ne!(x, y);
    }

    #[test]
    fn key_erasure_happens_on_fill() {
        let mut rng = Rng::from_seed(&[0x07u8; 32]).expect("seed");
        assert_eq!(rng.rekeys(), 0);
        let mut buf = [0u8; 16];
        rng.fill_bytes(&mut buf).expect("fill");
        // Per origin-rng behavior, every fill chunk rekeys — even small ones.
        assert!(rng.rekeys() >= 1);
    }

    #[test]
    fn pool_repeated_extraction_never_repeats() {
        let mut pool = EntropyPool::new();
        pool.absorb(EntropySource::Seed, &[9u8; 32])
            .expect("absorb");
        let mut first = [0u8; 64];
        let mut second = [0u8; 64];
        pool.extract(&mut first).expect("extract");
        pool.extract(&mut second).expect("extract");
        assert_ne!(first, second);
    }

    #[test]
    fn pool_enforces_entropy_floor() {
        let mut pool = EntropyPool::new();
        pool.absorb(EntropySource::Seed, &[1u8; 16])
            .expect("absorb");
        let mut out = [0u8; 32];
        assert!(pool.extract(&mut out).is_err());
    }

    #[test]
    fn context_is_mixed_but_not_counted() {
        let mut pool = EntropyPool::new();
        pool.absorb(EntropySource::Context, b"pid/time/aslr")
            .expect("absorb");
        assert_eq!(pool.entropy_absorbed(), 0);
    }

    #[test]
    fn source_domain_separation_changes_output() {
        let mut a = EntropyPool::new();
        let mut b = EntropyPool::new();
        a.absorb(EntropySource::Os, b"same bytes").expect("absorb");
        b.absorb(EntropySource::Additional, b"same bytes")
            .expect("absorb");
        a.absorb(EntropySource::Seed, &[1u8; 32]).expect("absorb");
        b.absorb(EntropySource::Seed, &[1u8; 32]).expect("absorb");
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        a.extract(&mut x).expect("extract");
        b.extract(&mut y).expect("extract");
        assert_ne!(x, y);
    }

    #[test]
    fn chacha40_variant_produces_output() {
        let mut rng = Rng::from_seed_with_cipher(&[0x99u8; 32], Cipher::ChaCha40).expect("seed");
        let mut buf = [0u8; 32];
        rng.fill_bytes(&mut buf).expect("fill");
        assert_ne!(buf, [0u8; 32]);
    }

    #[test]
    fn global_fill_works() {
        let mut buf = [0u8; 32];
        global_fill(&mut buf).expect("global");
        assert_ne!(buf, [0u8; 32]);
    }
}
