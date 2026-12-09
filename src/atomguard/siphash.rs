// SPDX-License-Identifier: Apache-2.0

//! Faithful port of `cryp/core/siphash.py` — the shared SipHash mixing entity.
//!
//! Unlike the standard SipHash hash function (message absorption +
//! finalization, as in `crate::siphash`), this entity exposes the raw state
//! machine: persistent state, single-step `sipround()` evolution, and state
//! extraction via `get_state()`. That is the shape the cryptographer's
//! secure-wipe and mixing designs are built on.
//!
//! Variants differ only in how many 64-bit keys are mixed into the initial
//! state (per the Python original):
//!
//! - 2 keys: `v0 ^= k0, v1 ^= k1, v2 ^= k0, v3 ^= k1`
//! - 3 keys: `v0 ^= k0, v1 ^= k1, v2 ^= k2, v3 ^= k1`
//! - 4 keys: `v0 ^= k0, v1 ^= k1, v2 ^= k2, v3 ^= k3`

use super::keys::derive_keys;
use super::AtomguardError;

/// SipHash state machine with the shared `sipround` mixing step.
///
/// Port of `cryp.core.siphash.SipHash`. State persists and evolves across
/// calls — there is no message absorption or finalization here.
pub struct SipHash {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

impl SipHash {
    /// Two-key construction: `v2 ^= k0`, `v3 ^= k1` (key reuse per original).
    pub fn with_keys_2(k0: u64, k1: u64) -> Self {
        Self::with_keys_inner(k0, k1, k0, k1)
    }

    /// Three-key construction: `v3 ^= k1` reuses the second key.
    pub fn with_keys_3(k0: u64, k1: u64, k2: u64) -> Self {
        Self::with_keys_inner(k0, k1, k2, k1)
    }

    /// Four-key construction.
    pub fn with_keys_4(k0: u64, k1: u64, k2: u64, k3: u64) -> Self {
        Self::with_keys_inner(k0, k1, k2, k3)
    }

    fn with_keys_inner(k0: u64, k1: u64, k2: u64, k3: u64) -> Self {
        Self {
            v0: 0x736f_6d65_7073_6575 ^ k0,
            v1: 0x646f_7261_6e64_6f6d ^ k1,
            v2: 0x6c79_6765_6e65_7261 ^ k2,
            v3: 0x7465_6462_7974_6573 ^ k3,
        }
    }

    /// One SipHash round — identical rotation constants to standard SipHash
    /// (13/32, 16, 21, 17/32), matching both the Python original and
    /// `crate::siphash`'s round function.
    pub fn sipround(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);

        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;

        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;

        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    /// Current state extraction: `v0 ^ v1 ^ v2 ^ v3`.
    pub fn get_state(&self) -> u64 {
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }

    /// Constant-time-style equality on two 64-bit state words.
    ///
    /// Port of `compare_vectors` from the Python original. (In Python this
    /// was an instance method that used no instance state; here it is an
    /// associated function. Rust callers should generally prefer `subtle`,
    /// but the port is kept faithful.)
    pub fn compare_vectors(a: u64, b: u64) -> bool {
        let mut diff = 0u8;
        for i in 0..8 {
            diff |= ((a >> (i * 8)) as u8) ^ ((b >> (i * 8)) as u8);
        }
        diff == 0
    }
}

/// 128-bit variant (2 keys).
pub struct SipHash128(SipHash);

impl SipHash128 {
    pub fn new(k0: u64, k1: u64) -> Self {
        Self(SipHash::with_keys_2(k0, k1))
    }

    pub fn sipround(&mut self) {
        self.0.sipround();
    }

    pub fn get_state(&self) -> u64 {
        self.0.get_state()
    }
}

/// 192-bit variant (3 keys).
pub struct SipHash192(SipHash);

impl SipHash192 {
    pub fn new(k0: u64, k1: u64, k2: u64) -> Self {
        Self(SipHash::with_keys_3(k0, k1, k2))
    }

    pub fn sipround(&mut self) {
        self.0.sipround();
    }

    pub fn get_state(&self) -> u64 {
        self.0.get_state()
    }
}

/// 256-bit variant (4 keys).
///
/// Mirrors the Python original's dual construction: either explicit keys,
/// or raw seed bytes expanded through Argon2id (`derive_keys`). Note the
/// Python behavior being preserved: byte construction with no explicit salt
/// uses a *random* salt, so the same seed bytes produce different keys each
/// time — use [`SipHash256::from_seed_with_salt`] for deterministic output.
pub struct SipHash256(SipHash);

impl SipHash256 {
    pub fn new(k0: u64, k1: u64, k2: u64, k3: u64) -> Self {
        Self(SipHash::with_keys_4(k0, k1, k2, k3))
    }

    /// Construct from seed bytes, deriving keys via Argon2id with a fresh
    /// random 16-byte salt (faithful to the Python default).
    ///
    /// # Errors
    /// Returns `AtomguardError` if the OS RNG or Argon2id fails.
    pub fn from_seed(seed: &[u8]) -> Result<Self, AtomguardError> {
        let keys = derive_keys(seed, None)?;
        Ok(Self(SipHash::with_keys_4(keys[0], keys[1], keys[2], keys[3])))
    }

    /// Construct from seed bytes with an explicit salt — deterministic.
    ///
    /// # Errors
    /// Returns `AtomguardError` if Argon2id fails.
    pub fn from_seed_with_salt(seed: &[u8], salt: &[u8]) -> Result<Self, AtomguardError> {
        let keys = derive_keys(seed, Some(salt))?;
        Ok(Self(SipHash::with_keys_4(keys[0], keys[1], keys[2], keys[3])))
    }

    pub fn sipround(&mut self) {
        self.0.sipround();
    }

    pub fn get_state(&self) -> u64 {
        self.0.get_state()
    }
}

// Key-bearing state: redacted Debug impls are deliberate — these types must
// never print their internal state, but the crate lint requires `Debug`.

impl core::fmt::Debug for SipHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SipHash(<redacted>)")
    }
}

impl core::fmt::Debug for SipHash128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SipHash128(<redacted>)")
    }
}

impl core::fmt::Debug for SipHash192 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SipHash192(<redacted>)")
    }
}

impl core::fmt::Debug for SipHash256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SipHash256(<redacted>)")
    }
}
