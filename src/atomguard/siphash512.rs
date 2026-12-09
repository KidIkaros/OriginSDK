// SPDX-License-Identifier: Apache-2.0

//! Faithful port of the `SipHash512` construction from
//! `cryp/shake/shake_512bit.py` — four parallel SipHash state machines keyed
//! by eight Argon2id-derived 64-bit keys.
//!
//! # Provenance honesty
//!
//! This construction was *defined but never consumed* even in `cryp` — the
//! actual 512-bit seed pipeline (`shake_mix`) is pure multi-stage SHAKE-256
//! and uses no SipHash at all. It is ported here because it is part of the
//! cryptographer's design work and may be evaluated, not because anything
//! depends on it. It is a **nonstandard, unanalyzed construction** — see the
//! graduation criteria in `experimental/mod.rs`.
//!
//! # Construction notes (exact port)
//!
//! - Initial state constants are the standard SipHash constants, but the
//!   four lanes start from *rotated* constant tuples, and key mixing follows
//!   a sliding window: lane `i` mixes `keys[i]`, `keys[i+1]`, `keys[i+2]`,
//!   `keys[i+3]` (mod 8) into `v0..v3` respectively.
//! - The round function is an *enhanced* variant, not standard SipHash:
//!   `v2` is rotated by 32 twice per round instead of once (the extra
//!   rotation sits inside the first half-round). Fidelity matters — do not
//!   "correct" this to standard SipHash.

use super::keys::derive_keys8;
use super::AtomguardError;

/// Four parallel SipHash states keyed by eight 64-bit keys (8-8 rounds in
/// the prototype's usage — round count is caller-controlled here, as in
/// Python).
pub struct SipHash512 {
    v0: [u64; 4],
    v1: [u64; 4],
    v2: [u64; 4],
    v3: [u64; 4],
}

impl SipHash512 {
    /// Construct from eight explicit keys.
    pub fn new(keys: &[u64; 8]) -> Self {
        // The four lanes start from rotated constant tuples, exactly as in
        // the Python original.
        let mut state = Self {
            v0: [
                0x736f_6d65_7073_6575,
                0x646f_7261_6e64_6f6d,
                0x6c79_6765_6e65_7261,
                0x7465_6462_7974_6573,
            ],
            v1: [
                0x646f_7261_6e64_6f6d,
                0x6c79_6765_6e65_7261,
                0x7465_6462_7974_6573,
                0x736f_6d65_7073_6575,
            ],
            v2: [
                0x6c79_6765_6e65_7261,
                0x7465_6462_7974_6573,
                0x736f_6d65_7073_6575,
                0x646f_7261_6e64_6f6d,
            ],
            v3: [
                0x7465_6462_7974_6573,
                0x736f_6d65_7073_6575,
                0x646f_7261_6e64_6f6d,
                0x6c79_6765_6e65_7261,
            ],
        };

        // Lane i mixes keys[i], keys[(i+1) % 8], keys[(i+2) % 8], keys[(i+3) % 8].
        for i in 0..4 {
            state.v0[i] ^= keys[i];
            state.v1[i] ^= keys[(i + 1) % 8];
            state.v2[i] ^= keys[(i + 2) % 8];
            state.v3[i] ^= keys[(i + 3) % 8];
        }

        state
    }

    /// Construct from seed bytes, deriving the eight keys via Argon2id.
    /// With `salt = None` a fresh random salt is used (nondeterministic,
    /// faithful to the Python default); supply a salt for determinism.
    ///
    /// # Errors
    /// Returns `AtomguardError` if the OS RNG or Argon2id fails.
    pub fn from_seed(seed: &[u8], salt: Option<&[u8]>) -> Result<Self, AtomguardError> {
        let keys = derive_keys8(seed, salt)?;
        Ok(Self::new(&keys))
    }

    /// One round of the *enhanced* mixing function on lane `state_idx`.
    ///
    /// Exact port: note the extra `v2` rotation inside the first half-round —
    /// this is not standard SipHash and is preserved deliberately.
    pub fn sipround(&mut self, state_idx: usize) {
        debug_assert!(state_idx < 4);

        let mut v0 = self.v0[state_idx];
        let mut v1 = self.v1[state_idx];
        let mut v2 = self.v2[state_idx];
        let mut v3 = self.v3[state_idx];

        // Round 1
        v0 = v0.wrapping_add(v1);
        v1 = v1.rotate_left(13);
        v1 ^= v0;
        v0 = v0.rotate_left(32);

        v2 = v2.wrapping_add(v3);
        v3 = v3.rotate_left(16);
        v3 ^= v2;
        v2 = v2.rotate_left(32);

        // Round 2 (extra mixing)
        v0 = v0.wrapping_add(v3);
        v3 = v3.rotate_left(21);
        v3 ^= v0;

        v2 = v2.wrapping_add(v1);
        v1 = v1.rotate_left(17);
        v1 ^= v2;
        v2 = v2.rotate_left(32);

        self.v0[state_idx] = v0;
        self.v1[state_idx] = v1;
        self.v2[state_idx] = v2;
        self.v3[state_idx] = v3;
    }

    /// Export the full 512-bit state: for each lane `i`, bytes `[i*16..i*16+8]`
    /// are `v0[i]` little-endian and bytes `[i*16+8..i*16+16]` are `v1[i]`.
    /// (Exact port of the Python `get_state`, including its quirk of ignoring
    /// the `state_idx` argument — here the export is simply total.)
    pub fn full_state(&self) -> [u8; 64] {
        let mut state = [0u8; 64];
        for i in 0..4 {
            let offset = i * 16;
            state[offset..offset + 8].copy_from_slice(&self.v0[i].to_le_bytes());
            state[offset + 8..offset + 16].copy_from_slice(&self.v1[i].to_le_bytes());
        }
        state
    }
}

// Key-bearing state: redacted Debug is deliberate — see `siphash.rs`.

impl core::fmt::Debug for SipHash512 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SipHash512(<redacted>)")
    }
}
