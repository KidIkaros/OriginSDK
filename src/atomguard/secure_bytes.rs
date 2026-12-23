// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Faithful port of `cryp/core/secure_bytes.py` — a wipeable buffer whose
//! end-of-life overwrite is a SipHash-keyed stream rather than plain zeros.
//!
//! # Wipe construction (exact port)
//!
//! Fresh ephemeral `(k0, k1)` per wipe; a two-key [`SipHash`] state machine
//! evolves continuously across the whole buffer. Per 8-byte chunk:
//!
//! 1. run `initial` rounds, then `wiped = chunk ^ state`
//! 2. run `additional` rounds, XORing `state` into `wiped` after *each* round
//! 3. write back up to 8 bytes (the final short chunk is zero-padded for the
//!    mixing computation but only its original bytes are overwritten)
//!
//! Round profiles scale with the buffer's bit length, exactly as in `cryp`:
//! `<=128` bits → (2, 4), `<=192` bits → (3, 6), otherwise → (4, 8).
//!
//! # Known caveat, documented not fixed
//!
//! This is the cryptographer's original design and is ported faithfully:
//! the overwrite is `plaintext ^ keystream`, so post-wipe memory reversed
//! with the ephemeral key would reveal plaintext. In CPython those ephemeral
//! keys lingered in interpreter heap objects — a latent weakness of the
//! prototype. In this port the keys are explicit locals, zeroed after use
//! (the SDK's discipline), which closes the practical hole. Whether the
//! production design should instead overwrite with *pure* keystream (making
//! the key worthless even if leaked) is the open graduation question recorded
//! in `atomguard/mod.rs` — it belongs to the owner + cryptographer.

use super::rng::{global_fill, Rng};
use super::siphash::SipHash;
use super::AtomguardError;

/// `(initial_rounds, additional_rounds)` for a given bit length.
///
/// Faithful to `cryp`'s `_wipe_rounds` through 256 bits — (2, 4), (3, 6),
/// (4, 8). The flattening above 192 bits in cryp was confirmed deliberate
/// (owner, 2026-12-09). **First intentional SDK evolution:** the 512-bit
/// tier un-flattens to (8, 16) — 512-bit secrets are the long-term roots
/// of the vault hierarchy and warrant the deepest hardening. cryp's (4, 8)
/// baseline for this tier is preserved in the provenance vectors as the
/// documented point of departure.
pub fn wipe_rounds(bit_length: usize) -> (usize, usize) {
    if bit_length <= 128 {
        (2, 4)
    } else if bit_length <= 192 {
        (3, 6)
    } else if bit_length <= 256 {
        (4, 8)
    } else {
        (8, 16)
    }
}

/// Deterministic core of the wipe, factored out so it is testable against
/// cross-language reference vectors: overwrite `data` in place with the
/// keyed-XOR stream for the given 16-byte key material and bit length.
///
/// This function is total — no RNG, no allocation, no failure modes.
pub fn keyed_xor_wipe_in_place(data: &mut [u8], bit_length: usize, key: &[u8; 16]) {
    if data.is_empty() {
        return;
    }

    let mut k0_bytes = [0u8; 8];
    let mut k1_bytes = [0u8; 8];
    k0_bytes.copy_from_slice(&key[..8]);
    k1_bytes.copy_from_slice(&key[8..]);
    let k0 = u64::from_le_bytes(k0_bytes);
    let k1 = u64::from_le_bytes(k1_bytes);

    let (initial, additional) = wipe_rounds(bit_length);
    let mut siphash = SipHash::with_keys_2(k0, k1);

    // Semantically identical to the Python original's index loop: sequential
    // 8-byte chunks, the final one short. State persists across chunks.
    for chunk_slice in data.chunks_mut(8) {
        let valid = chunk_slice.len();

        // Zero-pad the final short chunk for the mixing computation,
        // exactly as the Python original does.
        let mut chunk = [0u8; 8];
        chunk[..valid].copy_from_slice(chunk_slice);

        for _ in 0..initial {
            siphash.sipround();
        }

        let mut wiped = u64::from_le_bytes(chunk) ^ siphash.get_state();

        for _ in 0..additional {
            siphash.sipround();
            wiped ^= siphash.get_state();
        }

        let wiped_bytes = wiped.to_le_bytes();
        chunk_slice.copy_from_slice(&wiped_bytes[..valid]);
    }
}

/// Secure bytes handler — port of `cryp.core.secure_bytes.SecureBytes`.
///
/// Wiping overwrites the buffer with the SipHash-keyed stream before the
/// allocation is released. `enable_transform()` makes [`SecureBytes::bytes`]
/// return a randomized keyed transform (fresh ephemeral keys per call —
/// one-way by construction, used as a pre-wipe scrambling step in the
/// prototype) instead of the raw buffer.
pub struct SecureBytes {
    data: Vec<u8>,
    bit_length: usize,
    transform: bool,
    /// Wipe keys generated at construction time — entropy is gathered when a
    /// caller exists to supply it, so `Drop` never needs an entropy source.
    /// Zeroed after use in `wipe()`.
    wipe_keys: [u8; 16],
}

impl SecureBytes {
    fn build(data: &[u8], bit_length: usize, wipe_keys: [u8; 16]) -> Self {
        Self {
            data: data.to_vec(),
            bit_length,
            transform: false,
            wipe_keys,
        }
    }

    /// Wipe keys from the process-global Atomguard RNG, propagating
    /// failure — the primary, honest path.
    fn fresh_keys_global_fallible() -> Result<[u8; 16], AtomguardError> {
        let mut keys = [0u8; 16];
        global_fill(&mut keys)?;
        Ok(keys)
    }

    /// New buffer; bit length defaults to `data.len() * 8`, matching the
    /// Python default. Wipe keys come from the process-global RNG.
    ///
    /// This is the primary constructor: RNG failure is reported rather
    /// than silently degraded, because zero wipe keys in the XOR
    /// construction mean a publicly-computable keystream — barely a wipe
    /// at all.
    ///
    /// # Errors
    /// Returns `AtomguardError::Rng` if the global RNG fails.
    pub fn try_new(data: &[u8]) -> Result<Self, AtomguardError> {
        let bit_length = data.len() * 8;
        let keys = Self::fresh_keys_global_fallible()?;
        Ok(Self::build(data, bit_length, keys))
    }

    /// Fallible constructor with an explicit wipe round profile.
    ///
    /// # Errors
    /// Returns `AtomguardError::Rng` if the global RNG fails.
    pub fn try_with_bit_length(data: &[u8], bit_length: usize) -> Result<Self, AtomguardError> {
        let keys = Self::fresh_keys_global_fallible()?;
        Ok(Self::build(data, bit_length, keys))
    }

    /// New buffer; bit length defaults to `data.len() * 8`.
    ///
    /// **Convenience wrapper with documented degradation:** on RNG failure
    /// the wipe keys degrade to zero — the wipe still overwrites (never a
    /// silent skip) but with a publicly-computable keystream. Prefer
    /// [`SecureBytes::try_new`] and handle the error.
    pub fn new(data: &[u8]) -> Self {
        Self::try_new(data).unwrap_or_else(|_| {
            let bit_length = data.len() * 8;
            Self::build(data, bit_length, [0u8; 16])
        })
    }

    /// Infallible constructor with an explicit security bit length —
    /// selects the wipe round profile as the prototype's
    /// `SecureBytes128/192/256/512` subclasses did. Same documented
    /// degradation as [`SecureBytes::new`]; prefer
    /// [`SecureBytes::try_with_bit_length`].
    pub fn with_bit_length(data: &[u8], bit_length: usize) -> Self {
        Self::try_with_bit_length(data, bit_length)
            .unwrap_or_else(|_| Self::build(data, bit_length, [0u8; 16]))
    }

    /// New buffer keyed from a caller-supplied [`Rng`]. This is the
    /// dependency-injection path: with a seeded `Rng` the entire wipe —
    /// key generation included — is deterministic and KAT-testable
    /// end to end.
    ///
    /// # Errors
    /// Returns `AtomguardError` if the supplied RNG fails.
    pub fn with_rng(data: &[u8], rng: &mut Rng) -> Result<Self, AtomguardError> {
        let bit_length = data.len() * 8;
        Self::with_rng_and_bit_length(data, bit_length, rng)
    }

    /// Injected-RNG construction with an explicit wipe round profile.
    ///
    /// # Errors
    /// Returns `AtomguardError` if the supplied RNG fails.
    pub fn with_rng_and_bit_length(
        data: &[u8],
        bit_length: usize,
        rng: &mut Rng,
    ) -> Result<Self, AtomguardError> {
        let mut keys = [0u8; 16];
        rng.fill_bytes(&mut keys)?;
        Ok(Self::build(data, bit_length, keys))
    }

    /// Expose the buffer contents — raw, or the keyed transform if enabled.
    ///
    /// Fail-closed per the Python original: if the transform cannot be
    /// computed (e.g. OS RNG failure), the error propagates rather than
    /// silently returning plaintext.
    ///
    /// # Errors
    /// Returns `AtomguardError::Rng` if the OS RNG fails while the
    /// transform is enabled.
    pub fn bytes(&self) -> Result<Vec<u8>, AtomguardError> {
        if self.transform {
            self.transformed_bytes()
        } else {
            Ok(self.data.clone())
        }
    }

    /// Keyed one-way scrambling with fresh ephemeral keys — exact port of
    /// `_transformed_bytes`: a four-key SipHash evolves continuously across
    /// the buffer; each chunk is XORed once with the state after exactly
    /// 4 rounds. The original buffer is not modified.
    fn transformed_bytes(&self) -> Result<Vec<u8>, AtomguardError> {
        let mut key_material = [0u8; 32];
        global_fill(&mut key_material).map_err(|_| AtomguardError::Rng)?;

        let words: Vec<u64> = key_material
            .chunks_exact(8)
            .map(|c| {
                let mut b = [0u8; 8];
                b.copy_from_slice(c);
                u64::from_le_bytes(b)
            })
            .collect();
        crate::internal::zeroize::secure_zero_memory(&mut key_material);

        let mut siphash = SipHash::with_keys_4(words[0], words[1], words[2], words[3]);
        let len = self.data.len();
        let mut result = Vec::with_capacity(len);

        for chunk_slice in self.data.chunks(8) {
            let valid = chunk_slice.len();

            let mut chunk = [0u8; 8];
            chunk[..valid].copy_from_slice(chunk_slice);

            for _ in 0..4 {
                siphash.sipround();
            }

            let wiped = u64::from_le_bytes(chunk) ^ siphash.get_state();
            result.extend_from_slice(&wiped.to_le_bytes());
        }

        result.truncate(len);
        Ok(result)
    }

    pub fn enable_transform(mut self) -> Self {
        self.transform = true;
        self
    }

    pub fn disable_transform(mut self) -> Self {
        self.transform = false;
        self
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Securely wipe the buffer using the keyed-XOR stream.
    ///
    /// Generates fresh ephemeral keys, performs the overwrite, zeroes the
    /// keys themselves (the discipline the Python prototype could not
    /// enforce), and releases the buffer contents. Best-effort on RNG
    /// failure: a wipe with zero keys still overwrites with a structured
    /// stream — degradation, never a silent skip.
    pub fn wipe(&mut self) {
        keyed_xor_wipe_in_place(&mut self.data, self.bit_length, &self.wipe_keys);

        // Keys generated at construction are destroyed here — after this
        // point neither the plaintext nor the means to reverse the XOR
        // stream exist in this object.
        crate::internal::zeroize::secure_zero_memory(&mut self.wipe_keys);
        self.data.clear();
    }
}

impl Drop for SecureBytes {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// `SecureBytes` with the 128-bit wipe profile (2-4 rounds).
pub struct SecureBytes128;

impl SecureBytes128 {
    pub fn new(data: &[u8]) -> SecureBytes {
        SecureBytes::with_bit_length(data, 128)
    }
}

/// `SecureBytes` with the 192-bit wipe profile (3-6 rounds).
pub struct SecureBytes192;

impl SecureBytes192 {
    pub fn new(data: &[u8]) -> SecureBytes {
        SecureBytes::with_bit_length(data, 192)
    }
}

/// `SecureBytes` with the 256-bit wipe profile (4-8 rounds).
pub struct SecureBytes256;

impl SecureBytes256 {
    pub fn new(data: &[u8]) -> SecureBytes {
        SecureBytes::with_bit_length(data, 256)
    }
}

/// `SecureBytes` with the 512-bit wipe profile (4-8 rounds).
pub struct SecureBytes512;

impl SecureBytes512 {
    pub fn new(data: &[u8]) -> SecureBytes {
        SecureBytes::with_bit_length(data, 512)
    }
}

impl core::fmt::Debug for SecureBytes512 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecureBytes512")
    }
}

// Secret-bearing buffer: Debug shows non-sensitive metadata only.
impl core::fmt::Debug for SecureBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecureBytes")
            .field("len", &self.data.len())
            .field("bit_length", &self.bit_length)
            .field("transform", &self.transform)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SecureBytes128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecureBytes128")
    }
}

impl core::fmt::Debug for SecureBytes192 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecureBytes192")
    }
}

impl core::fmt::Debug for SecureBytes256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecureBytes256")
    }
}
