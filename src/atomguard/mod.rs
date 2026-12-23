// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! The Atomguard Suite — experimental provenance ports from the `cryp`
//! Python prototype.
//!
//! This module is a **faithful port** of the SipHash design family written
//! by the project's cryptographer for the `cryp` Python seed-generator
//! prototype (the SDK's ancestor, ~4 generations removed). It exists so the
//! original designs are preserved verifiably in Rust and can be evaluated
//! against the SDK's production constructions — it is **not** wired into any
//! production path, and nothing here is a security boundary.
//!
//! # What was ported
//!
//! - [`siphash`](crate::atomguard::siphash) — the multi-key SipHash entity (`SipHash128` / `SipHash192` /
//!   `SipHash256`) with persistent state evolution, exactly per
//!   `cryp/core/siphash.py`.
//! - [`keys`](crate::atomguard::keys) — Argon2id derivation of SipHash keys, per `cryp/core/keys.py`.
//! - [`secure_bytes`](crate::atomguard::secure_bytes) — the keyed-XOR secure-wipe buffer with round profiles
//!   scaled by bit length (2-4 / 3-6 / 4-8), per `cryp/core/secure_bytes.py`.
//! - `SipHash512` (in [`siphash`](crate::atomguard::siphash)) — the four-parallel-state 8-key construction
//!   from `cryp/shake/shake_512bit.py`, co-located with the rest of the family.
//!   Note: this construction was defined but never consumed even in `cryp`
//!   (the actual `shake_mix` pipeline is pure SHAKE-256) — it is ported for
//!   provenance, not because it is load-bearing anywhere.
//!
//! # Graduation criteria — so "experimental" does not become a stratum
//!
//! Each item here either graduates to a production path or is removed.
//! The evidence required:
//!
//! - **Keyed-XOR wipe**: analysis of key hygiene versus the pure-keystream
//!   overwrite alternative (XOR wipe leaves `plaintext ^ keystream` in memory;
//!   a leaked ephemeral key reverses it — pure-keystream overwrite does not
//!   have this property). Decision belongs to the owner + cryptographer.
//! - **`SipHash512` parallel construction**: external analysis. It is a
//!   nonstandard, unanalyzed construction; it must not see production use
//!   without one.
//! - **Keyed transform-on-exposure**: a concrete use case. Rust ownership
//!   already discourages handing out secret bytes; the transform only
//!   graduates if a real consumer needs scrambled copies.
//! - **`derive_keys`**: nothing — it is a correct application of Argon2id.
//!
//! Fidelity note: where the Python original relies on implementation-defined
//! or incidental behavior, it is documented at the site. Cross-language
//! reference vectors generated from `cryp` itself live in the test suite.

pub mod keys;
pub mod rng;
pub mod secure_bytes;
pub mod siphash;

use core::fmt;

/// Errors from experimental provenance ports.
#[derive(Debug)]
pub enum AtomguardError {
    /// Operating-system RNG failure while generating ephemeral key material.
    Rng,
    /// Argon2id key derivation failure.
    KeyDerivation,
    /// Key/stream derivation failure inside the pool or key-erasing core.
    Derivation,
    /// Fewer than `MIN_SEED_ENTROPY` bytes of real entropy absorbed.
    InsufficientEntropy,
    /// Keystream output counter exhaustion.
    OutputTooLarge,
}

impl fmt::Display for AtomguardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => write!(f, "operating-system RNG failure"),
            Self::KeyDerivation => write!(f, "argon2id key derivation failure"),
            Self::Derivation => write!(f, "entropy pool or key-erasing core derivation failure"),
            Self::InsufficientEntropy => write!(f, "insufficient entropy absorbed"),
            Self::OutputTooLarge => write!(f, "keystream output counter exhaustion"),
        }
    }
}

impl std::error::Error for AtomguardError {}
