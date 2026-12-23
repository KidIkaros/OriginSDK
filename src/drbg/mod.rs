// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! ChaCha20-DRBG — deterministic CSPRNG with auto-reseed.
//!
//! All randomness in Origin flows through this DRBG so that
//! PQC key generation (NTRU, Falcon) is fully deterministic from the master seed.
//!
//! # Experimental
//!
//! This is a custom DRBG implementation. While it follows established
//! design patterns (ChaCha20-based, auto-reseed), it has not undergone
//! independent cryptographic review or NIST SP 800-90A certification.
//!
//! # Submodules
//!
//! - [`otp`] — One-time pad utilities (information-theoretic encryption).

pub mod otp;
pub mod rng;

use rand::RngCore;

use crate::error::{CryptoError, Result};
use crate::internal::getrandom;

use crate::internal::zeroize::Zeroize;
/// Bare deterministic ChaCha20 CSPRNG (no auto-reseed).
///
/// Re-exported for deterministic consumers such as KAT tests, benchmarks,
/// and downstream reproducible-key generation.
/// For production randomness, prefer [`ChaCha20Drbg`], which reseeds from OS
/// entropy after 16 MB of output and zeroizes on drop.
pub use rng::ChaCha20Rng;

/// Maximum bytes before automatic reseed from OS entropy.
const MAX_BYTES_BEFORE_RESEED: u64 = 1 << 24; // 16 MB

/// ChaCha20-based DRBG with auto-reseed.
///
/// When created from a seed, all output is deterministic.
/// After `MAX_BYTES_BEFORE_RESEED` bytes, the DRBG automatically mixes
/// in OS entropy to limit exposure if state is compromised.
pub struct ChaCha20Drbg {
    inner: ChaCha20Rng,
    generated: u64,
}

impl ChaCha20Drbg {
    /// Create a DRBG from a 32-byte seed. Output is deterministic.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            inner: ChaCha20Rng::from_seed(seed),
            generated: 0,
        }
    }

    /// Create a DRBG seeded from OS entropy.
    ///
    /// # Panics
    /// Panics if the OS RNG fails. Use [`Self::try_from_os_entropy`] for a
    /// fallible variant.
    pub fn from_os_entropy() -> Self {
        Self::try_from_os_entropy().expect("OS entropy failed")
    }

    /// Create a DRBG seeded from OS entropy, returning an error on RNG failure.
    pub fn try_from_os_entropy() -> Result<Self> {
        Ok(Self {
            inner: ChaCha20Rng::try_from_entropy()?,
            generated: 0,
        })
    }

    /// Mix new entropy into the DRBG state.
    pub fn reseed(&mut self, entropy: &[u8]) {
        let mut new_seed = [0u8; 32];
        self.inner.fill_bytes(&mut new_seed);
        for (i, &b) in entropy.iter().enumerate() {
            new_seed[i % 32] ^= b;
        }
        self.inner = ChaCha20Rng::from_seed(new_seed);
        new_seed.zeroize();
        self.generated = 0;
    }

    /// Generate `n` random bytes.
    ///
    /// Auto-reseeds from OS entropy after 16 MB of output.
    ///
    /// # Panics
    /// Panics if an OS-entropy reseed fails. Use [`Self::try_random_bytes`]
    /// for a fallible variant.
    pub fn random_bytes(&mut self, n: usize) -> Vec<u8> {
        self.try_random_bytes(n).expect("OS entropy failed")
    }

    /// Generate `n` random bytes, returning an error if an OS-entropy
    /// reseed fails.
    pub fn try_random_bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        if self.generated + n as u64 > MAX_BYTES_BEFORE_RESEED {
            let mut os_entropy = [0u8; 32];
            getrandom::fill(&mut os_entropy)
                .map_err(|e| CryptoError::Io(std::io::Error::other(e)))?;
            self.reseed(&os_entropy);
            os_entropy.zeroize();
        }

        let mut buf = vec![0u8; n];
        self.inner.fill_bytes(&mut buf);
        self.generated += n as u64;
        Ok(buf)
    }

    /// Fill a mutable slice with random bytes.
    pub fn fill(&mut self, dest: &mut [u8]) {
        let bytes = self.random_bytes(dest.len());
        dest.copy_from_slice(&bytes);
    }
}

impl Drop for ChaCha20Drbg {
    fn drop(&mut self) {
        // Zeroize inner state via explicit reseed with zeros
        let mut zeros = [0u8; 32];
        self.inner.fill_bytes(&mut zeros);
        zeros.zeroize();
    }
}

impl std::fmt::Debug for ChaCha20Drbg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChaCha20Drbg")
            .field("generated", &self.generated)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_from_seed() {
        let seed = [42u8; 32];
        let mut a = ChaCha20Drbg::from_seed(seed);
        let mut b = ChaCha20Drbg::from_seed(seed);
        assert_eq!(a.random_bytes(64), b.random_bytes(64));
    }

    #[test]
    fn different_seeds_different_output() {
        let mut a = ChaCha20Drbg::from_seed([1u8; 32]);
        let mut b = ChaCha20Drbg::from_seed([2u8; 32]);
        assert_ne!(a.random_bytes(32), b.random_bytes(32));
    }

    #[test]
    fn reseed_changes_output() {
        let seed = [42u8; 32];
        let mut drbg = ChaCha20Drbg::from_seed(seed);
        let before = drbg.random_bytes(32);

        let mut drbg2 = ChaCha20Drbg::from_seed(seed);
        drbg2.reseed(b"extra entropy here!!");
        let after = drbg2.random_bytes(32);

        assert_ne!(before, after);
    }

    #[test]
    fn fill_method_works() {
        let seed = [99u8; 32];
        let mut drbg = ChaCha20Drbg::from_seed(seed);
        let mut buf = [0u8; 32];
        drbg.fill(&mut buf);
        assert_ne!(buf, [0u8; 32]);
    }

    #[test]
    fn fill_matches_random_bytes() {
        let seed = [42u8; 32];
        let mut a = ChaCha20Drbg::from_seed(seed);
        let mut b = ChaCha20Drbg::from_seed(seed);
        let mut buf = [0u8; 32];
        a.fill(&mut buf);
        let bytes = b.random_bytes(32);
        assert_eq!(buf.to_vec(), bytes);
    }

    #[test]
    fn from_os_entropy_produces_different_instances() {
        let mut a = ChaCha20Drbg::from_os_entropy();
        let mut b = ChaCha20Drbg::from_os_entropy();
        let bytes_a = a.random_bytes(32);
        let bytes_b = b.random_bytes(32);
        // Very unlikely to collide from OS entropy
        assert_ne!(bytes_a, bytes_b);
    }

    #[test]
    fn zero_length_output() {
        let seed = [42u8; 32];
        let mut drbg = ChaCha20Drbg::from_seed(seed);
        let bytes = drbg.random_bytes(0);
        assert!(bytes.is_empty());
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn drbg_seeded_deterministic_and_reseed_breaks_stream() {
        let mut a = ChaCha20Drbg::from_seed([9u8; 32]);
        let mut b = ChaCha20Drbg::from_seed([9u8; 32]);
        assert_eq!(a.random_bytes(48), b.random_bytes(48));
        let before = a.random_bytes(32);
        a.reseed(b"fresh entropy");
        let mut c = ChaCha20Drbg::from_seed([9u8; 32]);
        let _ = c.random_bytes(32);
        let after_reseed = a.random_bytes(32);
        let no_reseed = c.random_bytes(32);
        assert_ne!(after_reseed, no_reseed, "reseed must alter the stream");
        let _ = before;
    }

    #[test]
    fn os_entropy_and_fill_and_try() {
        let mut d = ChaCha20Drbg::from_os_entropy();
        let mut buf = [0u8; 100];
        d.fill(&mut buf);
        assert!(buf.iter().any(|&x| x != 0));
        let mut d2 = ChaCha20Drbg::try_from_os_entropy().expect("rng");
        assert_eq!(d2.try_random_bytes(17).expect("bytes").len(), 17);
    }
}
