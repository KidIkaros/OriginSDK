// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! HQC-128 code-based key encapsulation — HQC v5.0.0 specification
//! (2026-10-12 revision), selected by NIST per IR 8545; FIPS 207 is
//! forthcoming and unpublished as of 2026-12, so cite the specification,
//! not the standard number.
//!
//! SDK wrapper over the pure-Rust, `no_std` RustCrypto `hqc-kem` crate
//! (quasi-cyclic Reed-Solomon + Reed-Muller concatenated codes).
//!
//! Unlike ML-KEM and NTRU Prime, HQC relies on code-based syndrome decoding
//! rather than lattice assumptions or binary Goppa codes (avoiding both
//! module-lattice asymptotic attacks and 2024–2026 Goppa structural attacks).
//!
//! Wire sizes (`HQC-128`): ek `2,241 B`, ct `4,433 B`, ss `32 B`.
//! Decapsulation keys are persisted as their 32-byte seed (`Seed`).

use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;
use hqc_kem::{
    hqc128, Ciphertext as InnerCt, DecapsulationKey as InnerDk, EncapsulationKey as InnerEk,
    Hqc128, Hqc128Params,
};
use rand::{CryptoRng, RngCore};

/// HQC-128 encapsulation (public) key size in bytes.
pub const EK_SIZE: usize = hqc128::PUBLIC_KEY_SIZE;
/// HQC-128 ciphertext size in bytes.
pub const CT_SIZE: usize = hqc128::CIPHERTEXT_SIZE;
/// HQC-128 shared secret size in bytes.
pub const SS_SIZE: usize = hqc128::SHARED_SECRET_SIZE;
/// HQC-128 seed size in bytes.
pub const SEED_SIZE: usize = 32;
/// HQC-128 plaintext message size in bytes for deterministic encapsulation.
pub const MSG_SIZE: usize = 16;
/// HQC-128 salt size in bytes for deterministic encapsulation.
pub const SALT_SIZE: usize = 16;

/// The 32-byte seed form of an HQC-128 decapsulation key (the storage form).
pub type Seed = [u8; SEED_SIZE];

/// Raw bytes of an HQC-128 encapsulation key (`2,241` bytes).
pub type EncapsulationKeyBytes = [u8; EK_SIZE];

/// Raw bytes of an HQC-128 ciphertext (`4,433` bytes).
pub type CiphertextBytes = [u8; CT_SIZE];

/// HQC-128 shared secret (`32` bytes).
pub type SharedSecret = [u8; SS_SIZE];

/// HQC-128 KEM operations.
#[derive(Debug)]
pub struct Hqc128Kem;

impl Hqc128Kem {
    /// Generate an HQC-128 keypair deterministically from a 32-byte seed.
    pub fn generate_keypair_from_seed(
        seed: &Seed,
    ) -> (Hqc128DecapsulationKey, Hqc128EncapsulationKey) {
        let (ek, dk) = Hqc128::generate_key_deterministic(seed);
        (
            Hqc128DecapsulationKey {
                seed: *seed,
                inner: dk,
            },
            Hqc128EncapsulationKey(ek),
        )
    }

    /// Encapsulate deterministically from explicit message `m` (`16 B`) and `salt` (`16 B`).
    pub fn encapsulate_deterministic(
        ek: &Hqc128EncapsulationKey,
        m: &[u8; MSG_SIZE],
        salt: &[u8; SALT_SIZE],
    ) -> Result<(Hqc128Ciphertext, SharedSecret)> {
        let (ct, ss) =
            ek.0.encapsulate_deterministic(m, salt)
                .map_err(|e| CryptoError::Pqc(format!("HQC-128 encapsulation failed: {e:?}")))?;
        let mut ss_out = [0u8; SS_SIZE];
        ss_out.copy_from_slice(ss.as_ref());
        // `ss` (`hqc_kem::SharedSecret`) zeroizes on drop.
        Ok((Hqc128Ciphertext(ct), ss_out))
    }

    /// Encapsulate to a peer's encapsulation key using `rng`.
    pub fn encapsulate<R: RngCore + CryptoRng>(
        ek: &Hqc128EncapsulationKey,
        rng: &mut R,
    ) -> Result<(Hqc128Ciphertext, SharedSecret)> {
        let mut m = [0u8; MSG_SIZE];
        let mut salt = [0u8; SALT_SIZE];
        rng.fill_bytes(&mut m);
        rng.fill_bytes(&mut salt);
        let res = Self::encapsulate_deterministic(ek, &m, &salt);
        m.zeroize();
        salt.zeroize();
        res
    }

    /// Decapsulate a ciphertext with the decapsulation key.
    ///
    /// Uses implicit rejection on malformed/tampered ciphertexts (always returns
    /// a 32-byte pseudorandom secret without oracle errors).
    pub fn decapsulate(dk: &Hqc128DecapsulationKey, ct: &Hqc128Ciphertext) -> SharedSecret {
        let ss = dk.inner.decapsulate(&ct.0);
        let mut ss_out = [0u8; SS_SIZE];
        ss_out.copy_from_slice(ss.as_ref());
        // `ss` (`hqc_kem::SharedSecret`) zeroizes on drop.
        ss_out
    }
}

/// HQC-128 decapsulation key (seed-backed, zeroized on drop).
#[derive(Clone)]
pub struct Hqc128DecapsulationKey {
    seed: Seed,
    inner: InnerDk<Hqc128Params>,
}

impl Hqc128DecapsulationKey {
    /// Reconstruct from its 32-byte seed.
    pub fn from_seed(seed: &Seed) -> Self {
        let (_ek, dk) = Hqc128::generate_key_deterministic(seed);
        Self {
            seed: *seed,
            inner: dk,
        }
    }

    /// Export the 32-byte seed (sensitive!).
    pub fn to_seed(&self) -> Seed {
        self.seed
    }

    /// Derive the corresponding encapsulation (public) key.
    pub fn encapsulation_key(&self) -> Hqc128EncapsulationKey {
        Hqc128EncapsulationKey(self.inner.encapsulation_key().clone())
    }
}

impl Drop for Hqc128DecapsulationKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl std::fmt::Debug for Hqc128DecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hqc128DecapsulationKey")
            .finish_non_exhaustive()
    }
}

/// HQC-128 encapsulation (public) key.
#[derive(Clone, PartialEq, Eq)]
pub struct Hqc128EncapsulationKey(InnerEk<Hqc128Params>);

impl Hqc128EncapsulationKey {
    /// Parse from raw `2,241`-byte wire encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let inner = InnerEk::<Hqc128Params>::try_from(bytes).map_err(|_| {
            CryptoError::InvalidKey(format!(
                "HQC-128 encapsulation key must be {EK_SIZE} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(inner))
    }

    /// Export as fixed-size `2,241`-byte array.
    pub fn as_bytes(&self) -> EncapsulationKeyBytes {
        let mut out = [0u8; EK_SIZE];
        out.copy_from_slice(self.0.as_ref());
        out
    }
}

impl std::fmt::Debug for Hqc128EncapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hqc128EncapsulationKey")
            .field("len", &EK_SIZE)
            .finish()
    }
}

/// HQC-128 ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct Hqc128Ciphertext(InnerCt<Hqc128Params>);

impl Hqc128Ciphertext {
    /// Parse from raw `4,433`-byte wire encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let inner = InnerCt::<Hqc128Params>::try_from(bytes).map_err(|_| {
            CryptoError::InvalidParameter(format!(
                "HQC-128 ciphertext must be {CT_SIZE} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(inner))
    }

    /// Export as fixed-size `4,433`-byte array.
    pub fn as_bytes(&self) -> CiphertextBytes {
        let mut out = [0u8; CT_SIZE];
        out.copy_from_slice(self.0.as_ref());
        out
    }
}

impl std::fmt::Debug for Hqc128Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hqc128Ciphertext")
            .field("len", &CT_SIZE)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drbg::ChaCha20Rng;

    #[test]
    fn hqc128_deterministic_roundtrip() {
        let seed = [0x42u8; SEED_SIZE];
        let (dk, ek) = Hqc128Kem::generate_keypair_from_seed(&seed);
        let (dk2, ek2) = Hqc128Kem::generate_keypair_from_seed(&seed);
        assert_eq!(ek.as_bytes(), ek2.as_bytes());
        assert_eq!(dk.to_seed(), dk2.to_seed());
        assert_eq!(dk.encapsulation_key(), ek);

        let m = [0x11u8; MSG_SIZE];
        let salt = [0x22u8; SALT_SIZE];
        let (ct, ss_send) = Hqc128Kem::encapsulate_deterministic(&ek, &m, &salt).unwrap();
        let ss_recv = Hqc128Kem::decapsulate(&dk, &ct);
        assert_eq!(ss_send, ss_recv);
        assert_ne!(ss_send, [0u8; SS_SIZE]);

        // Seed reconstruction recovers the identical shared secret.
        let dk_reconstructed = Hqc128DecapsulationKey::from_seed(&dk.to_seed());
        assert_eq!(Hqc128Kem::decapsulate(&dk_reconstructed, &ct), ss_send);
    }

    #[test]
    fn hqc128_random_roundtrip_and_implicit_rejection() {
        let seed = [0x7Au8; SEED_SIZE];
        let (dk, ek) = Hqc128Kem::generate_keypair_from_seed(&seed);
        let mut rng = ChaCha20Rng::from_seed([0x99u8; 32]);

        let (ct, ss_send) = Hqc128Kem::encapsulate(&ek, &mut rng).unwrap();
        let ss_recv = Hqc128Kem::decapsulate(&dk, &ct);
        assert_eq!(ss_send, ss_recv);

        // Tamper a byte of ciphertext: implicit rejection must return a distinct secret.
        let mut ct_bytes = ct.as_bytes();
        ct_bytes[0] ^= 0x01;
        let ct_tampered = Hqc128Ciphertext::from_bytes(&ct_bytes).unwrap();
        let ss_tampered = Hqc128Kem::decapsulate(&dk, &ct_tampered);
        assert_ne!(ss_tampered, ss_send);
    }

    #[test]
    fn hqc128_rejects_invalid_sizes() {
        assert!(Hqc128EncapsulationKey::from_bytes(&[0u8; 10]).is_err());
        assert!(Hqc128Ciphertext::from_bytes(&[0u8; 10]).is_err());
    }
}
