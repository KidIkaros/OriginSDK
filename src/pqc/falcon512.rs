// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Falcon-512 (FN-DSA-512) signing wrapper.
//!
//! Provides Falcon-512 signing via `falcon-rs` 0.4.0 — a port of c-fn-dsa,
//! the reference implementation of draft FIPS 206 (FN-DSA). FIPS 206 is
//! unpublished as of 2026-12; cite the draft, not the number. 0.4.0 is a
//! format break vs the 0.2.x/0.3.x private-key encoding and ships
//! mitigations for the published Falcon side-channel attack family.
//!
//! ## Sizes (Falcon-512 / FN-DSA-512, falcon-rs 0.4.0)
//!
//! - Public key: 897 bytes
//! - Secret key: 1345 bytes (c-fn-dsa compact encoding; was 1281 pre-0.4)
//! - Signature: 666 bytes, fixed-size padded format (header 0x39); the
//!   constant-time 809-byte format is no longer produced

use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;
use falcon::safe_api::{DomainSeparation, FalconError, FnDsaKeyPair, FnDsaSignature};

/// FN-DSA logn parameter for Falcon-512.
const LOGN_512: u32 = 9;

/// Falcon-512 signature length (fixed-size padded format, header 0x39).
/// falcon-rs 0.4.0 produces exactly 666 bytes; the pre-0.4 constant-time
/// 809-byte format is no longer produced or accepted.
pub const MAX_SIGNATURE_LEN: usize = 666;

/// Falcon-512 public key.
#[derive(Clone, Debug)]
pub struct Falcon512PublicKey(pub Vec<u8>);

impl Falcon512PublicKey {
    /// Create from raw bytes, validating the expected length (897 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const PK_LEN: usize = 897;
        if bytes.len() != PK_LEN {
            return Err(CryptoError::InvalidKeyLength {
                algorithm: "Falcon-512",
                expected: PK_LEN,
                got: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Falcon-512 private key (zeroized on drop).
pub struct Falcon512PrivateKey {
    sk: Vec<u8>,
}

impl Falcon512PrivateKey {
    /// Create from raw bytes, validating the expected length (1345 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const SK_LEN: usize = 1345;
        if bytes.len() != SK_LEN {
            return Err(CryptoError::InvalidKeyLength {
                algorithm: "Falcon-512",
                expected: SK_LEN,
                got: bytes.len(),
            });
        }
        Ok(Self { sk: bytes.to_vec() })
    }

    /// Get raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.sk
    }
}

impl Clone for Falcon512PrivateKey {
    fn clone(&self) -> Self {
        Self {
            sk: self.sk.clone(),
        }
    }
}

impl std::fmt::Debug for Falcon512PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Falcon512PrivateKey [REDACTED]")
    }
}

impl Zeroize for Falcon512PrivateKey {
    fn zeroize(&mut self) {
        self.sk.zeroize();
    }
}

impl Drop for Falcon512PrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Falcon-512 signature.
#[derive(Clone, Debug)]
pub struct Falcon512Signature(pub Vec<u8>);

impl Falcon512Signature {
    /// Create from raw bytes, validating the maximum signature length (666 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SIGNATURE_LEN {
            return Err(CryptoError::InvalidParameter(format!(
                "Falcon-512 signature too large: {} > {MAX_SIGNATURE_LEN}",
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }
}

/// Convert falcon-rs error to CryptoError.
///
/// `FalconError` is `#[non_exhaustive]` (0.4.0 added `FaultDetected`), so
/// the match carries a wildcard arm. A detected fault means a freshly
/// produced signature failed its own verification — upstream discards the
/// signature rather than returning it; treat it as a security event, not a
/// retryable error.
fn map_falcon_err(e: FalconError) -> CryptoError {
    match e {
        FalconError::BadArgument => CryptoError::InvalidParameter("Falcon bad argument".into()),
        FalconError::BadSignature => CryptoError::AuthenticationFailed,
        FalconError::FormatError => CryptoError::InvalidKey("Falcon format error".into()),
        FalconError::RandomError => CryptoError::Pqc("Falcon RNG failure".into()),
        FalconError::SizeError => CryptoError::Pqc("Falcon buffer size error".into()),
        FalconError::InternalError => CryptoError::Pqc("Falcon internal error".into()),
        FalconError::FaultDetected => CryptoError::Pqc(
            "Falcon fault detected: signature self-verification failed — security event".into(),
        ),
        _ => CryptoError::Pqc("Falcon internal error".into()),
    }
}

/// Generate Falcon-512 keypair deterministically from a 32-byte seed.
pub fn generate_keypair(seed: [u8; 32]) -> (Falcon512PrivateKey, Falcon512PublicKey) {
    let kp = FnDsaKeyPair::generate_deterministic(&seed, LOGN_512)
        .expect("Falcon-512 keygen with valid seed and logn=9 cannot fail");
    (
        Falcon512PrivateKey {
            sk: kp.private_key().to_vec(),
        },
        Falcon512PublicKey(kp.public_key().to_vec()),
    )
}

/// Sign a message with a Falcon-512 private key.
///
/// falcon-rs 0.4.0 hedges every signature with 40 bytes of OS entropy and
/// self-verifies it against the public key before returning (a failed
/// self-check surfaces as `FaultDetected`, never as a signature).
pub fn sign(message: &[u8], sk: &Falcon512PrivateKey) -> Result<Falcon512Signature> {
    let kp = FnDsaKeyPair::from_private_key(&sk.sk)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid Falcon-512 secret key: {:?}", e)))?;
    let sig = kp
        .sign(message, &DomainSeparation::None)
        .map_err(map_falcon_err)?;
    Ok(Falcon512Signature(sig.to_bytes().to_vec()))
}

/// Sign a message with a Falcon-512 private key using a deterministic nonce.
///
/// The same `(sk, message, nonce_seed)` always produces the same signature.
/// Useful for testing and reproducibility.
pub fn sign_deterministic(
    message: &[u8],
    sk: &Falcon512PrivateKey,
    nonce_seed: &[u8],
) -> Result<Falcon512Signature> {
    let kp = FnDsaKeyPair::from_private_key(&sk.sk)
        .map_err(|e| CryptoError::InvalidKey(format!("Invalid Falcon-512 secret key: {:?}", e)))?;
    let sig = kp
        .sign_deterministic(message, nonce_seed, &DomainSeparation::None)
        .map_err(map_falcon_err)?;
    Ok(Falcon512Signature(sig.to_bytes().to_vec()))
}

/// Verify a Falcon-512 signature.
pub fn verify(message: &[u8], sig: &Falcon512Signature, pk: &Falcon512PublicKey) -> bool {
    FnDsaSignature::verify(&sig.0, &pk.0, message, &DomainSeparation::None).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_falcon512_sign_verify() {
        let seed = [42u8; 32];
        let (sk, pk) = generate_keypair(seed);
        let message = b"test message";

        let sig = sign(message, &sk).unwrap();
        assert!(verify(message, &sig, &pk));
        assert!(!verify(b"wrong message", &sig, &pk));
    }

    #[test]
    fn test_falcon512_deterministic_keygen() {
        let seed = [42u8; 32];
        let (sk1, pk1) = generate_keypair(seed);
        let (sk2, pk2) = generate_keypair(seed);

        assert_eq!(pk1.0, pk2.0, "Same seed should produce same public key");
        assert_eq!(
            sk1.as_bytes(),
            sk2.as_bytes(),
            "Same seed should produce same private key"
        );
    }

    #[test]
    fn test_falcon512_deterministic_sign() {
        let seed = [42u8; 32];
        let (sk, pk) = generate_keypair(seed);
        let message = b"deterministic test";
        let nonce = [99u8; 32];

        let sig1 = sign_deterministic(message, &sk, &nonce).unwrap();
        let sig2 = sign_deterministic(message, &sk, &nonce).unwrap();

        assert_eq!(
            sig1.0, sig2.0,
            "Same (key, message, nonce) should produce same signature"
        );
        assert!(verify(message, &sig1, &pk));
    }

    #[test]
    fn test_falcon512_signature_size() {
        let seed = [42u8; 32];
        let (sk, _) = generate_keypair(seed);
        let sig = sign(b"test", &sk).unwrap();
        assert_eq!(
            sig.0.len(),
            MAX_SIGNATURE_LEN,
            "falcon-rs 0.4.0 produces the fixed 666-byte padded format"
        );
    }

    #[test]
    fn test_falcon512_key_sizes() {
        let seed = [42u8; 32];
        let (sk, pk) = generate_keypair(seed);
        assert_eq!(pk.0.len(), 897, "Public key must be 897 bytes");
        assert_eq!(sk.as_bytes().len(), 1345, "Private key must be 1345 bytes");
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn keypair() -> (Falcon512PrivateKey, Falcon512PublicKey) {
        generate_keypair([42u8; 32])
    }

    #[test]
    fn public_key_length_validation() {
        assert!(Falcon512PublicKey::from_bytes(&[0u8; 896]).is_err());
        assert!(Falcon512PublicKey::from_bytes(&[0u8; 898]).is_err());
        assert!(Falcon512PublicKey::from_bytes(&[0u8; 897]).is_ok());
        assert_eq!(
            Falcon512PublicKey::from_bytes(&[7u8; 897])
                .unwrap()
                .as_bytes()
                .len(),
            897
        );
    }

    #[test]
    fn private_key_length_validation_and_clone_debug() {
        assert!(Falcon512PrivateKey::from_bytes(&[0u8; 1344]).is_err());
        assert!(Falcon512PrivateKey::from_bytes(&[0u8; 1346]).is_err());
        let sk = Falcon512PrivateKey::from_bytes(&[9u8; 1345]).expect("len");
        assert_eq!(sk.as_bytes().len(), 1345);
        let sk2 = sk.clone();
        assert_eq!(sk.as_bytes(), sk2.as_bytes());
        assert!(format!("{sk:?}").contains("REDACTED"));
    }

    #[test]
    fn signature_size_validation() {
        assert!(Falcon512Signature::from_bytes(&vec![0u8; MAX_SIGNATURE_LEN + 1]).is_err());
        assert!(Falcon512Signature::from_bytes(&vec![0u8; MAX_SIGNATURE_LEN]).is_ok());
        assert!(Falcon512Signature::from_bytes(b"short").is_ok());
    }

    #[test]
    fn keygen_deterministic_and_sign_verify_roundtrip() {
        let (sk1, pk1) = keypair();
        let (sk2, pk2) = generate_keypair([42u8; 32]);
        assert_eq!(
            pk1.as_bytes(),
            pk2.as_bytes(),
            "seeded keygen deterministic"
        );
        assert_eq!(sk1.as_bytes(), sk2.as_bytes());
        let sig = sign(b"message", &sk1).expect("sign");
        assert_eq!(sig.0.len(), MAX_SIGNATURE_LEN);
        assert!(verify(b"message", &sig, &pk1));
        assert!(!verify(b"other", &sig, &pk1), "wrong message must reject");
        let (_, pk_other) = generate_keypair([43u8; 32]);
        assert!(
            !verify(b"message", &sig, &pk_other),
            "wrong key must reject"
        );
    }

    #[test]
    fn sign_deterministic_reproducible() {
        let (sk, _) = keypair();
        let s1 = sign_deterministic(b"m", &sk, &[1u8; 32]).expect("sign");
        let s2 = sign_deterministic(b"m", &sk, &[1u8; 32]).expect("sign");
        assert_eq!(s1.0, s2.0, "same nonce seed must reproduce");
    }
}
