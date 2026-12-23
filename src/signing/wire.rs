// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Hybrid-signature wire format — Ed25519 + Falcon-1024, both must verify.
//!
//! Encoding: `[u32 BE falcon_len][falcon sig][64-byte ed25519 sig]`.
//!
//! This is the canonical on-the-wire / on-disk byte format for the hybrid
//! signatures produced by [`crate::signing::hybrid::HybridSigningKeyBundle`].
//! It lives in the SDK (the sole crypto provider) so downstream crates can
//! serialize, transmit, and verify signatures without depending on a
//! transport/peer crate for a bytes format.

use crate::error::{CryptoError, Result};
use crate::pqc::ed448::{
    Signature as Ed448Signature, VerifyingKey as Ed448VerifyingKey,
    SIGNATURE_SIZE as ED448_SIG_SIZE,
};
use crate::pqc::falcon1024::{FalconPublicKey, FalconSignature};
use crate::signing::hybrid::{Ed25519Falcon1024, Ed448Falcon1024};

/// A serialized Ed25519 + Falcon-1024 hybrid signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSig {
    /// The Ed25519 signature (64 bytes).
    pub ed25519: [u8; 64],
    /// The Falcon-1024 signature (fixed 1280 bytes under falcon-rs 0.4.0).
    pub falcon: Vec<u8>,
}

impl HybridSig {
    /// Serialize a hybrid signature produced by the SDK.
    pub fn from_sig(sig: &Ed25519Falcon1024) -> Self {
        Self {
            ed25519: sig.ed25519_sig.to_bytes(),
            falcon: sig.falcon_sig.as_bytes().to_vec(),
        }
    }

    /// Append the encoded form to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.falcon.len() > FalconSignature::max_size() {
            return Err(CryptoError::Serialization(format!(
                "falcon signature too large: {} bytes (max {})",
                self.falcon.len(),
                FalconSignature::max_size()
            )));
        }
        let len = u32::try_from(self.falcon.len())
            .map_err(|_| CryptoError::Serialization("falcon length overflow".into()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.falcon);
        out.extend_from_slice(&self.ed25519);
        Ok(())
    }

    /// Decode from `buf` at `pos`, advancing `pos`.
    pub fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        let len = read_u32(buf, pos)?;
        if len as usize > FalconSignature::max_size() {
            return Err(CryptoError::Serialization(format!(
                "falcon signature too large: {len} bytes (max {})",
                FalconSignature::max_size()
            )));
        }
        let falcon = take(buf, pos, len as usize)?.to_vec();
        let ed_bytes = take(buf, pos, 64)?;
        let ed25519: [u8; 64] = ed_bytes
            .try_into()
            .map_err(|_| CryptoError::Serialization("bad ed25519 signature".into()))?;
        Ok(Self { ed25519, falcon })
    }

    /// Verify this signature against the signer's public keys.
    pub fn verify(
        &self,
        ed25519_pk: &[u8; 32],
        falcon1024_pk: &[u8],
        message: &[u8],
    ) -> Result<()> {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(ed25519_pk)
            .map_err(|e| CryptoError::InvalidKey(format!("bad ed25519 pk: {e}")))?;
        let fpk = FalconPublicKey::from_bytes(falcon1024_pk)
            .map_err(|e| CryptoError::InvalidKey(format!("bad falcon pk: {e}")))?;
        let ed_sig = ed25519_dalek::Signature::from_bytes(&self.ed25519);
        let f_sig = FalconSignature::from_bytes(&self.falcon)
            .map_err(|e| CryptoError::Serialization(format!("bad falcon sig: {e}")))?;
        let hybrid = Ed25519Falcon1024 {
            ed25519_sig: ed_sig,
            falcon_sig: f_sig,
        };
        Ed25519Falcon1024::verify(&vk, &fpk, message, &hybrid)?;
        Ok(())
    }
}

/// A serialized Ed448 + Falcon-1024 hybrid signature (`[u32 BE falcon_len][falcon][114-byte ed448]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridEd448Sig {
    /// The Ed448 signature (114 bytes).
    pub ed448: [u8; ED448_SIG_SIZE],
    /// The Falcon-1024 signature (fixed 1280 bytes under falcon-rs 0.4.0).
    pub falcon: Vec<u8>,
}

impl HybridEd448Sig {
    /// Serialize an Ed448 + Falcon-1024 hybrid signature produced by the SDK.
    pub fn from_sig(sig: &Ed448Falcon1024) -> Self {
        Self {
            ed448: sig.ed448_sig.to_bytes(),
            falcon: sig.falcon_sig.as_bytes().to_vec(),
        }
    }

    /// Append the encoded form to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        encode_falcon_and_classical(&self.falcon, &self.ed448, out)
    }

    /// Decode from `buf` at `pos`, advancing `pos`.
    pub fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        let (falcon, ed_bytes) = decode_falcon_and_classical(buf, pos, ED448_SIG_SIZE)?;
        let ed448: [u8; ED448_SIG_SIZE] = ed_bytes
            .try_into()
            .map_err(|_| CryptoError::Serialization("bad ed448 signature".into()))?;
        Ok(Self { ed448, falcon })
    }

    /// Verify this signature against the signer's public keys.
    pub fn verify(&self, ed448_pk: &[u8; 57], falcon1024_pk: &[u8], message: &[u8]) -> Result<()> {
        let vk = Ed448VerifyingKey::from_bytes(ed448_pk)?;
        let fpk = FalconPublicKey::from_bytes(falcon1024_pk)
            .map_err(|e| CryptoError::InvalidKey(format!("bad falcon pk: {e}")))?;
        let ed_sig = Ed448Signature::from_bytes(&self.ed448)?;
        let f_sig = FalconSignature::from_bytes(&self.falcon)
            .map_err(|e| CryptoError::Serialization(format!("bad falcon sig: {e}")))?;
        let hybrid = Ed448Falcon1024 {
            ed448_sig: ed_sig,
            falcon_sig: f_sig,
        };
        Ed448Falcon1024::verify(&vk, &fpk, message, &hybrid)?;
        Ok(())
    }
}

fn encode_falcon_and_classical(falcon: &[u8], classical: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if falcon.len() > FalconSignature::max_size() {
        return Err(CryptoError::Serialization(format!(
            "falcon signature too large: {} bytes (max {})",
            falcon.len(),
            FalconSignature::max_size()
        )));
    }
    let len = u32::try_from(falcon.len())
        .map_err(|_| CryptoError::Serialization("falcon length overflow".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(falcon);
    out.extend_from_slice(classical);
    Ok(())
}

fn decode_falcon_and_classical<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    classical_len: usize,
) -> Result<(Vec<u8>, &'a [u8])> {
    let len = read_u32(buf, pos)?;
    if len as usize > FalconSignature::max_size() {
        return Err(CryptoError::Serialization(format!(
            "falcon signature too large: {len} bytes (max {})",
            FalconSignature::max_size()
        )));
    }
    let falcon = take(buf, pos, len as usize)?.to_vec();
    let classical = take(buf, pos, classical_len)?;
    Ok((falcon, classical))
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    let raw = take(buf, pos, 4)?;
    Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| CryptoError::Serialization("offset overflow".into()))?;
    if end > buf.len() {
        return Err(CryptoError::Serialization("truncated payload".into()));
    }
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let sig = HybridSig {
            ed25519: [0xAB; 64],
            falcon: vec![0xCD; 1200],
        };
        let mut out = Vec::new();
        sig.encode(&mut out).unwrap();
        let mut pos = 0;
        let back = HybridSig::decode(&out, &mut pos).unwrap();
        assert_eq!(back, sig);
        assert_eq!(pos, out.len());
    }

    #[test]
    fn oversized_falcon_rejected() {
        let mut out = Vec::new();
        let sig = HybridSig {
            ed25519: [0u8; 64],
            falcon: vec![0u8; FalconSignature::max_size() + 1],
        };
        assert!(sig.encode(&mut out).is_err());
    }

    #[test]
    fn truncated_decode_rejected() {
        let sig = HybridSig {
            ed25519: [0u8; 64],
            falcon: vec![0u8; 32],
        };
        let mut out = Vec::new();
        sig.encode(&mut out).unwrap();
        let mut pos = 0;
        // Drop the ed25519 tail.
        assert!(HybridSig::decode(&out[..out.len() - 10], &mut pos).is_err());
    }

    #[test]
    fn sign_encode_verify_roundtrip() {
        let master_seed = [0x42u8; 32];
        let bundle =
            crate::signing::hybrid::HybridSigningKeyBundle::from_seed(&master_seed, "wire")
                .expect("valid seed");
        let msg = b"sign this";
        let sig = bundle.sign_hybrid(msg);
        let wire = HybridSig::from_sig(&sig);
        let mut out = Vec::new();
        wire.encode(&mut out).unwrap();
        let mut pos = 0;
        let back = HybridSig::decode(&out, &mut pos).unwrap();
        assert_eq!(back, wire);
        back.verify(
            &bundle.ed25519_pk().to_bytes(),
            bundle.falcon1024_pk().as_bytes(),
            msg,
        )
        .unwrap();
        // Wrong message must fail.
        assert!(back
            .verify(
                &bundle.ed25519_pk().to_bytes(),
                bundle.falcon1024_pk().as_bytes(),
                b"tampered"
            )
            .is_err());
    }

    #[test]
    fn ed448_sign_encode_verify_roundtrip() {
        let master_seed = [0x43u8; 32];
        let bundle =
            crate::signing::hybrid::HybridSigningKeyBundle::from_seed(&master_seed, "wire448")
                .expect("valid seed");
        let msg = b"sign this with ed448+falcon1024";
        let sig = bundle.sign_ed448_hybrid(msg);
        let wire = HybridEd448Sig::from_sig(&sig);
        let mut out = Vec::new();
        wire.encode(&mut out).unwrap();
        let mut pos = 0;
        let back = HybridEd448Sig::decode(&out, &mut pos).unwrap();
        assert_eq!(back, wire);
        assert_eq!(pos, out.len());
        back.verify(
            &bundle.ed448_pk().to_bytes(),
            bundle.falcon1024_pk().as_bytes(),
            msg,
        )
        .unwrap();
        assert!(back
            .verify(
                &bundle.ed448_pk().to_bytes(),
                bundle.falcon1024_pk().as_bytes(),
                b"tampered"
            )
            .is_err());
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn sample() -> HybridSig {
        HybridSig {
            ed25519: [7u8; 64],
            falcon: vec![3u8; 100],
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let sig = sample();
        let mut buf = Vec::new();
        sig.encode(&mut buf).expect("encode");
        let mut pos = 0;
        let back = HybridSig::decode(&buf, &mut pos).expect("decode");
        assert_eq!(back.ed25519, sig.ed25519);
        assert_eq!(back.falcon, sig.falcon);
        assert_eq!(pos, buf.len(), "cursor must consume exactly the encoding");
    }

    #[test]
    fn encode_rejects_oversized_falcon() {
        let sig = HybridSig {
            ed25519: [0u8; 64],
            falcon: vec![0u8; FalconSignature::max_size() + 1],
        };
        let mut buf = Vec::new();
        assert!(sig.encode(&mut buf).is_err());
    }

    #[test]
    fn decode_rejects_truncated_input() {
        let sig = sample();
        let mut buf = Vec::new();
        sig.encode(&mut buf).expect("encode");
        for cut in [0, 2, 3, 5, buf.len() - 1] {
            let mut pos = 0;
            assert!(
                HybridSig::decode(&buf[..cut], &mut pos).is_err(),
                "cut at {cut} must fail"
            );
        }
    }

    #[test]
    fn decode_at_offset_within_larger_buffer() {
        let sig = sample();
        let mut buf = vec![0xAAu8; 10];
        sig.encode(&mut buf).expect("encode");
        buf.extend_from_slice(&[0xBBu8; 5]);
        let mut pos = 10;
        let back = HybridSig::decode(&buf, &mut pos).expect("decode");
        assert_eq!(back.ed25519, sig.ed25519);
        assert_eq!(
            pos,
            buf.len() - 5,
            "cursor stops after the sig, trailing bytes untouched"
        );
    }

    #[test]
    fn hybrid_ed448_encode_decode_roundtrip() {
        let sig = HybridEd448Sig {
            ed448: [9u8; 114],
            falcon: vec![4u8; 80],
        };
        let mut buf = Vec::new();
        sig.encode(&mut buf).expect("encode");
        let mut pos = 0;
        let back = HybridEd448Sig::decode(&buf, &mut pos).expect("decode");
        assert_eq!(back.ed448, sig.ed448);
        assert_eq!(back.falcon, sig.falcon);
    }
}
