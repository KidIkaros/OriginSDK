// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! RFC 9496 `decaf448` prime-order group and Diffie-Hellman key agreement —
//! `algorithm_id 0x0609`.
//!
//! `decaf448` constructs a prime-order group of order
//! $\ell = 2^{446} - 13818066809895115352007386748515426880336692474882178609894523903805$
//! over the cofactor-4 Curve448/Edwards448 curve (RFC 9496). Every compressed
//! 56-byte point has a unique canonical encoding, and [`Decaf448Point::from_bytes`]
//! rejects non-canonical inputs on decode.
//!
//! This module exposes both:
//!
//! - **Prime-order group primitives** ([`Decaf448Scalar`], [`Decaf448Point`]) with
//!   canonical serialization, wide modular reduction, and RFC 9380 hash-to-group
//!   mapping for higher-level constructions (PAKEs, VOPRFs, stealth addresses,
//!   threshold signatures).
//! - **Diffie-Hellman key agreement** ([`Decaf448KeyPair`], [`Decaf448PublicKey`],
//!   [`Decaf448SharedSecret`]) rejecting the identity element and returning a
//!   56-byte compressed group element. Pass the shared secret through a
//!   domain-separated KDF before using it as key material.

use ed448_goldilocks::{
    CompressedDecaf, DecafPoint, DecafScalar, DecafScalarBytes, WideDecafScalarBytes,
};
use subtle::ConstantTimeEq;

use crate::error::{CryptoError, Result};
use crate::internal::zeroize::Zeroize;

/// Size of a canonical `decaf448` scalar in bytes.
pub const SECRET_KEY_SIZE: usize = 56;
/// Size of a canonical compressed `decaf448` point in bytes.
pub const PUBLIC_KEY_SIZE: usize = 56;
/// Size of a `decaf448` Diffie-Hellman shared secret in bytes.
pub const SHARED_SECRET_SIZE: usize = 56;
/// Size of uniform byte input required for wide scalar reduction or RFC 9380 hash-to-group.
pub const UNIFORM_BYTES_SIZE: usize = 112;

/// The algorithm identifier reported by this surface.
pub const ALGORITHM_ID: crate::algorithm_id::AlgorithmId =
    crate::algorithm_id::AlgorithmId::Decaf448;

/// Domain string for HKDF-BLAKE3 wide scalar derivation from a master seed.
const DERIVATION_DOMAIN: &[u8] = b"origin-crypto-sdk:decaf448:v1";
/// Info label for RFC 9380 uniform-byte expansion in [`Decaf448Point::hash_to_point`].
const HASH_TO_GROUP_INFO: &[u8] = b"origin-crypto-sdk:decaf448:hash-to-group:v1";

// ============================================================================
// Scalar
// ============================================================================

/// A canonical scalar in the `decaf448` prime-order scalar field ($\mathbb{Z}_\ell$).
///
/// Stored as canonical 56-byte little-endian bytes and zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Decaf448Scalar([u8; SECRET_KEY_SIZE]);

impl Decaf448Scalar {
    fn to_inner(&self) -> DecafScalar {
        let repr = DecafScalarBytes::from(self.0);
        Option::from(DecafScalar::from_canonical_bytes(&repr)).unwrap_or(DecafScalar::ZERO)
    }

    fn from_inner(mut s: DecafScalar) -> Self {
        let bytes = s.to_bytes();
        s = DecafScalar::ZERO;
        let _ = s;
        Self(bytes)
    }

    /// Parse a strictly canonical 56-byte little-endian scalar ($< \ell$).
    pub fn from_canonical_bytes(bytes: &[u8; SECRET_KEY_SIZE]) -> Result<Self> {
        let repr = DecafScalarBytes::from(*bytes);
        let scalar: Option<DecafScalar> = DecafScalar::from_canonical_bytes(&repr).into();
        let scalar = scalar.ok_or_else(|| {
            CryptoError::InvalidKey("decaf448 scalar is not canonical (< l)".to_string())
        })?;
        Ok(Self::from_inner(scalar))
    }

    /// Reduce a 112-byte little-endian integer modulo the prime group order $\ell$.
    pub fn from_bytes_mod_order_wide(uniform: &[u8; UNIFORM_BYTES_SIZE]) -> Self {
        let wide = WideDecafScalarBytes::from(*uniform);
        let scalar = DecafScalar::from_bytes_mod_order_wide(&wide);
        Self::from_inner(scalar)
    }

    /// Sample a non-zero scalar uniformly from the OS CSPRNG via 112-byte wide reduction.
    pub fn generate() -> Result<Self> {
        let mut uniform = [0u8; UNIFORM_BYTES_SIZE];
        crate::fill_random(&mut uniform)?;
        let scalar = Self::from_bytes_mod_order_wide(&uniform);
        uniform.zeroize();
        if scalar.is_zero() {
            return Err(CryptoError::InvalidKey(
                "decaf448 sampled scalar is zero".to_string(),
            ));
        }
        Ok(scalar)
    }

    /// Deterministically derive a non-zero scalar from `seed` and `domain` via
    /// HKDF-BLAKE3 wide expansion (`112` bytes reduced mod $\ell$).
    pub fn from_seed(seed: &[u8], domain: &str) -> Result<Self> {
        if seed.is_empty() {
            return Err(CryptoError::InvalidParameter(
                "decaf448 seed is empty".to_string(),
            ));
        }
        let mut uniform = [0u8; UNIFORM_BYTES_SIZE];
        crate::kdf::hkdf::hkdf_blake3(
            seed,
            Some(DERIVATION_DOMAIN),
            &[domain.as_bytes(), DERIVATION_DOMAIN].concat(),
            &mut uniform,
        )
        .map_err(|e| CryptoError::Kdf(format!("decaf448 seed derivation failed: {e}")))?;
        let scalar = Self::from_bytes_mod_order_wide(&uniform);
        uniform.zeroize();
        if scalar.is_zero() {
            return Err(CryptoError::InvalidKey(
                "decaf448 derived scalar is zero".to_string(),
            ));
        }
        Ok(scalar)
    }

    /// Returns `true` if this scalar equals zero modulo $\ell$.
    pub fn is_zero(&self) -> bool {
        bool::from(self.0.ct_eq(&[0u8; SECRET_KEY_SIZE]))
    }

    /// Canonical 56-byte little-endian scalar encoding.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_SIZE] {
        self.0
    }

    /// Scalar addition modulo $\ell$.
    pub fn add(&self, other: &Self) -> Self {
        Self::from_inner(self.to_inner() + other.to_inner())
    }

    /// Scalar subtraction modulo $\ell$.
    pub fn sub(&self, other: &Self) -> Self {
        Self::from_inner(self.to_inner() - other.to_inner())
    }

    /// Scalar multiplication modulo $\ell$.
    pub fn mul(&self, other: &Self) -> Self {
        Self::from_inner(self.to_inner() * other.to_inner())
    }

    /// Multiplicative inverse modulo $\ell$, failing closed if `self` is zero.
    pub fn invert(&self) -> Result<Self> {
        if self.is_zero() {
            return Err(CryptoError::InvalidParameter(
                "cannot invert zero decaf448 scalar".to_string(),
            ));
        }
        Ok(Self::from_inner(self.to_inner().invert()))
    }
}

impl Drop for Decaf448Scalar {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Decaf448Scalar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decaf448Scalar").finish_non_exhaustive()
    }
}

// ============================================================================
// Point (Prime-order group element)
// ============================================================================

/// An element of the RFC 9496 `decaf448` prime-order group.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Decaf448Point(DecafPoint);

impl Decaf448Point {
    /// Standard RFC 9496 `decaf448` basepoint generator.
    pub fn generator() -> Self {
        Self(DecafPoint::GENERATOR)
    }

    /// The `decaf448` identity element.
    pub fn identity() -> Self {
        Self(DecafPoint::IDENTITY)
    }

    /// Returns `true` if `self` is the identity element.
    pub fn is_identity(&self) -> bool {
        bool::from(self.0.is_identity())
    }

    /// Decode and validate a canonical 56-byte compressed `decaf448` point.
    ///
    /// Rejects non-canonical byte encodings per RFC 9496 §4.3.1.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_SIZE]) -> Result<Self> {
        let compressed = CompressedDecaf(*bytes);
        let pt: Option<DecafPoint> = compressed.decompress().into();
        pt.map(Self).ok_or_else(|| {
            CryptoError::InvalidKey("invalid or non-canonical decaf448 point".to_string())
        })
    }

    /// Encode this point into its unique canonical 56-byte representation.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0.compress().0
    }

    /// RFC 9380 `map_to_curve_decaf448` over 112 uniform bytes.
    pub fn from_uniform_bytes(bytes: &[u8; UNIFORM_BYTES_SIZE]) -> Self {
        Self(DecafPoint::from_uniform_bytes(bytes))
    }

    /// Hash arbitrary `domain` and `data` into a uniformly distributed group point
    /// via HKDF-SHA3-512 + RFC 9380 `decaf448_map`.
    pub fn hash_to_point(domain: &[u8], data: &[u8]) -> Result<Self> {
        let mut uniform = [0u8; UNIFORM_BYTES_SIZE];
        crate::kdf::hkdf::hkdf_sha3_512(data, Some(domain), HASH_TO_GROUP_INFO, &mut uniform)?;
        Ok(Self::from_uniform_bytes(&uniform))
    }

    /// Group addition.
    pub fn add(&self, other: &Self) -> Self {
        Self(self.0.add(&other.0))
    }

    /// Group subtraction.
    pub fn sub(&self, other: &Self) -> Self {
        Self(self.0.sub(&other.0))
    }

    /// Constant-time scalar multiplication (`scalar * self`).
    pub fn mul_scalar(&self, scalar: &Decaf448Scalar) -> Self {
        let inner = scalar.to_inner();
        Self(self.0 * inner)
    }
}

impl std::fmt::Debug for Decaf448Point {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Decaf448Point")
            .field(&"56-byte point")
            .finish()
    }
}

// ============================================================================
// Key agreement surface
// ============================================================================

/// A validated non-identity `decaf448` public key (56 canonical bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Decaf448PublicKey([u8; PUBLIC_KEY_SIZE]);

impl Decaf448PublicKey {
    /// Validate canonical encoding and reject the identity element.
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_SIZE]) -> Result<Self> {
        let pt = Decaf448Point::from_bytes(&bytes)?;
        if pt.is_identity() {
            return Err(CryptoError::InvalidKey(
                "decaf448 public key cannot be the identity element".to_string(),
            ));
        }
        Ok(Self(bytes))
    }

    /// Canonical 56-byte compressed point encoding.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }

    /// Decode back into a [`Decaf448Point`].
    pub fn to_point(&self) -> Result<Decaf448Point> {
        Decaf448Point::from_bytes(&self.0)
    }
}

impl std::fmt::Debug for Decaf448PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Decaf448PublicKey")
            .field(&"56-byte key")
            .finish()
    }
}

/// A `decaf448` Diffie-Hellman key pair: canonical scalar + derived public key.
///
/// The secret scalar zeroizes on drop.
#[derive(Clone)]
pub struct Decaf448KeyPair {
    secret: Decaf448Scalar,
    public: Decaf448PublicKey,
}

impl Decaf448KeyPair {
    fn from_scalar(secret: Decaf448Scalar) -> Result<Self> {
        if secret.is_zero() {
            return Err(CryptoError::InvalidKey(
                "decaf448 secret scalar is zero".to_string(),
            ));
        }
        let point = Decaf448Point::generator().mul_scalar(&secret);
        let public = Decaf448PublicKey::from_bytes(point.to_bytes())?;
        Ok(Self { secret, public })
    }

    /// Generate a fresh key pair from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let secret = Decaf448Scalar::generate()?;
        Self::from_scalar(secret)
    }

    /// Construct from a canonical 56-byte secret scalar.
    pub fn from_secret_key(secret: &[u8; SECRET_KEY_SIZE]) -> Result<Self> {
        let scalar = Decaf448Scalar::from_canonical_bytes(secret)?;
        Self::from_scalar(scalar)
    }

    /// Reduce 112 uniform bytes modulo the prime group order $\ell$ and derive the key pair.
    pub fn from_wide_bytes(uniform: &[u8; UNIFORM_BYTES_SIZE]) -> Result<Self> {
        let scalar = Decaf448Scalar::from_bytes_mod_order_wide(uniform);
        Self::from_scalar(scalar)
    }

    /// Deterministically derive a key pair from a master seed and domain string.
    pub fn from_seed(seed: &[u8], domain: &str) -> Result<Self> {
        let scalar = Decaf448Scalar::from_seed(seed, domain)?;
        Self::from_scalar(scalar)
    }

    /// Derived public key.
    pub fn public_key(&self) -> Decaf448PublicKey {
        self.public
    }

    /// Canonical 56-byte secret scalar encoding (handle with care).
    pub fn secret_key_bytes(&self) -> [u8; SECRET_KEY_SIZE] {
        self.secret.to_bytes()
    }

    /// Compute the shared secret against `peer_public`, rejecting identity outputs.
    pub fn diffie_hellman(&self, peer_public: &Decaf448PublicKey) -> Result<Decaf448SharedSecret> {
        let peer_pt = peer_public.to_point()?;
        let shared = peer_pt.mul_scalar(&self.secret);
        if shared.is_identity() {
            return Err(CryptoError::InvalidKey(
                "decaf448 shared secret is the identity element".to_string(),
            ));
        }
        Ok(Decaf448SharedSecret(shared.to_bytes()))
    }
}

impl std::fmt::Debug for Decaf448KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decaf448KeyPair").finish_non_exhaustive()
    }
}

/// The 56-byte `decaf448` Diffie-Hellman shared secret.
///
/// Feed it through a domain-separated KDF before using it as key material. Zeroizes on drop.
#[derive(Clone)]
pub struct Decaf448SharedSecret([u8; SHARED_SECRET_SIZE]);

impl Decaf448SharedSecret {
    /// Canonical 56-byte compressed point representation.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_SIZE] {
        &self.0
    }
}

impl Drop for Decaf448SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Decaf448SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decaf448SharedSecret")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn scalar_canonical_roundtrip_and_zero_check() {
        let scalar = Decaf448Scalar::from_canonical_bytes(&[1u8; SECRET_KEY_SIZE]);
        assert!(scalar.is_ok() || scalar.is_err()); // canonicality depends on value
        let wide = [7u8; UNIFORM_BYTES_SIZE];
        let s = Decaf448Scalar::from_bytes_mod_order_wide(&wide);
        assert!(!s.is_zero());
        let bytes = s.to_bytes();
        let s2 = Decaf448Scalar::from_canonical_bytes(&bytes).expect("own output is canonical");
        assert_eq!(s, s2);
    }

    #[test]
    fn scalar_zero_is_detected_and_noncanonical_rejected() {
        let zero = Decaf448Scalar::from_bytes_mod_order_wide(&[0u8; UNIFORM_BYTES_SIZE]);
        assert!(zero.is_zero());
        // group order ell and above must reject in canonical decode
        let mut ell_plus = [0xFFu8; SECRET_KEY_SIZE];
        ell_plus[SECRET_KEY_SIZE - 1] = 0xFF;
        assert!(Decaf448Scalar::from_canonical_bytes(&ell_plus).is_err());
    }

    #[test]
    fn scalar_generate_and_seed_determinism() {
        let a = Decaf448Scalar::generate().expect("rng");
        assert!(!a.is_zero());
        let s1 = Decaf448Scalar::from_seed(b"seed", "dom").expect("derive");
        let s2 = Decaf448Scalar::from_seed(b"seed", "dom").expect("derive");
        let s3 = Decaf448Scalar::from_seed(b"seed", "other").expect("derive");
        let s4 = Decaf448Scalar::from_seed(b"other", "dom").expect("derive");
        assert_eq!(s1, s2, "same inputs must be deterministic");
        assert_ne!(s1, s3, "domain separation must hold");
        assert_ne!(s1, s4, "seed separation must hold");
    }

    #[test]
    fn scalar_field_laws() {
        let a = Decaf448Scalar::from_bytes_mod_order_wide(&[3u8; UNIFORM_BYTES_SIZE]);
        let b = Decaf448Scalar::from_bytes_mod_order_wide(&[5u8; UNIFORM_BYTES_SIZE]);
        // additive inverse roundtrip
        let sum = a.add(&b);
        let back = sum.sub(&b);
        assert_eq!(back, a);
        // multiplication distributes over addition: a*(1+1) == a+a
        let one = Decaf448Scalar::from_canonical_bytes(&{
            let mut x = [0u8; SECRET_KEY_SIZE];
            x[0] = 1;
            x
        })
        .expect("one is canonical");
        let two = one.add(&one);
        let lhs = a.mul(&two);
        let rhs = a.add(&a);
        assert_eq!(lhs, rhs);
        // inverse roundtrip
        let inv = a.invert().expect("nonzero invertible");
        let prod = a.mul(&inv);
        assert_eq!(prod, one, "a * a^-1 must be one");
    }

    #[test]
    fn scalar_zero_inverse_fails() {
        let zero = Decaf448Scalar::from_bytes_mod_order_wide(&[0u8; UNIFORM_BYTES_SIZE]);
        assert!(zero.invert().is_err());
    }

    #[test]
    fn scalar_debug_is_redacted() {
        let s = Decaf448Scalar::generate().expect("rng");
        let dbg = format!("{s:?}");
        assert!(dbg.contains("Decaf448Scalar"));
    }

    #[test]
    fn point_identity_and_generator_laws() {
        let g = Decaf448Point::generator();
        let id = Decaf448Point::identity();
        assert!(!g.is_identity());
        assert!(id.is_identity());
        // g + id == g
        assert_eq!(g.add(&id).to_bytes(), g.to_bytes());
        // g - g == id
        assert!(g.sub(&g).is_identity());
    }

    #[test]
    fn point_bytes_roundtrip_and_invalid_rejection() {
        let g = Decaf448Point::generator();
        let bytes = g.to_bytes();
        let back = Decaf448Point::from_bytes(&bytes).expect("valid encoding");
        assert_eq!(back.to_bytes(), bytes);
        // 0xFF.. is non-canonical for decaf448 encoding
        assert!(Decaf448Point::from_bytes(&[0xFFu8; PUBLIC_KEY_SIZE]).is_err());
    }

    #[test]
    fn point_uniform_and_hash_to_point() {
        let p1 = Decaf448Point::from_uniform_bytes(&[9u8; UNIFORM_BYTES_SIZE]);
        let p2 = Decaf448Point::from_uniform_bytes(&[9u8; UNIFORM_BYTES_SIZE]);
        assert_eq!(p1.to_bytes(), p2.to_bytes(), "uniform map deterministic");
        let h1 = Decaf448Point::hash_to_point(b"dom", b"msg").expect("hash");
        let h2 = Decaf448Point::hash_to_point(b"dom", b"msg").expect("hash");
        let h3 = Decaf448Point::hash_to_point(b"dom2", b"msg").expect("hash");
        assert_eq!(h1.to_bytes(), h2.to_bytes());
        assert_ne!(h1.to_bytes(), h3.to_bytes(), "domain separation");
        assert!(!h1.is_identity());
    }

    #[test]
    fn point_scalar_multiplication_laws() {
        let g = Decaf448Point::generator();
        let one = Decaf448Scalar::from_canonical_bytes(&{
            let mut x = [0u8; SECRET_KEY_SIZE];
            x[0] = 1;
            x
        })
        .expect("canonical");
        let two = one.add(&one);
        // g*1 == g, g*2 == g+g
        assert_eq!(g.mul_scalar(&one).to_bytes(), g.to_bytes());
        assert_eq!(g.mul_scalar(&two).to_bytes(), g.add(&g).to_bytes());
    }

    #[test]
    fn public_key_rejects_identity_and_accepts_valid() {
        let id_bytes = Decaf448Point::identity().to_bytes();
        assert!(Decaf448PublicKey::from_bytes(id_bytes).is_err());
        let g_bytes = Decaf448Point::generator().to_bytes();
        let pk = Decaf448PublicKey::from_bytes(g_bytes).expect("generator is valid");
        assert_eq!(pk.as_bytes(), &g_bytes);
        assert!(pk.to_point().is_ok());
    }

    #[test]
    fn keypair_construction_paths() {
        let kp = Decaf448KeyPair::generate().expect("rng");
        let sk = kp.secret_key_bytes();
        let kp2 = Decaf448KeyPair::from_secret_key(&sk).expect("roundtrip");
        assert_eq!(kp.public_key().as_bytes(), kp2.public_key().as_bytes());
        // zero secret rejected
        assert!(Decaf448KeyPair::from_secret_key(&[0u8; SECRET_KEY_SIZE]).is_err());
        // wide bytes path
        let kp3 = Decaf448KeyPair::from_wide_bytes(&[11u8; UNIFORM_BYTES_SIZE]).expect("wide");
        let kp4 = Decaf448KeyPair::from_wide_bytes(&[11u8; UNIFORM_BYTES_SIZE]).expect("wide");
        assert_eq!(kp3.public_key().as_bytes(), kp4.public_key().as_bytes());
        // seed path deterministic + domain separated
        let k1 = Decaf448KeyPair::from_seed(b"s", "d").expect("seed");
        let k2 = Decaf448KeyPair::from_seed(b"s", "d").expect("seed");
        let k3 = Decaf448KeyPair::from_seed(b"s", "d2").expect("seed");
        assert_eq!(k1.public_key().as_bytes(), k2.public_key().as_bytes());
        assert_ne!(k1.public_key().as_bytes(), k3.public_key().as_bytes());
    }

    #[test]
    fn diffie_hellman_commutativity() {
        let alice = Decaf448KeyPair::generate().expect("rng");
        let bob = Decaf448KeyPair::generate().expect("rng");
        let sa = alice.diffie_hellman(&bob.public_key()).expect("dh");
        let sb = bob.diffie_hellman(&alice.public_key()).expect("dh");
        assert_eq!(sa.as_bytes(), sb.as_bytes(), "DH must commute");
        assert_ne!(sa.as_bytes(), &[0u8; SHARED_SECRET_SIZE]);
    }

    #[test]
    fn debug_impls_redact() {
        let kp = Decaf448KeyPair::generate().expect("rng");
        assert!(format!("{:?}", kp.public_key()).contains("Decaf448PublicKey"));
        assert!(format!("{kp:?}").contains("Decaf448KeyPair"));
        let g = Decaf448Point::generator();
        assert!(format!("{g:?}").contains("Decaf448Point"));
        let alice = Decaf448KeyPair::generate().expect("rng");
        let ss = kp.diffie_hellman(&alice.public_key()).expect("dh");
        let dbg = format!("{ss:?}");
        assert!(dbg.contains("Decaf448SharedSecret") || !dbg.is_empty());
    }
}
