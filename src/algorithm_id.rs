// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Algorithm identifiers for downgrade resistance.
//!
//! Every cryptographic operation in the SDK should be bound to an explicit
//! algorithm identifier. This prevents downgrade attacks where an attacker
//! substitutes a weaker algorithm for a stronger one.
//!
//! # Design
//!
//! Algorithm IDs are 16-bit unsigned integers. The high byte identifies the
//! algorithm family; the low byte identifies the variant or version.
//! IDs are stable and will not be reused or reassigned.
//!
//! # Usage
//!
//! Algorithm IDs are included in AAD for AEAD operations and in the signed
//! context for signature operations. This binds the ciphertext or signature
//! to the algorithm that produced it, preventing algorithm substitution.
//!
//! # Experimental
//!
//! This module is part of the 0.7 stabilization effort. The ID assignments
//! are frozen, but the binding mechanism (how IDs are incorporated into
//! AAD or signature context) may evolve before 1.0.0.

#![allow(dead_code)]

/// 16-bit algorithm identifier.
///
/// High byte = algorithm family, low byte = variant/version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AlgorithmId {
    // ── AEAD (0x01xx) ──────────────────────────────────────────────────
    /// XChaCha20-Poly1305 via external `chacha20poly1305` crate
    XChaCha20Poly1305 = 0x0101,
    /// Native XChaCha20-Poly1305 (custom implementation)
    XChaCha20Poly1305Native = 0x0102,
    /// ChaCha20-BLAKE3 (committing AEAD)
    ChaCha20Blake3 = 0x0103,
    /// ChaCha40 (512-bit key, 40-round PQ-hardened stream cipher)
    ChaCha40 = 0x0104,

    // ── KDF (0x02xx) ───────────────────────────────────────────────────
    /// Argon2id password-based KDF
    Argon2id = 0x0201,
    /// HKDF-SHA3-256
    HkdfSha3_256 = 0x0202,
    /// HKDF-SHA3-512
    HkdfSha3_512 = 0x0203,

    // ── Hash (0x03xx) ──────────────────────────────────────────────────
    /// SHA3-256
    Sha3_256 = 0x0301,
    /// SHA3-512
    Sha3_512 = 0x0302,
    /// BLAKE3
    Blake3 = 0x0303,
    /// Skein-512
    Skein512 = 0x0304,
    /// Skein-1024
    Skein1024 = 0x0305,
    /// SHAKE256 (XOF)
    Shake256 = 0x0306,

    // ── Signatures (0x04xx) ────────────────────────────────────────────
    /// Ed25519 (via ed25519-dalek)
    Ed25519 = 0x0401,
    /// Ed448 (via ed448-goldilocks)
    Ed448 = 0x0402,
    /// Falcon-512 (via falcon-rs 0.4.0 — draft FIPS 206 / FN-DSA)
    Falcon512 = 0x0403,
    /// Falcon-1024 (via falcon-rs 0.4.0 — draft FIPS 206 / FN-DSA)
    Falcon1024 = 0x0404,
    /// SLH-DSA (SPHINCS+, FIPS 205 `Shake128f`)
    SlhDsa = 0x0405,
    // 0x0406 — RETIRED, never reassign: ML-DSA (FIPS 204) implementation
    // removed in 0.11.0. Rationale: CHANGELOG [0.11.0] and
    // docs/RESEARCH-NOTE-cryptanalysis-evidence.md section 6.
    /// SLH-DSA-SHAKE-128s (SPHINCS+, FIPS 205 compact 7,856-byte signatures)
    SlhDsa128s = 0x0407,
    /// SLH-DSA-SHAKE-192s (FIPS 205, NIST category 3, compact 16,224-byte signatures)
    SlhDsa192s = 0x0408,
    /// SLH-DSA-SHAKE-192f (FIPS 205, NIST category 3, fast 35,664-byte signatures)
    SlhDsa192f = 0x0409,
    /// SLH-DSA-SHAKE-256s (FIPS 205, NIST category 5, compact 29,792-byte signatures)
    SlhDsa256s = 0x040A,
    /// SLH-DSA-SHAKE-256f (FIPS 205, NIST category 5, fast 49,856-byte signatures)
    SlhDsa256f = 0x040B,

    // ── Hybrid signatures (0x05xx) ────────────────────────────────────
    /// Ed25519 + Falcon-1024
    Ed25519Falcon1024 = 0x0501,
    /// Ed25519 + Falcon-512
    Ed25519Falcon512 = 0x0502,
    /// Ed448 + Falcon-1024
    Ed448Falcon1024 = 0x0503,
    /// Ed25519 + BLAKE3 hash
    Ed25519Blake3 = 0x0504,
    /// Ed25519 + SHAKE256 XOF
    Ed25519Shake256 = 0x0505,
    /// Ed25519 + Skein-512
    Ed25519Skein512 = 0x0506,
    /// Ed448 + SLH-DSA-SHAKE-128s — the zero-lattice hybrid (classical + hash-based only)
    Ed448SlhDsa128s = 0x0507,
    /// Ed448 + SLH-DSA-SHAKE-128f — zero-lattice hybrid, fast-signing parameter set
    Ed448SlhDsa128f = 0x0508,
    /// Ed448 + FAEST-128s — experimental Tier C hybrid (VOLE-in-the-head leg)
    Ed448Faest128s = 0x0509,
    /// Ed448 + FAEST-128f — experimental Tier C hybrid, fast parameter set
    Ed448Faest128f = 0x050A,
    /// Ed448 + SLH-DSA-SHAKE-192s — zero-lattice hybrid, NIST category 3
    Ed448SlhDsa192s = 0x050B,
    /// Ed448 + SLH-DSA-SHAKE-192f — zero-lattice hybrid, category 3 fast parameter set
    Ed448SlhDsa192f = 0x050C,
    /// Ed448 + SLH-DSA-SHAKE-256s — zero-lattice hybrid, NIST category 5
    Ed448SlhDsa256s = 0x050D,
    /// Ed448 + SLH-DSA-SHAKE-256f — zero-lattice hybrid, category 5 fast parameter set
    Ed448SlhDsa256f = 0x050E,

    // ── KEM (0x06xx) ───────────────────────────────────────────────────
    /// Streamlined NTRU Prime (sntrup761)
    NtruPrime = 0x0601,
    /// X25519 (via external crate)
    X25519 = 0x0602,
    /// ML-KEM-768 (FIPS 203, via `ml-kem`)
    MlKem768 = 0x0603,
    /// Hybrid KEM: X25519 + sntrup761
    X25519NtruPrime = 0x0604,
    /// Hybrid KEM: X25519 + ML-KEM-768
    X25519MlKem768 = 0x0605,
    /// Tri-hybrid KEM: X25519 + sntrup761 + ML-KEM-768
    X25519NtruPrimeMlKem768 = 0x0606,
    /// HQC-128 (code-based KEM via `hqc-kem`; HQC v5.0.0 spec, NIST IR 8545 selection — FIPS 207 forthcoming)
    Hqc128 = 0x0607,
    /// Tri-hybrid post-lattice KEM: X25519 + sntrup761 + HQC-128 (Suite 0x0004)
    X25519NtruPrimeHqc128 = 0x0608,
    /// RFC 9496 decaf448 prime-order group & Diffie-Hellman key agreement
    Decaf448 = 0x0609,
    /// Tri-hybrid post-lattice KEM: decaf448 + sntrup761 + HQC-128 (Suite 0x0007)
    Decaf448NtruPrimeHqc128 = 0x060A,
    /// CPace password-authenticated key exchange over decaf448 with SHAKE-256
    CPaceDecaf448Shake256 = 0x060B,

    // ── Custom & interop curves (0x07xx) ───────────────────────────────
    /// Curve41417 (Ed41417)
    Ed41417 = 0x0701,
    /// secp256k1 (arithmetic via `k256`)
    Secp256k1 = 0x0702,
    /// secp256r1 / P-256 (ES256, via `p256`)
    Secp256r1 = 0x0703,

    // ── DRBG (0x08xx) ──────────────────────────────────────────────────
    /// ChaCha20-DRBG (custom)
    ChaCha20Drbg = 0x0801,

    // ── MAC (0x09xx) ───────────────────────────────────────────────────
    /// Poly1305 (native implementation)
    Poly1305 = 0x0901,
    /// SipHash-c-d (compute hardener, not a security boundary)
    SipHash = 0x0902,
    /// HMAC-SHA3-256
    HmacSha3_256 = 0x0903,

    // ── Persistence (0x0Axx) ───────────────────────────────────────────
    /// Seed Blob v2 (ORGB magic)
    SeedBlobV2 = 0x0A01,
    /// Seed Blob v1 (legacy)
    SeedBlobV1 = 0x0A02,
}

impl AlgorithmId {
    /// Convert to a 2-byte big-endian representation for inclusion in
    /// AAD, signature context, or format headers.
    pub fn to_bytes(self) -> [u8; 2] {
        let v = self as u16;
        [v.to_be_bytes()[0], v.to_be_bytes()[1]]
    }

    /// Convert to a 2-byte little-endian representation.
    pub fn to_bytes_le(self) -> [u8; 2] {
        let v = self as u16;
        [v.to_le_bytes()[0], v.to_le_bytes()[1]]
    }

    /// The algorithm family (high byte).
    pub fn family(self) -> u8 {
        (self as u16 >> 8) as u8
    }

    /// The algorithm variant within the family (low byte).
    pub fn variant(self) -> u8 {
        (self as u16 & 0xFF) as u8
    }

    /// Human-readable name for the algorithm.
    pub fn name(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Self::XChaCha20Poly1305Native => "XChaCha20-Poly1305 (native)",
            Self::ChaCha20Blake3 => "ChaCha20-BLAKE3",
            Self::ChaCha40 => "ChaCha40",
            Self::Argon2id => "Argon2id",
            Self::HkdfSha3_256 => "HKDF-SHA3-256",
            Self::HkdfSha3_512 => "HKDF-SHA3-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_512 => "SHA3-512",
            Self::Blake3 => "BLAKE3",
            Self::Skein512 => "Skein-512",
            Self::Skein1024 => "Skein-1024",
            Self::Shake256 => "SHAKE256",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::Falcon512 => "Falcon-512",
            Self::Falcon1024 => "Falcon-1024",
            Self::SlhDsa => "SLH-DSA (SPHINCS+)",
            Self::SlhDsa128s => "SLH-DSA-SHAKE-128s",
            Self::SlhDsa192s => "SLH-DSA-SHAKE-192s",
            Self::SlhDsa192f => "SLH-DSA-SHAKE-192f",
            Self::SlhDsa256s => "SLH-DSA-SHAKE-256s",
            Self::SlhDsa256f => "SLH-DSA-SHAKE-256f",
            Self::Ed25519Falcon1024 => "Ed25519+Falcon-1024",
            Self::Ed25519Falcon512 => "Ed25519+Falcon-512",
            Self::Ed448Falcon1024 => "Ed448+Falcon-1024",
            Self::Ed25519Blake3 => "Ed25519+BLAKE3",
            Self::Ed25519Shake256 => "Ed25519+SHAKE256",
            Self::Ed25519Skein512 => "Ed25519+Skein-512",
            Self::Ed448SlhDsa128s => "Ed448+SLH-DSA-128s",
            Self::Ed448SlhDsa128f => "Ed448+SLH-DSA-128f",
            Self::Ed448SlhDsa192s => "Ed448+SLH-DSA-192s",
            Self::Ed448SlhDsa192f => "Ed448+SLH-DSA-192f",
            Self::Ed448SlhDsa256s => "Ed448+SLH-DSA-256s",
            Self::Ed448SlhDsa256f => "Ed448+SLH-DSA-256f",
            Self::Ed448Faest128s => "Ed448+FAEST-128s",
            Self::Ed448Faest128f => "Ed448+FAEST-128f",
            Self::NtruPrime => "NTRU Prime (sntrup761)",
            Self::X25519 => "X25519",
            Self::MlKem768 => "ML-KEM-768",
            Self::X25519NtruPrime => "X25519+sntrup761",
            Self::X25519MlKem768 => "X25519+ML-KEM-768",
            Self::X25519NtruPrimeMlKem768 => "X25519+sntrup761+ML-KEM-768",
            Self::Hqc128 => "HQC-128",
            Self::X25519NtruPrimeHqc128 => "X25519+sntrup761+HQC-128",
            Self::Decaf448 => "decaf448",
            Self::Decaf448NtruPrimeHqc128 => "decaf448+sntrup761+HQC-128",
            Self::CPaceDecaf448Shake256 => "CPace-decaf448-SHAKE256",
            Self::Ed41417 => "Ed41417 (Curve41417)",
            Self::Secp256k1 => "secp256k1",
            Self::Secp256r1 => "secp256r1 (P-256)",
            Self::ChaCha20Drbg => "ChaCha20-DRBG",
            Self::Poly1305 => "Poly1305",
            Self::SipHash => "SipHash-c-d",
            Self::HmacSha3_256 => "HMAC-SHA3-256",
            Self::SeedBlobV2 => "Seed Blob v2",
            Self::SeedBlobV1 => "Seed Blob v1 (legacy)",
        }
    }

    /// Whether this algorithm is a custom (non-external) implementation.
    pub fn is_custom(self) -> bool {
        matches!(
            self,
            Self::XChaCha20Poly1305Native
                | Self::ChaCha40
                | Self::NtruPrime
                | Self::Ed41417
                | Self::Secp256k1
                | Self::ChaCha20Drbg
                | Self::Poly1305
                | Self::SipHash
                | Self::SeedBlobV2
                | Self::SeedBlobV1
        )
    }

    /// Whether this algorithm is a true classical + post-quantum hybrid
    /// combiner (two or more independent hardness assumptions).
    pub fn is_pq_hybrid(self) -> bool {
        matches!(
            self,
            Self::Ed25519Falcon1024
                | Self::Ed25519Falcon512
                | Self::Ed448Falcon1024
                | Self::Ed448SlhDsa128s
                | Self::Ed448SlhDsa128f
                | Self::Ed448SlhDsa192s
                | Self::Ed448SlhDsa192f
                | Self::Ed448SlhDsa256s
                | Self::Ed448SlhDsa256f
                | Self::Ed448Faest128s
                | Self::Ed448Faest128f
                | Self::X25519NtruPrime
                | Self::X25519MlKem768
                | Self::X25519NtruPrimeMlKem768
                | Self::X25519NtruPrimeHqc128
                | Self::Decaf448NtruPrimeHqc128
        )
    }

    /// Whether this algorithm pairs a classical signature with a secondary
    /// message digest (audit Finding H-2: adds digest commitment, not a second
    /// unforgeability assumption).
    pub fn has_digest_binding(self) -> bool {
        matches!(
            self,
            Self::Ed25519Blake3 | Self::Ed25519Shake256 | Self::Ed25519Skein512
        )
    }

    /// Whether this algorithm is a hybrid or digest-bound composition.
    ///
    /// Note: callers requiring post-quantum dual-unforgeability should check
    /// [`Self::is_pq_hybrid`] instead.
    pub fn is_hybrid(self) -> bool {
        self.is_pq_hybrid() || self.has_digest_binding()
    }

    /// CycloneDX primitive classification for CBOM generation.
    pub fn primitive(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 | Self::XChaCha20Poly1305Native | Self::ChaCha20Blake3 => {
                "aead"
            }
            Self::ChaCha40 => "stream-cipher",
            Self::Argon2id | Self::HkdfSha3_256 | Self::HkdfSha3_512 => "kdf",
            Self::Sha3_256 | Self::Sha3_512 | Self::Blake3 | Self::Skein512 | Self::Skein1024 => {
                "hash"
            }
            Self::Shake256 => "xof",
            Self::Ed25519
            | Self::Ed448
            | Self::Falcon512
            | Self::Falcon1024
            | Self::SlhDsa
            | Self::SlhDsa128s
            | Self::SlhDsa192s
            | Self::SlhDsa192f
            | Self::SlhDsa256s
            | Self::SlhDsa256f
            | Self::Ed41417
            | Self::Secp256r1
            | Self::Ed25519Falcon1024
            | Self::Ed25519Falcon512
            | Self::Ed448Falcon1024
            | Self::Ed25519Blake3
            | Self::Ed25519Shake256
            | Self::Ed25519Skein512
            | Self::Ed448SlhDsa128s
            | Self::Ed448SlhDsa128f
            | Self::Ed448SlhDsa192s
            | Self::Ed448SlhDsa192f
            | Self::Ed448SlhDsa256s
            | Self::Ed448SlhDsa256f
            | Self::Ed448Faest128s
            | Self::Ed448Faest128f => "signature",
            Self::NtruPrime
            | Self::MlKem768
            | Self::Hqc128
            | Self::X25519NtruPrime
            | Self::X25519MlKem768
            | Self::X25519NtruPrimeMlKem768
            | Self::X25519NtruPrimeHqc128
            | Self::Decaf448NtruPrimeHqc128 => "kem",
            Self::X25519 | Self::Decaf448 | Self::CPaceDecaf448Shake256 => "key-agreement",
            Self::Secp256k1 => "signature",
            Self::ChaCha20Drbg => "drbg",
            Self::Poly1305 | Self::SipHash | Self::HmacSha3_256 => "mac",
            Self::SeedBlobV2 | Self::SeedBlobV1 => "other",
        }
    }

    /// Domain-scoped security strength rank used by [`DowngradePolicy::Minimum`].
    fn security_rank(self) -> (SecurityDomain, u16) {
        match self {
            // AEAD
            Self::XChaCha20Poly1305 | Self::XChaCha20Poly1305Native => (SecurityDomain::Aead, 100),
            Self::ChaCha20Blake3 => (SecurityDomain::Aead, 200),
            // Stream cipher
            Self::ChaCha40 => (SecurityDomain::StreamCipher, 100),
            // KDF
            Self::HkdfSha3_256 => (SecurityDomain::Kdf, 100),
            Self::HkdfSha3_512 => (SecurityDomain::Kdf, 150),
            Self::Argon2id => (SecurityDomain::Kdf, 200),
            // Hash / XOF
            Self::Sha3_256 | Self::Blake3 | Self::Shake256 => (SecurityDomain::Hash, 100),
            Self::Sha3_512 | Self::Skein512 => (SecurityDomain::Hash, 150),
            Self::Skein1024 => (SecurityDomain::Hash, 200),
            // Signatures (digest-paired constructions carry classical unforgeability only)
            Self::Ed25519
            | Self::Secp256k1
            | Self::Secp256r1
            | Self::Ed25519Blake3
            | Self::Ed25519Shake256
            | Self::Ed25519Skein512 => (SecurityDomain::Signature, 100),
            Self::Ed448 | Self::Ed41417 => (SecurityDomain::Signature, 150),
            Self::Falcon512 | Self::SlhDsa | Self::SlhDsa128s => (SecurityDomain::Signature, 200),
            Self::Falcon1024 => (SecurityDomain::Signature, 250),
            // Hash-based SLH-DSA above category 1: the conservative signature
            // family. Category-3 ranks alongside Falcon-1024; category-5
            // (the strongest signature assumption the SDK exposes) ranks
            // above every lattice-based standalone set.
            Self::SlhDsa192s | Self::SlhDsa192f => (SecurityDomain::Signature, 250),
            Self::SlhDsa256s | Self::SlhDsa256f => (SecurityDomain::Signature, 300),
            Self::Ed25519Falcon512 => (SecurityDomain::Signature, 300),
            Self::Ed25519Falcon1024 => (SecurityDomain::Signature, 400),
            Self::Ed448Falcon1024 => (SecurityDomain::Signature, 450),
            Self::Ed448SlhDsa128s => (SecurityDomain::Signature, 400),
            Self::Ed448SlhDsa128f => (SecurityDomain::Signature, 400),
            // Zero-lattice hybrids escalate with their SLH-DSA category:
            // category 3 ties Ed448+Falcon-1024, category 5 tops the ladder.
            Self::Ed448SlhDsa192s => (SecurityDomain::Signature, 450),
            Self::Ed448SlhDsa192f => (SecurityDomain::Signature, 450),
            Self::Ed448SlhDsa256s => (SecurityDomain::Signature, 500),
            Self::Ed448SlhDsa256f => (SecurityDomain::Signature, 500),
            Self::Ed448Faest128s => (SecurityDomain::Signature, 400),
            Self::Ed448Faest128f => (SecurityDomain::Signature, 400),
            // KEM / Key agreement
            Self::X25519 => (SecurityDomain::Kem, 100),
            Self::Decaf448 | Self::CPaceDecaf448Shake256 => (SecurityDomain::Kem, 150),
            Self::NtruPrime | Self::MlKem768 | Self::Hqc128 => (SecurityDomain::Kem, 200),
            Self::X25519NtruPrime | Self::X25519MlKem768 => (SecurityDomain::Kem, 300),
            Self::X25519NtruPrimeMlKem768 => (SecurityDomain::Kem, 400),
            // Three distinct mathematical foundations (ECC + non-cyclotomic lattice + code-based)
            Self::X25519NtruPrimeHqc128 => (SecurityDomain::Kem, 450),
            Self::Decaf448NtruPrimeHqc128 => (SecurityDomain::Kem, 500),
            // DRBG
            Self::ChaCha20Drbg => (SecurityDomain::Drbg, 100),
            // MAC
            Self::SipHash => (SecurityDomain::Mac, 50),
            Self::Poly1305 => (SecurityDomain::Mac, 100),
            Self::HmacSha3_256 => (SecurityDomain::Mac, 150),
            // Persistence
            Self::SeedBlobV1 => (SecurityDomain::Persistence, 100),
            Self::SeedBlobV2 => (SecurityDomain::Persistence, 200),
        }
    }

    /// Implementation provenance for CBOM: external crate vs custom implementation.
    pub fn implementation_provenance(self) -> &'static str {
        if matches!(self, Self::CPaceDecaf448Shake256) {
            "custom protocol composition of external primitives"
        } else if self.is_custom() {
            "custom implementation (see STABILITY.md evidence tier)"
        } else if self.is_hybrid() {
            "custom composition of external primitives"
        } else {
            "externally maintained crate"
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecurityDomain {
    Aead,
    StreamCipher,
    Kdf,
    Hash,
    Signature,
    Kem,
    Drbg,
    Mac,
    Persistence,
}

/// Complete algorithm inventory — the single source of truth for CBOM
/// generation and downgrade-policy auditing. Must list every variant.
pub const ALL_ALGORITHM_IDS: &[AlgorithmId] = &[
    AlgorithmId::XChaCha20Poly1305,
    AlgorithmId::XChaCha20Poly1305Native,
    AlgorithmId::ChaCha20Blake3,
    AlgorithmId::ChaCha40,
    AlgorithmId::Argon2id,
    AlgorithmId::HkdfSha3_256,
    AlgorithmId::HkdfSha3_512,
    AlgorithmId::Sha3_256,
    AlgorithmId::Sha3_512,
    AlgorithmId::Blake3,
    AlgorithmId::Skein512,
    AlgorithmId::Skein1024,
    AlgorithmId::Shake256,
    AlgorithmId::Ed25519,
    AlgorithmId::Ed448,
    AlgorithmId::Falcon512,
    AlgorithmId::Falcon1024,
    AlgorithmId::SlhDsa,
    AlgorithmId::SlhDsa128s,
    AlgorithmId::SlhDsa192s,
    AlgorithmId::SlhDsa192f,
    AlgorithmId::SlhDsa256s,
    AlgorithmId::SlhDsa256f,
    AlgorithmId::Ed25519Falcon1024,
    AlgorithmId::Ed25519Falcon512,
    AlgorithmId::Ed448Falcon1024,
    AlgorithmId::Ed25519Blake3,
    AlgorithmId::Ed25519Shake256,
    AlgorithmId::Ed25519Skein512,
    AlgorithmId::Ed448SlhDsa128s,
    AlgorithmId::Ed448SlhDsa128f,
    AlgorithmId::Ed448SlhDsa192s,
    AlgorithmId::Ed448SlhDsa192f,
    AlgorithmId::Ed448SlhDsa256s,
    AlgorithmId::Ed448SlhDsa256f,
    AlgorithmId::Ed448Faest128s,
    AlgorithmId::Ed448Faest128f,
    AlgorithmId::NtruPrime,
    AlgorithmId::X25519,
    AlgorithmId::MlKem768,
    AlgorithmId::X25519NtruPrime,
    AlgorithmId::X25519MlKem768,
    AlgorithmId::X25519NtruPrimeMlKem768,
    AlgorithmId::Hqc128,
    AlgorithmId::X25519NtruPrimeHqc128,
    AlgorithmId::Decaf448,
    AlgorithmId::Decaf448NtruPrimeHqc128,
    AlgorithmId::CPaceDecaf448Shake256,
    AlgorithmId::Ed41417,
    AlgorithmId::Secp256k1,
    AlgorithmId::Secp256r1,
    AlgorithmId::ChaCha20Drbg,
    AlgorithmId::Poly1305,
    AlgorithmId::SipHash,
    AlgorithmId::HmacSha3_256,
    AlgorithmId::SeedBlobV2,
    AlgorithmId::SeedBlobV1,
];

impl std::fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (0x{:04X})", self.name(), *self as u16)
    }
}

/// Downgrade policy: the minimum acceptable algorithm for each family.
///
/// When verifying a signature or decrypting a ciphertext, the caller can
/// check that the algorithm used meets the minimum required strength.
/// This prevents an attacker from substituting a weaker algorithm.
#[derive(Debug, Clone, Copy)]
pub enum DowngradePolicy {
    /// Accept any algorithm in the family (no downgrade protection)
    AllowAny,
    /// Reject algorithms weaker than the specified minimum within the same domain
    Minimum(AlgorithmId),
    /// Accept only the exact specified algorithm
    Exact(AlgorithmId),
}

impl DowngradePolicy {
    /// Check whether an algorithm is acceptable under this policy.
    pub fn accepts(&self, alg: AlgorithmId) -> bool {
        match self {
            Self::AllowAny => true,
            Self::Minimum(min) => {
                let (alg_domain, alg_rank) = alg.security_rank();
                let (min_domain, min_rank) = min.security_rank();
                alg_domain == min_domain && alg_rank >= min_rank
            }
            Self::Exact(required) => alg == *required,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_id_to_bytes_roundtrip() {
        for alg in [
            AlgorithmId::XChaCha20Poly1305,
            AlgorithmId::Ed25519Falcon1024,
            AlgorithmId::Argon2id,
            AlgorithmId::SeedBlobV2,
        ] {
            let bytes = alg.to_bytes();
            let reconstructed = u16::from_be_bytes(bytes);
            assert_eq!(reconstructed, alg as u16, "roundtrip failed for {alg}");
        }
    }

    #[test]
    fn algorithm_id_family_and_variant() {
        assert_eq!(AlgorithmId::XChaCha20Poly1305.family(), 0x01);
        assert_eq!(AlgorithmId::XChaCha20Poly1305.variant(), 0x01);
        assert_eq!(AlgorithmId::Ed25519Falcon1024.family(), 0x05);
        assert_eq!(AlgorithmId::Ed25519Falcon1024.variant(), 0x01);
    }

    #[test]
    fn algorithm_id_is_custom() {
        assert!(AlgorithmId::NtruPrime.is_custom());
        assert!(AlgorithmId::Poly1305.is_custom());
        assert!(!AlgorithmId::XChaCha20Poly1305.is_custom());
        assert!(!AlgorithmId::Ed25519.is_custom());
    }

    #[test]
    fn algorithm_id_is_hybrid() {
        assert!(AlgorithmId::Ed25519Falcon1024.is_hybrid());
        assert!(AlgorithmId::Ed25519Falcon1024.is_pq_hybrid());
        assert!(AlgorithmId::X25519NtruPrimeMlKem768.is_pq_hybrid());
        assert!(AlgorithmId::Ed25519Blake3.is_hybrid());
        assert!(AlgorithmId::Ed25519Blake3.has_digest_binding());
        assert!(!AlgorithmId::Ed25519Blake3.is_pq_hybrid());
        assert!(!AlgorithmId::Ed25519.is_hybrid());
        assert!(!AlgorithmId::XChaCha20Poly1305.is_hybrid());
    }

    #[test]
    fn downgrade_policy_exact() {
        let policy = DowngradePolicy::Exact(AlgorithmId::Ed25519Falcon1024);
        assert!(policy.accepts(AlgorithmId::Ed25519Falcon1024));
        assert!(!policy.accepts(AlgorithmId::Ed25519Falcon512));
    }

    #[test]
    fn downgrade_policy_minimum() {
        // Minimum = Ed25519Falcon1024: only equal or stronger PQ signature hybrids pass
        let policy = DowngradePolicy::Minimum(AlgorithmId::Ed25519Falcon1024);
        assert!(policy.accepts(AlgorithmId::Ed25519Falcon1024));
        assert!(policy.accepts(AlgorithmId::Ed448Falcon1024));
        assert!(!policy.accepts(AlgorithmId::Ed25519Falcon512));
        assert!(!policy.accepts(AlgorithmId::Ed25519Blake3));
        assert!(!policy.accepts(AlgorithmId::Ed25519));
        // Cross-domain KEM must never pass a signature policy
        assert!(!policy.accepts(AlgorithmId::X25519NtruPrimeMlKem768));

        // KEM strength ordering
        let kem_policy = DowngradePolicy::Minimum(AlgorithmId::X25519NtruPrime);
        assert!(kem_policy.accepts(AlgorithmId::X25519NtruPrime));
        assert!(kem_policy.accepts(AlgorithmId::X25519NtruPrimeMlKem768));
        assert!(!kem_policy.accepts(AlgorithmId::X25519));
        assert!(!kem_policy.accepts(AlgorithmId::NtruPrime));

        // Persistence ordering (v2 > v1 despite lower hex ID 0x0A01 < 0x0A02)
        let blob_policy = DowngradePolicy::Minimum(AlgorithmId::SeedBlobV2);
        assert!(blob_policy.accepts(AlgorithmId::SeedBlobV2));
        assert!(!blob_policy.accepts(AlgorithmId::SeedBlobV1));
    }

    #[test]
    fn downgrade_policy_allow_any() {
        let policy = DowngradePolicy::AllowAny;
        assert!(policy.accepts(AlgorithmId::Ed25519));
        assert!(policy.accepts(AlgorithmId::XChaCha20Poly1305));
    }

    #[test]
    fn algorithm_id_display() {
        let s = format!("{}", AlgorithmId::Ed25519Falcon1024);
        assert!(s.contains("Ed25519+Falcon-1024"));
        assert!(s.contains("0x0501"));
    }
}

#[cfg(test)]
mod coverage_tests {
    use crate::algorithm_id::ALL_ALGORITHM_IDS;

    #[test]
    fn exhaustive_every_classifier_total_over_all_ids() {
        assert!(ALL_ALGORITHM_IDS.len() >= 40, "registry should be broad");
        let mut names = std::collections::HashSet::new();
        for &alg in ALL_ALGORITHM_IDS {
            // every classifier must be total — no panics, no empty output
            let be = alg.to_bytes();
            let le = alg.to_bytes_le();
            assert_eq!(be[0], le[1]);
            assert_eq!(be[1], le[0]);
            assert_eq!(u16::from_be_bytes(be), alg as u16);
            let fam = alg.family();
            let var = alg.variant();
            assert_eq!(((fam as u16) << 8) | var as u16, alg as u16);
            assert!(!alg.name().is_empty());
            assert!(names.insert(alg.name()), "duplicate name: {}", alg.name());
            assert!(!alg.primitive().is_empty());
            assert!(!alg.implementation_provenance().is_empty());
            // boolean classifiers: just exercise totality and consistency
            let _ = alg.is_custom();
            let pq = alg.is_pq_hybrid();
            let digest = alg.has_digest_binding();
            assert_eq!(alg.is_hybrid(), pq || digest);
        }
    }

    #[test]
    fn known_primitive_classifications() {
        use crate::algorithm_id::AlgorithmId as A;
        assert_eq!(A::XChaCha20Poly1305.primitive(), "aead");
        assert_eq!(A::ChaCha40.primitive(), "stream-cipher");
        assert_eq!(A::Argon2id.primitive(), "kdf");
        assert_eq!(A::Blake3.primitive(), "hash");
        assert_eq!(A::Shake256.primitive(), "xof");
        assert_eq!(A::Ed25519.primitive(), "signature");
        assert_eq!(A::NtruPrime.primitive(), "kem");
        assert_eq!(A::X25519.primitive(), "key-agreement");
        assert_eq!(A::CPaceDecaf448Shake256.primitive(), "key-agreement");
        assert_eq!(A::ChaCha20Drbg.primitive(), "drbg");
        assert_eq!(A::Poly1305.primitive(), "mac");
        assert_eq!(A::SeedBlobV2.primitive(), "other");
    }

    #[test]
    fn custom_and_hybrid_flags() {
        use crate::algorithm_id::AlgorithmId as A;
        assert!(A::ChaCha40.is_custom());
        assert!(A::NtruPrime.is_custom());
        assert!(!A::XChaCha20Poly1305.is_custom());
        assert!(A::Ed25519Falcon1024.is_pq_hybrid());
        assert!(A::X25519NtruPrimeHqc128.is_hybrid());
        assert!(!A::Ed25519.is_hybrid());
    }

    #[test]
    fn provenance_strings_nonempty_and_distinct_per_family() {
        use crate::algorithm_id::AlgorithmId as A;
        // spot-check provenance is meaningful, not a stub
        assert_ne!(
            A::X25519.implementation_provenance(),
            A::NtruPrime.implementation_provenance()
        );
    }

    #[test]
    fn downgrade_policy_acceptance_semantics() {
        use crate::algorithm_id::{AlgorithmId as A, DowngradePolicy};
        assert!(DowngradePolicy::AllowAny.accepts(A::ChaCha40));
        let min_kem = DowngradePolicy::Minimum(A::X25519NtruPrime);
        assert!(
            min_kem.accepts(A::X25519NtruPrimeHqc128),
            "stronger same-family KEM accepted"
        );
        assert!(min_kem.accepts(A::X25519NtruPrime), "exact floor accepted");
        assert!(!min_kem.accepts(A::X25519), "weaker same-domain rejected");
        assert!(
            !min_kem.accepts(A::Ed25519),
            "different domain rejected even if strong"
        );
        let min_sig = DowngradePolicy::Minimum(A::Ed25519Falcon512);
        assert!(min_sig.accepts(A::Ed448Falcon1024));
        assert!(!min_sig.accepts(A::Ed25519));
        let exact = DowngradePolicy::Exact(A::NtruPrime);
        assert!(exact.accepts(A::NtruPrime));
        assert!(!exact.accepts(A::X25519NtruPrime));
    }

    #[test]
    fn display_includes_name_and_hex_id() {
        let s = crate::algorithm_id::AlgorithmId::NtruPrime.to_string();
        assert!(s.contains("NTRU Prime"), "{s}");
        assert!(s.contains("0x"), "{s}");
    }
}
