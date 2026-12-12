# Stability & Evidence Tiers

**Version:** 0.18.0 · **Status of independent audit:** the v0.14.1 package is frozen & scoped (`AUDIT_PACKAGE.md` + `KidIkaros/vallum-protocol/docs/AUDITOR_RFP.md`), external engagement pending. The additive v0.15.x CPace-decaf448/SHAKE-256 module is draft-vector validated but remains outside the v0.14.1 audit-freeze evidence until explicitly included in a contracted review. The v0.16.0 addition — the experimental feature-gated `atomguard` suite (cryp-prototype SipHash provenance ports and a key-erasing CSPRNG) — is **not part of any production or tiered surface**: it is opt-in-only, carries explicit non-production warnings at the type level, and is excluded from the component matrix below until its documented graduation criteria are met. The v0.17.0 addition — the experimental feature-gated `faest` Tier C leg (VOLE-in-the-head signatures, NIST additional-signatures round 2; unstandardized, no independent audit) and its Ed448+FAEST hybrids — is likewise opt-in-only and excluded from the component matrix below until FAEST is standardized and included in a contracted review.

Production use of cryptographic software is a risk decision. This document
exists so that decision can be made with accurate information rather than a
blanket warning.

## Evidentiary posture

This SDK does not treat standardization-body endorsement — NIST or otherwise —
as evidence of security. The historical record (Dual_EC_DRBG most sharply)
shows endorsement can be neutral or negative signal, and the post-quantum
literature shows security estimates for standardized lattice schemes being
revised *downward* repeatedly after selection (see
`docs/RESEARCH-NOTE-cryptanalysis-evidence.md`). Evidence is ranked here by
independence, not authority:

1. **Public cryptanalysis** — published attempts to break the construction
2. **Independent implementations and differential testing**
3. **Academic security analysis with scrutinized assumptions**
4. **Reference test vectors** — correctness evidence only, whatever the source
5. **Standards endorsement** — not treated as evidence

The custom constructions in this crate are not deviations-from-a-baseline;
they are deliberate expert-guided design decisions (independent cryptographic
consultant; rationale documented per-component in `SECURITY.md` §"Standards
Posture"). NTRU Prime over Kyber, Curve41417 over NIST curves, and hybrid
AND-composition are positions *against* the monoculture, taken on published
cryptanalytic reasoning — the same reasoning the 2026 subexponential lattice
results later corroborated structurally. The honest residual gap is breadth
of scrutiny: one expert's design review, however strong, is not independent
public review. That is what the external audit gate is for.

Each component is assigned an evidence tier:

- **Tier A** — externally validated implementation (audited or battle-tested
  upstream). Risk profile equivalent to mainstream deployments of the same
  primitives.
- **Tier B** — custom implementation, verified byte-exact against
  independent reference test vectors (design-team KAT / RFC vectors — correctness evidence, not endorsement), internally constant-time
  reviewed with timing tests. Residual risk: implementation flaws that
  vectors do not reach (edge cases, composition, side channels internal
  review missed).
- **Tier C** — custom construction or composition, internal evidence only
  (property tests, golden vectors, adversarial tests, fuzz smoke). Residual
  risk: design-level and implementation-level flaws no internal process can
  exclude. **These components are what the external review is for.**

Pre-1.0 upstream cryptographic implementations are conservatively grouped
with Tier C until independent implementation evidence is documented, even
when the underlying algorithm is standardized. That is a statement about the
implementation evidence available to this SDK, not a claim that the upstream
design is custom or weak.

## Component matrix

| Component | Tier | Evidence | Residual risk notes |
|---|---|---|---|
| XChaCha20-Poly1305 AEAD | A | `chacha20poly1305` crate (pinned) | — |
| ChaCha20-BLAKE3 AEAD | A | `chacha20-blake3` crate (pinned) | committing-AEAD variant, non-standard but upstream |
| Argon2id KDF | A | `argon2` crate (pinned) | — |
| Ed25519 / X25519 | A | `ed25519-dalek` / `x25519-dalek` | — |
| SHA-2 / SHA-3 / SHAKE | A | `sha2` / `sha3` crates | — |
| Falcon-512/1024 | A | `falcon-rs` 0.4.0 — port of c-fn-dsa (draft FIPS 206 / FN-DSA), validated against the C reference API (every domain mode + 200 randomized cases); upstream three-pass review (algebraic, adversarial, supply-chain — 2026-11) | vendor review, not an independent audit; 0.4.0 is a format break vs 0.2.x/0.3.x private keys and ships mitigations for the published Falcon SCA break family; ACVP vectors for the draft domain layer still unpublished |
| secp256k1 arithmetic | A | `k256` — fiat-crypto, CT by construction | — |
| NTRU Prime (sntrup761) | B | 100/100 design-team reference KAT byte-exact (`tests/ntru_prime_kat.rs`), CT review, timing tests, fuzz targets | custom implementation; expert review pending |
| Native ChaCha20 / Poly1305 | B | RFC 8439 test vectors in-crate | custom implementation of a standard algorithm |
| Hybrid signing (Ed25519/Ed448 + Falcon) | C | golden vectors, rigorous/adversarial/security test files, proptest | novel composition — H-1 wire-format remediation shipped in 0.8.0 (`HybridEd448Sig` added in 0.14.0); external review pending |
| Ed448 | C | upstream `ed448-goldilocks` implementation exercised through roundtrip, wrong-key/tamper, and format-golden tests | upstream implementation is pre-release; no independent SDK-level review |
| `decaf448` (`0x0609`, RFC 9496) | B/C | RFC 9496 canonical decoding, cofactor-8 clearing, identity rejection, `hash_to_point`, DH roundtrips (`tests/decaf448.rs`) over `ed448-goldilocks` | wrapper + upstream pre-release `ed448-goldilocks`; in Phase 1 audit scope |
| CPace-decaf448/SHAKE-256 (`0x060B`, draft-irtf-cfrg-cpace-21) | B/C | Complete draft Appendix B.4 KATs, Appendix A encoding vectors, invalid-input abort vectors, wrong-password non-oracle and error-shape tests (`tests/cpace.rs`) over `decaf448`/SHAKE-256 | custom protocol composition over upstream pre-release `ed448-goldilocks`; draft protocol, external review pending |
| Zero-lattice hybrid signing (Ed448 + SLH-DSA-128s/128f) | C | 20 integration tests (`tests/ed448_slhdsa_hybrid.rs`), fixed-size serialization and single-leg forgery rejection suites | novel composition introduced in 0.12.0/0.13.0; external review pending |
| Zero-lattice hybrid signing (Ed448 + SLH-DSA-192s/192f/256s/256f) | C | mirrors of the 128s/f suites (`tests/ed448_slhdsa_hybrid.rs`): roundtrip, single-leg forgery rejection, H-1 replay resistance, hedged mode, fixed-size serialization, cross-set non-interoperability | additive category-3/5 escalation of the 0.12.0/0.13.0 composition; external review pending |
| SLH-DSA-128f/128s | C | upstream `slh-dsa` implementation exercised through deterministic, wrong-key/tamper, size, and hedged-mode integration tests | optional pre-release RustCrypto dependency; no independent SDK-level review |
| SLH-DSA-SHAKE-192s/f/256s/f (FIPS 205 categories 3 and 5) | C | upstream `slh-dsa` exercised per set through deterministic, wrong-key/tamper, size (cross-checked against FIPS 205 Table 2) and hedged-mode integration tests | optional pre-release RustCrypto dependency; no independent SDK-level review |
| HQC-128 / hybrid KEM suites `0x0004`/`0x0006`/`0x0007` | C | upstream `hqc-kem` implementation, deterministic/random roundtrips, implicit-rejection and frozen hybrid-combiner vectors (`tests/decaf448.rs` for `0x0007`) | optional pre-release RustCrypto dependency plus custom dual-KDF combiner; in Phase 1 audit scope |
| ML-KEM-768 / hybrid KEM suites `0x0002`/`0x0003` | C | upstream `ml-kem` implementation exercised through hybrid roundtrip and frozen-vector tests | optional pre-1.0 RustCrypto dependency plus custom combiner; external review pending |
| Ed41417 (Curve41417) ECC | C | internal test vectors | custom ECC — highest-risk component in the crate |
| EC-Schnorr composition | C | Fiat-Shamir over audited `k256` arithmetic | composition itself unreviewed |
| ChaCha20-DRBG | C | statistical validation, entropy tests | custom DRBG construction |
| Seed blob / compressed container | C | golden vectors, format registry, fuzz targets for deserialization | persistence format (`ORGB` v2) |
| Reed-Solomon sharding | C | property tests, branchless GF arithmetic | custom implementation |
| Memory handling (mlock/zeroize) | C | documented unsafe sites, zeroize-on-drop | `unsafe` code — Rust/unsafe reviewer item |
| Entropy analysis (statistical + structural) | C | size-aware derived thresholds, pooled validation methodology | statistical tooling, not a security boundary |
| Seed generation chains | C | deterministic-under-injected-entropy tests, structural validation of pooled output | custom two-round hash chains |

## Process evidence

- Hundreds of library tests plus integration/proptest/fuzz-like/adversarial/timing
  suites, all green
- CI covers fmt, clippy, docs, MSRV, sanitizers, and fuzz smoke; exact job count
  is defined by `.github/workflows/`, not this document
- Constant-time review (Phase 12.1) complete: all `CT-REVIEW` marks swept,
  timing tests for NTRU Prime encapsulate/decapsulate
- Wire formats pinned by golden-vector tests; algorithm IDs versioned
  explicitly (`src/algorithm_id.rs`) — formats follow semver
- Supply chain: `cargo audit` + `cargo deny` clean, dependencies pinned

## What is NOT yet done

1. **Independent cryptographic review** of Tier C constructions (audit
   package prepared; reviewer not yet commissioned)
2. **Published audit findings and disposition**
3. Sustained fuzzing beyond CI smoke (infrastructure-dependent)

Until items 1–2 are complete, Tier C components should be treated as
unreviewed cryptographic research — which is a statement about evidence,
not about the quality of the engineering.

## Cryptographic inventory (CBOM)

A CycloneDX 1.6 Cryptographic Bill of Materials is generated from the
`AlgorithmId` inventory — the single source of truth in `src/algorithm_id.rs`:

```
cargo run --bin cbom > cbom.json
```

All 57 algorithm assets are classified by primitive, implementation platform,
execution environment, and provenance (custom vs external). A unit test pins
the inventory count (`cbom.json`) so new variants cannot ship without CBOM coverage. (For
context: none of the seven PQC libraries audited in arXiv:2605.17061 shipped
cryptographic discovery/inventory tooling.)
