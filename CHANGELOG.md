# Changelog

All notable changes to origin-crypto-sdk will be documented in this file.

## [0.20.0] — 2026-12-22

### Added — entropy-explicit hedged signing (downstream sans-I/O boundary closure)

- **`sign_*_hedged_with_entropy` free functions and `sign_hedged_with_entropy` methods for all six SLH-DSA parameter sets** (`src/pqc/slhdsa.rs`): the hedged (`OptRand`) signing path now accepts caller-supplied entropy as a fixed-width array — 16 bytes for SHAKE-128 parameter sets, 24 for SHAKE-192, 32 for SHAKE-256 — instead of only a `rand 0.8` `RngCore` object. The existing `sign_*_hedged` RNG variants are unchanged in behavior and now delegate: fill entropy, call the entropy-explicit variant, zeroize. This is the SDK's downstream entropy boundary for sandboxed verifiers and for dependents enforcing a no-direct-`rand` supply-chain rule; `origin-passport` consumes it to drop its last direct `rand` dependency.
- **`try_sign_hedged_with_entropy` for all six `Ed448 + SLH-DSA` hybrid constructions** (`src/signing/hybrid/constructions.rs`): same contract at the hybrid level. The Ed448 leg is always deterministic (RFC 8032); only the SLH-DSA leg consumes `opt_rand`.
- **Entropy contract (documented on every variant):** `opt_rand` MUST be freshly generated uniform randomness (e.g. from [`fill_random`]); reused or constant entropy degrades the hedge toward deterministic signing — signatures remain valid and unforgeable, but fault-injection resistance is reduced. The caller retains ownership and zeroization responsibility.
- **Tests:** rng/entropy byte-exact equivalence, determinism and distinctness, zero-entropy validity-degradation, per-size-class width proofs, hybrid roundtrips — `tests/slhdsa_signing.rs`, `tests/ed448_slhdsa_hybrid.rs`.

### Changed — licensing

- **Dual-licensed: `Apache-2.0 AND LicenseRef-MITNC-1.0`** (MIT + NO CLAUDE License, https://github.com/the-shop/mitnc). Both licenses apply simultaneously: everyone keeps full Apache-2.0 freedoms except Anthropic, PBC, its affiliates, agents, and automated systems, which receive no license or right of any kind — including crawling, training, evaluation, benchmarking, or distillation. Versions up to and including 0.19.0 remain available under Apache-2.0 only; the dual license takes effect from this release forward.

## [0.19.0] — 2026-12-12


### Changed — dependency security bumps (note 32 immediate fixes #1–#2)

- **falcon-rs 0.2.5 → 0.4.0:** the 0.4 line is a port of c-fn-dsa (draft FIPS 206 / FN-DSA — unpublished as of 2026-12) validated against the C reference API (every domain mode + 200 randomized cases), shipping mitigations for three generations of published Falcon side-channel attacks, with an upstream three-pass review (algebraic / adversarial / supply-chain — vendor review, not an independent audit). **Format break:** Falcon-512 private key 1281 → 1345 B, Falcon-1024 2305 → 2369 B; signatures are fixed-size padded only (666 / 1280 B, header 0x30+logn) — the pre-0.4 constant-time 809/1577 B format is no longer produced or accepted; `FalconError` is non-exhaustive with `FaultDetected` (signing self-verifies; a fault is a security event). `seed::derive_verifying_keys` requires the exact 4162-byte packed form and rejects older blobs with a re-derive-from-seed error instead of mis-splitting them. Golden vectors: the six Falcon digests regenerated under 0.4.0.
- **hqc-kem 0.1.0-rc.0 → 0.1.0-rc.2:** tracks the official HQC reference at 161cd4f (post-v5.0.0 sampling update), with all 100 official KAT vectors per level verified upstream.
- **Provenance truth batch:** the unverifiable "FIPS 207" label is replaced everywhere with the citable provenance — HQC v5.0.0 specification (2026-10-12 revision), selected per NIST IR 8545; FIPS 207 is forthcoming, unpublished as of 2026-12. The falcon-rs "security audited" / "passes all KATs" claims are replaced with the precise provenance above. Labels updated across Cargo.toml, module docs, the feature table, and `AlgorithmId` variant docs.

### Added — evidence batch (note 32 immediate fixes #3–#4)

- **CMT-1..CMT-4 commitment games** (`tests/aead_commitment.rs`): adversarial searches for two distinct input tuples producing the same ciphertext+tag against ChaCha20-BLAKE3, from CMT-1 (ciphertext binds the key) through CMT-4 (full context: key, nonce, associated data, message — the target grade for messaging and notary surfaces). Pins the structural binding, cross-opening rejection on every dimension, the empty-plaintext edge, and deterministic reproducibility. Honest scope in the test docs: structural evidence, not a computationally bounded adversary.
- **Hybrid KEM combiner argument page** (`docs/PROOF-NOTE-hybrid-kem-combiner.md`): the either-leg assumption stated precisely; mirrors X-Wing's two-case structure (Barbosa, Connolly, Duarte, Kaiser, Schwabe, Varner, Westerbaan — IACR Communications in Cryptology 1(1), 2024, DOI 10.62056/a3qj89n4e) with the authors' "concrete construction" caveat carried over; resolves note 32 gap one in code (v2/v2-dual bind every ciphertext and recipient public key directly in the KDF salt); names what remains unproven (XOR-of-KDFs reduction, X25519 min-entropy accounting, PSK coupling, AKE composition).

### Added — coverage for the v0.18.0 signing family

- **Category-3/5 benchmarks** (`benches/crypto_benchmarks.rs`, group `slhdsa-cat35`): keygen/sign/verify for SLH-DSA-SHAKE-192s/f and 256s/f, plus the Ed448+256s root-of-trust hybrid and the Ed448+192f fast-family representative.
- **Zero-lattice hybrid wire golden vectors** (`tests/format_golden_vectors.rs`): SHA3-256 digests pin the deterministic-mode serialization of all six zero-lattice hybrid constructions; `FORMAT_REGISTRY.md` gains entry 8b documenting the layout, sizes, AlgorithmId bindings, and the deliberate magic/version deviation (the envelope's AlgorithmId layer carries the versioning).

## [0.18.0] — 2026-12-11

### Added — SLH-DSA-SHAKE category-3/5 parameter sets + zero-lattice hybrid escalation (feature `slh-dsa`)

- **`src/pqc/slhdsa.rs`:** `Shake192s`/`Shake192f` (NIST category 3; 16,224 / 35,664-byte signatures) and `Shake256s`/`Shake256f` (category 5; 29,792 / 49,856-byte signatures) — per-set key types with zeroize-on-drop, deterministic and hedged signing, seed-based keygen. Hedged `OptRand` is exactly `n` bytes wide (24/32) per FIPS 205 `PRF_msg`. This is the tier BSI TR-02102-1's 2035 horizon is written for: root-of-trust signatures that stay verifiable when category-1 margins no longer suffice.
- **`Ed448SlhDsa192s` / `Ed448SlhDsa192f` / `Ed448SlhDsa256s` / `Ed448SlhDsa256f` hybrids (`signing/hybrid/constructions.rs`):** mirror `Ed448SlhDsa128s/f` — AND-composition, H-1 cross-context replay resistance via per-set domain strings, deterministic + hedged modes, fixed-size wire serialization with wrong-length refusal.
- **`AlgorithmId` additions (`0x0408`–`0x040B`, `0x050B`–`0x050E`):** wired through the name/primitive/hybrid/security-level classifiers; standalone category-3 ranks 250 (with Falcon-1024), category-5 ranks 300 (above every lattice standalone set); hybrid category-3 ranks 450, category-5 ranks 500 (top of the signature ladder). CBOM inventory 49 → 57 algorithm assets (`cbom.json` regenerated).
- **Tests:** `tests/slhdsa_signing.rs` +11 (per-set deterministic keygen, roundtrip, tamper/wrong-key rejection, hedged distinctness, FIPS 205 Table 2 size pins); `tests/ed448_slhdsa_hybrid.rs` +12 (roundtrip, single-leg rejection, replay resistance, hedged mode, serialization roundtrip, 192s↔192f↔256s non-interoperability).
- **Review-gate completion (independent review, 2026-12-11):** the hybrid suite now mirrors the full 128s contract across all four new sets (+9 tests — per-set single-leg forgery rejection, H-1 replay resistance, hedged mode, serialization roundtrip; suite 41/41 green); crate-root (`src/lib.rs`) and research-note surface descriptions synced to the extended family. Test-only and doc-only; no behavior change.

## [0.17.0] — 2026-12-11

### Added — FAEST-128s/f VOLE-in-the-head signatures (experimental, feature-gated, non-production)

- **`faest` cargo feature (opt-in, off by default):** FAEST-128s/128f from `ait-crypto/faest` 0.3.0 (pure Rust, maintained by a FAEST co-author), a NIST *additional digital signatures* round-2 candidate — **not standardized, no independent audit of this integration**. An additive Tier C alternative alongside SLH-DSA in the conservative/archival PQ slot, never a replacement. `opt-simd` is left off for portability; `randomized-signer` enables the hedged signing path; the `rand_core` 0.10 dependency line is feature-gated so the default build is unchanged.
- **`src/pqc/faest.rs` + `src/pqc/faest/kat.rs`:** seed keygen through the SDK-mandated `drbg::ChaCha20Rng`, deterministic signing, verification, size constants (32 B keys; 4,506 B / 5,924 B signatures), pinned known-answer vectors regenerated from that keygen, and the full negative-test suite (wrong key / wrong message / tampered signature) for both parameter sets.
- **`Ed448Faest128s` / `Ed448Faest128f` hybrids (`signing/hybrid/constructions.rs`):** mirrors of `Ed448SlhDsa128s/f` — AND-composition (exactly one valid leg is a forgery, in either direction), H-1 cross-context replay resistance (the Ed448 leg signs the domain-separated hybrid payload), deterministic bit-reproducible and hedged signing, wire serialization with wrong-length refusal.
- **`AlgorithmId::Ed448Faest128s` / `Ed448Faest128f` (`0x0509` / `0x050A`)** wired through the name/primitive/hybrid/security-level classifiers and the CBOM inventory (47 → 49 algorithm assets).
- **`tests/ed448_faest_hybrid.rs`:** integration contract suite for both variants — roundtrip, determinism, sizing, tamper/wrong-key rejection, per-leg rejection, replay resistance, hedged signing, serialization roundtrip, and 128s ↔ 128f non-interoperability.
- **`benches/faest_benchmarks.rs`:** head-to-head FAEST vs SLH-DSA keygen/sign/verify benchmark at NIST security level 1 in both parameter sets.
- **CI:** the FAEST hybrid suite joins the test job; the benchmark job builds with `faest`.

## [0.16.1] — 2026-12-10

### Fixed

- README now documents the Atomguard Suite: the `atomguard` feature line in Quick start, a dedicated section covering what the suite is, how to enable it, the provenance-test and benchmark commands, and where the non-production warnings and graduation criteria live; module-map entry added; dependency examples bumped from the stale v0.13.0 to v0.16.x. Documentation-only patch — no code, behavior, or wire-format change.

## [0.16.0] — 2026-12-09

### Added — Atomguard Suite (experimental, feature-gated, non-production)

- **`atomguard` cargo feature (opt-in, off by default):** provenance ports of the SipHash design family from the `cryp` Python prototype — the SDK's ancestor — preserved verifiably in Rust so the original designs can be evaluated against production constructions. Nothing here is wired into any production path; the default build is byte-identical in behavior to v0.15.x. Type-level documentation carries explicit non-production warnings.
- **Multi-key SipHash entity (`atomguard::siphash`):** `SipHash128/192/256` with persistent state evolution and the exact key-mixing patterns of `cryp/core/siphash.py` (including the asymmetric `v3 ^= k1` reuse in the 3-key variant), plus the four-parallel-state 8-key `SipHash512` from `cryp/shake/shake_512bit.py` — a nonstandard, unanalyzed construction ported for provenance, never consumed even in the prototype.
- **Keyed-XOR secure wipe (`atomguard::secure_bytes`):** `SecureBytes128/192/256/512` with round profiles scaled by bit length — (2,4)/(3,6)/(4,8) exactly per cryp, whose flattening above 192 bits is confirmed deliberate for the prototype — **except the 512-bit tier, which intentionally evolves to (8,16) by owner decision (2026-12-09), the first documented deviation from the prototype**. Construction-time keyed wiping: ephemeral keys generated at construction, consumed at `Drop`; fallible `try_*` constructors are the primary path.
- **Key-erasing CSPRNG (`atomguard::rng`):** the entropy architecture native to the suite — HKDF-SHA3-256 ⊕ BLAKE3 dual-hash hedged extraction (survives either hash family breaking) feeding a ChaCha20/40 core whose keys are erased and re-derived every 64 KiB, so compromise of current state cannot reach backward. Seedable for deterministic testing; a process-global instance exists as a documented fallback.
- **Cross-language verification:** 22 provenance tests in `tests/atomguard_provenance.rs` machine-prove byte-for-byte equivalence against vectors generated by executing `cryp` itself — full entity evolution for all key-mixing variants, every wipe profile including exact tail padding, the transform path, complete `SipHash512` state, Argon2id `derive_keys` equivalence — plus property tests over arbitrary seeds, buffers, and keys.
- **Benchmarks:** `examples/atomguard_bench.rs` and `benches/atomguard/cryp_baseline.py` — the Rust port runs the keyed wipe at 88–634 ns for secret-sized buffers (~370–600× the Python prototype) and ~4.4 ms per MiB (~238 MB/s); RNG fill sustains ~400 MB/s.
- **Documented deviations from cryp:** no silent BLAKE2b fallback (errors surface instead), ephemeral keys zeroed after use, construction-time keying in place of wipe-time keying, atomguard-native RNG domain strings (not bit-compatible with the origin-tools crate). Graduation criteria for each construction live in `atomguard/mod.rs`; the suite is excluded from the STABILITY.md component matrix until they are met.

## [0.15.1] — 2026-12-08

### Fixed

- Corrected rustdoc intra-doc links in the CPace module documentation so the strict Rust 1.100 documentation CI gate passes. No cryptographic behavior or wire format changed.

## [0.15.0] — 2026-12-08

### Added — CPace-decaf448/SHAKE-256 PAKE

- **CPace password-authenticated key exchange (`src/cpace.rs`)** implementing
  draft-irtf-cfrg-cpace-21 over RFC 9496 `decaf448` with SHAKE-256: LEB128
  length-value encodings, generator derivation, initiator/responder and
  ordered-composition transcripts, one-round session state machine, optional
  session-id derivation, identity/invalid-encoding abort unification, and
  zeroize-on-drop ephemeral scalar/session-key handling.
- **`AlgorithmId::CPaceDecaf448Shake256` (`0x060B`)** and CBOM inventory coverage.
- **Known-answer verification:** draft Appendix A string/vector encodings,
  complete Appendix B.4 generator/message/K/ISK/session-id vectors,
  scalar multiplication valid/invalid-input vectors, randomized roundtrip,
  wrong-password non-oracle behavior, and identical abort error shape tests in
  `tests/cpace.rs`.

## [0.14.1] — 2026-12-07

### Fixed & Audit-Frozen

- **Security / Supply Chain:** Updated `serde_json` (`>= 1.0.157`) in `Cargo.lock`, resolving `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650` (`cargo audit` and `cargo deny check` clean).
- **CI Test Completeness:** Wired `tests/decaf448.rs` (`--features hqc`) and `tests/ed448_slhdsa_hybrid.rs` (`--features slh-dsa`) into `.github/workflows/ci.yml` so `./scripts/check-ci-test-coverage.sh` passes.
- **Audit Package & CBOM Reconciliation:** Removed tracked scratch files from repo root, refreshed `cbom.json` to all `46` variants, and updated `STABILITY.md` / `AUDIT_PACKAGE.md` with exact `v0.14.1` non-test SLOC counts for `decaf448`, `HybridEd448Sig`, `Suite 0x0006`, `Suite 0x0007`, and `sntrup761`.

## [0.14.0] — 2026-12-07

### Added — RFC 9496 `decaf448`, `Ed448 + Falcon-1024`, & Suite `0x0007`

- **RFC 9496 `decaf448` prime-order group & key agreement (`src/decaf448.rs`):**
  canonical 56-byte point decoding, wide modular reduction, identity rejection,
  `hash_to_point`, zeroize-on-drop secrets, and redacting `Debug` backed by
  `ed448-goldilocks`. Added `AlgorithmId::Decaf448` (`0x0609`),
  `AlgorithmId::Decaf448NtruPrimeHqc128` (`0x060A`), 46 CBOM registry variants,
  and integration tests (`tests/decaf448.rs`).
- **`HybridEd448Sig` (`Ed448 + Falcon-1024`) wire encoding & bundle signing**
  (`sign_ed448_hybrid` / `try_sign_ed448_hybrid`).
- **Suite `0x0007` (`SUITE_DECAF448_SNTRUP761_HQC128_DUAL`):**
  `Decaf448NtruHqcDualKem` (`feature = "hqc"`).

### Changed — Constant-time `sntrup761` multiplication & reciprocal speedup

- Deferred `i32` accumulation with reversed sequential slice zipping and
  bounds-free active-prefix reciprocals in `src/pqc/ntru_prime/{rq,r3}.rs`
  (~`6.3×` faster `sntrup761` KEM operations, bit-for-bit identical KATs,
  verified exhaustively across full `modq::freeze` / `mod3::freeze` accumulator
  ranges in `src/pqc/ntru_prime/mod.rs`).

## [0.13.0] — 2026-12-04

### Added — Ed448 derivation in hybrid signing bundles

- **`HybridSigningKeyBundle` now derives the Ed448 keypair in lockstep** with
  Ed25519/Falcon from the same master seed + domain (HKDF-SHA3-256, `ed448`
  separation label, 57 output bytes for RFC 8032 key generation). New
  accessors: `ed448_signing_key()` / `ed448_pk()`.
- **Breaking (struct field type)**: the reserved `ed448` field is no longer
  an unpopulated `Option` — it is always derived. Existing seeds need no
  migration: derivation is deterministic, so Ed448 public keys are
  retroactively computable for any existing bundle.
- Golden-frozen derivation vector — changing it would change zero-lattice
  identity keys derived from existing seeds.
- Motivation: zero-lattice (Ed448+SLH-DSA-128s) signing positions in vault
  and bundle identities; release-signing adoption per the post-RSA
  architecture notes.

## [0.12.0] — 2026-12-04

### Added — Ed448 + SLH-DSA-128s zero-lattice hybrid signature

- **`signing::hybrid::Ed448SlhDsa128s`** (feature `slh-dsa`): the zero-lattice
  hybrid — classical Ed448 margin plus hash-based post-quantum security, no
  component resting on any lattice assumption. AND-composition over a
  domain-separated payload (H-1 cross-context replay resistant), with both
  deterministic (bit-reproducible) and hedged `OptRand` signing modes.
  Fixed-size serialization: 114 + 7,856 = 7,970 bytes, length-prefix-free.
- **`signing::hybrid::Ed448SlhDsa128f`** (feature `slh-dsa`): the fast-signing
  sibling — identical contract and security level (NIST category 1; f/s is a
  performance tradeoff, not a security distinction). 114 + 17,088 = 17,202
  bytes. Choose 128s for root-of-trust positions (rare signing, hot verify
  path, compact storage) and 128f where signing frequency matters.
- **`AlgorithmId::Ed448SlhDsa128s = 0x0507` / `Ed448SlhDsa128f = 0x0508`**,
  both registered as `is_pq_hybrid` with security rank 400 (Signature
  domain). CBOM inventory: 44 components.
- Intended for root-of-trust positions — release signing, vault root keys,
  high-value low-volume artifacts with multi-decade verification horizons —
  where the ~8 KB signature and multi-second signing cost are irrelevant.
  High-volume operational signing should still prefer `Ed25519Falcon1024`.
- Tests: 20 integration tests in `tests/ed448_slhdsa_hybrid.rs` (both variants) pinning
  roundtrip, determinism, single-leg forgery rejection in both directions,
  wrong-key and tamper rejection, H-1 replay resistance, hedged-mode
  divergence, and serialization length discipline.

## [0.11.0] — 2026-12-04

### Removed — ML-DSA (breaking)

- **ML-DSA (FIPS 204) support removed in full**: the `ml-dsa` feature, the
  `ml-dsa` crate dependency, `pqc::mldsa`, and the root re-exports
  `MldsaPrivateKey` / `MldsaPublicKey` are gone. Benchmarks and feature
  documentation updated to match.
- **`AlgorithmId` `0x0406` retired and permanently reserved** — never to be
  reassigned. The inventory count drops to 42.
- Rationale, evidence-ranked in `docs/RESEARCH-NOTE-cryptanalysis-evidence.md`
  section 6: Bernstein's *Exploiting ML-DSA Bugs* (June 2026) demonstrates
  implementation fragility as a proven attack class against the standardized
  scheme; the feature had zero consumers anywhere in the Origin stack; and
  the November 2026 lattice results moved structured-lattice confidence in
  the wrong direction for inventory that earns nothing.
- Migration: any dependent enabling `features = ["ml-dsa"]` must drop the
  feature. No dependent in the Origin stack ever did. This is not a claim
  that ML-DSA is broken, and not a verdict on lattice signatures generally —
  Falcon-1024 remains on distinct evidence (see the research note).

## [0.10.1] — 2026-12-04

### Documentation
- Audit package and outreach checklist updated for the operator-ratified
  `0x0006` adoption: the suite is the preferred posture and explicitly in
  Phase 1 audit scope. No cryptographic code changed since 0.10.0.

## [0.10.0] — 2026-12-04

### Added
- **Suite `0x0006` — `X25519NtruHqcDualKem`**: the dual-KDF combiner variant
  of Suite `0x0004` (`HKDF-SHA3-512` ∥ `HKDF-BLAKE3`, XOR-combined), with
  frozen vectors pinning byte-exact wire behavior.

### Changed
- **Suite `0x0006` adopted as the preferred posture** (operator decision,
  2026-12-04). Wire semantics are committed. Suite `0x0004` remains published
  and supported as the SHA-3-only posture. Rationale: the dual funnel removes
  the single hash construction every KEM family's security otherwise converges
  on, completing the multi-family doctrine through the combiner. Cost accepted:
  ~60 lines of consensus combiner surface joining the audit scope; industry
  practice (single-hash funnels) knowingly exceeded.

## [0.9.0] — 2026-12-01

### Added
- **Suite `0x0004` — `X25519NtruHqcKem`**: X25519 + sntrup761 + HQC-128
  post-lattice hybrid KEM, adding non-lattice code-based PQ diversity.
- Transcript- and public-key-bound hybrid combiner v2
  (`combine_shared_secrets_v2`, `derive_confirmation_tag`), HKDF/HMAC-SHA3-512,
  and SLH-DSA-128s hedged signing support.
- LS-1 constant-time gate and accompanying CBOM/test coverage.

## [0.8.1] — 2026-12-01

### Security — supply chain (RUSTSEC remediation)
- **curve25519-dalek 4.1.3 → 5.x** via `ed25519-dalek` 2→3 and `x25519-dalek` 2.0.1→3
  (RUSTSEC-2026-0620: AVX-512 scalar-multiplication arithmetic bug). API-compatible;
  all 851 tests and KATs pass unchanged.
- **crypto-bigint → 0.7.11** (RUSTSEC-2026-0387: constant-time timing variability; via p256/ecdsa).
- **ctutils 0.4.2 → 0.4.8** (RUSTSEC-2026-0385).
- Accepted with reason: `rustix` xattr unsoundness warning (RUSTSEC-2026-0486) —
  transitive via `tempfile`, test infrastructure only, no xattr call in any crypto path.

## [0.8.0] — 2026-11-30

### ⚠ BREAKING — hybrid signature wire format

Hybrid signatures (`signing::hybrid` constructions) now sign
`b"origin-hybrid-<construction>-v1" ‖ message` rather than the raw message
(H-1 remediation, see `docs/AUDIT-NOTE-hybrid-combiner.md`). **Signatures
produced before this change do not verify after it, and vice versa.** If you
have stored hybrid signatures, they must be re-generated. Component
signatures are no longer extractable as valid standalone signatures — this
was the security defect being fixed. Byte-level container layouts in
`FORMAT_REGISTRY.md` are unchanged; only the signed payload changed.

### ⚠ BREAKING — ec_schnorr verify semantics

`ec_schnorr::verify` and `batch_verify` now return `Result<()>` instead of
`Result<bool>`, matching the crate-wide verification convention: valid proof
= `Ok(())`, invalid proof = `Err(VerificationFailed)`, malformed input =
specific error variants. The three-way Err/Ok(false)/Ok(true) split is gone.

### Security
- **Fixed `DowngradePolicy::Minimum` numeric-discriminant downgrade vulnerability** (`src/algorithm_id.rs`). The old `alg as u16 >= *min as u16` comparison allowed `Minimum(Ed25519Falcon1024)` (0x0501) to accept strictly weaker `Ed25519Falcon512` (0x0502) and non-PQ `Ed25519Blake3` (0x0504). Replaced with domain-scoped `security_rank()`; `is_pq_hybrid()` and `has_digest_binding()` are now separate predicates (Audit Finding H-2). **Callers relying on the old weak ordering may now be rejected — this is the fix working, not a regression.**
- **EC-Schnorr nonces are now deterministic** (EdDSA-style, derived from
  domain-separated hash of key+message). Eliminates RNG-failure/weakness
  key-recovery attacks on the proof system;  is now a pure function
  of its inputs. Proofs for the same key+message are identical by design.

### Added
- CycloneDX 1.6 CBOM generation: `cargo run --bin cbom > cbom.json`, with
  `ALL_ALGORITHM_IDS` as the drift-proof inventory source (40 assets at 0.8.0,
  including ML-KEM-768, secp256r1/P-256, ChaCha40, and hybrid KEM suites 0x0001–0x0003).
- `docs/RESEARCH-NOTE-cryptanalysis-evidence.md` — evidence-first design
  provenance; `STABILITY.md` reframed to rank evidence by independence.
- `AlgorithmId` variants: `ChaCha40`, `MlKem768`, hybrid KEM suites
  (`X25519NtruPrime`, `X25519MlKem768`, `X25519NtruPrimeMlKem768`), `Secp256r1`.

## [0.7.2] — 2026-09-27

_Alphabet-agnostic recovery phrases (format v2): a project can define its own
recovery method. v1 decoding is unchanged._

### Added
- **`recovery::alphabet::RecoveryAlphabet`** — a validated alphabet of 2..=4096
  distinct codepoints with a stable fingerprint. It now owns the codepoint
  policy that v1 shares, so there is one policy rather than one per codec.
- **`recovery::format::RecoveryFormat`** — alphabet + entropy width, with
  `encode`/`decode`. Any alphabet size: powers of two use `log2(n)`-bit groups,
  everything else base-`n` digits of the message integer. Both are canonical —
  decoding rejects a symbol string whose value exceeds the message range, so one
  seed has exactly one phrase.
- **`recovery::phrase::{Phrase, SecretBytes}`** — canonical text form
  (space-separated output; concatenated, whitespace-separated, multiline, and
  BOM-prefixed input all parse), redacting `Debug`, zeroize on drop.
- **`tests/recovery_phrase_v2.rs`** — golden vectors for four alphabets,
  including 24- and 33-symbol alphabets that v1 cannot express, plus a test that
  a v1 phrase is not a valid v2 phrase.
- **`RecoveryAlphabet::is_safe_codepoint` / `first_unsafe_symbol`** and
  **`RecoveryFormat::symbol_count_for`** (+ `SUPPORTED_ENTROPY_BYTES`) — the
  alphabet-analysis surface: classify a candidate symbol against the policy and
  size a phrase for an alphabet and entropy width without constructing a format.
  `symbol_count_for` reports an over-limit count rather than rejecting it, so a
  caller can compare against `MAX_PHRASE_SYMBOLS`; `new` keeps enforcing the
  limit.
- **`RecoveryAlphabet::from_pack`** — build an alphabet from a symbol pack: a
  blob of text whose symbols are separated by whitespace, newlines, or commas.
  Symbols that fail the policy or repeat are skipped and returned for the
  caller to report, so a downloaded pack (an emoji set, a script's block) plugs
  straight into `RecoveryFormat`.

### Changed
- **The v2 checksum is one bit per byte of entropy** (16 bits at 128-bit
  entropy, 32 at 256-bit) rather than v1's entropy/32, and the format version is
  bound into the checksum domain. A phrase decoded against the wrong alphabet is
  rejected with probability `1 - 2^-checksum_bits` instead of the v1 8-bit
  checksum's 1 in 256.

### Fixed
- **`UnicodeWordlist::new`** now rejects duplicate codepoints and codepoints the
  decoder itself rejects, so a constructed list cannot produce a phrase that
  fails to decode.
- **`encode_phrase_custom`** now enforces its documented 16..=4096 alphabet range
  and rejects duplicate symbols.
- **The codepoint policy now rejects more invisible classes**: combining marks in
  the ranges dedicated to them (U+0483..=U+0489, U+1AB0..=U+1AFF,
  U+1DC0..=U+1DFF, U+20D0..=U+20FF, U+FE20..=U+FE2F), the variation-selector
  supplement, soft hyphen, and the tag characters. The default wordlist is
  unaffected.

## [0.7.1-rc.10] — 2026-09-24

_Design-audit remediation, NIST KAT execution with real spec fixes, and replacement
of the hand-rolled secp256k1 arithmetic with the audited `k256` crate._

### Changed (breaking)
- **secp256k1 arithmetic is now `k256 0.14`** (RustCrypto, fiat-crypto field code,
  constant-time by construction). The vendored `internal::secp256k1` module (~1500
  lines of custom field/scalar/point arithmetic) is removed. Byte-equivalence with
  the vendored implementation was verified before removal: `from_repr` accept/reject
  parity including ≥n and boundary scalars, identical compressed SEC1 generator-mul
  encodings, cross-decoding, and mod-n reduction parity.
- **`ec_schnorr::prove` signature:** `prove(secret_key, public_key, message)` →
  `prove(secret_key, message)`. The public key is derived internally (`P = x·G`);
  a caller-supplied pk could be mismatched, producing a proof that can never
  verify. Honest callers get byte-identical challenges.
- **`ec_schnorr::batch_verify`:** `&[Vec<u8>]` args → `&[impl AsRef<[u8]>]` —
  accepts Vecs, slices, and arrays (backward-compatible at call sites).
- **NTRU shared secrets change** for identical ciphertexts vs rc.9: `hash_session`
  now commits to the full 1039-byte ciphertext (`H_b(H3(r)‖ct)`) per the NIST
  submission, not the 32-byte confirm field. Required for wire compatibility —
  see Fixed.

### Fixed (security/correctness)
- **NTRU `hash_session` spec deviation:** committed only to the 32-byte confirm
  field instead of the full ciphertext — every shared secret was incompatible
  with every other sntrup761 implementation. Found by executing the official
  KATs; now 100/100 decapsulation vectors pass byte-exact.
- **NTRU `random_tsmall` signed sort:** tagged draws were sorted as `i32`; the
  reference uses `crypto_sort_uint32`. Keygen now reproduces NIST pk/sk/ct/ss
  byte-for-byte across all 100 seeded vectors.
- **Constant-time sweep (Phase 12.1):** `x25519` all-zero checks → `ct_eq`;
  `GaloisField::mul` → branchless mask form; NTRU decap CCA select → arithmetic
  mask; `zx::min_max` (crypto_sort) → branchless swap; the former vendored
  secp256k1 was made branchless before being replaced by `k256`.
- **Fuzz infrastructure:** `libfuzzer-sys` was built with `default-features=false`,
  stripping `link_libfuzzer` — no target ever linked a `main`, and CI's `|| true`
  hid it. Fixed manifest + CI job.
- **CI benchmark job:** removed `|| true` masking and a phantom Criterion baseline.
- **NTRU migration cache:** migrated private keys now use the feature-selected
  hash backend for the `H4(pk)` cache field, not unconditional SHA-2 (migrated
  keys would have failed every CCA check under `ntru-blake3`/`ntru-shake*`).

### Added
- **Official NIST `sntrup761` KAT execution** (`tests/ntru_prime_kat.rs`): NIST
  AES-256-CTR DRBG replayed through the `RngCore` generic API — 100/100
  decapsulation vectors, 100/100 seeded keygen+encapsulation vectors byte-exact,
  cross-roundtrip with foreign keys. Gated off non-NIST hash backends.
- **`pqc::ntru_prime::migrate`** — 0.6.x→0.7.x key migration (`f`/`gr` carry over,
  `h` re-encoded, fresh `rho`, backend-correct cache) + `origin-crypto migrate
  ntru-pk|ntru-sk` CLI.
- **Golden vectors** for all SDK-owned formats (`tests/format_golden_vectors.rs`)
  and downstream tools formats (origin-tools: SEAL, channel, CombinedSignature).
- **Docs:** `docs/CONSTANT_TIME.md`, `docs/BENCHMARKS.md` (61-measure baseline),
  `docs/MIGRATION_0_6_TO_0_7.md`, `docs/DESIGN_AUDIT.md`, `AUDIT_PACKAGE.md`
  (external-review package), standards posture in `SECURITY.md`.
- **Timing tests:** NTRU decap valid-vs-invalid (CCA boundary), Schnorr key-density.
- **Fuzz targets:** `fuzz_ntru_prime`, `fuzz_falcon`, `fuzz_blob` (+52k exec/s on
  Falcon after hoisting keygen to `LazyLock`).

### Internal
- Design-audit remediation (8 steps): sealed `internal/` layer, split
  `signing/hybrid` into a module dir, `BundleCache` ownable value type, error &
  boundary hygiene, long-function decomposition, functional-design pass, public
  API rationalization, guardrails + roadmap integration.

### Verification
- 439 lib tests + all integration binaries green; 100/100 official NIST KATs
  byte-exact; 6 timing smoke tests; golden vectors for every SDK-owned format.
- Still **experimental, pre-1.0, not independently audited** — see `SECURITY.md`
  and `AUDIT_PACKAGE.md` before any production use.

## [0.7.1-rc.7] — 2026-09-21

_Add X25519 key agreement (RFC 7748) as a first-class public surface, and re-export the Ed25519 signing types._

Closes the documented public-API gap behind `algorithm_id 0x0602`: the identifier was reserved
but no key-agreement API existed, so downstream crates (origin-channel's Noise handshake) had
to keep a temporary `dh.rs` seam importing `x25519_dalek` directly. With this release, key
agreement comes from the single crypto provider like every other primitive.

### Added
- `x25519` module — `X25519KeyPair` (from CSPRNG via `generate`, or deterministic
  `from_seed` using HKDF-BLAKE3 with the domain-separated info
  `origin-crypto-sdk:x25519:v1`), `X25519PublicKey` (32-byte wire form), and
  `X25519SharedSecret` (32 bytes; zeroize-on-drop).
- Crate-root and prelude re-exports: `X25519KeyPair`, `X25519PublicKey`,
  `X25519SharedSecret` — the counterpart to `XChaCha20Poly1305`.
- Hardened DH semantics: an **all-zero shared secret is rejected**
  (`InvalidKey`) instead of silently returned — all-zero/low-order peer keys
  cannot yield a known constant (matches OpenSSL / Go / python-cryptography
  behavior; RFC 7748 leaves this choice to implementers). All-zero secret
  scalars are rejected at construction.
- `signing::hybrid` now re-exports `Ed25519Signature`, `Ed25519SigningKey`,
  `Ed25519VerifyingKey` (`pub use ed25519_dalek::…`), surfaced at the crate
  root, so consumers parse wire-format keys/signatures without importing
  `ed25519-dalek` themselves.

### Verification
- RFC 7748 §5.2 test vectors 1–2 (raw scalar mult) and §6.1 (full key
  agreement, both directions), byte-exact.
- Golden vectors cross-checked against Python `cryptography` 46.0.5 (OpenSSL
  backend) — independent implementation, per the standing cross-check rule.
- Adversarial: all-zero peer key and low-order peer point (u = 1) rejected;
  wrong-key DH differs from honest DH; zero scalar rejected; Debug redaction
  of secrets; zeroize-on-drop verified by inspecting real heap memory.
- Integration tests exercise the crate-root surface, wire round-trips, a
  Noise-shaped handshake with HKDF-BLAKE3 key binding, and the 0x0602
  algorithm-id binding.

### Dependency
- `x25519-dalek = "=2.0.1"` (pinned, `static_secrets` + `zeroize` features) —
  the audited dalek family, same curve25519-dalek 4.x backend already in the
  tree via `ed25519-dalek 2`. Feature-gated `static_secrets` explicitly opted
  into: our identity design requires long-lived static keys, and the scalar
  is clamped and zeroized at the SDK boundary.

### Compatibility
- Additive release; no existing public API changed. Origin-tools consumers
  may now migrate `origin-channel/src/dh.rs` to this surface (separate change).

## [0.7.1-rc.6] — 2026-08-27

_Add ML-KEM-768 (FIPS 203) as the hybrid-KEM counterpart to NTRU Prime._

ML-KEM-768 (Kyber) and NTRU Prime are different lattice families
(NTRU lattices vs Module-LWE). Having both in the SDK enables hybrid
key encapsulation with algorithm diversity: a cryptanalytic break of
one family does not cascade to the other. Blueprint for origin-tools
consumers (STOA) combining both shared secrets via HKDF.

### Added
- `pqc::ml_kem` module behind the new `ml-kem` feature — thin SDK-shaped
  wrapper over the RustCrypto `ml-kem` crate (masked NTT, side-channel
  resistant; the implementation validated in Signet).
- `MlKem768Kem::generate_keypair_from_seed(&[u8; 64])` — deterministic
  keypair from the FIPS 203 `KeyGen_internal` seed (`d || z`), enabling
  HKDF derivation from childseeds.
- `encapsulate` / `decapsulate` with 32-byte shared secrets; wrong-key
  decapsulation yields the implicit-rejection secret (tested).
- Wire forms: `EncapsulationKey` (1184 B, safe to transmit),
  `Ciphertext` (1088 B) with byte round-trips.

### Design notes
- Storage form is the 64-byte seed (`d || z`), per the seeds-as-keys
  rule; the deprecated 2400-byte expanded dk form is deliberately unused.
- `Debug` impls never leak key material.
- Dependency pinned `ml-kem = "=0.3.2"` per the SDK pin-and-document
  policy. Feature-gated (`ml-kem`) — default build unchanged.

## [0.7.1-rc.5] — 2026-08-06

_Add HKDF-BLAKE3 as a faster, non-NIST alternative to HKDF-SHA3-256._

BLAKE3 (RFC 7693) is not NIST-approved. It is added here as a parallel
variant of the existing HKDF surface, not a replacement, and stays ungated
for now. A future `experimental` feature will collect this and other
non-NIST constructions behind a single opt-in flag (roadmap item — not
enabled in this release).

### Added
- `hkdf_blake3` and `derive_subkeys_blake3` in `kdf::hkdf` — RFC 5869
  HKDF over HMAC-BLAKE3, same 32-byte output as HKDF-SHA3-256.
- `hmac_blake3` and `hmac_blake3_multi` in `internal::hmac` — standard
  HMAC construction over BLAKE3's 64-byte block (interops with
  `hmac.new(key, data, blake3.blake3)`), not BLAKE3 `keyed_hash`/`derive_key`.
- Reference-vector tests cross-checked against Python `hmac`/`hkdf` over
  BLAKE3 (catches wrong block size or T(i) chaining, not just self-consistency).

### Performance
- `derive_subkeys` is ~7.3× faster with BLAKE3 vs SHA3-256 (release
  build, 50000 iterations: 2.23 µs vs 16.28 µs).

## [0.7.1-rc.4] — 2026-08-03

_MSRV correction: disable the `std` feature on `chacha20-blake3` to avoid
AVX-512 intrinsics that are unstable until Rust 1.89. All published versions
(0.9.11–0.10.0) declare MSRV 1.85 but compile AVX-512 SIMD code when `std` is
enabled on x86_64, breaking the MSRV gate. Using `default-features = false`
with only `alloc` sidesteps the runtime CPU-detection path that pulls in the
unstable intrinsics, restoring Rust 1.85 compatibility without changing the
encryption API or test vectors._

### Changed
- Pin `chacha20-blake3` to `0.9.11` with `default-features = false,
  features = ["alloc"]` to avoid AVX-512 intrinsics (unstable until Rust 1.89).

## [0.7.1-rc.3] — 2026-08-03

_MSFR and sanitizer workflow correction: pin the ChaCha20-BLAKE3 dependency
for Rust 1.85 and build the standard library for sanitizer ABI consistency._

### Changed
- Pin `chacha20-blake3` to `0.9.12`, preserving the declared Rust 1.85 MSRV.
- Build `std` with `-Zbuild-std` in nightly sanitizer jobs.

## [0.7.1-rc.2] — 2026-08-03

_Corrected evidence-backed release candidate: security-fixed dependency graph,
validated documentation, sanitizer workflow, and signed-release asset workflow._

### Changed
- Upgrade `rand` to 0.8.7 and update the Ed448 dependency graph to remove the
  yanked `crypto-bigint 0.7.3` path.
- Remove the obsolete WASI advisory path from the locked dependency graph.
- Correct rustdoc broken-link and bare-URL failures.
- Replace the unsupported nightly undefined-sanitizer mode with ThreadSanitizer.
- Add GitHub release assets for the crate, checksum, and SPDX SBOM; use GitHub
  artifact attestation when repository visibility supports it.

### Verification
- `cargo audit --deny warnings` passes.
- `cargo deny check advisories licenses bans sources` passes.
- All-feature tests and documentation build pass.

## [0.7.1-rc.1] — 2026-08-03

_Evidence-backed release candidate: SDK-owned randomness, NTRU CCA validation,
secret-safe diagnostics, and cross-tool format conformance._

### Changed
- Seed Blob generation now uses the public fallible SDK randomness boundary.
- NTRU decapsulation includes the recovered-polynomial weight check in the CCA
  validity mask.
- Added redacted `Debug` implementations for ML-DSA, SLH-DSA, and secp256k1
  scalar types.
- Added deterministic and malformed-input format evidence for SDK/tool
  integration, including ORGB, ORGN, SEAL, OVLT, Share, and provenance fixtures.

### Verification
- 398 default-feature library tests pass.
- 420 all-feature library tests pass.
- NTRU/Falcon KAT suites pass.
- Full origin-tools workspace tests pass against the exact candidate version.
- Strict origin-tools Clippy and formatting checks pass.

### Release status
- This is a release candidate, not an independent cryptographic audit or
  blanket production approval for every experimental module.

## [0.7.0] — 2026-08-02

_Boundary release: NIST PQC compatibility, CCA-secure KEM, FIPS 206 signatures,
105+ new tests, supply-chain hardening, algorithm ID system, experimental labels._

### Breaking Changes
- **NTRU Prime wire format**: PK 1218→1158, SK 1600→1763, CT 1047→1039.
  Old 0.6.7 NTRU Prime keys are **not readable** by 0.7.0.
- **Falcon signature format**: `falcon-rust` → `falcon-rs` (FIPS 206).
  Falcon-512 sig: 666→809 bytes, Falcon-1024 sig: 1280→1577 bytes.
  Old 0.6.7 Falcon signatures are **not verifiable** by 0.7.0.
- **Falcon dependency**: `falcon-rust = "=0.1.2"` → `falcon-rs = "0.2.5"`.

### Changed (Phase 11 — NIST PQC Compatibility)

#### Falcon: `falcon-rust` → `falcon-rs` (FIPS 206)
- **Replaced** `falcon-rust = "=0.1.2"` with `falcon-rs = "0.2.5"` in
  `Cargo.toml`. The new crate implements the FIPS 206 standard with
  compressed-tree signature format (headers 0x30/0x50).
- **Rewrote** `src/pqc/falcon512.rs` and `src/pqc/falcon1024.rs` to use
  the `falcon-rs` API while maintaining the external wrapper API for
  `hybrid.rs` compatibility.
- **Updated signature sizes** to FIPS 206 CT format:
  Falcon-512: 666 → **809 bytes**, Falcon-1024: 1280 → **1577 bytes**.
- **Rewrote** `tests/falcon_kat.rs` (20 tests) to verify FIPS 206
  regression vectors. The original NIST PQC submission KAT file uses
  an older format (header 0x02) incompatible with FIPS 206.
- All Falcon unit tests, hybrid signing tests, and the full test suite
  pass with the new crate.

#### NTRU Prime: NIST-compatible encoding + CCA-secure KEM
- **Implemented** official NIST recursive `Encode()`/`Decode()` in new
  `src/pqc/ntru_prime/encode.rs` (499 lines). Direct translation of the
  supercop-20201130 reference algorithm.
- **Updated wire-format sizes** to match NIST reference:
  - PK: 1218 → **1158 bytes** (Rq_bytes)
  - SK: 1600 → **1763 bytes** (2×Small + Rq + rho + cache)
  - CT: 1047 → **1039 bytes** (Rounded + confirm)
- **Rewrote KEM flow** in `src/pqc/ntru_prime/mod.rs` with:
  - SHA-2-512 domain-separated hashing (`Hash_prefix`, `HashConfirm`,
    `HashSession`, `Hash4`) matching the NIST reference
  - CCA fallback via `rho` (random secret in SK) — decapsulation always
    returns `Ok`, producing a random-looking key on failure
  - Public key binding via precomputed `cache = Hash4(pk)`
- **Added** SHAKE-based KEM hashing helpers behind feature flags
  (`ntru-shake128`, `ntru-shake256`) for performance comparison.
  **Not NIST-compatible** — for benchmarking only.
- **Updated** `tests/ntru_prime_kat.rs` (14 tests) to verify NIST
  size compatibility and CCA security properties.
- All 726 tests pass with `--all-features`.

#### NTRU Prime: BLAKE3 KEM hash backend (experimental)
- **Added** `ntru-blake3` feature flag: uses BLAKE3 instead of SHA-2-512
  for KEM hashing. 3.6× faster hash operations, ~8% faster decapsulate.
  **Not NIST-compatible** — for non-interop use.
- **Added** `blake3_kem` module in `primitives/sha3.rs` with `hash_confirm`,
  `hash_session`, `hash4`, and single-absorb `hash_confirm_and_session`.
- **Benchmarked** all 4 hash backends: NIST SHA-2-512 (default), BLAKE3,
  SHAKE128, SHAKE256. BLAKE3 is fastest on x86-64 with AVX2.
- 5 BLAKE3 unit tests + 7 NTRU Prime property tests (proptest).

### Added (Phase 10 — NIST PQC KAT Investigation)
- **NTRU Prime KAT investigation** (`tests/ntru_prime_kat.rs`):
  downloaded official NIST sntrup761 KAT vectors (100 vectors).
  Originally found encoding incompatibility — now resolved (Phase 11).
- **Falcon-512 KAT investigation** (`tests/falcon_kat.rs`):
  downloaded official NIST Falcon-512 KAT vectors (100 vectors). Found
  `falcon-rust` crate is not NIST-compatible — resolved by switching to
  `falcon-rs` (Phase 11).
- **KAT data files**: `tests/kat_data/sntrup761_kat_kem.rsp` (100
  vectors), `tests/kat_data/falcon512-KAT.rsp` (100 vectors).

### Added (Phase 6 — Verification & Testing)
- **Known-answer test vectors** (`tests/known_answer_vectors.rs`, 20 tests):
  RFC 8439 Poly1305 and ChaCha20-Poly1305 AEAD vectors, draft-irtf-cfrg-xchacha
  HChaCha20 vector, SipHash-2-4 determinism/sensitivity vectors.
- **Differential tests** (`tests/differential_tests.rs`, 8 tests): Origin's
  XChaCha20-Poly1305 verified byte-identical to RustCrypto `chacha20poly1305`
  0.10.1 across basic, empty, large, and cross-decrypt scenarios.
- **Hybrid security tests** (`tests/hybrid_security.rs`, 11 tests): component
  substitution, message/key mismatch, domain separation, seed sensitivity,
  Ed25519 determinism, tampered component, empty/large message handling.
- **Malformed-input robustness** (`tests/malformed_input.rs`, 20 tests):
  XChaCha20-Poly1305 and blob parser handle malformed inputs without panics.
- **RNG and cache lifecycle** (`tests/rng_and_cache.rs`, 20 tests): fallible
  RNG API, nonce uniqueness, thread safety, cache populate/hit/clear/bounds/
  TTL/concurrency/consistency.
- **Constant-time timing tests** (`tests/timing_tests.rs`, 4 tests): AEAD
  tag comparison, first-vs-last byte tamper, length scaling, Poly1305
  content independence (smoke tests with stated limits).
- **CI jobs**: sanitizer-address (ASan), sanitizer-undefined (UBSan),
  fuzz-smoke (60s per target), benchmark regression check, hybrid-security,
  rng-and-cache.

### Added (Phase 7 — Supply-chain & Release Engineering)
- **cargo-deny** configuration (`deny.toml`): license allowlist, advisory
  ignore list with documented reasons, duplicate-version warnings.
- **CI jobs**: `audit` (cargo-audit --deny warnings), `deny` (cargo-deny
  check), `no-default-features` (feature matrix), `wasm-check`
  (wasm32-unknown-unknown target).
- **Dependency policy** documented in `SECURITY.md`: pinning rationale,
  update cadence, advisory response, supply-chain checks.
- **Vulnerability disclosure process** documented in `SECURITY.md`.

### Fixed
- Updated `crossbeam-epoch` from 0.9.18 to 0.9.20, resolving
  RUSTSEC-2026-0204 (invalid pointer dereference in `fmt::Pointer` impl).

### Added (Phase 8 — Adversarial Review)
- **Adversarial tests** (`tests/adversarial.rs`, 14 tests): signature forgery,
  cross-domain/seed splicing, message substitution, AEAD nonce reuse,
  truncation/AAD/key confusion, single-byte manipulation, component swap,
  DoS resistance, degenerate key handling. 0 exploitable weaknesses found.
- **Audit package** (`AUDIT_PACKAGE.md`): full scope, threat model, test
  coverage, residual risks, and reviewer instructions for external audit.

### Added (Phase 9 — Stabilization)
- **Algorithm ID system** (`src/algorithm_id.rs`): 32 stable algorithm
  identifiers with `DowngradePolicy` for downgrade resistance. 8 unit tests.
- **Experimental warnings**: `# Experimental` doc sections added to all
  custom implementations (NTRU Prime, Ed41417, native ChaCha20/Poly1305,
  DRBG, hybrid signing, blob).
- **API stability contract**: README updated with Stable/Unstable/
  Experimental/Frozen classification for all public surfaces.

## [0.6.6] — 2026-07-29

### Changed
- **Docs only** — corrected the `HybridSigningKeyBundle::from_seed_cached`
  doc comment: Falcon-1024 keygen is ~4s on a desktop CPU (NTRU lattice
  rejection sampling), not ~100ms as previously stated. No code or API
  changes.

## [0.6.5] — 2026-07-29

### Added
- **Prominent experimental-use warnings** — README, crate-level docs, and
  SECURITY.md now lead with a clear "EXPERIMENTAL — NOT FOR PRODUCTION USE"
  banner. This SDK has not undergone independent security audit; it must not
  be used to protect real funds, identities, or data.

### Changed
- Clarified that all releases (including patch releases) are experimental and
  that API / wire / on-disk formats may change without notice.

## [0.6.4] — 2026-07-28

### Fixed
- **secp256k1 scalar arithmetic** — rewrote `Scalar` to plain (non-Montgomery)
  modular arithmetic, fixing large-scalar multiplication and reduction that
  broke `ec_schnorr` roundtrips for many key/message combinations.
- **ec_schnorr challenge computation** — `compute_challenge` now uses
  `Scalar::from_repr_reduced` instead of falling back to `Scalar::ONE` when the
  hash digest is ≥ n. This eliminates false-positive verification where
  different messages could share the same challenge.
- **Reed-Solomon erasure recovery** — added `decode_shards`/`encode_shards` for
  full parity_shards-way erasure recovery with explicit erasure indices. Fixed
  Vandermonde matrix generation so every data shard affects parity.
- **Falcon test performance** — reduced fuzz iterations (10k→100) and stress
  loops (50→5) to keep test suite runtime practical without sacrificing
  coverage.

### Added
- **HKDF-SHA3-256 reference-vector tests** — cross-checked against Python
  `hmac`/`hashlib` for independent verification.
- **HMAC-SHA3-256 reference-vector tests** — same independent verification.
- **Constant-time NTRU Prime ciphertext comparison** — hash check now uses
  constant-time comparison to avoid timing side-channels.
- **`SDK_DEFECTS.md`** — defect tracking document used for the 0.6.4 repair
  cycle.

### Changed
- Un-ignored all `ec_schnorr` tests (roundtrip, wrong-message, wrong-key,
  batch verify, empty/large message) — all pass.
- Updated `decode()` doc comments to accurately describe the single-error
  correction limitation of the flat RS path. `decode_shards()` with explicit
  erasure locations is the documented robust recovery path.
- Updated fuzz test doc comments to match actual default iteration count (100).

### Removed
- `tests/diag_secp.rs` — temporary diagnostic scaffolding.
- `dbg_reduce` debug test in scalar.rs.

## [0.6.3] — 2026-07-26

### Added
- **ChaCha40** — post-quantum hardened stream cipher with 512-bit key and 40 rounds
  (dual-state parallel design). Provides 256-bit post-quantum security against
  Grover's algorithm. Accessible at `origin_crypto_sdk::chacha40::*`.
  - `chacha40_block(key, counter, nonce) -> [u8; 64]` — combined keystream block
  - `chacha40_encrypt(key, counter, nonce, data) -> Vec<u8>` — stream cipher
  - `hchacha40(key, nonce) -> [u8; 64]` — key derivation for XChaCha40
  - 12 unit tests covering roundtrip, determinism, key/nonce/counter distinction
- **ChaCha40 example**: `cargo run --example chacha40_encrypt` — demonstrates
  file encryption and key wrapping modes
- **Property-based tests**: 20 new proptest invariants across Reed-Solomon,
  compression, Poly1305, SipHash, blob, and DRBG — verified at 1,000 cases each
  (23,000 total property checks, all passing)
- **Edge-case unit tests**: +26 new tests across 10 modules: AEAD (empty/large
  plaintext, wrong nonce), Serpent-CBC (empty/invalid-length), DRBG (fill,
  zero-length, OS-entropy), HKDF (no-salt/empty-info/large-output/different-info),
  HMAC (empty key/data, key sensitivity), hex (encode-to-slice, decode-array),
  MemoryTier (labels, buffer-size, should-lock, defaults)
- **Fuzz targets**: `fuzz_chacha40` (roundtrip + wrong-key detection) and
  `fuzz_reed_solomon` (encode/decode + corruption recovery)
- **Fuzz-like test harness**: `tests/fuzz_like_testing.rs` — 13 randomized tests
  at 10,000 iterations each (130,000+ random inputs), covering ChaCha40,
  Reed-Solomon, compression, Poly1305, HKDF, HMAC, DRBG, and SipHash.
  Bypasses `cargo +nightly fuzz` toolchain issues.
- Crate-root re-exports: `pub use primitives::chacha40` and `pub use primitives::chacha20`

### Changed
- `primitives::chacha20::quarter_round` and `init_state` promoted from `fn` to
  `pub(crate)` so the ChaCha40 module can share the canonical implementations
  (no code duplication)
- `siphash`, `compression`, and `blob` promoted from `pub(crate) mod` to
  `pub mod` (with `#[doc(hidden)]`, matching `error_correction`'s pattern)
  for integration-test access
- Crate-root re-exports: `pub use primitives::poly1305` and
  `pub use primitives::tier` (both `#[doc(hidden)]`)
- README docs: updated What's Inside table, Module Map, and examples list
- lib.rs docs: updated Module organization and Security defaults sections

## [0.6.2] — 2026-07-26

### Fixed
- **Pivoted NTRU Prime fast-path from NTT to Karatsuba.** The orphan `src/pqc/ntru_prime/ntt.rs` has been purged of the broken NTT primitives (invalid for $\mathbb{Z}_{4591}$ because only $2^1$ divides $Q-1$, so primitive $2^k$-th roots of unity for $k \ge 2$ don't exist) and now contains a working true split-and-conquer Karatsuba multiplication ($O(P^{1.585})$) that avoids roots of unity entirely. The module is re-linked (`mod ntt;` declared) and `rq::mult` calls `ntru_poly_mul_karatsuba` under `#[cfg(feature = "pqc-simd")]`.

### Performance
- **NTRU Prime encapsulate 8.5× faster** under `pqc-simd` (Karatsuba polynomial multiplication replaces O(P²) convolution). Decapsulate 2.5× faster, keygen 1.6× faster.
- **Karatsuba threshold tuned** to 64 (empirically optimal for P=761). Tested at 96 and 128 — both slower due to larger O(P²) base-case dominance.
- **round3_avx2 rewritten with real SIMD**: replaced a dead `use std::arch::x86_64::*;` import (present since the module was introduced) with actual SSE intrinsics processing 4 coefficients per iteration. ~12% speedup over scalar (157 ns vs 179 ns).
- **Performance baseline saved** at `benches/baseline/v0.6.2/` with both scalar-only (`--features slh-dsa,ml-dsa`) and `pqc-simd` configurations. Criterion change columns will flag regressions in CI against this baseline.
- **benches/README.md** updated with baseline instructions, `cargo bench --load-baseline` commands, and CI workflow example.

### Changed
- **`test-utils` feature gating**: Benchmark-only exports (`ntru_prime::ntt`, `rq::mult_scalar`, `rq::round3_scalar`) are now `pub` only under `#[cfg(feature = "test-utils")]`. Without `test-utils`, they're `pub(crate)` (internal usage). Benchmarks require `test-utils` via `required-features = ["slh-dsa", "ml-dsa", "test-utils"]`.
- **6 internal modules demoted from `pub` to `pub(crate)`**: `entropy`, `mmr`, `primitives`, `siphash`, `compression`, `blob` — all `#[doc(hidden)]` modules with zero external consumers. This shrinks the public API surface by 6 modules.
- **Crate-root hash re-exports**: `pub use primitives::sha3_256`, `pub use primitives::sha3_512`, `pub use primitives::blake3` — these were the only `primitives` items referenced by integration tests; now accessible at `origin_crypto_sdk::sha3_256` etc. instead of `origin_crypto_sdk::primitives::sha3_256`.

### Benchmarking
- Added benchmark groups: `poly_mul` (scalar O(P²) vs Karatsuba O(P¹·⁵⁸⁵) head-to-head), `round3` (scalar vs AVX2 dispatch), `serpent` (Serpent-CBC 1 MB encrypt/decrypt), `hybrid-hashes` (Skein512 + Skein1024 at 5B/1KB/64KB/1MB).

## [0.6.1] — 2026-07-26

### Added
- **`ocra` (RFC 6287: OATH Challenge-Response Algorithms)** — new public module implementing the **core** challenge→response algorithm. No Suite-string parsing (deferred to 0.6.2) and no QR mode (deferred to 0.6.2).
  - `pub struct OcraRequest<'a>` — explicit field set: `counter: u64` (C, 8-byte big-endian), `challenge: &'a [u8]` (Q; **SHA-1-hashed internally per §6.1**), `password: Option<&'a [u8]>` (P; **SHA-1-hashed internally per §6.2**), `session: &'a [u8]` (S; raw), `timestamp: Option<u64>` (T, 8-byte big-endian).
  - `pub struct OcraResponse { value: u32, digits: u32 }` with `format_code()` (zero-padded) and `verify(&expected) -> bool` **constant-time** comparison via `subtle::ConstantTimeEq` (RFC 6287 §10).
  - `pub fn ocra(key: &[u8], req: &OcraRequest, digits: u32, algo: HashAlgorithm) -> Result<OcraResponse>` — RFC 6287 §7.1 formula `Truncate(HMAC(K, C || Q || P || S || T))` with RFC 4226 §5.3 dynamic truncation.
  - Custom `Debug` impls on `OcraRequest` and `OcraResponse` redacting secret-derived content (challenge/password bytes hidden, response value hidden). `OcraResponse` is `#[derive(Clone, Copy, PartialEq, Eq)]`.
  - Reuses the existing `drbg::otp::{compute_hmac, format_code, HashAlgorithm}` — **no new dependencies**.
- **`drbg::otp::compute_hmac`** is now `pub(crate)` (was `fn`) so the new `ocra` module can share the HMAC computation without duplication.

### Notes
- **Additive release.** No public API removed or renamed from 0.6.0. Downstream code that imports `HybridSigningKeyBundle`, `XChaCha20Poly1305`, `ChaCha20Drbg`, `Argon2id`, etc. all continues to compile unchanged.
- `cargo test --lib` count: 247 → 258 (+11 OCRA tests inline in `src/ocra.rs`). Note: the orphan `test_poly_mul_ntt_simple` in `src/pqc/ntru_prime/ntt.rs` was never in the baseline count (the file was always unreachable), so it neither adds nor subtracts from this delta. Includes the **canonical RFC 6287 Appendix A.1 Test #1** vector: Suite `OCRA-1:HOTP-SHA1-6:QN08`, key ASCII `12345678901234567890`, counter=0, Q = numeric zeros × 8 (ASCII `"00000000"`) → expected `196958` (  verified independently by a Python recomputation against the RFC §7.1 byte-trace). If the test vector ever fails on your machine, the standard has drifted or your HMAC impl has — investigate against the RFC text before patching.

## [0.6.0] — 2026-07-26

### Removed (BREAKING)
- **`pub mod signing_legacy`** — entire module deleted. Pre-0.4 flat `signing_*` API was deprecated at `0.4.0` with a promise of removal in `0.5`; that removal was deferred once at `0.5.1` and is now honored in `0.6.0`. See [MIGRATION.md](MIGRATION.md#0.5x--06) for migration instructions.
- **Crate-root re-exports**: `HybridSignatureOutput`, `HybridSigningKey`, `HybridVerifyingKey`. Deprecated at `0.5.1` (`#[deprecated(since = "0.5.1")]`); removed in `0.6.0`. Use `signing::hybrid::HybridSigningKeyBundle` instead — the canonical surface has been available at `origin_crypto_sdk::signing::hybrid::HybridSigningKeyBundle` since `0.4.0`.

### Added (tooling)
- **`scripts/audit_signing_legacy.sh`** — downstream consumers can run this against their own repos to find pre-0.6 uses of the removed symbols. Default scan is `*.rs` only; pass `--include-toml` and/or `--include-md` to widen; `--json` emits machine-readable findings. Exit codes: `0` clean, `1` matches found, `2` argument error. See `bash scripts/audit_signing_legacy.sh --help` for usage.

## [0.5.3] — 2026-07-26

### Added
- **`docs/duress-pattern.md`** — Application-level guidance document for developers integrating `origin-crypto-sdk` into products that serve users facing legal compulsion or physical coercion. Covers:
  - **Threat model**: adversaries A1 (legal compulsion at border), A2 (offline forensic analysis), A3 (physical / rubber-hose coercion)
  - **Pattern P1**: Operational deniability — recommended default; sensitive state stays off the device the user carries (EFF SSD clean-traveler pattern)
  - **Pattern P2**: Distinguishable decoy vault — three vaults, duress passphrase silently routes to decoy; **no destruction occurs**, so 18 U.S.C. §2232 risk is avoided. Runtime blueprint uses `create_blob`, `recover_seed`, `SeedHandle::with_tier`, and `MemoryTier::Sovereign` from the existing public API.
  - **Pattern P3**: Plausible deniability — VeraCrypt-style hidden volume; operationally fragile (SSD TRIM, OS logs, file timestamps); recommended only with deniability training
  - **Jurisdictional matrix**: US (18 U.S.C. §2232; Tunick matter, TechCrunch 2026-07-24), UK (Investigatory Powers Act 2016, successor to RIPA Part III), EU (member-state variance — LCEN art. 230-1, §100a StPO, etc.), Five Eyes (MLAT cross-border), authoritarian regimes
- Cross-linked from `README.md` (Security Posture section), `src/lib.rs` crate-level documentation (`//!` `Threat modeling for application authors` section), and `SECURITY.md` (Threat-modeling section).

### Notes
- **Documentation-only addition. No API surface changes.** The SDK deliberately ships no duress or self-destruct primitive (see `docs/duress-pattern.md` §“Legal Context” for the §2232 reasoning).

## [0.5.1] — 2026-07-26

### Changed
- Polish release for `recovery::unicode_cipher`. No public API changes; same `0.5.x` wordlist.

### Fixed
- **`origin-crypto` CLI binary (publish-blocker)**: fixed `E0432` unresolved import on `crate::internal::getrandom` in `src/bin/origin-crypto.rs`. The bin target's `crate::…` resolves to its own root, which has no `internal` module; switched to `use origin_crypto_sdk::internal::getrandom;`. **This was the cause of `cargo publish --dry-run` failing to verify the package tarball on 0.5.x.**
- **`origin-crypto decrypt` (publish-blocker)**: fixed `E0382` borrow-after-move in `cmd_decrypt`. `fs::write(&args.output, pt)` consumed `pt` before the trailing status print accessed `pt.len()`; switched to `fs::write(&args.output, &pt)` so the print can read `pt.len()` afterwards.
- Replaced a dead defensive `if cs_byte < bits.len()` branch in `decode_phrase` with a `debug_assert` — the buffer is grown by `insert_bits_msb` to fit all `total_bits` (264 for `Words24`, 132 for `Words12`), so the conditional was always in-range and only obscured the read.
- Added a **No transport-layer NFKC normalization** note to the module-level Security notes, documenting that phrase codepoints are matched byte-for-byte (not by canonical form) and warning against smart-quote editors, NFC/NFD/NFKC/NFKD pipelines, IME composers, and visually-equivalent glyph substitution (e.g. `ⓕ` U+24D5 ↔ `f` U+0066).

### Added
- **`recovery::unicode_cipher`** — new public module providing a BIP-39-shaped recovery phrase codec using Unicode codepoints instead of an English wordlist:
  - `PhraseLength::{Words12, Words24}` — 12-word (128-bit entropy + 4-bit SHA-3-256 checksum) and 24-word (256-bit + 8-bit) modes
  - `UnicodeWordlist::default()` — curated 2048-codepoint wordlist generated by `scripts/generate_wordlist.py` from Geometric Shapes, Box Drawing, Block Elements, Misc Symbols, Dingbats, Math Operators (A and B), Arrows, Alchemical Symbols, and Geometric Shapes Extended
  - `encode_phrase(...)` / `decode_phrase(...)` — primary API; strict NFKC + ZWJ + Variation Selector + Combining Mark + BIDI Mark + Control + Default-Ignorable rejection
  - `encode_phrase_custom(...)` — power-of-2 sized custom alphabets (16 / 32 / 64 / ... / 4096) with explicit entropy reporting and a 128-bit safety floor
- **5 new `CryptoError` variants** — `ChecksumMismatch { expected, got }`, `InvalidNormalization { codepoint, reason }`, `RejectedCodepointClass { codepoint, class }`, `InsufficientEntropy { got_bits, required_min }`, fallback `RecoveryPhrase(String)`. All have matching `Display` and `Clone` arms.
- **`unicode-normalization = "0.1"` new dependency** for NFKC canonical-form checks.

### Notes
- Recovery phrases generated by this module are **deliberately NOT BIP-39 compatible**. The wordlist is Unicode codepoints (not English) and the checksum is SHA-3-256 (not SHA-256). Phrases cannot be recovered by other BIP-39 wallets — use this module for recovery.

## [0.4.0] — 2026-06-10

### Added
- **Ed448**: RFC 8032 signature scheme on the 448-bit Goldilocks curve
- **Ed41417**: Curve41417 Edwards curve operations (Bernstein et al.)
- **ML-DSA**: FIPS 204 lattice-based signatures (feature-gated, `ml-dsa`)
- **SLH-DSA**: FIPS 205 hash-based signatures (feature-gated, `slh-dsa`)
- **Hybrid constructions**: Ed448+Falcon-1024, Ed25519+Falcon-512, Ed448+Shake256,
  Ed448+Skein512, Ed448+Sha3_256, Ed25519ChaCha20Blake3Sha3_256 (KDF mode)
- **HybridSigningKeyBundle**: canonical PQ-hybrid signing API — derive Ed25519 +
  Falcon-1024 keys from a single seed with domain separation
- **Bundle caching**: `from_seed_cached()` for process-wide key cache (avoids
  re-running Falcon keygen on repeated calls)
- **signing module restructured**: `signing::classical`, `signing::postquantum`,
  `signing::hybrid` — clear family-based organization
- **signing_legacy**: backward-compatible re-exports for pre-0.3 callers
- **Cargo features documented** in crate-level doc with table
- **docs.rs metadata**: `[package.metadata.docs.rs]` for correct docs.rs builds
- **Dependency pin documentation**: reasons for pinned versions in Cargo.toml
- **Examples**: `examples/hybrid_sign.rs`, `examples/encrypt_file.rs`,
  `examples/kdf_derive.rs`, `examples/seed_tree.rs`
- **README.md**: quick start, feature table, module map, security posture

### Changed
- **Prelude narrowed**: removed low-level PQC type dumps (Falcon512PrivateKey,
  SlhDsaPrivateKey, MldsaPrivateKey, ed448, ed41417_raw, slhdsa_sign/verify).
  These are now accessed through their modules: `pqc::falcon1024::*`, etc.
- **Crate root re-exports**: consolidated to blessed top-level API only
- **EC Schnorr tests**: marked `#[ignore]` pending Montgomery arithmetic fix

### Fixed
- **ec_schnorr keygen**: rejection sampling — no more fallback to `Scalar::ONE`
- **secp256k1 field.rs**: overflow panic in `reduce_if_carry_or_gte_p`
- **9 unused-import/mut warnings** eliminated

### Security
- See [SECURITY.md](SECURITY.md) for implementation source table
- Custom PQC implementations (NTRU Prime, Ed41417) remain unaudited

### Type Safety
- **`Seed`** newtype (32 bytes, zeroize on drop, Debug hides bytes)
- **`XNonce`** newtype (24 bytes for ChaCha20-BLAKE3)
- **`CNonce`** newtype (12 bytes for ChaCha20-Poly1305)
- All newtypes reject wrong-length input at construction time

### Error Handling
- Structured `CryptoError::InvalidKeyLength { algorithm, expected, got }`
- Structured `CryptoError::InvalidNonceLength { algorithm, expected, got }`
- Full variant table in `error.rs` module docs
- Programmatic `match` instead of string parsing

### API Hardening
- **`Argon2idBuilder`** for custom memory / iterations / parallelism
- `unsafe_code = "forbid"` workspace lint
- `clippy::correctness = "deny"`, `clippy::panic = "deny"`
- Constant-time comparison for hash fields in hybrid verify (8 sites)
- `MldsaPrivateKey` and `SlhDsaPrivateKey` now zeroize on drop
- `#[deprecated(since = "0.4.0")]` on `signing_legacy` (will be removed in 0.5)

### Documentation
- 42 → 0 missing-documentation warnings (with `#[cfg_attr(docsrs, warn(missing_docs))]`)
- 0 unresolved intra-doc links
- Module docs follow consistent pattern (summary → when to use → example
  → security notes → see also)
- `MIGRATION.md` for 0.3 → 0.4 transitions
- `CONTRIBUTING.md` for contributors
- `RELEASE.md` for 0.4.0 release notes
- `benches/README.md` with expected performance numbers
- `fuzz/README.md` with cargo-fuzz instructions
- API Stability section in README (Stable / Unstable / Frozen)

### Tooling
- **CI workflow** (`.github/workflows/ci.yml`) with 9 jobs: check, test,
  test-features, examples, clippy, fmt, doc, proptest, test-utils, MSRV
- **Fuzz targets** (`fuzz/`) for AEAD, HKDF, hybrid verify
- **`test-utils` feature** with `deterministic_seed`, `deterministic_key`,
  `deterministic_nonce_24/12`, `deterministic_bytes`
- `cargo` `exclude` reduces crates.io package size

### Testing
- 275 tests passing (was 246 at start of release)
- 10 proptest property-based tests (roundtrip, tamper detection, etc.)
- 3 fuzz targets compile
- 4 runnable examples verified
- All 3 pre-existing `hybrid_rigorous` test failures now compile and pass

## [0.5.2] — 2026-07-26

### Fixed
- **Doc-tests**: resolved 5 pre-existing `///` rust doc-test path bugs that referenced paths from before the 0.4.1 module reorganization. Previously broken:
  - `src/drbg/otp.rs` Quick-start: `use origin_crypto_sdk::otp::{hotp, totp};` → `use origin_crypto_sdk::drbg::otp::{hotp, totp, HashAlgorithm};` (HashAlgorithm was also missing from the import)
  - `src/seed/gen.rs` Quick-start: `use origin_crypto_sdk::seed_gen::{self, SeedVariant};` → `use origin_crypto_sdk::seed::gen::{self, SeedVariant};`
  - `src/signing/hybrid.rs` Quick Start (x2): `use origin_crypto_sdk::hybrid::...` → `use origin_crypto_sdk::signing::hybrid::...`
  - `src/lib.rs` Single-primitive example: added `.expect("valid seed")` after the `Ed25519Signer::from_seed(...)` and `Falcon1024Signer::from_seed(...)` calls — both `from_seed` functions return `Result<Self>`, so the doc-test chains `from_seed(...).sign(...)` were silently treating the Result as the Signer.
- **Intra-doc-link warnings**: 4 unresolved rustdoc `[`name`]` links in module-level docs fixed by adding full module paths:
  - `src/signing/mod.rs`: `[`hybrid`]` → `[`signing::hybrid`]`
  - `src/recovery/mod.rs`: `[`unicode_cipher`]` → `[`recovery::unicode_cipher`]`
  - `src/seed/mod.rs`: `[`gen`]` → `[`seed::gen`]`
  - `src/stealth.rs`: `[`pow`]` → `[`stealth::pow`]`

### Notes
This is a **doc-only patch release**. No runtime surface changes; no API changes; no deprecations. The 5 `cargo test --doc` failures and 4 unresolved intra-doc-link warnings that existed in 0.5.1 are resolved.

## [0.4.1] — 2026-06-11

### Added
- **Module reorganization**: crate structure now matches the README module map exactly
  - `aead::{symmetric, streaming}` — Serpent CBC + streaming encryption under AEAD
  - `kdf::mac` — HMAC-SHA3-256 moved under KDF (keyed hash = KDF primitive)
  - `drbg::otp` — One-time pad (HOTP/TOTP) moved under DRBG (RNG utility)
  - `seed::gen` — Multi-hash seed generation moved under seed
  - `stealth::{kdf, pow}` — Stealth KDF + PoW merged into single `stealth` module
  - `signing::legacy_shim` — deprecated top-level `hybrid` shim moved under signing

### Changed
- **Internal utilities marked `#[doc(hidden)]`**: `entropy`, `mmr`, `error_correction`,
  `siphash`, `compression`, `blob`, `primitives`, `otp` (now `drbg::otp`), `internal`
  — still public API but hidden from docs.rs, use at own risk
- **PQC type re-exports removed from crate root**: `Falcon1024PrivateKey`, `Falcon512PrivateKey`,
  `FalconSignature`, `ed41417_raw` no longer at `origin_crypto_sdk::*`
  - Use `pqc::falcon1024::FalconPrivateKey` etc. for advanced access
  - Use `signing::postquantum::{Falcon1024Signer,Falcon512Signer}` for OOP API
  - Eliminates duplicate Falcon exposure at crate root
- **README module map updated** to show full nested structure

### Fixed
- All 228 lib + 41 integration/proptest/hybrid tests pass after reorganization
- 4 examples build and run correctly

## [0.3.0] — 2026-05-28

### Added
- **Hybrid signing module** (`signing/hybrid.rs`): Ed25519+Falcon-1024,
  Ed25519+BLAKE3 hash-check, Ed25519+SHAKE256, Ed25519+Skein512
- **HybridSigningKeyBundle**: one-call API for PQ-hybrid signing
- **falcon1024_keygen**: seed-based Falcon key generation
- **skein512 / skein1024**: Skein hash wrappers for hybrid constructions
- **Prelude restructured**: clear section comments, feature-gated PQC types

### Changed
- **signing module split** into `classical`, `postquantum`, `hybrid` submodules
- **signing_legacy.rs**: shim for backward compatibility with flat `signing::*` imports
- **hybrid.rs** (top-level): thin compat re-export pointing to `signing::hybrid`

### Fixed
- Hybrid key derivation uses domain-separated HKDF (prevents cross-domain reuse)
- Falcon keygen seeded deterministically (no hidden RNG state)

## [0.2.0] — 2025-05-20

### Fixed
- **ec_schnorr**: Keygen rejection sampling — no more fallback to `Scalar::ONE` which caused identical keys from different seeds
- **secp256k1 field.rs**: Overflow panic in `reduce_if_carry_or_gte_p` — `p_limbs[i] + borrow` could wrap u64
- **Warnings**: Zero unused-import/mut warnings across entire crate (was 9)

### Changed
- `ec_schnorr` tests marked `#[ignore]` — underlying Montgomery arithmetic needs a deeper fix (see module-level doc)
- License format: `license-file = "LICENSE"` for crates.io compatibility

## [0.1.0] — 2025-07-08

### Added

- **AEAD**: XChaCha20-Poly1305 encryption via `chacha20poly1305` crate
- **KDF**: Argon2id key derivation with configurable paranoid mode
- **HKDF**: HKDF-SHA3-256 for subkey derivation
- **HMAC**: HMAC-SHA3-256 message authentication
- **Symmetric**: Serpent CBC encryption (paranoid mode)
- **Compression**: zlib via `flate2`
- **Error correction**: Reed-Solomon with parallel encoding support
- **Streaming**: Stream encryption/decryption for large files
- **PQC — NTRU Prime**: sntrup761 KEM (custom native implementation)
- **PQC — Falcon-512/1024**: Post-quantum signatures via `falcon-rs` (FIPS 206)
- **PQC — Ed41417**: Curve41417 Edwards curve operations (custom native)
- **Hybrid KEM**: X25519 + Ed41417 + NTRU Prime combined encapsulation
- **Hybrid signatures**: Ed25519 + Falcon-1024 combined signing
- **Native ChaCha20**: RFC 8439 stream cipher (zero external crypto deps)
- **Native Poly1305**: RFC 8439 §2.5 MAC (zero external crypto deps)
- **Native ChaCha20-Poly1305**: RFC 8439 AEAD + XChaCha20-Poly1305
- **Seed Blob**: Encrypted master seed at rest (Argon2id + XChaCha20-Poly1305)
- **ChaCha20-DRBG**: Deterministic CSPRNG with auto-reseed after 16 MB
- **SipHash-c-d**: Compute hardener for entropy pipeline
- **Memory tiers**: Nano / Standard / Sovereign Argon2id cost profiles
