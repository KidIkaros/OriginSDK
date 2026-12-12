# Research Note — Cryptanalysis Evidence Behind Design Decisions

**Status:** living document · **Scope:** public cryptanalysis and academic
literature informing this crate's algorithm choices · **Updated:** 2026-11

This note records *why* the algorithm inventory looks the way it does, with
the evidence ranked by independence rather than authority. It exists so that
reviewers (and future maintainers) can check the reasoning against the
literature rather than against institutional endorsement.

## 1. Why NIST endorsement is not treated as evidence

**Dual_EC_DRBG** is the canonical proof that a standardization process can be
adversarially influenced: a NIST-standardized DRBG contained a backdoor
exploitable by the party who generated its constants, and the standardization
process advanced it over published objections. The lesson is not "NIST is
always wrong" — it is that endorsement carries no evidential weight in either
direction. Correctness and security must be argued from public analysis.

A softer but broader data point from the NIST PQC process itself: security
estimates for selected lattice schemes were repeatedly revised *downward*
after submission. Kyber-512's 2017 submission called its analysis
"conservative"; by round 3 the parameter set had been replaced with a patched
cryptosystem and re-estimated, described at the Third PQC Standardization
Conference as "tentative." NIST's coarse security "categories" (1/3/5) also
mask real bit-level losses — the Risk-Management Team analysis documents
candidates whose category placement survived multi-bit estimate collapses.

## 2. The lattice monoculture problem

The single most important structural fact in current PQC: nearly every
standardized KEM/signature rests on lattice assumptions, and the attack
literature has been moving steadily *against* lattice schemes.

**"Risks of lattice KEMs" (NTRU Prime Risk-Management Team, 2021)** — a
deliberately adversarial meta-analysis. Core claims, each with citations:

- The PQC attack surface is far larger than the population publicly working
  on attacks ("cryptanalytic overload"): easy attacks took years to discover
  even on deployed candidates. Round2 was broken by hash-input pattern in
  its FO transform; the official Frodo software was broken by a timing attack
  through `memcmp` despite claiming side-channel protection.
- Claimed complexity "barriers" have a near-perfect record of falling:
  Ideal-SVP exp(n^{1/2}) → exp(n^{1/4}) techniques (Pellet-Mary–Hanrot–Stehlé
  2019); combinatorial attacks on ternary keys exponent 0.5 → 0.25+o(1)
  (Kirshanova–May 2021); quantum sieving exponent improvements breaking
  believed-optimal bounds (Chailloux–Loyer 2021).
- Implementation detail is as dangerous as core hardness — the failure modes
  are in the glue (FO transforms, comparison operations, failure rates).

**arXiv:2610.11254 (October 2026)** — provable subexponential classical
algorithms for secret recovery across all seven NIST third-round lattice
families, including NTRU-type quotient relations and Falcon. Two essential
caveats: (1) the authors explicitly state no reduction in *concrete* security
for current parameter sets — the result is asymptotic evidence against the
small-secret design pattern, not a practical break; (2) the paper discloses
heavy LLM assistance in the derivations, so proofs carry elevated
verification risk until digested by the community. Tracked, not canon.

**What this implies for this crate.** The risk is not any particular lattice
scheme — it is monoculture. NIST's pick-one-per-role standardization
concentrates systemic risk; hybrid AND-composition distributes it. If any
single assumption class fails, a hybrid construction survives on its
remaining component. This is the primary architectural justification for
`signing::hybrid` and it does not depend on any lattice result being correct —
it is a portfolio argument, not a bet.

## 3. Component provenance

### NTRU Prime (sntrup761)
Chosen over the NIST-selected Kyber on the Risk-Management Team's published
reasoning: no quotient structures, no decryption-failure amplification
surface, conservative parameterization. Ironically, NTRU Prime was *rejected*
by NIST — so byte-exactness against the design team's KATs is evidence of
faithfulness to the designers' intent, not convergence with the
standardization outcome. Note honestly: sntrup761 is also a lattice scheme;
it does not escape the monoculture alone. That is what the hybrid layer is
for, and hash-based alternatives are the longer-horizon hedge.

### Curve41417 / Ed41417
Not a custom invention — a published academic design (Bernstein, Lange,
Chuengsatiansup), deployed in the Blackphone. Design rationale from the
literature: d = 3617 is the *smallest* value satisfying the IEEE P1363
criteria with cofactor-8 prime-order subgroup *and* twist security (twist
cofactor 8); the prime 2^414−17 enables reduction with one shift and two
additions; limb arithmetic wastes <1% bandwidth. Security target >2^200 —
deliberately above the ~2^128 of Ed25519, because margin against
cryptanalytic surprise is the point. The custom-implementation risk is real
(this is the crate's highest-residual-risk arithmetic) but the curve design
itself is published, analyzed, and twist-secure by construction.

### Falcon-512/1024
Falcon = GPV framework + NTRU lattices + fast-Fourier sampling. Its security
proofs exist in both ROM and QROM — structurally stronger proof footing than
Fiat–Shamir-only schemes. The known implementation burden is the discrete
Gaussian sampler (the side-channel-exposed component); using `falcon-rs`
rather than a custom sampler is a deliberate risk-transfer decision. The
overstretched-NTRU attack family is blocked by design (q = 12289 small, f,g
not too small). Falcon is also inside the arXiv:2610.11254 asymptotic
result — another reason it appears here only inside hybrids, never alone.

### Hash-based fallback posture
SPHINCS+ (now FIPS 205 / SLH-DSA) represents the conservative end of the
signature design space: security reduces to second-preimage resistance of
the hash function, no collision resistance needed, no lattice structure at
all. Implemented behind the optional `slh-dsa` feature (`Shake128f` for fast
signing and `Shake128s` for compact 7,856-byte signatures, with hedged
`OptRand` randomization) as the third mathematical family for archival/root
proofs. *(Snapshot as of this note's date: the family has since grown to
SHAKE 192s/f and 256s/f — FIPS 205 categories 3/5 — see `CHANGELOG.md`.)*

### Ed25519 / X25519 / ChaCha20-Poly1305 / SHA-2/3 / BLAKE3 / Argon2id
The classical components are the widely-deployed, extensively-cryptanalyzed
baseline. Their presence is justified by public scrutiny over years, not by
their RFC/FIPS numbers.

## 4. What this evidence does and does not establish

- It establishes that the *design deviations* are reasoned positions with
  published support, not improvisation.
- It establishes that hybrid composition is the correct response to the
  documented instability of individual PQC assumptions.
- It does **not** establish implementation correctness — that is what KATs,
  differential testing, constant-time review, and ultimately independent
  audit are for.
- It does not eliminate the monoculture residual: classical + lattice hybrid
  still concentrates post-quantum risk in lattice assumptions. The honest
  hedge is hash-based or symmetric-key-diversity construction, not yet built.

## References

- NTRU Prime Risk-Management Team, "Risks of lattice KEMs" (2021.10.31)
- arXiv:2610.11254 — subexponential classical secret recovery across NIST
  third-round lattice families (Oct 2026; asymptotic, LLM-assisted proofs)
- Bernstein, Lange, Chuengsatiansup — Curve41417 design materials
- Fouque et al. — FALCON specification v1.2 (2020)
- Bernstein et al. — "The SPHINCS+ Signature Framework" (2019)
- RFC 8032 — EdDSA parameterization (Ed25519/Ed448/Ed41417 lineage)

## 5. December 2026 Cryptanalysis Update

Cross-referencing the 2026 literature against the local corpus yields five concrete hardenings implemented across `origin-crypto-sdk` and `origin-stack`:

1. **Power-of-two cyclotomic targeting & `sntrup761` vindication:** Anthropic's Nov 2026 formal-math preprint (`arXiv:2611.quantum-algorithms-module-lattices`) gives asymptotic quasi-polynomial quantum algorithms for module lattices over power-of-two cyclotomic rings `Z[x]/(x^n + 1)` (while stating concrete costs remain "galactic" on ML-KEM/ML-DSA and explicitly excluding general lattices and other rings). `sntrup761` (`Z_q[x]/(x^761 - x - 1)`) avoids power-of-two cyclotomic subfields entirely.
2. **Code-based KEM selection (`HQC-128`, not Classic McEliece or BIKE):** `arXiv:2610.31196` and `arXiv:2610.36808` document 2024–2026 classical structural attacks on binary Goppa codes ($2^{89}$–$2^{128}$ conditional key recovery) and Germany's 2026-09-29 BSI advisory against new Classic McEliece deployments, while noting `HQC` is unaffected. Weak-key DFR (`arXiv:2204.13885`) and 2026 BGF deep-learning side-channel attacks (`10.1186/s42400-026-00653-9`) likewise rule out BIKE. Feature `hqc` adds pure-Rust `HQC-128` (`hqc-kem`) and **`Suite 0x0004` (`X25519 + sntrup761 + HQC-128`)** with three distinct mathematical foundations and optional PSK mixing.
3. **Double-signing & QROM signature hygiene:** Bernstein (June 2026, *Exploiting ML-DSA Bugs*) demonstrates 1s laptop key recovery from small ML-DSA bugs and proves classical + PQ double-signing yields strictly fewer breakable keys than solo PQ. `arXiv:2611.33666` (Nov 2026) proves Falcon's QROM reduction while showing tight margin pressures on `Falcon-512` (so archival policies standardize on `Falcon-1024`), and `arXiv:2504.00320` (*SHIFT SNARE*) motivates keeping `falcon-rs` only inside hybrids plus hedged `OptRand` on `SLH-DSA` (`128f` and compact `128s`).
4. **Transcript- and public-key-bound combiner (`combine_shared_secrets_v2`):** Per `arXiv:2609.21273`, standalone hybrid combiners without negotiation-transcript binding downgrade with probability 1 in minimal handshakes; `combine_shared_secrets_v2` binds `suite_id`, `output.len()`, `transcript_context`, `SHA3-256(pk_i)`, `ct_i`, and optional `psk` via `HKDF-SHA3-512`, paired with `derive_confirmation_tag`.
5. **512-bit ratchet state (`hkdf_sha3_512`):** Mitigates TMTO state-collapse attacks on symmetric key ratchets (*Hidden Stream Ciphers and TMTO Attacks on TLS 1.3, DTLS 1.3, QUIC, and Signal*) alongside explicit output-length separation.

## 6. ML-DSA removal (0.11.0)

ML-DSA (FIPS 204) was removed from this crate on 2026-12-04 — feature,
dependency, wrapper module, and re-exports. `AlgorithmId` `0x0406` is
retired and permanently reserved. This section records the decision because
it inverts the institutionally safe default: FIPS 204 is the standardized
"primary" post-quantum signature scheme, and keeping it would have cost
nothing politically. The evidence ranked by independence:

1. **Implementation fragility demonstrated, not hypothesized.** Bernstein,
   *Exploiting ML-DSA Bugs* (June 2026, `cr.yp.to/papers/mldsa-20260601.pdf`):
   small accidental implementation changes produce versions that pass typical
   test suites, interoperate with authentic ML-DSA, and permit key recovery
   in about one second on one laptop core. The indicted surface is the
   implementation complexity the scheme imposes on every implementer — the
   same failure class as the lattice-risks cluster in section 2, here proven
   against the standardized scheme itself rather than hypothesized from
   adjacent ones.
2. **Zero consumption in the stack.** Vault identity is Ed25519 +
   Falcon-1024 (+ SLH-DSA archival); no product path in any dependent crate
   ever enabled the `ml-dsa` feature. The inventory was dead weight carrying
   a live fragility surface — every additional primitive in the tree is
   audit scope, supply-chain exposure, and misuse opportunity with no
   compensating user.
3. **The direction of lattice cryptanalysis.** The November 2026 results
   (section 5 item 1) are asymptotic and concretely galactic — but they
   moved confidence in structured lattices *downward*, and the scheme's own
   ecosystem conceded the margins question from the other side (Kaiburr,
   `eprint 2026/2730`, Lyubashevsky–Schwabe engineering higher-security
   module-lattice parameters because rank increases alone hit
   decryption-failure limits). A scheme earning nothing should not be held
   through a declining confidence curve.

What this decision is **not**:

- Not a claim that ML-DSA is broken. No practical attack exists or is
  claimed anywhere in the evidence above.
- Not a verdict on lattice signatures generally — Falcon-1024 remains, as
  the operational hybrid leg, on distinct evidence (compactness is
  load-bearing where it is used; signatures carry no
  harvest-now-decrypt-later exposure; never solo by construction).
- Not a door closed forever. If a future deployment genuinely requires
  FIPS 204 interop, the correct shape is an external, isolated shim — not
  re-introduction into the core crate. `0x0406` stays retired regardless:
  a resurrected implementation would take a fresh identifier.

## 7. The zero-lattice signature hybrid (0.12.0)

The same day ML-DSA was removed, the crate gained `Ed448SlhDsa128s`
(`0x0507`) — the constructive complement to the subtraction. The reasoning
chain, for reviewers checking the posture rather than the code:

1. Sections 5–6 document a one-directional confidence decline in lattice
   assumptions, accelerated by AI-assisted cryptanalysis (the Anthropic
   November result; eprint 2026/3129's quasi-polynomial orthogonal
   decomposition six weeks later, itself developed with AI assistance).
   Neither result is practical; both are asymptotic; the *rate* is the
   signal.
2. The correct response to a declining-confidence family is not abandonment
   — it is ensuring that the positions requiring the longest assurance
   horizons do not depend on that family at all. Signatures divide cleanly:
   high-volume operational positions need compactness and can tolerate
   hybrid-contained lattice exposure (Ed25519 + Falcon-1024 remains, on the
   note-22 analysis: no harvest-now-decrypt-later exposure for signatures,
   never solo by construction); root-of-trust positions — release signing,
   vault root keys, high-value artifacts verified for decades — have no
   such need.
3. `Ed448 + SLH-DSA-SHAKE-128s` is the maximal conservative combination:
   ~223-bit classical margin, security of the PQ leg reducing to hash
   collision resistance alone, zero lattice assumptions of any structure —
   outside both attack forms identified in the 2026 literature (algebraic
   and hidden-orthogonal). The costs (~8 KB signatures, multi-second
   signing) are irrelevant at the positions it serves.
4. Hedged `OptRand` signing is the recommended production mode, per the
   section-5 double-signing/fault-analysis posture.

5. Both FIPS 205 parameter sets are exposed as separate constructions
   (`Ed448SlhDsa128s` `0x0507`, `Ed448SlhDsa128f` `0x0508`). The f/s
   tradeoff is performance-only — measured on the reference machine: ~10×
   signing speed for ~2.2× signature size and ~6× slower verification —
   so the choice is positional (128s for root-of-trust; 128f where signing
   frequency matters), never a security compromise. Wire formats are
   fixed-size and mutually non-interoperable by length.

This is also the documented answer to a natural reviewer question — "if
you distrust lattice signatures for long horizons, what do you sign roots
with?" — asked before it arrives.
