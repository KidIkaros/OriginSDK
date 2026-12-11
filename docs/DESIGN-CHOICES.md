# Design Choices — an educational guide to OriginSDK

*Why the SDK is built the way it is, and where to verify each claim yourself.*

This document is the "why" companion to the [README](../README.md) (the "what")
and the reference docs in [`docs/`](.). It is written for someone who wants to
**understand the reasoning**, not just call the API. Every choice below follows
the same shape:

> **The decision** → **the threat it answers** → **the trade-off accepted** →
> **where to see it in code** → **how to try it**.

Nothing here is a security guarantee. Claims are bounded by the evidence tiers
in [`STABILITY.md`](../STABILITY.md); read [§8](#8-evidence-tiers--validation-honesty)
before trusting any of them.

**Prefer to learn by running?** The in-repo interactive paper turns these
choices into live experiments:

```bash
cargo build --release --examples
cd guide && npm install && npm run dev   # optional Node toolchain; SDK is pure Rust
```

| Choice | Guide experiment | Runnable example |
|---|---|---|
| Hybrid AND-composition (§1) | E1 | `cargo run --release --example hybrid_sign` |
| Committing AEAD (§5) | E2 | `cargo run --release --example encrypt_file` |
| Domain separation / seed hierarchy (§4) | E3 | `cargo run --release --example seed_tree` |
| Deterministic KDF (§3, §4) | E4 | `cargo run --release --example kdf_derive` |

---

## 1. Hybrid-first: AND-composition, a portfolio not a bet

**Decision.** Every default signature and KEM combines a *classical* and a
*post-quantum* component so that the result is secure if **either** assumption
survives. Ed25519 + Falcon-1024 for signing; X25519 + NTRU Prime for key
exchange. This is logical **AND** (both must break), not OR.

**Threat.** "Harvest now, decrypt later": an adversary records ciphertext today
and waits for a cryptographically relevant quantum computer. But the deeper
structural risk is **lattice monoculture** — nearly every standardized PQC
scheme rests on lattice assumptions, and the attack literature has moved
steadily against them (see the subexponential classical results catalogued in
[`RESEARCH-NOTE-cryptanalysis-evidence.md`](RESEARCH-NOTE-cryptanalysis-evidence.md) §2).

**Why AND, and why this is not a bet on any one result.** The hybrid layer is a
*portfolio argument*: it does not depend on any particular lattice attack being
correct. If lattices fall, the classical component still holds; if the classical
component is broken by a quantum machine, the PQC component still holds. The
research note is explicit that this justification "does not depend on any lattice
result being correct — it is a portfolio argument, not a bet."

**Trade-off.** Larger signatures and keys, two verification paths, and a
combiner that must itself be audited (see §4). The SDK accepts size and
complexity to avoid a single point of cryptographic failure.

**See it.** [`README.md`](../README.md) "Why hybrid-first";
[`RESEARCH-NOTE-cryptanalysis-evidence.md`](RESEARCH-NOTE-cryptanalysis-evidence.md) §2;
`src/signing/hybrid`, `src/kem/hybrid.rs`.
**Try it.** E1 / `hybrid_sign` — signs with both components, verifies, then
shows a tampered signature is rejected.

## 2. NTRU Prime over the NIST-selected Kyber

**Decision.** The default hybrid KEM uses **sntrup761 (NTRU Prime)** rather than
ML-KEM/Kyber, with ML-KEM-768 and HQC-128 available for diversity.

**Threat / reasoning.** Chosen on the NTRU Prime Risk-Management Team's published
argument: **no quotient structures**, **no decryption-failure amplification
surface**, and conservative parameterization. The research note records the
honest irony: NTRU Prime was *rejected* by NIST, so byte-exactness against the
design team's KATs is evidence of **faithfulness to the designers' intent**, not
convergence with the standardization outcome.

**Honest limit.** sntrup761 is *also* a lattice scheme. It does not escape the
monoculture by itself — that is exactly what the hybrid layer (§1) is for.
ML-KEM-768 and HQC-128 (code-based, a different assumption family) exist so a
consumer can diversify away from lattices entirely where their threat model
demands it.

**See it.** [`RESEARCH-NOTE-cryptanalysis-evidence.md`](RESEARCH-NOTE-cryptanalysis-evidence.md)
"NTRU Prime (sntrup761)"; [`README.md`](../README.md) primitives table.

## 3. Deterministic nonces: removing the RNG from the failure path

**Decision.** Schnorr-style signatures derive their nonce **deterministically**
(EdDSA-style) from the secret key and message, rather than from fresh randomness
per signature.

**Threat.** A reused or biased nonce in a Schnorr/ECDSA signature leaks the
private key algebraically. Real-world RNG failures (the Debian OpenSSL bug,
embedded devices with weak entropy, the PlayStation 3 ECDSA nonce reuse) have
repeatedly turned "random nonce" into "key recovery." Making the nonce a
deterministic function of key‖message removes the RNG from that failure path
entirely: the same inputs always produce the same safe nonce, and a broken RNG
cannot cause nonce reuse across *different* messages.

**Trade-off.** Deterministic signing is sensitive to fault attacks (a glitched
signature can leak the key), so it is paired with constant-time discipline (§7)
and verification. The SDK's EC-Schnorr Fiat-Shamir composition remains in
external-review scope — see [`CONSTANT_TIME.md`](CONSTANT_TIME.md).

**See it.** [`README.md`](../README.md) "deterministic EdDSA-style Schnorr
nonces"; `src/ec_schnorr.rs`.
**Try it.** E4 / `kdf_derive` shows the same deterministic-derivation philosophy
applied to key material: identical inputs → identical output, distinct context →
distinct keys.

## 4. Domain separation & non-extractable component signatures

**Decision.** Component signatures inside a hybrid bundle are **domain-separated**
and **non-extractable**: a component signature cannot be lifted out and replayed
as a standalone signature, and derived keys are bound to their purpose.

**Threat.** The hybrid-combiner audit ([`AUDIT-NOTE-hybrid-combiner.md`](AUDIT-NOTE-hybrid-combiner.md))
found **H-1**: without domain separation, a signature produced as one component
of a hybrid could be *separated* and presented as an independent signature —
a cross-protocol replay. The remediation binds each component to a
component-specific domain, and a regression test guards it ("H-1 test-guarded").
The same note records **H-2** (digest-binding) as informational, showing the
audit distinguishes exploitable findings from hardening notes.

**Why it matters beyond signatures.** The seed hierarchy applies the same idea:
`SeedHandle::derive_key(domain)` produces keys that are cryptographically bound
to their domain, so a key derived for "encryption" cannot be confused with one
derived for "signing." This is the principle that makes a single master seed safe
to fan out into many purpose-specific keys.

**See it.** [`AUDIT-NOTE-hybrid-combiner.md`](AUDIT-NOTE-hybrid-combiner.md) (H-1, H-2);
`tests/hybrid_rigorous.rs` (`cross_construction_ed25519_component_non_separability`); `src/seed`.
**Try it.** E3 / `seed_tree` — prints `derive_key domain separation: PASSED`
and `Deterministic: PASSED`.

## 5. Committing AEAD as the recommended default

**Decision.** For symmetric encryption the SDK **recommends ChaCha20-BLAKE3**, a
*committing* AEAD, over XChaCha20-Poly1305 (which is non-committing).

**Threat.** Non-committing AEADs let one ciphertext decrypt validly under
*multiple* keys. That enables **partitioning-oracle** attacks and the
**Invisible Salamanders** class (a ciphertext that opens two different plaintexts
for two different recipients). The source states the property plainly:
ChaCha20-BLAKE3 is a "Committing AEAD — immune to partitioning oracle &
Invisible Salamanders attacks."

**Trade-off.** Committing constructions cost an extra hash binding and are not
the interoperable default everywhere; XChaCha20-Poly1305 remains available for
cases that need the standard nonce-based AEAD. The SDK makes the *safer* property
the recommended one and documents when the other is appropriate.

**See it.** `src/chacha20_blake3.rs:9`; `src/algorithm_id.rs` (`ChaCha20Blake3 = 0x0103`);
[`README.md`](../README.md) primitives table.
**Try it.** E2 / `encrypt_file` — round-trips ChaCha20-BLAKE3 and shows wrong
AAD and tampered ciphertext are both rejected.

## 6. Own the symmetric/hash layer; keep lattice/FFT external

**Decision.** The SDK deliberately **vendors and owns** the symmetric and hash
primitives (ChaCha20, Poly1305, Keccak/SHA-3/SHAKE, constant-time comparison)
while **keeping standardized asymmetric/lattice cores external and pinned**
(`falcon-rs`, `ml-kem`, `slh-dsa`, `ed25519-dalek`, `k256`).

**Threat.** [`DESIGN-deps-reduction.md`](DESIGN-deps-reduction.md) frames the real
risk precisely: not "a dependency exists," but "an *unverifiable constant or code
path* in an audited-but-not-executed crate." It cites Dual EC's backdoored
constant `Q`, Juniper's dead-code PRNG branch, and EUCLEAK's constant-time
`memcmp` that survived ~80 evaluations because the vulnerable branch was never
exercised. Owning the symmetric/hash layer makes those constants **readable
in-tree** and puts a KAT/differential gate on the *actually-used* path.

**Why not own everything.** The same corpus (ENISA + lattice-risks) warns that
lattice and FFT implementations are *the* failure class — discrete-Gaussian
samplers, modular inversion, decryption-failure handling. Hand-rolling those
trades a auditable dependency for a likely implementation bug. So the verdict is
split: **own where constants live and specs are short; keep external where
implementations break**, pinned and interop-tested.

**Trade-off.** More first-party code to maintain and KAT-gate, in exchange for
removing the "audited but never executed" gap on the paths that matter.

**See it.** [`DESIGN-deps-reduction.md`](DESIGN-deps-reduction.md) §1–§2;
[`ARCHITECTURE.md`](ARCHITECTURE.md) layering rules; `src/primitives`, `src/internal`.

## 7. Constant-time by design — and honestly bounded

**Decision.** Secret-dependent operations use constant-time discipline:
`subtle::ConstantTimeEq` for every signature/MAC/tag comparison, branchless
arithmetic for NTRU Prime decapsulation failure selection and keygen sorting,
and fiat-crypto field arithmetic via `k256`.

**Honest limit.** [`CONSTANT_TIME.md`](CONSTANT_TIME.md) is careful to say
"designed CT" means *the source contains no secret-dependent branch or loop
bound* — **not** a certified guarantee. Compiler codegen is left to external
review. The doc also enumerates what is *deliberately not* constant-time because
it touches only public data (malformed-input rejection, syndrome positions,
container headers), and lists residual risks (upstream `ml-kem`/`falcon-rs` CT
posture is upstream's contract). Wall-clock timing tests detect *gross* leaks
only; they cannot prove constant-time behavior.

**Why teach it this way.** A crypto SDK that claims "constant-time" without
bounding the claim is overclaiming. This one shows the mechanism, the boundary,
and the residual risk side by side.

**See it.** [`CONSTANT_TIME.md`](CONSTANT_TIME.md); `tests/timing_tests.rs`.

## 8. Evidence tiers — validation honesty

**Decision.** Every component carries an evidence tier in
[`STABILITY.md`](../STABILITY.md):

- **Tier A** — externally validated (independent review or formal evidence).
- **Tier B** — custom implementation verified **byte-exact against independent
  vectors** and constant-time reviewed with timing tests. Residual risk: flaws
  the vectors do not reach.
- **Tier C** — experimental / not production-ready (e.g. the FAEST additions,
  the opt-in `atomguard` surface).

**Why it matters.** "Tested" is not "validated." Tier B is honest that passing
KATs proves faithfulness to a spec, not the absence of every side channel or
logic flaw. Tier C is honest that some surfaces are experimental. The interactive
paper parses this matrix live, so the guide cannot drift from the SDK's own
stated confidence.

**See it.** [`STABILITY.md`](../STABILITY.md) component matrix; the guide's
§3 "Security & Evidence" and Appendix A (CBOM).

## 9. Unicode recovery phrases — deliberately not BIP-39

**Decision.** Recovery phrases use **Unicode codepoints**, not English words,
and **SHA-3-256**, not SHA-256. They are explicitly **not BIP-39 compatible**.

**Reasoning.** The module doc states it directly: "Neither codec is BIP-39
compatible: Unicode codepoints instead of English words, SHA-3-256 instead of
SHA-256. Phrases generated here **cannot** be recovered by any other BIP-39
wallet. For BIP-39 interop, use the upstream `bip39` crate." This is a deliberate
scope boundary, not an oversight: the SDK owns its recovery format (v1 frozen:
2048-codepoint wordlist, 11-bit indices, truncated SHA-3-256 checksum; v2
alphabet-agnostic for rune/emoji packs) and tells you exactly when to reach for
the standard instead.

**Trade-off.** No cross-wallet interop. In exchange, a frozen, self-consistent
format and the freedom to use non-English alphabets. The SDK documents the
boundary rather than silently pretending compatibility.

**See it.** `src/recovery/mod.rs:21-26`; [`README.md`](../README.md) recovery row.

## 10. No duress primitive — by design

**Decision.** The SDK ships **no duress PIN, no self-destruct, no hidden-volume
helper, no active-wipe API**. [`duress-pattern.md`](duress-pattern.md) teaches
*application-level composition* of existing primitives instead.

**Reasoning (legal + forensic).** An active-wipe duress button is **provable**:
forensic examiners detect deleted-block TRIM markers, reboot logs, and SSD
wear-leveling records that persist after a wipe. That provability "crystallizes
prosecutable intent" under destruction-of-evidence statutes modelled on
18 U.S.C. §2232 — the doc cites real 2025–2026 border incidents. Shipping a
general `destroy_blob` API would invite developers to wire it to UI controls that
expose end users to prosecution.

**What the SDK offers instead.** Composition patterns: **P1** (operational
deniability — keep sensitive state off the device you carry; the recommended
default), **P2** (a distinguishable decoy vault where a wrong/duress passphrase
yields valid decoy plaintext with *no destruction and no audit signal*), and
**P3** (indistinguishable hidden volumes, high-risk). The hard truth the doc
states: **no technical pattern defeats rubber-hose compulsion except absence of
data.**

**Why teach it.** The most important design choice here is a *deliberate
absence*, and the reasoning is operational and legal, not cryptographic. It is
the clearest example of the SDK refusing to ship a feature that looks helpful but
transfers real-world risk to the user.

**See it.** [`duress-pattern.md`](duress-pattern.md) (threat model, P1/P2/P3,
§"Why Active-Wipe Is Out of Scope"). *Not legal advice; consult local counsel.*

## 11. Layering and golden vectors — the discipline underneath

**Decision.** The crate is layered so that low-level primitives never depend on
high-level composition, and every primitive is pinned by **golden/known-answer
vectors** before it is trusted.

**Why.** [`ARCHITECTURE.md`](ARCHITECTURE.md) documents the dependency rules and
the KAT-gate philosophy: a primitive earns its place by reproducing independent
test vectors byte-for-byte, and the layering keeps the audit surface bounded.
This is what makes §6 (owning the symmetric layer) safe — ownership without
vector-gating would just move the risk in-tree.

**See it.** [`ARCHITECTURE.md`](ARCHITECTURE.md); `tests/` (differential, KAT,
timing, and hybrid suites — `hybrid_rigorous.rs`, `hybrid_security.rs`,
`hybrid_golden_vectors.rs`).

---

## What this SDK deliberately does not claim

- It does **not** claim certified constant-time codegen (§7).
- It does **not** claim that passing KATs proves absence of all flaws (§8, Tier B).
- It does **not** claim NTRU Prime escapes lattice monoculture alone (§2).
- It does **not** ship a duress/self-destruct affordance (§10).
- It does **not** claim BIP-39 interoperability (§9).
- It does **not** claim any hybrid component is a bet on a single attack result (§1).

These boundaries are the point. An educational crypto SDK should teach you where
its confidence ends, not just where its features begin.

## Where to go next

1. Run the [interactive paper](../guide/README.md) — watch E1–E4 execute the real
   Rust examples and read the live evidence tiers and CBOM.
2. Read [`STABILITY.md`](../STABILITY.md) for the current tier of every component.
3. Read the deep-dives: [`RESEARCH-NOTE-cryptanalysis-evidence.md`](RESEARCH-NOTE-cryptanalysis-evidence.md),
   [`AUDIT-NOTE-hybrid-combiner.md`](AUDIT-NOTE-hybrid-combiner.md),
   [`DESIGN-deps-reduction.md`](DESIGN-deps-reduction.md),
   [`CONSTANT_TIME.md`](CONSTANT_TIME.md), [`duress-pattern.md`](duress-pattern.md).
4. Build and run the examples yourself: `cargo build --release --examples`.
