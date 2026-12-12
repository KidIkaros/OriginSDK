# Proof Note: Hybrid KEM Combiner — Either-Leg Security Argument

**Date:** 2026-12-12 · **Scope:** `src/kem/hybrid.rs` combiners (v1, v2, v2-dual) and the confirmation tag · **Method:** literature-anchored internal review, X-Wing (IACR CiC 2024) as the proof template · **Status:** internal argument — external review required. This page discharges note 32 immediate fix #4 (vault: "Corpus Gap Closure", Finding 3).

## 1. Constructions — what the code actually does

| Variant | Function | KDF | Salt binds | IKM | Domain label |
|---|---|---|---|---|---|
| v1 (legacy) | `combine_shared_secrets` | HKDF-SHA3-256 | `len(context)‖context‖(len(ct_i)‖ct_i)*` | `ss_1‖…‖ss_n` | `…:kem:hybrid:v1` |
| v2 | `combine_shared_secrets_v2` | HKDF-SHA3-512 | `suite_id`, `output.len()`, full `transcript_context`, `SHA3-256(pk_i)` per recipient public key, every `ct_i` | `ss_1‖…‖ss_n(‖psk)` | `…:kem:hybrid:v2` |
| v2-dual (preferred; suites `0x0006`/`0x0007`) | `combine_shared_secrets_v2_dual` | two independent channels: `K1 = HKDF-SHA3-512(IKM, salt_with_SHA3-256(pk))`, `K2 = HKDF-BLAKE3(IKM, salt_with_BLAKE3(pk))`; `K = K1 ⊕ K2` | same as v2, with each channel using its own public-key binding hash | same as v2 | `…:v2-dual:sha3` / `…:v2-dual:blake3` |

Post-derivation: `derive_confirmation_tag` = `HMAC-SHA3-256(session_key, CONFIRM_V2_INFO ‖ len(transcript) ‖ transcript)` — an explicit key-confirmation tag binding the session key to the transcript.

All inputs are length-prefixed, so `("ab","c")` and `("a","bc")` cannot collide and no leg is silently dropped or reordered; frozen vectors pin the byte-exact behavior (module docs, `kem/hybrid.rs`).

**Why dual-KDF:** the v2 single funnel is where every component KEM family's security converges on one hash construction. The dual variant removes that single point: an attacker must break *both* hash constructions as PRFs to distinguish the session key. The BLAKE3-only variant (retired suite id `0x0005`, never published) was rejected pre-publication as strictly dominated — it *relocates* the single hash point instead of removing it.

## 2. The either-leg assumption (stated precisely)

**Assumption E.** At least one component KEM `i*` is IND-CCA2, and its shared secret `ss_i*` is uniform (or retains ≥ 256 bits of min-entropy) and independent of the adversary's view given `(pk_i*, ct_i*, transcript, suite_id)`.

Under Assumption E the IKM retains ≥ 256 bits of min-entropy from the adversary's view. Modeling the channel KDFs as independent PRFs (random-oracle idealization of HKDF-Extract/Expand), each channel output is indistinguishable from uniform, hence so is `K` (v2) and `K1 ⊕ K2` (v2-dual): XOR with any value independent of the distinguisher's view preserves indistinguishability.

This is the either-way property the suites rely on: if any one leg falls — sntrup761 broken, HQC broken, ML-KEM broken — the remaining legs' secrets still protect the session key. Same "no single assumption is load-bearing" philosophy as `signing::hybrid`, applied to key establishment.

## 3. Two-case structure, mirroring X-Wing

X-Wing (Barbosa, Connolly, Duarte, Kaiser, Schwabe, Varner, Westerbaan; IACR Communications in Cryptology 1(1), 2024-04-09, DOI 10.62056/a3qj89n4e) is a hybrid KEM over X25519 and ML-KEM-768 with a full IND-CCA proof. The structure of the result: classical security holds under the strong Diffie–Hellman assumption in the X25519 nominal group (random-oracle model) *even when ML-KEM is modeled as providing nothing beyond ciphertext collision resistance*; post-quantum security holds in the standard model if ML-KEM-768 is IND-CCA and SHA3-256 is a PRF. Secure if either leg is secure — but proven for one specific construction (a single domain-separated SHA3-256 over the ML-KEM ciphertext, both shared secrets, and the X25519 public key), and the authors stress the guarantees "may not apply in the general case."

Mirrored for this SDK:

- **Case 1 (a PQ leg holds):** some `ss_i*` uniform + IND-CCA2 ⇒ by Assumption E and the channel model, `K`/`K1 ⊕ K2` is pseudorandom.
- **Case 2 (the classical leg holds):** if strong DH in the X25519 nominal group is hard, `ss_x25519` is unpredictable, and the same argument runs with `i*` = the X25519 leg. Stated assumption, not a derived fact: X25519 output is a curve-point encoding — high-entropy but not strictly uniform; HKDF-Extract flattens it, and the entropy accounting is part of the review checklist below.
- **Dual-KDF virtue (note 32, Finding 3):** XOR of two PRF outputs is the classical robustness combiner; if either (hash, KDF) pair remains secure, the output is secure — a stronger either-way shape than XOR of raw shared secrets. Honest boundary: distinguishing `K1 ⊕ K2` requires inverting or distinguishing a channel over the secret IKM; breaking one hash family *as a PRF* (distinguishing that channel's output without computing it) does not by itself yield the session key — but **no published reduction exists for the XOR-of-KDFs pattern** in the surveyed corpus (note 32 gap two). This page states the assumption; it does not close the reduction.

## 4. Transcript-binding status (note 32 gap one — resolved in code)

Note 32 required checking whether the three encapsulated ciphertexts and peer public keys feed the KDF inputs or are only bound later in a transcript hash. Code audit result: **v2 and v2-dual bind them at the KDF level** — every `ct_i` enters the salt length-prefixed, every recipient `pk_i` enters as a `SHA3-256` hash (BLAKE3 in the dual channel), alongside `suite_id`, the output length, and the full caller transcript. Cross-session mix-and-match and key substitution are therefore blocked at derivation time, matching X-Wing's structure; no later transcript hash is load-bearing for the derivation itself. The confirmation tag adds post-derivation binding for explicit key confirmation.

v1 binds the caller context and all ciphertexts but **not** the public keys — it is the legacy path (pre-`arXiv:2609.21273` hardening); every current suite (`0x0004`, `0x0006`, `0x0007`) uses v2 or v2-dual.

## 5. What remains unproven (proofs-owed ledger, note 32 item 11)

1. No published reduction for the XOR-of-KDFs pattern — this page is the argument, not the proof.
2. Min-entropy accounting for X25519 output (clamping, curve-point encoding) — assumption stated, not derived.
3. Interaction of the optional PSK with the entropy accounting (a PSK adds entropy but also couples sessions; the 2020 "bolt commitment on" constructions changed privacy bounds — the same caution applies here).
4. AKE-level composition (PQ-WG's Tamarin-plus-computational bar) — out of scope for this page.
5. ChaCha20-BLAKE3's commitment *grade* (CMT-1..CMT-4) — structural games now pinned in `tests/aead_commitment.rs`; the grade claim rests on upstream's construction.

## 6. Disposition

Internal argument; external review required — ship with `AUDIT_PACKAGE.md`. Reviewer checklist:

1. Verify the Assumption E reduction in the ROM/independent-PRF model, including the min-entropy accounting for curve-point secrets.
2. Verify the dual-channel independence claim under a shared IKM (both channels derive from the same secret material with different salts and domain labels).
3. Verify the length-prefixing / collision-resistance argument for the salt and IKM layouts.
4. Verify that the frozen hybrid-combiner vectors pin the byte-exact behavior claimed in the module docs.
5. Check the X-Wing caveat applies here as there: guarantees proven for a concrete construction may not transfer to parameter or suite changes.

**Cross-references:** `docs/AUDIT-NOTE-hybrid-combiner.md` (signature combiner — H-1 domain separation, implemented 2026-11); vault note 32 Finding 3 + immediate fix #4; vault note 14 (evidence matrix); `src/kem/hybrid.rs` module docs (construction, suite table, combiner lemma).
