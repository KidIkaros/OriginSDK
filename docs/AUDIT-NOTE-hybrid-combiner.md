# Audit Note: Hybrid Signature Combiner — Separability Analysis

**Date:** 2026-11-30 (corrected from an erroneous future date) · **Scope:** `src/signing/hybrid/` · **Method:** literature-anchored
internal review (academic combiner-security literature — Bindel, Stebila,
Hale lineage on signature non-separability — and composite-signature
practices) · **Status:** internal finding, external review still required

## Summary

The hybrid constructions implement the AND-combiner correctly for the core
unforgeability property, but deviate from emerging standard practice on
**non-separability**: component signatures are raw algorithm signatures over
the raw message, so any component can be stripped from a hybrid artifact and
presented as a valid standalone signature on the same message.

## What is correct (verified)

1. **AND-combiner unforgeability** — both component signatures cover the
   identical message and both must verify (`both_must_verify`). The hybrid
   inherits the strength of the stronger component: forging requires breaking
   every component still standing. This is the correct hybrid property.
2. **Key derivation domain separation** — `HybridSigningKeyBundle::from_seed`
   derives per-algorithm seeds through HKDF with distinct info strings
   (`domain ‖ "ed25519"`, `domain ‖ "falcon1024"`). Cross-algorithm key
   reuse is excluded by construction.
3. **Format-layer algorithm binding** — `algorithm_id.rs` versions operations
   explicitly with a downgrade policy, so artifacts declare their expected
   verification algorithm suite.
4. **Verification hygiene** — constant-time digest comparison, fallible
   variants at every panic-capable site.

## Finding H-1 (medium — mitigated in code 2026-11, external review pending): component signatures are extractable

`Ed25519Falcon1024::sign` computes `ed25519_sk.sign(message)` and
`falcon_sign(message)` over the raw message. Nothing in either signature
binds it to the hybrid context. Consequently:

- The Ed25519 component of any hybrid signature is a valid **standalone**
  Ed25519 signature on the same message, indistinguishable from one produced
  outside the hybrid scheme. The same holds for the Falcon component.
- **Cross-construction confusion**: constructions sharing a component key
  (`Ed25519Blake3`, `Ed25519Shake256`, `Ed25519Skein512`, the Falcon
  variants) produce mutually interchangeable components — a component lifted
  from one construction's artifact verifies inside any other.

**Why this matters on structural grounds:** the weakness does not depend on
any standards document. It is a *cross-context replay* property: the
component signature bytes are valid in two contexts (standalone and hybrid)
simultaneously. Domain separation is the generic countermeasure — the same
principle this crate already applies correctly in its HKDF key derivation.
The composite-signature design work (IETF LAMPS) independently arrived at
the same construction: a fixed domain separator is prefixed into the signed
payload of each component precisely so components are non-extractable.
The downgrade resistance therefore does not rely solely on format-layer
discipline at every verifier, forever.

**Current mitigation:** the algorithm-ID system binds algorithm suites at
the envelope layer. The finding's severity depends on a question external
review should answer: are there consumption paths where a component key is
*also* used standalone (or where an artifact type confusion is possible)?
If every verifier strictly honors the algorithm-ID layer, exploitation
requires a verifier bug; if any component key ever signs standalone traffic,
extraction is live today.

**Remediation options** (wire-format breaking — requires a format version
bump, so a design decision, not a patch):

1. Sign `DOMAIN_SEP ‖ message` in each component, where `DOMAIN_SEP` is
   construction-specific (e.g. `b"origin-hybrid-ed25519-falcon1024-v1"`).
   Components become non-extractable and constructions non-confusable.
   This is the composite-signature practice.
2. Alternatively/additionally: cross-bind components into each other's
   signed payload (Ed25519 signs `message ‖ falcon_sig` or a digest of it),
   giving non-separability even where the format layer is ignored.

## Finding H-2 (informational): digest-binding constructions add no unforgeability

`Ed25519Blake3`/`Ed25519Shake256`/`Ed25519Skein512` combine a signature with
a hash of the same message. The digest is public-coin recomputation — it
commits the artifact to the message through a second hash function but adds
no second unforgeability assumption. These constructions are not harmful,
but their security contribution should not be represented as "hybrid" in
the AND-combiner sense; consumers comparing construction names may
overestimate them. Recommend documenting the distinction in the module
docs or renaming the family.


## Remediation — IMPLEMENTED (2026-11)

Domain separation is now applied in `src/signing/hybrid/constructions.rs`:
every hybrid construction signs/verifies `b"origin-hybrid-<construction>-v1" ‖ message`
(the KDF construction incorporates the user-supplied domain:
`origin-hybrid-ed25519-chacha20-blake3-sha3-256-v1:<domain>`).
Component signatures are no longer byte-identical to standalone signatures
over the same message, closing the cross-context replay channel.

**This is a wire-format breaking change**: hybrid signatures produced before
this change do not verify after it, and vice versa. The two tests that
previously asserted byte-identical components across constructions
(`cross_construction_*_component_consistency`) were rewritten to assert the
opposite (non-separability), including a direct check that a hybrid Ed25519
component does not verify as a standalone signature over the raw message.

## References

- Bindel, Hale et al. — hybrid/combiner non-separability analysis (academic lineage): weak/strong non-separability definitions
- IETF LAMPS composite-signature design (draft-ietf-lamps-pq-composite-sigs): independent convergence on domain-separated component payloads — cited as corroboration, not authority
- Shaw, "quantum-safe" (arXiv:2605.17061): insecure combiner implementations as a known production risk; externally-anchored readiness dimensions

## Disposition

H-1 mitigation is implemented in `src/signing/hybrid/constructions.rs`:
construction-specific domain separators are now signed inside every component
(wire-format breaking as of 2026-11). The remaining work is **external review**
of that change via `AUDIT_PACKAGE.md`, plus an owner decision on whether any
pre-change signatures need a compatibility path. H-2 (digest-binding
constructions add no second unforgeability assumption) remains an informational
naming/docs task. This note should ship with the audit package.
