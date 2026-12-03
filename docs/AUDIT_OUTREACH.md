# Audit Outreach — Firm Shortlist & Engagement Draft

> **Status:** draft for operator review, 2026-12-04. Nothing here has been
> sent. Pair with `AUDIT_PACKAGE.md` — that document is the technical
> enclosure; this one is the commercial act.

## 1. What we are buying

A scoped expert review of the **Phase 1 narrow commercial core** (see
`AUDIT_PACKAGE.md` §1.0): the hybrid signature and KEM *compositions* —
the novel cryptographic surface — plus integration review of the Tier-A
crate usage they sit on. Not a full-crate audit: Phase 2 (custom
primitives) is a later, separately funded engagement. The phased split
exists precisely so the first engagement is small enough to fund and
large enough to unblock production claims.

**What a good outcome looks like:** a written report with severity-rated
findings on the composition layer, explicit statements on (a) combiner
robustness under component failure, (b) transcript/key binding
sufficiency, (c) domain separation completeness, and a remediation pass
before the freeze declaration.

## 2. Shortlist

Ordered by fit-for-scope, not prestige. Cost figures are public-reputation
informed estimates, **not quotes** — treat as order-of-magnitude only.

| Firm | Fit | Notes |
|------|-----|-------|
| **Symbolic Software** | High — small, cryptography-specialized, Rust-fluent; scoped composition reviews are their shape of work | Published audit portfolio in applied crypto (incl. hybrid/PQ-adjacent protocol work). Smaller shop — faster scheduling, materially lower cost than the big three. Realistic tier: low-to-mid five figures for a scoped engagement. |
| **Quarkslab** | High — deep implementation-review culture, strong on arithmetic/side-channel detail | French; sovereignty-adjacent positioning may resonate with the product doctrine. Mid-to-high five figures typical. |
| **Trail of Bits** | High capability — the reference name for Rust crypto review; PQ experience in volume | Premium pricing (high five figures and up); scheduling lead times long. Best brand value for downstream customer assurance, worst cost. |
| **NCC Group** | High capability, similar tier to ToB | Same trade-off shape. |
| **Kudelski Security** | Medium-high — active in PQ migration reviews | European; mid-to-high five figures. |
| **Cure53** | Medium — strong on adversarial testing, less composition-proof-oriented | Lower cost; better as a complement than the primary reviewer for novel compositions. |
| **Least Authority** | Medium — composition/protocol-review oriented, values-aligned | Moonshot-ish scheduling; worth an inquiry. |

**Recommendation shape:** solicit scoped quotes from Symbolic Software,
Quarkslab, and one of ToB/NCC in parallel; decide on cost-vs-brand-value
once real numbers exist. The operator's call — the brand-value question
(is a big-name stamp worth 2-3× for the target customers?) is a sales
judgment, not an engineering one.

## 3. Outreach draft

```
Subject: Scoped cryptographic review — hybrid PQ signature/KEM compositions (Rust)

Hello,

I'm commissioning an independent review of the composition layer of a
Rust cryptography SDK used in production mesh-networking infrastructure.
The engagement is deliberately scoped: not a full-crate audit, but an
expert review of the novel cryptographic surface, roughly 2-3k lines of
composition logic plus integration points:

  1. Hybrid digital-signature construction — AND-combiner over
     Ed25519/Falcon/SLH-DSA-class components with HKDF-derived key
     separation. An internal separability analysis (shipped with the
     review package) documents where we knowingly deviate from emerging
     non-separability practice.
  2. Hybrid/tri-hybrid KEM compositions — X25519 + sntrup761 + {ML-KEM-768,
     HQC-128} with a transcript- and public-key-bound combiner, optional
     PSK mixing, and suite-id domain separation. The construction follows
     the GHP split-key-PRF robustness shape; recent literature
     (arXiv:2609.21273) proves transcript binding is the load-bearing
     property, and we would like sufficiency verified on our specific
     composition rather than assumed.
  3. Integration review of the externally maintained primitive crates
     these compositions call (dalek, RustCrypto, falcon-rs, hqc-kem).

The audit package (scope, threat model, test evidence, residual-risk
register, reproduction instructions) is ready to ship as the engagement
enclosure — 812-test suite, 100/100 official NIST sntrup761 KAT vectors
byte-exact, CI fuzz-smoke, documented known-limitations list. We are not
asking you to discover what we already know; the register is honest and
we expect findings beyond it.

Questions for you:
  - availability and earliest start;
  - cost estimate for a scoped engagement of this shape;
  - whether your reviewers want the experimental dual-KDF combiner
    variant (~60 lines, unpublished) included or excluded — it affects
    price marginally and we have a genuine choice;

Timeline: we are working toward a protocol freeze declaration; the
review report is the gate input. Earlier is worth money to us, within
reason.

Regards,
[operator]
```

## 4. Before sending — operator checklist

- [ ] Confirm scope: does 0x0006 go into Phase 1 or stay excluded? (The
      draft above treats it as a priced option — recommended: it preserves
      the posture decision rather than preempting it.)
- [ ] Decide the brand-value question: boutique vs big-name stamp.
- [ ] Attach `AUDIT_PACKAGE.md` + repo access arrangement (private repo —
      NDA or read-only mirror; decide before first contact).
- [ ] Budget authority: what is the actual ceiling? The shortlist shapes
      itself around that number.
