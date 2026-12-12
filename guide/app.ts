// OriginSDK — an interactive paper.
//
// The outline is the table of contents; the sections are the body; the
// experiments execute the SDK's own example binaries (no reimplementation,
// no mocked output); Appendix A is the live CBOM read from cbom.json.
//
// Evidence sources (read at startup from the parent SDK repo — this guide
// lives in <sdk>/guide/, so the SDK root is ".."):
//   STABILITY.md   — evidence tiers + component matrix (§3)
//   cbom.json      — CycloneDX 1.6 inventory (Appendix A)
//   benches/README.md figures are cited in §4 (static, sourced text)
//
// Built with vercel-labs/tui. Run: node app.ts   QA: node test.ts
import { readFileSync } from "node:fs"
import { spawn } from "node:child_process"
import { dirname, resolve } from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"
import { Listbox, ScrollArea, runApp, split, text, truncate, wrap, type Frame } from "tui"

const HERE = dirname(fileURLToPath(import.meta.url))
const SDK = process.env.ORIGIN_SDK_ROOT ?? resolve(HERE, "..")

// ---------------------------------------------------------------------------
// Repository evidence, read live
// ---------------------------------------------------------------------------
interface CbomRow { id: string; name: string; primitive: string; provenance: string }
let cbom: CbomRow[] = []
try {
  const doc = JSON.parse(readFileSync(resolve(SDK, "cbom.json"), "utf8"))
  cbom = (doc.components ?? []).map((c: any) => ({
    id: String(c["bom-ref"] ?? "").replace(/^algorithm\//, ""),
    name: String(c.name ?? "?"),
    primitive: String(c.cryptoProperties?.algorithmProperties?.primitive ?? "?"),
    provenance: String(c.description ?? ""),
  }))
} catch { /* appendix degrades to a pointer */ }

let matrix: string[][] = []
try {
  const stability = readFileSync(resolve(SDK, "STABILITY.md"), "utf8")
  const section = stability.split("## Component matrix")[1]?.split("\n## ")[0] ?? ""
  matrix = section
    .split("\n")
    .filter((l) => l.trim().startsWith("|"))
    .map((l) => l.split("|").map((c) => c.trim()).filter((c, i, a) => !(c === "" && (i === 0 || i === a.length - 1))))
    .filter((cells) => cells.length >= 3 && cells[0] !== "Component" && !/^[-: ]+$/.test(cells[0]))
} catch { /* §3 degrades to prose */ }

// ---------------------------------------------------------------------------
// Experiments — the SDK's own release example binaries
// ---------------------------------------------------------------------------
interface Experiment { id: string; binary: string; title: string; claim: string }
const EXPERIMENTS: Experiment[] = [
  { id: "E1", binary: "hybrid_sign", title: "Hybrid signing — Ed25519 + Falcon-1024",
    claim: "both component signatures verify; a tampered message is rejected" },
  { id: "E2", binary: "encrypt_file", title: "Committing AEAD — ChaCha20-BLAKE3",
    claim: "roundtrip succeeds; wrong associated data is rejected" },
  { id: "E3", binary: "seed_tree", title: "Hierarchical seed derivation",
    claim: "child seeds are deterministic and domain-separated" },
  { id: "E4", binary: "kdf_derive", title: "KDF — Argon2id + HKDF",
    claim: "derivation is deterministic; different info yields different keys" },
]
const expById = new Map(EXPERIMENTS.map((e) => [e.id, e]))

// ---------------------------------------------------------------------------
// The paper
// ---------------------------------------------------------------------------
interface Section {
  id: string
  label: string
  heading: string
  paras: string[]
  experiments: string[]
}

const SECTIONS: Section[] = [
  {
    id: "abstract", label: "Abstract", heading: "Abstract", experiments: [],
    paras: [
      "OriginSDK is a hybrid-first cryptographic library in Rust (v0.19.0, Apache-2.0, MSRV 1.95). Every recommended suite composes a classical and a post-quantum primitive, so the suite holds if either assumption survives: Ed25519 + Falcon-1024 for signatures, X25519 + sntrup761 for key establishment, ChaCha20-BLAKE3 for committing AEAD.",
      "Assurance is published as evidence tiers, not blanket claims: A — externally validated upstream; B — custom implementation, byte-exact against independent reference vectors; C — custom construction, internal evidence only, external review pending. A CycloneDX 1.6 CBOM inventories every algorithm asset (Appendix A).",
      "This interactive paper presents the construction (§2), the evidence model (§3), performance (§4) and reproducibility (§5). Experiments E1–E4 execute the SDK's own example binaries from the release build — no reimplementation, no mocked output. Navigate the outline with the arrow keys, jump with 1–6, run experiments with r, quit with q.",
    ],
  },
  {
    id: "intro", label: "1 Introduction", heading: "1 · Introduction", experiments: [],
    paras: [
      "The threat is harvest-now-decrypt-later: traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists. Replacing classical primitives outright trades a well-understood assumption for a newer one; staying classical ignores the quantum threat. OriginSDK's answer is composition, not replacement.",
      "Design goals: hybrid-by-default (recommended suites are AND-compositions of classical and post-quantum primitives); domain separation (every derived key and signature is bound to its purpose); non-extractable key material (component keys cannot leave the suite boundary — the H-1 finding class, remediated in 0.8.0 and test-guarded); deterministic signing where the scheme allows; published evidence tiers instead of blanket security claims.",
      "Contributions: a hybrid suite catalog (§2); an evidence-tier assurance model with a machine-readable CBOM (§3, Appendix A); a Criterion benchmark corpus with a saved v0.6.2 baseline (§4); and a reproducible release chain (§5).",
      "Limitations, stated up front: Tier C constructions carry internal evidence only and await independent review (the audit package is prepared; a reviewer is not yet commissioned); the saved benchmark baseline is v0.6.2 and is due for refresh.",
    ],
  },
  {
    id: "construction", label: "2 Construction", heading: "2 · Construction", experiments: ["E1", "E3"],
    paras: [
      "Signatures. The flagship hybrid composes Ed25519 with Falcon-1024: verification requires both component signatures, each domain-separated and non-extractable; the Ed25519 leg is deterministic under a fixed seed and domain (E1). Falcon comes from falcon-rs, a widely reviewed implementation of the published design (Tier A); in-crate KAT verification is blocked on unpublished ACVP vectors. A zero-lattice variant composes Ed448 with SLH-DSA-128s/128f (Tier C, introduced 0.12.0/0.13.0); the same construction now extends to the FIPS 205 category-3/5 sets (SLH-DSA-SHAKE-192s/f and 256s/f, unreleased) — the root-of-trust tier for BSI TR-02102-1's 2035 horizon.",
      "Key establishment. X25519 + sntrup761 (suite 0x0604) is the baseline hybrid KEM; sntrup761 is a custom implementation verified byte-exact against 100/100 design-team reference KATs (Tier B). Triple hybrids extend it with ML-KEM-768 (0x0606) or HQC-128 (0x0608); a decaf448 variant (0x060A) targets the RFC 9496 group. The combiners are custom and frozen-vector tested (Tier C).",
      "AEAD. ChaCha20-BLAKE3 provides committing authenticated encryption (Tier A, upstream crate); XChaCha20-Poly1305 covers interoperability. File encryption binds associated data: wrong AAD or tampered ciphertext fails authentication (E2).",
      "Key hierarchy. A master seed derives child seeds through domain-separated paths (signing / encryption / KEM); seed handles are non-extractable and TTL-bound (E3). Argon2id (64 MiB; 4 iterations normal, 8 paranoid) hardens password-derived roots; HKDF expands them with distinct info strings (E4).",
    ],
  },
  {
    id: "security", label: "3 Security & Evidence", heading: "3 · Security & Evidence", experiments: ["E2"],
    paras: [
      "Assurance is a claim about evidence, not a guarantee of security. STABILITY.md assigns every component a tier:",
      "Tier A — externally validated implementation (audited or battle-tested upstream); risk equivalent to mainstream deployments of the same primitives.",
      "Tier B — custom implementation, verified byte-exact against independent reference test vectors (correctness evidence, not endorsement), constant-time reviewed with timing tests; residual risk: flaws the vectors do not reach.",
      "Tier C — custom construction or composition, internal evidence only (property tests, golden vectors, adversarial tests, fuzz smoke); these components are what the external review is for. Pre-1.0 upstream implementations are conservatively grouped with Tier C until independent implementation evidence is documented.",
      "@@MATRIX@@",
      "Process evidence: hundreds of library tests plus integration/proptest/fuzz-like/adversarial/timing suites, all green; CI covers fmt, clippy, docs, MSRV, sanitizers and fuzz smoke; constant-time review (Phase 12.1) complete with timing tests for NTRU Prime; wire formats pinned by golden vectors; cargo audit + cargo deny clean, dependencies pinned.",
      "What is NOT yet done: independent cryptographic review of Tier C constructions (audit package prepared, reviewer not commissioned); published audit findings and disposition; sustained fuzzing beyond CI smoke. Until then Tier C components are unreviewed cryptographic research — a statement about evidence, not engineering quality. Ed41417 is the highest-risk component in the crate.",
    ],
  },
  {
    id: "evaluation", label: "4 Evaluation", heading: "4 · Evaluation", experiments: ["E4"],
    paras: [
      "Methodology. Criterion benchmarks (benches/crypto_benchmarks.rs) cover aead, kdf, falcon, slhdsa, ntru, reed_solomon, poly_mul, round3, serpent and hybrid groups. A v0.6.2 baseline (58 benchmarks, scalar and pqc-simd paths) is saved in benches/baseline/ for regression deltas. Reproduce: cargo bench --features slh-dsa,pqc-simd.",
      "Workstation reference figures (benches/README.md — approximate, single-threaded x86_64; your numbers will vary):",
      "@@BENCH@@",
      "Reading. Hybrid overhead is the sum of its legs: Ed25519 (~50 µs) is cheap, Falcon-1024 is the bottleneck. SLH-DSA is intentionally slow — that is the security margin; the 128s figure (~1.3 s, measured 0.12.0) corrects an earlier ~50 ms estimate that was wrong. E4 shows the Argon2id cost live on this machine.",
    ],
  },
  {
    id: "availability", label: "5 Availability", heading: "5 · Availability", experiments: [],
    paras: [
      'Install (crates.io lags the tag): origin-crypto-sdk = { git = "https://github.com/KidIkaros/OriginSDK", tag = "v0.19.0" } — Apache-2.0, MSRV 1.95.',
      "Reproduce any experiment: cargo run --release --example hybrid_sign (likewise encrypt_file, seed_tree, kdf_derive). This demo executes those same binaries from target/release/examples/.",
      "Release integrity: the release process is documented in RELEASE.md and verification keys are published in RELEASE-KEYS.md (origin-notary).",
      "Regenerate the inventory: cargo run --bin cbom > cbom.json — CycloneDX 1.6, generated from src/algorithm_id.rs (the single source of truth); a unit test pins the inventory count so new variants cannot ship without CBOM coverage.",
      "A zero-server browser demo runs the same SDK as WASM: kidikaros.github.io/origin-web — signing, encryption, sharding and entropy analysis, zero network requests.",
    ],
  },
  {
    id: "cbom", label: "6 CBOM · Appendix A", heading: "Appendix A · Cryptographic Bill of Materials", experiments: [],
    paras: [
      cbom.length
        ? `CycloneDX 1.6 CBOM, read live from cbom.json at startup — ${cbom.length} assets, matching STABILITY.md (a unit test pins the count so variants cannot ship without CBOM coverage; v0.18.0 added the SLH-DSA-SHAKE category-3/5 family).`
        : "CycloneDX 1.6 CBOM. cbom.json was not found — set ORIGIN_SDK_ROOT to the SDK repo, or regenerate it there with: cargo run --bin cbom > cbom.json.",
      "@@CBOM@@",
    ],
  },
]

const BENCH_LINES = [
  "XChaCha20-Poly1305 encrypt 1 KB     ~0.5 µs",
  "XChaCha20-Poly1305 encrypt 1 MB     ~3 ms (~330 MB/s)",
  "Argon2id normal (4 iter, 64 MiB)    ~80 ms",
  "Argon2id paranoid (8 iter, 64 MiB)  ~160 ms",
  "Falcon-512 sign / verify            ~0.5 ms / ~0.1 ms",
  "Falcon-1024 sign / verify           ~1.5 ms / ~0.3 ms",
  "Falcon-1024 keygen                  ~100 ms first call, ~10 ms cached",
  "SLH-DSA-128s sign                   ~1.3 s (measured 0.12.0)",
  "SLH-DSA-128f sign                   ~126 ms (17 KB signatures)",
  "Ed448+SLH-DSA-128s hybrid sign      ~1.3 s (SLH-DSA leg dominates)",
  "sntrup761 encaps                    ~0.1 ms",
  "Ed25519+Falcon-1024 hybrid sign     ~1.6 ms (sum of components)",
  "Ed25519+Falcon-1024 hybrid verify   ~0.4 ms",
]

function matrixLines(w: number): string[] {
  if (!matrix.length) return ["(STABILITY.md not found — set ORIGIN_SDK_ROOT to the SDK repo)", ""]
  const out: string[] = ["Component matrix (parsed live from STABILITY.md):", ""]
  for (const cells of matrix) {
    const [component, tier, evidence, risk] = cells
    out.push(...wrap(`[${tier}] ${component}`, w))
    if (evidence) out.push(...wrap(evidence, w - 4).map((l) => `    ${l}`))
    if (risk && risk !== "—") out.push(...wrap(`risk: ${risk}`, w - 4).map((l) => `    ${l}`))
    out.push("")
  }
  return out
}

function cbomLines(w: number): string[] {
  if (!cbom.length) return ["(no inventory loaded)", ""]
  const out: string[] = [`${cbom.length} algorithm assets — id · name [primitive] · provenance`, ""]
  for (const r of cbom) {
    out.push(truncate(`${r.id}  ${r.name} [${r.primitive}]`, w))
    if (r.provenance) out.push(...wrap(r.provenance, w - 4).map((l) => `    ${l}`))
  }
  out.push("")
  return out
}

function sectionLines(s: Section, width: number): string[] {
  const w = Math.max(20, width)
  const out: string[] = [s.heading, ""]
  for (const p of s.paras) {
    if (p === "@@MATRIX@@") { out.push(...matrixLines(w)); continue }
    if (p === "@@CBOM@@") { out.push(...cbomLines(w)); continue }
    if (p === "@@BENCH@@") { for (const l of BENCH_LINES) out.push(...wrap(l, w)); out.push(""); continue }
    if (p === "") { out.push(""); continue }
    out.push(...wrap(p, w), "")
  }
  if (s.experiments.length) {
    out.push("Experiments in this section (press r to run; r cycles through them):", "")
    for (const id of s.experiments) {
      const e = expById.get(id)!
      out.push(...wrap(`[${id}] ${e.title} — ${e.claim}.`, w), "")
    }
  }
  return out
}

// ---------------------------------------------------------------------------
// State + experiment runner
// ---------------------------------------------------------------------------
interface RunState { lines: string[]; done: boolean; ok: boolean | null; ms: number; code: number | null }
export const state = {
  section: "abstract",
  expIndex: 0,
  run: null as null | { exp: Experiment; started: number; st: RunState },
  exited: false,
}
let requestExit: (code?: number) => void = () => {}

function currentSection(): Section {
  return SECTIONS.find((s) => s.id === state.section) ?? SECTIONS[0]
}

function runExperiment(exp: Experiment, frame: Frame) {
  if (state.run && !state.run.st.done) return // one at a time
  const bin = resolve(SDK, "target/release/examples", exp.binary)
  const st: RunState = { lines: [`$ ${exp.binary}`, ""], done: false, ok: null, ms: 0, code: null }
  state.run = { exp, started: Date.now(), st }
  frame.redraw()
  let child: ReturnType<typeof spawn>
  try {
    child = spawn(bin, [], { cwd: SDK })
  } catch (err) {
    st.lines.push(`spawn failed: ${err}`)
    st.done = true; st.ok = false
    frame.redraw()
    return
  }
  const feed = (buf: Buffer) => {
    for (const line of buf.toString("utf8").split("\n")) st.lines.push(line)
    if (st.lines.length > 400) st.lines.splice(0, st.lines.length - 400)
    frame.redraw()
  }
  child.stdout!.on("data", feed)
  child.stderr!.on("data", feed)
  child.on("error", (err) => {
    st.lines.push(`error: ${err.message}`, `build it: cargo build --release --examples   (in ${SDK})`)
    st.done = true; st.ok = false
    frame.redraw()
  })
  child.on("close", (code) => {
    st.ms = Date.now() - state.run!.started
    st.code = code
    st.done = true
    const all = st.lines.join("\n")
    st.ok = code === 0 && /PASSED/.test(all) && !/FAILED|panicked/.test(all)
    frame.redraw()
  })
}

// ---------------------------------------------------------------------------
// Keys + view
// ---------------------------------------------------------------------------
export function keys(key: { name: string; text: string }, frame: Frame): boolean {
  if (key.name === "char") {
    const c = key.text
    if (c === "q" || c === "Q") { state.exited = true; requestExit(0); return true }
    if (c === "r" || c === "R") {
      const s = currentSection()
      if (s.experiments.length) {
        const id = s.experiments[state.expIndex % s.experiments.length]
        state.expIndex++
        runExperiment(expById.get(id)!, frame)
      }
      return true
    }
    if (/^[1-6]$/.test(c)) {
      const target = SECTIONS[Number(c)] // [0]=abstract, [1..6]=numbered sections
      if (target) { state.section = target.id; state.expIndex = 0; frame.redraw() }
      return true
    }
  }
  if (key.name === "escape") { state.exited = true; requestExit(0); return true }
  return false
}

export function view(frame: Frame) {
  const { theme } = frame
  const full = frame.rect
  text(frame, full.x, full.y,
    truncate(" OriginSDK · an interactive paper · v0.19.0 · hybrid-first Rust cryptography", full.columns),
    { fg: theme.primary, bold: true })

  const rows = split(full, "rows", [1, -1, 1])
  const body = rows[1]
  const cols = split(body, "columns", [26, 1, -1])
  const outlineRect = cols[0]
  const gutter = cols[1]
  const contentRect = cols[2]

  for (let y = gutter.y; y < gutter.y + gutter.rows; y++) text(frame, gutter.x, y, "│", { fg: theme.muted })

  const outlineRows = split(outlineRect, "rows", [1, -1])
  text(frame, outlineRows[0].x, outlineRows[0].y, " CONTENTS", { fg: theme.muted, bold: true })

  // Draw order = focus order: outline first, then the paper, then the log.
  Listbox.Root(frame, {
    id: "outline",
    label: "Contents",
    activation: "automatic",
    items: SECTIONS.map((s) => ({ value: s.id, label: s.label })),
    value: state.section,
    onValueChange: (value) => { state.section = value; state.expIndex = 0; frame.redraw() },
  }, (root) => Listbox.Content(root, outlineRows[1]))

  const s = currentSection()
  const showExp = state.run !== null
  const expRows = showExp ? Math.min(13, Math.max(5, state.run!.st.lines.length + 2)) : 0
  const contentRows = showExp ? split(contentRect, "rows", [-1, expRows]) : [contentRect]
  const paperRect = contentRows[0]

  ScrollArea.Root(frame, {
    id: `paper-${s.id}`,
    label: s.heading,
    lines: sectionLines(s, paperRect.columns - 2),
  }, (area) => ScrollArea.Viewport(area, paperRect))

  if (showExp) {
    const r = state.run!
    const expRect = contentRows[1]
    const status = !r.st.done
      ? `running… ${((Date.now() - r.started) / 1000).toFixed(1)}s`
      : r.st.ok
        ? `PASS · ${r.st.ms} ms · exit ${r.st.code}`
        : `CHECK OUTPUT · ${r.st.ms} ms · exit ${r.st.code}`
    text(frame, expRect.x, expRect.y,
      truncate(` ${r.exp.id} · ${r.exp.title} — ${status}`, expRect.columns),
      { fg: !r.st.done ? theme.highlight : r.st.ok ? theme.success : theme.destructive, bold: true })
    const logRect = { ...expRect, y: expRect.y + 1, rows: expRect.rows - 1 }
    ScrollArea.Root(frame, {
      id: "exp-log",
      label: r.exp.title,
      lines: r.st.lines,
      anchor: "end",
    }, (area) => ScrollArea.Viewport(area, logRect))
  }

  const foot = rows[2]
  text(frame, foot.x, foot.y,
    truncate(" ↑↓ outline · Enter open · PgUp/PgDn read · r run experiment · 1–6 jump · q quit", foot.columns),
    { fg: theme.muted })
}

// ---------------------------------------------------------------------------
// Entry point (only when run directly, not when imported by the test)
// ---------------------------------------------------------------------------
async function main() {
  const app = await runApp({ view, keys })
  requestExit = app.exit
  process.exitCode = await app.done()
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => { console.error(err); process.exit(1) })
}
