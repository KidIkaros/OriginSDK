// Headless QA for the interactive paper — createTestApp drives the real view
// and keys with no TTY. Run: node test.ts
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { createTestApp } from "tui"
import { keys, view, state } from "./app.ts"

// Live CBOM count — reconciles the rendered appendix against cbom.json itself
// (app.ts reads the same file), so the check cannot go stale on increments.
const HERE = dirname(fileURLToPath(import.meta.url))
const cbomDoc = JSON.parse(readFileSync(resolve(HERE, "..", "cbom.json"), "utf8"))

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
let checks = 0
function ok(cond: unknown, msg: string) { assert.ok(cond, msg); checks++ }

const app = createTestApp({ view, keys, columns: 100, rows: 30 })
const snap = () => app.screen().join("\n")
async function waitDone(pred: () => boolean, ms = 8000) {
  const t0 = Date.now()
  while (Date.now() - t0 < ms) { if (pred()) return true; await sleep(40) }
  return pred()
}
// Settle until the rendered screen actually contains every text (async spawn
// output lands a frame after st.done flips — assert on pixels, not just state).
async function shows(...texts: string[]) {
  const t0 = Date.now()
  while (Date.now() - t0 < 4000) {
    await app.settle()
    const s = snap()
    if (texts.every((t) => s.includes(t))) return true
    await sleep(30)
  }
  return texts.every((t) => snap().includes(t))
}
await app.settle()

// 1. Initial render: title, abstract, contents.
let s = snap()
ok(s.includes("OriginSDK"), "title bar renders")
ok(s.includes("Abstract"), "abstract heading renders")
ok(s.includes("hybrid-first"), "abstract body renders")
ok(s.includes("1 Introduction"), "contents lists sections")
ok(String(app.focused() ?? "").startsWith("outline"), "outline takes first focus")

// 2. Outline navigation follows selection into the body (activation: automatic).
app.press("down")
await app.settle()
s = snap()
ok(s.includes("1 · Introduction"), "section 1 heading opens on arrow")
ok(s.includes("harvest-now-decrypt-later"), "section 1 body renders")
app.press("down")
await app.settle()
s = snap()
ok(s.includes("2 · Construction"), "section 2 heading opens")
ok(s.includes("Signatures"), "section 2 body renders")
// The experiment list is below the fold — jump the paper to the end.
app.press("tab")
await app.settle()
app.press("end")
await app.settle()
ok(snap().includes("[E1]"), "section 2 experiment list reachable by scrolling")

// 3. Run E1 (real Rust binary) and read its output in the log pane.
app.press("r")
ok(await waitDone(() => state.run?.st.done === true), "E1 finished within 8s")
ok(state.run?.exp.id === "E1", "E1 is the experiment that ran")
ok(state.run?.st.ok === true, "E1 exited 0 with PASS evidence")
await shows("Verification: PASSED", "REJECTED", "Domain separation", "PASS ·")
s = snap()
ok(s.includes("Verification: PASSED"), "E1 PASS evidence visible in log")
ok(s.includes("REJECTED"), "E1 tamper rejection visible")
ok(s.includes("Domain separation"), "E1 domain-separation evidence visible")
ok(s.includes("PASS ·"), "log status line shows PASS")

// 4. r cycles to the section's next experiment (E3, seed tree).
app.press("r")
ok(await waitDone(() => state.run?.st.done === true && state.run?.exp.id === "E3"), "E3 finished within 8s")
ok(state.run?.st.ok === true, "E3 exited 0 with PASS evidence")
await shows("SeedHandle.derive_key domain separation: PASSED", "Deterministic: PASSED")
s = snap()
ok(s.includes("SeedHandle.derive_key domain separation: PASSED"), "E3 domain-separation evidence visible")
ok(s.includes("Deterministic: PASSED"), "E3 determinism evidence visible")

// 5. Digit shortcut jumps to a section: 6 → CBOM appendix (live inventory).
app.press("6")
await app.settle()
s = snap()
ok(state.section === "cbom", "digit 6 selects the CBOM appendix")
ok(s.includes("Appendix A"), "appendix heading renders")
ok(s.includes("CycloneDX"), "CBOM provenance line renders")
ok(s.includes("algorithm assets"), "CBOM inventory header renders")
ok(s.includes(String(cbomDoc.components.length)), `CBOM reconciles the live asset count (${cbomDoc.components.length})`)

// 6. Section 3 limitations are honest about Tier C.
app.press("3")
await app.settle()
s = snap()
ok(state.section === "security", "digit 3 selects Security & Evidence")
ok(s.includes("3 · Security"), "security heading renders")
ok(s.includes("Tier A"), "evidence tiers render")
app.press("tab")
await app.settle()
app.press("end")
await app.settle()
ok(snap().includes("What is NOT yet done"), "limitations reachable by scrolling")
ok(snap().includes("Tier C"), "Tier C limitation renders")

// 6b. Run E2 (encrypt_file) from the security section — committing AEAD.
app.press("r")
ok(await waitDone(() => state.run?.st.done === true && state.run?.exp.id === "E2"), "E2 finished within 8s")
ok(state.run?.st.ok === true, "E2 exited 0 with PASS evidence")
await shows("Roundtrip: PASSED", "Wrong AAD: correctly REJECTED", "Tampered CT: correctly REJECTED")
s = snap()
ok(s.includes("Roundtrip: PASSED"), "E2 roundtrip evidence visible")
ok(s.includes("Wrong AAD: correctly REJECTED"), "E2 wrong-AAD rejection visible")
ok(s.includes("Tampered CT: correctly REJECTED"), "E2 tamper rejection visible")

// 6c. Run E4 (kdf_derive) from the evaluation section — Argon2id + HKDF.
app.press("4")
await app.settle()
ok(state.section === "evaluation", "digit 4 selects Evaluation")
app.press("r")
ok(await waitDone(() => state.run?.st.done === true && state.run?.exp.id === "E4"), "E4 finished within 8s")
ok(state.run?.st.ok === true, "E4 exited 0 with PASS evidence")
await shows("Deterministic: PASSED", "Domain separation: PASSED")
s = snap()
ok(s.includes("Deterministic: PASSED"), "E4 determinism evidence visible")
ok(s.includes("Domain separation: PASSED"), "E4 domain-separation evidence visible")

// 7. Resize to a small terminal: no crash, chrome survives.
app.resize(60, 20)
await app.settle()
s = snap()
ok(s.includes("OriginSDK"), "title survives 60x20 resize")
ok(s.includes("outline"), "footer survives resize")
app.resize(100, 30)
await app.settle()

// 8. q quits.
app.press("q")
await sleep(50)
ok(state.exited, "q sets exited and stops the app")

console.log(`\nALL ${checks} CHECKS PASSED`)
process.exit(0)