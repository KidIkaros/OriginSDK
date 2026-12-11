# OriginSDK — an interactive paper

An **optional**, in-repo terminal UI that presents the
[OriginSDK](https://github.com/KidIkaros/OriginSDK) cryptographic library as a
navigable research paper: the outline is the table of contents, the sections are
the body, and the experiments **execute the SDK's own Rust example binaries** —
no reimplementation, no mocked output. Appendix A is the live CycloneDX CBOM.

This guide lives in `guide/` inside the SDK so the demonstration and the library
ship together. The SDK itself is pure Rust and needs **no** Node toolchain; the
guide is an extra for readers who want the interactive tour. Built with
[vercel-labs/tui](https://github.com/vercel-labs/tui).

## Run

From the repository root:

```bash
# 1. Build the SDK's example binaries (the experiments run these)
cargo build --release --examples

# 2. Run the paper (Node >= 22.18 for native TypeScript)
cd guide
npm install
npm run dev          # node app.ts
```

The guide reads its parent directory (the SDK root) by default, so it finds
`target/release/examples/`, `STABILITY.md`, and `cbom.json` automatically. To
point it at a different checkout, override `ORIGIN_SDK_ROOT`:

```bash
ORIGIN_SDK_ROOT=/path/to/origin-crypto-sdk npm run dev
```

## Controls

| Key | Action |
|-----|--------|
| `↑` `↓` | move through the outline (selection follows) |
| `Enter` | open the highlighted section |
| `PgUp` `PgDn` / `↑` `↓` | scroll the paper / experiment log |
| `Tab` | cycle focus: outline → paper → experiment log |
| `r` | run the next experiment in the current section (cycles) |
| `1`–`6` | jump to a section |
| `q` / `Esc` | quit |

## The paper

| Section | Content | Evidence source |
|---------|---------|-----------------|
| Abstract | what the SDK is, how to read the demo | — |
| 1 Introduction | threat model, design goals, contributions, limitations | STABILITY.md |
| 2 Construction | hybrid signatures, KEM suites, AEAD, key hierarchy | STABILITY.md, cbom.json |
| 3 Security & Evidence | tier definitions + live component matrix | STABILITY.md (parsed at startup) |
| 4 Evaluation | methodology + workstation reference figures | benches/README.md |
| 5 Availability | install, reproduce, release integrity, WASM demo | README.md, RELEASE.md |
| Appendix A | full CBOM inventory | cbom.json (read at startup) |

For the prose exposition of *why* each design choice was made, see
[`docs/DESIGN-CHOICES.md`](../docs/DESIGN-CHOICES.md) — the guide is the runnable
companion to that document.

## Experiments

Each experiment spawns the matching release binary from
`target/release/examples/` and streams its real output into a log panel.

| ID | Binary | Claim |
|----|--------|-------|
| E1 | `hybrid_sign` | both Ed25519 + Falcon-1024 signatures verify; tamper rejected |
| E2 | `encrypt_file` | ChaCha20-BLAKE3 roundtrip; wrong AAD rejected |
| E3 | `seed_tree` | child seeds deterministic and domain-separated |
| E4 | `kdf_derive` | Argon2id + HKDF deterministic; distinct info → distinct keys |

A run reports `PASS` only when the binary exits 0 **and** its output contains
`PASSED` with no `FAILED`/`panicked`. Otherwise it reports `CHECK OUTPUT` — the
demo never invents a result.

## QA

```bash
npm test             # node test.ts — headless createTestApp, no TTY needed
```

The test drives the real view and keys with no TTY: initial render, outline
navigation, digit jumps, **all four experiments run live** (E1–E4 — each asserts
the binary's actual `PASSED`/`REJECTED` output in the log pane), the live tier
matrix, the CBOM appendix, resize to 60×20, and quit. 44 assertions. Log
assertions wait for the rendered screen (`shows()`), not just process exit, so
async spawn output can't race the check.

## Notes

- All repository evidence (tiers, matrix, CBOM) is read live at startup from the
  parent SDK; if a file is missing, that section degrades to a pointer instead
  of failing.
- Benchmark figures in §4 are cited from `benches/README.md` (approximate
  workstation reference, single-threaded x86_64) — they are not measured by this
  demo. E4 shows the Argon2id cost live on your machine.
- The CBOM count is read from `cbom.json` (49 assets at v0.17.0); STABILITY.md
  prose still says 47, predating the FAEST-128s/f additions.
- `guide/node_modules/` is gitignored; run `npm install` after cloning.