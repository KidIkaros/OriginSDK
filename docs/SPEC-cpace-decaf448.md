# CPace-decaf448 Implementation Specification (draft-irtf-cfrg-cpace-21)

Implementation target: `src/cpace.rs` in origin-crypto-sdk v0.15.0 (CPace is additive after the v0.14.1 audit freeze; frozen surfaces are not modified).
Consumer: Vallum Reach pairing authentication (ADR-0062 in KidIkaros/vallum). Exposed to vallum through a `PakeGroup` boundary trait in vallum-crypto, implemented in vallum-crypto-sdk.

## Verified facts (extracted from draft-irtf-cfrg-cpace-21.txt, 2026-12-08)

### Cipher suite constants — CPACE-DECAF448-SHAKE256
- `DSI = b"CPaceDecaf448"` (13 bytes)
- field_size_bytes = 56; group_size_bits = 445; group_order = 2^446 − 13818066809895115352007386748515426880336692474882178609894547503885
- Hash: SHAKE-256, input block size **136 bytes** (this is `H.s_in_bytes` for padding)
- SDK primitives already available: `primitives::sha3` SHAKE256; `Decaf448Scalar` (add/sub/mul/invert, from_bytes_mod_order_wide); `Decaf448Point` (generator, add, from_uniform_bytes with `UNIFORM_BYTES_SIZE = 112` — exactly the required 2×56; to_bytes/from_bytes 56B). Verify whether `Decaf448Point::mul_scalar`/`scalar multiplication` is public — lib.rs usage in vallum-crypto-sdk showed `pt.mul_scalar(&scalar)` and `scalar.to_point()`.
- ISK DSI suffix: `G.DSI_ISK = b"CPaceDecaf448_ISK"` (17 bytes)

### String utilities (Appendix A.1)
- `prepend_len(data)`: LEB128 length prefix (7 bits per byte, continuation bit 0x80, little-endian groups) prepended to data. KAT: `prepend_len(b"")=00`; `prepend_len(b"1234")=0431323334`; 127-byte input → `7f…`; 128-byte input → `8001…`.
- `lv_cat(*args)` = concat of prepend_len(arg) for each arg. KAT: `lv_cat(b"1234",b"5",b"",b"678") = 043132333401350003363738`

### generator_string (§8.1)
```
gen_str = lv_cat(DSI, PRS, zero_bytes(len_zpad), CI, sid)
len_zpad = MAX(0, s_in_bytes − len(prepend_len(PRS)) − len(prepend_len(DSI)) − 1)
```
For SHAKE256: s_in_bytes = 136. (Note: PRS max practical length for zpad ≥ 0; no length limit per draft.)

### calculate_generator(H, PRS, CI, sid) — decaf448 abstraction (§8.3)
1. gen_str = generator_string(...)
2. gen_str_hash = SHAKE256(gen_str, output_len = 112 bytes)
3. _g = RFC 9496 element derivation of gen_str_hash → use `Decaf448Point::from_uniform_bytes(&gen_str_hash)` — verify this matches RFC 9496 map semantics exactly (the SDK doc says uniform-bytes derivation; the KAT below settles it).

### Protocol (§7)
```
both:  g  = calculate_generator(H, PRS, CI, sid)   (decoded internal point)
A:     ya = sample_scalar();  Ya = scalar_mult(ya, g)   → send Ya (56B encoded) + ADa
B:     yb likewise                                   → send Yb + ADb
each:  K = scalar_mult_vfy(y_own, Y_peer)   — decode fails OR K==identity-encoding ⇒ ABORT
       ISK = SHAKE256( lv_cat(DSI‖"_ISK", sid, K) ‖ transcript(Ya,ADa,Yb,ADb) )
```
- `sample_scalar` (recommended): 56 random bytes, clear bits strictly above bit index 445 (bits #446/#447, the top 2 bits of byte 55, little-endian), interpret as LE integer. The draft numbers bits from #0 (cf. its bit-#255 X25519 language); clearing the top 3 bits would incorrectly exclude bit #445.
- `scalar_mult(y, _g)`: internal point in, **encoded** point out (56 bytes).
- `scalar_mult_vfy(y, X)`: decode(X) fails → return identity encoding G.I; else encode(y·decode(X)). Abort condition compares K to the *encoding* of identity.
- transcript: Vallum has clear roles (offerer=A/initiator, joiner=B/responder) → use `transcript_ir = lv_cat(Ya,ADa) ‖ lv_cat(Yb,ADb)`. (Parallel/no-role variant transcript_oc uses o_cat — not needed for Reach but cheap to expose.)

### KAT — calculate_generator (B.4.1, use as first test)
```
PRS = b'Password', DSI = b'CPaceDecaf448'
CI  = 0b415f696e69746961746f720b425f726573706f6e646572   (b'\x0bA_initiator\x0bB_responder')
sid = 5223e0cdc45d6575668d64c552004124
zpad length = 112
generator_string (178 bytes) =
  0d435061636544656361663434380850617373776f726470 + zero padding … + 180b415f…
hash result (112 bytes) =
  8ad1e4999548af985785a92cf36c5ba8b75115c7b38359ddb45a7347ab381673
  a3aeaac0edf6aaa666f9f4362d0115d8b9ead3e3b0235de14032c6952ac33ea84a
  f04081bda042548c7bde48a2950cd5a370b786e2e5ef832b113f0ba86f46954ea5
  f1f99b50ce7e65d35ca3a8f93bf6
encoded generator g (56 bytes) =
  b47b2c3e328ea9f318ca695af65dc838ba5a58bdb8087ae6c6ab486a8bfcb13d35
  b301dddca91d1540a4106d38ba1bf152e5bba104193c7e
```
Further KATs in draft §B.4.2–B.4.6: scalar sampling, Ya/Yb computation, full ISK for initiator/responder AND parallel execution — extract from /tmp/cpace.txt if still present, else re-fetch https://www.ietf.org/archive/id/draft-irtf-cfrg-cpace-21.txt (full vector set lines 3502–4100ish).

### Vallum integration decisions (ADR-0062)
- PRS = canonical lowercase phrase string exactly as transcribed (`NN-word1-word2`).
- sid = blinded slot_id (32 bytes) — resolves the RGLC UKS/impersonation concern by binding session to the rendezvous slot.
- CI = lv_cat-style binding of roles + suite id + domain: propose CI = `vallum:reach:v2` ‖ suite_id BE16 ‖ role bytes; keep deterministic and identical on both sides. (Final encoding decided in implementation; document in vallum-reach spec.)
- ISK output length: use 32 bytes minimum; vallum consumes ISK as `bootstrap_key` input: `bootstrap_key = KDF(ISK ‖ transcript ‖ slot_context)`.
- Constant-time discipline: no early-exit on scalar arithmetic; abort conditions return identical error shapes (Dragonblood lesson). No negotiation — exactly one cipher suite pinned.

## Open verification checklist for implementation session
1. Confirm `Decaf448Point::from_uniform_bytes` == RFC 9496 element derivation expected by draft (the generator KAT settles this — if mismatch, check whether `hash_to_point` or raw map is intended).
2. Confirm public scalar×point API surface (`mul_scalar`, `to_point`).
3. SHAKE256 XOF exact output-length API in primitives::sha3.
4. Implement prepend_len/lv_cat/generator_string first, KAT against Appendix A vectors before touching group math.
5. Then calculate_generator KAT (above), then full B.4 ISK vectors, then property test: wrong-password ⇒ ISK mismatch (offline-oracle absence).

## Implementation status update (2026-12-08)

Implemented in `src/cpace.rs` and verified by `tests/cpace.rs`:

- Appendix A `prepend_len`, `lv_cat`, `o_cat`, `transcript_ir`, and `transcript_oc` vectors.
- Appendix B.4 generator string/hash/generator, `Ya`/`Yb`, shared point `K`, initiator/responder ISK, parallel ISK, and session-id vectors.
- B.4.10 valid scalar multiplication and B.4.11 invalid-input identity behavior.
- High-level `CPaceSession` roundtrip, wrong-password non-oracle behavior, and identical invalid/identity abort error shape.
- Full SDK integration test command `cargo test --tests -- --test-threads=2` passed with exit status 0.
- Scalar sampling correction confirmed and implemented: clear bits #446/#447 (`byte[55] &= 0x3f`), not bit #445.

`AlgorithmId::CPaceDecaf448Shake256 = 0x060B` is registered and CBOM inventory updated.
