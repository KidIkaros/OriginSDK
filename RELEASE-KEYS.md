# RELEASE-KEYS.md — release-signing trust chain for origin-crypto-sdk

> Production trust anchor, anchored 2026-12-04. Publish across independent
> channels — wide dispersion is the distribution mechanism. No single channel
> is trusted; consistency across channels is the evidence.

## 1. Root key (cold — signs delegations and continuity only)

```
root_key_fingerprint: 4737ae64d98940f9c84441c06a20abfcddf8702b00e3ff69edcd328c57c9002a
```

Public bundle (safe to share — no secrets), also at `root.pubkey.json` in this repository (canonical byte form — never reformat):

```json
{"format":"origin-notary-pubkey-v1","domain":"origin-notary","ed25519_pk":"a891b62ab370670ec89462a855a765dc9abe0fe37063702566c5dea697d11db0","falcon1024_pk":"0ab5c6f09b82d2a301253a4a40a6b80ada86480845ce59fcf3b4345b6b89898927e25500b7c97c09725830531d9a6a7e04d64ae8c85019e83585442ebbcdeefd5760e2d00d224c0718b1c33cddc2048d1d18629f18693ccad9fccaa033c4cccacf49e8836eaa0ad814d5b6dd828ab015d78cda4b061694af6844c8c948aea6788deec7ce2baa5f30a8013686ada3b57682bb0e1f4e580df328510c95de5d02019cfa1d68f0418a4b78155acc2ae4e3ce8048db7a69abab5c5ebfb0c411d6b26cc5e1b4eb199f2651024b4575b70803038763fc02eed0d7588488bffee1b0a9c69ebd1222d99f99d83f464879782de85bac875b25e5b994a5795b4098eb9a74afc7a063065165e51be0e3084b4a8223cee8a35ed0f6227a97b2406d24e58d455f3ff123e47bac9f2abc0a2b0ed8e688f9d1006a15f98eed4e943465493c8d3108764d6a10596ad2fd6964a3a0419a19886c1b34b662949d575f88a973b12e7816a058e5f21e6607bcb53876c2ca71c5215155d3e2b2d53389c8580c69d2148192edd352d1bab80117d985e871255d689b58b968f17198cb3838af820910e52fbe172254d4c52288f2c300160c933d1de795c0b43239e5303623e09796f123f1533a010cd381e954d0a786f036b3ac415a01e4aa12c2d41884d4576353087a25380a4946891fbec805836127655c6f61d80f0f64247a0165e137879108c257e79981253d2284c28383a93cf211010e57a4bca97c6c313941c637874e4e63c895ebf3494774b495e6c9aea0235c0f836e021779093236704502aed9887160a5c0605d78e22d28605d1ee820d7eca603a2fdfbe5a7007055c8abea8c4e7d71a516a14400155c29a772049cb37278f08d652bbf866811e715354fdc3930556c103f2ce6c73b211c81920e329851d8772ad103644dbc3350b9a85a06c21ab09dd527d217495818e1fad3de425a2cd4f550f4427cb003ef0024873ac08652a5d3a31c292af6548190748e9b256b9f007a60bb0285179e7ef453cbe63a95cd4ac571e8e9a86864c0e359648fe1fcf966ae941f242217f364a72b413378a34ab50aa93330a116787ab07bdbcf93de99f21fd412ed8b02797b22d4d53fa6e65c9badd19872edda7834a0a83a0acd2b2c17cd1222caebb1a6210cf5d9f1f2e70a1ddadde05249117448431ad8cfd02ce1e442ed10adb1da13113048d04efa2c483267954dd164a202676241f08e006f153c2a3934e7ee4e90847936b2338ac5bc0541f0334b6d84f45c52bfa1f164f49c9a87e0d927c528a8058067bb98f6799f289bb44457405b87ac84b0645b23ce223e7a2675076d58091e67186189af272dec6a8ddf582a019488da2a1041fc3d5b8cd07b2beddaa7776f639f7175a95d6b8d8d1d1a52c6aa6614e59e12dbac5d455402f137596821043f1b020b2168ed2b297553ac3fa16014a21ad742c266979cc42c21f927f72aa2fbb7b69530d96b1c294952d91b22490e7514f3d381caadaa6c4bb5cd8a1a8172c3a2c340bfc5e776be5c9723c49c54318aed3ebdb79122d54286b6f15bbba9eb687acb5888578590b5ed10ea89c608715ff50e5fdb7abc20556501210d1c1587170f191a6a781bf98f0411a6a222b58543958435d579aafb6b7ad8347d6cb0adcdd5e964840f93781a241c10bf27c22215b6daf72b3112954557e147a432c8e896345ffc19e305669f8cbe803abcd670a9e69cf03dee2c4c3e55160e4ba60a559d6aac893292493e66754db349d9e47737605c207ad93a9ce14b5ba9a1e729cc528a655b20ca4f8b52c662841ada861c155d9b62cbc7ada5de94b9d3287685dc84dbe5122600479bab81748d46a6998c424e66c1f235510f99aa6d95d726aeac9afdb535e85dab123c3d52f9556a2d75c1f4db8edf23f28927f5ab5f29b1b276744ff10efd8b922c0f135d62b3f11685dcaf6a9fdb15c2228828dc324a0dbf9832c1493d6ec80e58a1e26f88bf83f440412dafa5b8f885a12d14323ea00fe033a2944b7d587922e08c24251e407b9b4a391e38a290232f4031af110f5c262bbe6112c9d298a48adbf8d1d56ea664696627d7aa03f91fc7fb5a367125e67131d7478c5e8f19e22e7f2f94bf24ec52126ad9b5e895d75f3eec21a989dc0e1d849462b7e9f61718a313a201c71bc823a4e5628e32c6de2bb58a7b26f1b6347adf48bac4f3c04a46f9ae08945955c5901ea5aa6595279606290e1b52e08a9ca95d95e199ad1e355f693183bd9c7a79e5db00668544b2910bac424aee5c19121804b8b20e9728445406115abb5e1ca066cc82b15def9f9568dc12c6c2e77ce925694ee9b39b3ece81f0c6243aa6dbe37ee026b16947f91f1372a40903ea0e1da1b362bb193fa0909a3e6ab2bc68033d086f26becb4c4955d7925c0f595d8de6a14103d610197cb31a9d9b6b58b2d42c6f837001d420648cd2a22d5c4b3f6dc21209875a6c8179985d3f1221031dbb310c6b2294c960e1aac9db2c9d3c30b8707322a0baf908a6cc81d93126cccb1d45f5","slh_dsa_pk":"8d76cdc165c7399779013fed404b98b74c46c6b7ca64174a5c1e4c4b80b4c344","ed448_pk":"0c58fe9cd0d9cf095113b8f71042044982651c9806534de94cae7c0888f2e1ade5c1fd08a0f19315b5985fd25870f3aa1816a90f27030dd400","slh_dsa_128s_pk":"a265feed2c62aa78cd53b1d9fda7a6a334278decc93bec0a53dd8b56c2ef2308"}
```

The root almost never signs releases directly. It signs **grants**
(delegations to operational keys), **revocations**, and **continuity
documents** (successor precommitments). It is custodied cold; recovery and
rotation procedures are operator-internal. What consumers need is not how
the root is stored — it is that root-signed events are rare, chained, and
never improvised.

## 2. Attestation chain anchor

The project maintains a signed append-only attestation chain in
`release-chain/`. Entries are numbered canonical JSON files with detached
proofs beside them:

```
release-chain/000000.json  release-chain/000000.osig
release-chain/000001.json  release-chain/000001.osig
...
```

The chain records commitments to authority events — genesis, grants,
releases, revocations, continuity declarations — not release contents or
operational telemetry. Sequence ordering is the evidence; entry time fields
are claims, not proof of time.

```
genesis_entry_hash: ce2c384536f78c740961c82914f76e210068901e506ce10935a5befe00eb980f
```

This genesis hash is part of the trust anchor, just like the root
fingerprint. It commits the widely-dispersed root public bundle into the
chain at root birth (2026-12-04). Never trust a chain whose genesis hash
differs from the value published here.

Verify chain structure, linkage, genesis commitment, and entry signatures:

```
origin-notary log-verify release-chain \
  --pubkey root.pubkey.json \
  --pubkey grants/op-2026-12.pubkey.json
```

Every signer appearing in the chain must be represented in the keyring.
Operational public bundles are published byte-exact beside their grants;
pass historical operational bundles with repeated `--pubkey` flags when
verifying a long chain.

## 3. Operational grants (hot keys sign releases)

Releases are signed by operational keys authorized by root-signed
`origin-release-grant-v1` documents. Each grant is published byte-exact with
its proof and the operational public-key bundle it authorizes:

| grant file | operational pubkey | project | window (UTC) | status |
|---|---|---|---|---|
| `grants/grant-2026-12.json` | `grants/op-2026-12.pubkey.json` | `origin-crypto-sdk` | 2026-12-04T00:00:00Z .. 2027-06-04T00:00:00Z | active |

Verify a grant:

```
origin-notary grant-verify grants/grant-2026-12.json --pubkey root.pubkey.json
```

## 4. Verifying a release (grant chain)

Each release ships `release-manifest.json` + `release-manifest.osig` as
release assets. Fully offline, public material only:

```
origin-notary release-verify release-manifest.json \
  --pubkey root.pubkey.json \
  --chain --grant grants/grant-2026-12.json --op-pubkey grants/op-2026-12.pubkey.json \
  --files <artifact-dir>
```

The grant chain proves: root pin → grant validly signed by the root → grant
in scope for this project → release time inside the grant window → no valid
revocation → operational signature over the canonical manifest → artifact
digests. Grants bound *issuance*, not verification: old releases keep
verifying after a grant expires. Exit 2 means artifact drift — do not trust
the artifact set even though the signature chain is valid.

## 5. Requiring attestation-chain inclusion (opt-in strictness)

Consumers who mirror `release-chain/` can additionally require the release
manifest hash to appear in the valid chain as a release event signed by the
same key that signed the release:

```
origin-notary release-verify release-manifest.json \
  --pubkey root.pubkey.json \
  --chain --grant grants/grant-2026-12.json --op-pubkey grants/op-2026-12.pubkey.json \
  --require-log-entry --log-chain release-chain \
  --files <artifact-dir>
```

This is an assurance upgrade, not a requirement for baseline offline
verification. The grant window remains the offline mitigation; the chain is
the detection and evidence layer.

## 6. Revocations

None. Verifiers presented with a validly-signed revocation fail closed; any
future revocation will be listed here byte-exact with its proof, and its
attestation entry will appear in `release-chain/` after the grant it
revokes — that ordering is evidence.

## 7. Continuity (root rotation)

No successor precommitment yet. When one exists it will be listed here
byte-exact with its proof — published well before any rotation. Never trust
a successor key that was not precommitted here: an unprecommitted "new key"
announcement is the signature of a compromise, not a rotation.

| document | successor fingerprint | declared | proof |
|---|---|---|---|
| — none yet — | — | — | — |

Continuity declarations are also attestation-chain events. The chain proves
where the declaration sits in signed history; interpreting the succession
itself remains consumer policy anchored in this document.
