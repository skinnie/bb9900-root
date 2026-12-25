# Offline task — ECDHE (RSA+ECDSA) + AES-GCM (AEAD) + SHA-384 for net_rim_crypto (2026-12-25 04:30 UTC)

Read-only / offline static analysis and patch design. Do not touch phone/staging/logs, do not edit
`astra_out_js/AGENT_SYNC.md`. Write deliverables under `astra_out_js/` only. This is a multi-step
design project; focus on a concrete, implementable plan with exact bytecode/patch sites, not vague
feasibility prose.

## Goal

Extend the in-RAM patched stock BB9900 342 TLS 1.2 stack (`net_rim_crypto-10` + companion
`net_rim_crypto` modules) from RSA-CBC-only to modern suites needed for podcast/API hosts:

Priority order:
1. `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` = `0xC02F`
2. `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` = `0xC02B`
3. `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` = `0xC030` (needs SHA-384 PRF/transcript/keys)
4. `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` = `0xC02C`

Host measurements (2026-12-25, `bbapps/BoldPodcasts-WiFi/https-handoff/podcast-results.json` and
openssl probes):
- All 7 podcast preset feed/audio host chains support TLS 1.2 `0xC02F`/`0xC02B` (both RSA and ECDSA
  server certs are used by different hosts); most also TLS 1.3 (not in scope here — TLS 1.3 is
  separate/likely not worth it).
- None accept RSA-CBC (`0x003C`/`0x002F`).
- `anchor.fm` and `rss.art19.com` do NOT support TLS 1.3, so TLS 1.2 ECDHE-GCM is required.
- Hostnames involved: feed.ausha.co, audio.ausha.co, b24-audiofiles.ausha.co,
  feeds.megaphone.fm, traffic.megaphone.fm, dcs-cached.megaphone.fm, prfx.byspotify.com, pscrb.fm,
  anchor.fm, rss.art19.com, content.production.cdn.art19.com, rss2.flightcast.com, pdst.fm,
  mgln.ai, d3ctxlq1ktw2nl.cloudfront.net, p.podderapp.com.
- Wikipedia also rejects RSA-CBC; these suites unlock it too if its cert chain/hostname works.

## Existing state / files

- Verified working patches (RSA-CBC `0x002F` + `0x003C`, SNI v5 + `signature_algorithms`,
  explicit-IV, trust bypass `0e 1f`): stage templates under
  `/tmp/opencode/web/templates/` (mirror `bb9900hack/staging_web/templates/`)
  `stage_scan/baseline/encdec/snitrust/cipher/verify.js`; server `staging_web/dyn_server_v2.py`.
  Full-chain reports: `FINDINGS_2026-12-24.md`, `astra_out_js/CLAUDE_R5_ECDHE_GCM_PLAN.md`,
  `astra_out_js/CLAUDE_EXTRA_LANDED_PATCH_AUDIT.md`.
- 342 module images: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/`
  (`net_rim_crypto-10_342_code.bin`, `net_rim_crypto-10_342_data.bin`, logical COD + notes).
  Other net_rim_crypto partitions (e.g. `-2`, `-1`, `-9`, `-7`, ...) exist in `crypto_signed_patched/`,
  `cert_dump/modules/crypto_parts/`, extracted firmware.
- Decompiled classes: `/tmp/opencode/analysis_backup/coddec/decompiled/`
  (incl. `.../scratchpad/crypto_sibs/` with `TLSHandshakeProtocol.java`, `TLSCipherSuiteFactory.java`,
  `SSLConnectionState.java`, `SSLCipherSuiteFactory.java`), `/tmp/opencode/deccldc/decompiled/`,
  plus full 342 COD/extracted sources in the workspace.
- Runtime patch mechanism: stage JS exploit writes an ARM stub (<=360 instructions / 1440 bytes at
  `V+0xA40`, only V page executable) that manipulates L1 section descriptors to make target module
  1 MB sections writable, then writes bytes into module code/data pages and restores RO. Each stage
  stub has a hard 360-instruction cap; large patch payloads may need data-table loops or multiple
  stages. TF/classref data edits are done in `stage_baseline` (D1/D6) and `stage_cipher` (D1).
- Known finding from R5 plan: `net_rim_crypto-2` reportedly has `ECPublicKey`, `ECPrivateKey`,
  `ECDHKeyAgreement` and ECC curves P-256/P-384/P-521 (used by enterprise PKI, not TLS). Verify this
  from the actual 342 module images/classes. Also audit for AES-GCM / GHASH / AEAD primitives,
  SHA-384 digest, ECDSA/RSA signature verify, EC point ops anywhere in `net_rim_crypto*` / other
  modules (`net_rim_crypto-1..11`).

## What I need in the deliverable(s)

Write `astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN.md` (can split into extra files like
`CLAUDE_ECDHE_GCM_INVENTORY.md` if useful) covering:

### A. Module/class inventory (facts, with evidence)

- Which 342 modules/classes provide: P-256/P-384 EC keypair generation, ECDH shared secret, EC point
  decode/encode (uncompressed 0x04||X||Y), ECDSA signature verify, RSA signature verify, SHA-256 /
  SHA-384 digest, AES-128/256 ECB/CTR/CBC, GCM/AEAD/GHASH (or state clearly none exists and we must
  implement GCM/GHASH in new bytecode).
- Class/field/method names, logical offsets/extents, sizes; whether they are accessible from
  `net_rim_crypto-10` (classref table / module dependencies) or require adding classrefs.
- Whether current `SSLHandshakeProtocol`/`TLSHandshakeProtocol` implement RSA-only KEX;
  identify exact methods and bytecode offsets for:
  * ClientHello writer (suite list + extensions: SNI v5 writer at 0x315b, sigalgs writer at 0x31b6;
    where to add supported_groups `000a`, ec_point_formats `000b`, ECDSA sigalg `0403`, rsa_pss if
    needed for specific servers; extension length arithmetic and record/handshake lengths)
  * ServerHello parser (selected suite/extension handling; unknown extension tolerance)
  * Certificate parser (RSA vs ECDSA leaf; does it parse cert public key / expose SubjectPublicKey?)
  * ServerKeyExchange handling for non-RSA KEX (parse ECParameters: curve type 3, named curve
    0x0017/0x0018, ECPoint len 65/97, SignatureAndHashAlgorithm + signature; whether signature
    verification can be patched/bypassed under the existing trust-bypass policy initially, and
    where it would be verified later)
  * ClientKeyExchange builder (currently RSA EncryptedPreMasterSecret; needs ECDHE client pubkey
    write; where premaster secret is stored/length assumptions e.g. hardcoded 48)
  * Master key/PRF/key-expansion path (SHA-256 PRF now works for TLS1.2; what is needed for SHA-384
    suites — TLSPRF/hash algorithm selection, hashSize, handshake transcript hash SHA-384,
    finished seed lengths 48, etc.)
  * Cipher suite metadata: TLSCipherSuiteFactory/SSLCipherSuiteFactory tables, KEX algorithm map,
    `getConnectionState`, `getKeyExchangeAlgorithm`, `getPriority`, MAC/cipher properties; which
    entries must be added/changed for 0xC02F/0xC02B/0xC030/0xC02C, and how suite property bytes
    encode cipher/MAC/IV/key lengths/flags (map all fields).
  * Record layer: current explicit-IV CBC classes (`generateEncryptor` patched at P6+0x537,
    `SSLBlockDecryptor.read` P2+0x1ef); how to branch/switch to an AEAD AES-GCM record class.
    Specify GCM record format: nonce = 4-byte salt (key block fixed IV) || 8-byte explicit nonce;
    AAD = seq(8)||type(1)||version(2)||length(2); tag 16; ciphertext expansion; seq counters;
    record length limits; how alerts/CCS/Finished are encrypted; what happens on tag failure.
- Code space/feasibility: where new bytecode/data can live. Options: code caves in
  net_rim_crypto-10/companion modules, repurposing unused legacy suite/DHE/EXPORT code, expanding
  class/method tables in module data (is that possible at runtime with our patch mechanism?) or
  adding new classrefs via classref table edits. Estimate byte budget needed for:
  GCM/GHASH (or reuse), ECDHE handshake ops, SHA-384 PRF, suite tables/glue. Identify all
  constraints (section RO restore, 360-instr stage stub limit, data-section edits, classref limits).

### B. Incremental implementation plan

Break into independently testable milestones with exact patch sites, bytecode/algorithm details,
data values, and host+device tests:

- **M0** host-side test servers & raw probes: OpenSSL/Python servers on distinct ports for
  `0xC02F` (RSA cert) and `0xC02B` (ECDSA P-256 cert), SNI required, optional SHA256 sigalgs
  requirements; captured ClientHello/ServerHello/ServerKeyExchange/KeyExchange/Finished hex to
  verify expected encodings; plus an `openssl s_client` reference for exact premaster/tag inputs.
- **M1** ClientHello + ServerHello + Certificate accept for 0xC02F/0xC02B + ServerKeyExchange parse
  (signature verification bypassed initially, trusted cert like current bypass) + ECDHE client
  keypair + ECDH shared secret (P-256) + ClientKeyExchange + PRF SHA-256 + Finished + existing CBC
  record path (can first test handshake only with an `0xC027`-like CBC variant? Better: first get
  handshake to ServerHelloDone/Finished using existing `0x003C` record layer if possible, or a debug
  test server accepting 0x002F record? Server chooses GCM suite though — so AEAD needed before full
  Finished; sequence M1 can be ECDHE+CBC suite `0xC027`/`0xC013` as an intermediate to validate
  ECDHE/key schedule before GCM, then M2 GCM). Recommend ordering: M1 = ECDHE_RSA/ECDSA with
  ECDHE_AES128_CBC_SHA256 (`0xC027`/`0xC023`?) first (reusing working CBC record layer) to de-risk
  ECDHE; M2 = AES-GCM AEAD record layer + `0xC02F`/`0xC02B`; M3 = SHA-384 + AES-256-GCM suites
  `0xC030`/`0xC02C` (optional until M2 works).
- **M4** real-host testing plan: local `:8443`-style servers and public hosts (Wikipedia,
  feeds.megaphone.fm/audio, feed.ausha.co, rss.art19.com, anchor.fm) + browser verify; S290-like
  probes.
- For each milestone: files/offsets to patch, exact logic/bytecode design (can be assembled via
  our stage JS helpers: writeBytesFast/checkWord etc., or a new generic patch stage), expected
  beacons/status, risk/rollback.

### C. Risks / unknowns

- ECDH/ECC primitives accessible? GCM implementation size (GHASH multiply, counter mode, tag
  verify) in CLDC bytecode; AEAD changes to record state/sequence; SHA-384 support in digest/crypto
  APIs and PRF selection; ECDSA/RSA signature verification if trust bypass cannot cover SKE;
  certificate key parsing; classref/code-space limits; session resumption interactions; stage stub
  size 360-instr; possible need for multiple stages/patch payload compression; UB/phone reboot risk
  (never execute outside V page; stage patches must be verified read-back before trigger; keep
  V+0xA40 limit).
- Recommend what to do first and what can be deferred (e.g. skip TLS1.3, skip AES256/GCM-SHA384
  until M2 passes; skip cert chain validation due to existing trust bypass; SKE signature verify can
  be temporarily bypassed with explicit note and added later if ECDSA/RSA verify classes exist).

Deliver concise but exact sections with file:line/logical offsets and code sketches (Java/ARM/
bytecode op notes as appropriate). If exact bytes depend on runtime layout, give the algorithm and
the patch points robustly (like prior stage patches with fingerprint checks).

You may write scratch analysis scripts under `/tmp/opencode/ecgcm/` (read-only on device data).
No live phone/staging actions.
