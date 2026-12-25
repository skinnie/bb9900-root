# Claude follow-up — ECDHE/GCM plan V2: exact M1 design + real GCM/code-space feasibility (2026-12-25 04:55 UTC)

Read-only/offline. Do not touch phone/staging/logs; do not edit `astra_out_js/AGENT_SYNC.md`.
Write `astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN_V2.md` (or update the existing plan file).

Your plan `CLAUDE_ECDHE_GCM_SHA384_PLAN.md` is received. Good inventory
(ECDH/ECDSA in net_rim_crypto-2, SHA-384 in -3, AES-CBC in -1, no GCM/AES-CTR found).
Before implementing, please resolve the following concrete gaps and deliver exact,
offset-level designs (no "TBD" for M1).

## 1. Host-test corrections (important)

Live OpenSSL probes from host:
- Podcast preset hosts accepting **ECDHE-CBC only** in TLS1.2:
  - anchor.fm (`ECDHE-RSA-AES128-SHA256`), rss.art19.com (`ECDHE-RSA-AES128-SHA256`),
    content.production.cdn.art19.com (`ECDHE-RSA-AES128-SHA256`),
    d3ctxlq1ktw2nl.cloudfront.net (`ECDHE-RSA-AES128-SHA256`),
    pscrb.fm (`ECDHE-ECDSA-AES128-SHA256`), rss2.flightcast.com (`ECDHE-RSA-AES128-SHA`),
    feed.ausha.co (`ECDHE-RSA-AES128-SHA`), traffic.megaphone.fm / b24-audiofiles.ausha.co
    (`ECDHE-ECDSA-AES128-SHA`), google/cloudflare/example (ECDHE-ECDSA-AES128-SHA TLS1.0?),
    github (`ECDHE-ECDSA-AES128-SHA256`), microsoft/apple (`ECDHE-RSA-AES128-SHA256`).
- **CBC-rejected (need GCM or TLS1.3)**: `feeds.megaphone.fm`, `audio.ausha.co`,
  `dcs-cached.megaphone.fm`, `prfx.byspotify.com`, `www.wikipedia.org`,
  `en.wikipedia.org` (Wikipedia accepts `ECDHE-ECDSA-AES128-GCM-SHA256`, rejects RSA-CBC and
  ECDHE-CBC).
- Therefore M1 ECDHE-CBC (`0xC027`/`0xC023`) will unlock some hosts (anchor, art19, cloudfront,
  pscrb, github, microsoft, apple) but NOT Wikipedia or Megaphone/Ausha feeds. It is a useful
  de-risking milestone, but **GCM-SHA256 (`0xC02F`/`0xC02B`) is required for the actual podcast
  and Wikipedia targets** (AES-256-GCM/SHA-384 is lower priority; these hosts accept
  AES-128-GCM-SHA256).

## 2. M1 ECDHE-CBC exact implementation design

Replace TBDs with exact items from 342 images/decompiled classes:
- Exact class ordinals/method ordinals/offsets and descriptor/signature for:
  `ECDHKeyAgreement`, `ECKeyPairGenerator`/`ECKeyPair`, `ECPublicKey`/`ECPrivateKey`,
  curve params for P-256; exact way to call from `net_rim_crypto-10`
  (`invokestatic_lib`, classref/data-section edits, constructor signatures).
- Actual module & logical offsets of every `net_rim_crypto-10` method to patch for:
  ClientHello suites+extensions, ServerHello suite acceptance, Certificate (ECDSA cert
  acceptance), ServerKeyExchange (parse ECParameters/ECPoint/signature; exact bypass/verify
  path), ClientKeyExchange (ECDH + write client point), premaster handling (check hardcoded
  48), key expansion, PRF, Finished; plus all suite metadata tables (`KEY_EXCHANGE_MAP`,
  `TLSCipherSuites`, `SSLCipherSuiteFactory`, `getPriority`, `getKeyExchangeAlgorithm`,
  `getConnectionState`) with exact logical offsets and replacement bytes/entries.
- ClientHello extension changes: existing SNI v5 writer at CH logical 0x315b (buffer space
  only ~? bytes; see stage_snitrust.js SNI/SIG arrays), need to add:
  * `supported_groups` 000a 0006 0004 0017 0018 (or P-256 only at first)
  * `ec_point_formats` 000b 0002 0100
  * ECDSA sigalg 0403 to existing signature_algorithms extension (currently 000d 0004 0002 0401)
  * recompute extensions length + handshake length + record length fields at exact offsets;
    check stub size budget (SNI 318 instr, <=360) and propose stage layout (extra stage if needed).
- ECDSA certificate + SKE sigalg implications if SKE signature verification is skipped under
  trust bypass; whether Certificate parsing requires RSA pubkey extraction and how to avoid/cope.
- Exact verification of external server behavior on local servers:
  * 8464 ECDHE-RSA-AES128-SHA256 (RSA cert)
  * 8465 ECDHE-ECDSA-AES128-SHA256 (P-256 ECDSA cert)
  (and GCM ones 8460-8463 ECDHE_RSA/ECDSA AES128-GCM / AES256-GCM-SHA384, all running on host).
  Capture expected wire hex for ServerKeyExchange / ClientKeyExchange / premaster.

## 3. GCM re-evaluation (do not simply defer)

Your plan says GCM ~1000-1400 bytes "exceeds any available code cave" without showing the
space audit. Please actually audit and give a verdict:
- Inventory **all** AES/CTR/GCM-ish primitives in 342 net_rim_crypto modules:
  - `net_rim_crypto-2.cod` has strings `AES CTR DRBG`, `AESCTRDRBG`, `CTR`, `CTRP` and
    decompiled `CTRPseudoRandomSource` / `AESCTRDRBG...` classes exist; can any existing
    AES-CTR engine/NativeBlockCipher be invoked/repurposed for GCM's CTR keystream? Check
    `net_rim_crypto-1` AES engines too (does AES engine decrypt arbitrary blocks so CTR can be
    built with a ~50-byte counter loop?).
  - Check for GHASH/GF(2^128) multiply or carry-less multiply anywhere; estimate compact
    bytecode size for GHASH (e.g., 128-bit shift/xor loop) given CLDC ops; maybe BigInteger
    exists in net_rim_crypto? Could implement with 4x32-bit words.
- Code-space audit: how many executable patchable bytes/method slots are genuinely available in
  `net_rim_crypto-10` (and companion modules called from it): code caves, unused suites/code
  (WTLS ECDH classes/strings appear in -10; can any be reused/overwritten?), dead debug/test
  classes (`TLSRenegotiationTestCase`?), room to append methods/data + classref entries via
  data-section edits at runtime. Can we add a new class/method to a loaded module in RAM?
  Quantify available bytes vs estimated GCM+ECDHE bytecode.
- Also compare 342 net_rim_crypto modules with OS 7.1.0.1098 images present in
  `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/9900_loaderfiles_extracted/data1_extracted/net_rim_crypto.cod`
  (unzipped copy in `/tmp/opencode/lf_crypto/`): `net_rim_crypto-10.cod` differs in size
  (code 0xcf04 vs 342 0xd108; classrefs 136 vs 166). Inspect whether 1098 has newer TLS1.2
  cipher suite/GCM/ECDHE support or extra code that can be ported; check its classrefs/suite
  string tables. Report exact differences.
- If GCM is truly infeasible in `net_rim_crypto`, say so with byte-level reasoning and state
  the realistic fallback: ECDHE-CBC system patch + app-local SocketTLS/BouncyCastle for
  GCM-dependent apps (BoldPodcasts task already sent to Astra), while system patch focuses on
  ECDHE-CBC coverage.

## 4. Deliverable

`astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN_V2.md`:
- Answer sections 1-3; M1 exact patch table (module, logical offset, original bytes, new bytes
  or bytecode sequence/pseudocode, data/classref edits) sufficient for MAIN to implement
  `stage_ecdh` stage JS without further reverse engineering; list of remaining unknowns
  requiring disassembly; GCM verdict + path forward.
- Keep it concise and evidence-based (quote file offsets / class methods / sample sizes).
