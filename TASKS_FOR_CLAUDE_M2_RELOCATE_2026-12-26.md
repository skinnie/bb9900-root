# Task: relocate 342 M2 patches off live methods and rebuild full GCM candidate (offline)

Date: 2026-12-26. Owner: Claude M2 session (forked background worker).

## Ground truth (device-verified)
- 342 device flow (`/reentry?force=1` -> scan -> baseline -> encdec -> snitrust -> cipher -> verify)
  PASSED Stage-A verification with active template hash
  `ceb25c0320f5370f3d1ad32dd998fe0041cf7f3343f3357c96f8be853b64420f`
  (saved copy `/tmp/opencode/web/templates/stage_cipher_m2_safe.js`, backup of prior at
  `/tmp/opencode/web/templates/stage_cipher_v7_no2223_fix28.js.bak`).
- `S290` all four local HTTPS probes returned status 200: SNI 8443, plain 8445, EC-RSA 8464,
  EC-ECDSA 8465; public Cloudflare/GitHub/Google/Example probes all OK; capture shows complete
  ClientHello/ServerHello/Certificate/CCS handshake.
- Retained M2 patch IDs in that passing template: **#0-4, #9-13, #16-19, #24-27** (with #28 branch
  fix `9406` at 0x7430/0x743e, manifest SHA `283834221ebe0da0...d5bf6ced5f80`).
- Removed (regression-causing) M2 patch IDs: **#5-8, #14-15, #20-21**; #22-23 were already excluded.
  Therefore the pre-ClientHello abort was caused by one or more of those removed groups, which
  overwrite live public `SSLCipherSuites` / `TLSCipherSuites` methods.

## Known live-method overwrites in M2 V7 that MUST be relocated (and any others you find)
Check exact 342 method headers/bodies yourself from `code_patched_cur.bin` + disassembly:
1. `#5/#6` connstate caves @`0x2701..0x277b` (122 B): overwrite `SSLCipherSuites.addCipherSuite`
   header at `0x2701` / body `0x270f..0x2779` (live public API). `#7/#8` gate trampolines
   @`0x23ef` / `0x22d9` must be retargeted to the new cave base.
2. `#14/#15` CTR method header @`0x2782` / body @`0x2790..0x27ff` (112 B): overwrite
   `SSLCipherSuites.removeCipherSuite @0x2790`, `removeAll` and `prioritize` header. Relocate the
   CTR method and update all callers (write-handler output half and any others) to its new entry.
3. `#20/#21` readGcmTag header @`0x7235` / body @`0x7243..0x7397` (341 B): overwrite
   `TLSCipherSuites.addCipherSuite`, `removeCipherSuite`, `isCbcCipher`, `removeAll`, `prioritize`.
   Relocate and update caller references (readGcmOpen / read-splice cave / any others).
4. `#22/#23` readGcmOpen header @`0x25f7` / body @`0x2605..0x26b6` (178 B): overwrite live
   `SSLCipherSuites` methods (`getSupported...`). Relocate and update callers.
5. `#18/#19` write-handler halves @`0x54be..0x5601` (324 B) and `0x539d..0x53fd` (97 B): overwrite
   live `SSLHandshakeUtilities` methods (`findDHKeyPair`, `checkForDH`, neighbours `0x55b3` etc).
   Device passing handshake used #18/#19 but these live methods must be audited/relocated before GCM
   Stage B or non-ECDHE flows; include in relocation plan/rebuild.
6. Audit every other patch (including `#10/#11` checkCipherSuite relocation, `#25` read-splice cave
   @`0x5303`, any new cave) for overlap with any live method header/body/exception table. Produce an
   exact overlap table proving no live method bytes/headers are overwritten unless its callers are
   proven neutralized.

## Constraints
- Offline/read-only w.r.t. tracked code, live staging (`/tmp/opencode/web`), and phone. Do NOT modify
  `/tmp/opencode/web/templates/*` or run any device actions. Deliver integration-ready artifacts in
  `astra_out_js/claude_m2/` (and your mirror under `/tmp/opencode/claude_m2/` if useful).
- Use the corrected keyex cave (`9406` branch offsets) and preserve all existing validated semantics:
  M1 CBC path intact, keyex C02F/C02B/C027/C023/003C/002F behavior, Stage B in-place priority data
  patch (16B @data 0x378 -> `{C02F,C02B,C027,C023}`), NIST GCM/read validators.
- Every patch must carry original-byte prechecks and reproducible emission.
- Add validator checks: (a) all relative branch targets land on decoded instruction boundaries;
  (b) every patch range is disjoint from declared live method headers/bodies unless explicitly
  neutralized/repurposed with caller proof.

## Deliverables (in `astra_out_js/claude_m2/` unless noted)
1. Relocation design/report `M2_V8_RELOCATION_2026-12-26.md`: exact 342 method-boundary map for all
   affected regions (header start, code start, code size, name/class evidence), chosen dead target
   regions, reason safe, and updated patch table (old patch IDs -> new offset/length/bytes, updated
   branch/goto_w/call tokens, changed trampoline sites).
2. Rebuilt reproducible full-GCM candidate + manifest (e.g. `code_candidate_v8.bin` +
   `m2_candidate_v8_manifest.json`) emitted by updated `m2_patch_image.py`/`m2_handlers.py`; include
   exact candidate SHA-256 and patch count.
3. Updated validators (`m2_validate_v7.py` -> v8) passing all old checks + new branch-target and
   live-method-overlap checks; show command/output summary.
4. Integration-ready M2 segment list for the staging template (JS/JSON in your dir; exact
   `[((P7B+off)>>>0), hxb("...")]` lines + any precheck changes) so Main can patch
   `/tmp/opencode/web/templates/stage_cipher.js` without guesswork. Do not edit live templates.
5. Update `astra_out_js/CLAUDE_M2_V4_STATUS.md` and append compact `astra_out_js/AGENT_SYNC.md` entry.
Report progress/ETA at milestones; finish with concrete artifacts and hashes, not generic advice.
