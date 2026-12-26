# Task for Claude terminal #4 — 1098 Phase-2/3 RE dossier (read-only parallel analysis)

**Owner:** Claude #4 (offline, read-only; no phone, no `/tmp/opencode/web`, no live staging/device, no git push).
**Repo:** `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
**Deliverable (create):** `astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md` plus optional helper tools under
`astra_out_js/claude_1098_re4/` only. **Do not modify files under `astra_out_js/claude_1098/` or
`opencode_work/claude_1098/`** (active 1098 session may be editing them). Write findings for Main to relay.

## Context / ground truth
Active 1098 session has Phase 1 validated (`astra_out_js/claude_1098/patch_image_1098.py`,
`validate_m1_1098.py` 56/56) and is working Phase 2 SNI then Phase 3 baseline. It is blocked/slow on:
- SNI hostname bytes writer (`String` -> DataBuffer bytes) and 1-byte writer.
- Phase 3 baseline/profile patches needed for a full M1 profile on 1098:
  1. `getPriority` TLS10 (`TLSCipherSuites` @0x625c) / SSL30 (`SSLCipherSuites` @0x1715) advertisement of
     unsigned `0xC027`, `0xC023`, `0x003C`.
  2. `getConnectionState` TLS (`0x5bf8..0x5ecf`) / SSL30 (`0x0f1a..0x10f8`) arms for AES-128-CBC +
     SHA-256 MAC (key16/IV16/MAClen32/SHA256 digest), mirroring 342 M1.
  3. `getPublicKeyAlgorithm` TLS @0x635e / SSL counterpart: confirm suites land RSA/ECDSA arms.
  4. SHA-256 digest/MAC data setup (`"SHA256"` literal/classref/digest class) — reuse existing slots,
     no pool growth/re-sign.
  5. Host bytes writer tokens for `cave_ext` SNI: find best relocatable call path — e.g.
     `String.getBytes()` token/slot vs `String.charAt` loop with `DataBuffer.write(int)` member52 fixup;
     crypto-10 internal static `writeByteArray(DataBuffer,byte[]) @0x2998` token/class/args; confirm
     TLSUtilities (`net_rim_crypto-9` class 0x40) writer methods are only 2/3-byte integer writers.
Known facts to reuse:
- 1098 `net_rim_crypto-10` baseline `.cod`: `crypto_orig_sibs/net_rim_crypto-10.cod`
  (85504 = 44 header + 52996 code + 31784 data + 680 signature). Extracted bins in
  `opencode_work/claude_1098/net_rim_crypto-10_1098_code.bin` / `...data.bin`.
- Decompiled sibling modules in `/tmp/opencode/decall/net_rim_crypto-9.cod.d/decompiled/` etc.;
  coddec output `opencode_work/claude_1098/coddec_crypto10_output.txt`; layout
  `astra_out_js/claude_1098/tls1098_layout_full.json`, `tls1098_layout_report.json`.
- 1098 has two suite classes/maps: TLS10 `TLSCipherSuites` clinit @0x642d map field 0x5e15
  (`getstatic 6d155e00`), 45 puts incl `0x2f->Byte(1)` and EC ids; SSL30 `SSLCipherSuites` clinit
  @0x181c map field 0x2107 (`getstatic 6d072100`), 22 puts; both `0x01->Byte(1)`.
- 1098 stock `clientHello` extension writer @0x1f9a..0x1fe3 writes renegotiation_info only; no SNI.
  Existing cave_ext @0x3f71 (148B) has a known bug: it calls TLSUtilities 0x7112/0x712c as if
  writeShort/writeByte, but they are writeIntegerTwoBytes/writeIntegerThreeBytes (2 vs 3 bytes).
  Main suggested 3-byte packing; validate or find cleaner.
- 342 M1 device-verified reference: `/tmp/opencode/m1_assemble.py`, `/tmp/opencode/patch_image.py`,
  `/tmp/opencode/validate_m1.py`, `/tmp/opencode/analysis_backup/tls342/`.
- Size-neutral requirement: dataSize 31784, codeSize 52996, no growth/re-sign; all patch sites need
  exact original-byte prechecks and stack/CF impact; avoid touching live paths.

## Required work
For each of 5 items above, produce exact actionable findings:
- Current stock behavior disassembly/trace (method offsets/bytes) and why M1 needs a patch or not.
- Exact patch sites, original bytes, new bytes, any cave/stub bytecode with assembly bytes and
  relocation/stack analysis, and proof of size-neutrality (data slot reuse, no new fixup sites if
  possible, or exact net-zero repoint plan).
- For `getPriority`: identify which methods/arrays feed ClientHello priority in the live TLS path;
  propose minimal size-neutral patch (e.g., overwrite existing 16-byte int[] slot + patch getPriority
  to arrayinit int[4] like 342) and verify no other live consumer breaks.
- For `getConnectionState`: identify current switch/arms, which arm/element corresponds to
  AES-128-CBC+SHA256, how new suites should be routed (default redirect or arm/literal edits), and exact
  bytes. Check whether 1098 already has a SHA256 MAC arm; if not, propose exact data/literal edit.
- For SHA256 digest/MAC: trace `Digest.getInstance` / classref names in 1098; locate existing
  MD5/SHA1/SHA256 string/classref data slots; propose minimal patch bytes.
- For SNI writer: resolve concrete token(s) and call convention for hostname bytes (e.g.,
  String.getBytes + writeByteArray) and verify via decompiled modules; include exact arg stack
  effects and fixup requirements.
- Include a minimal test/validator specification for each patch.

## Deliverable format
`astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md`:
- Status table per item (READY-BYTE-EXACT / PARTIAL / BLOCKED) with exact offsets/bytes/prechecks.
- Copy-paste-ready patch records (JSON or Python snippets) for integration by Main/1098.
- Evidence citations (file/offset/hex/decompiled snippet) and residual device-only items separated.
- Append a compact entry to `astra_out_js/AGENT_SYNC.md`.
No edits to active 1098/M2 tool directories, no live/device actions. Report checkpoints and finish
with concrete actionable results, not generic advice.

## MAIN UPDATE 1 — 2026-12-26T07:28Z — dossier accepted; finish exact patch bytes for items #1/#2b/#4

Dossier and patch records accepted and committed. Notes:
- Item 5 (SNI host bytes) is NOW SOLVED in Main's MAIN UPDATE 14 to 1098: use
  `DataBuffer.writeStringBytes(String,int,int)` at vtable slot 30 via `invokevirtual_short`
  `de 7b` with stack `[DataBuffer, hostString, iconst_0, hostlen via stringlength 0xd9]`
  (no getBytes, no fixup/classref). No need to pursue item 5 further.
- Item 2a cipher default redirect and item 3 (no patch) are ready for integration.

Please finish the remaining exact byte patches in your own dir (`astra_out_js/claude_1098_re4/`) and
update `astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md` + `phase3_patch_records.json`:

1. **Item #4 SHA256Digest classref setup (resolves #2b):**
   - Parse crypto-10 1098's classref name-pointer table precisely from the `.cod` data
     (extend/borrow active `data_roundtrip_1098.py`; do not edit active files).
   - Identify the actual classref used by `ldc 0x2cc0` (SHA1Digest) and MD5 `ldc 0x2b74`; find a
     **spare/dead classref** that can be renamed to SHA256Digest without breaking SHA1 for suite
     0x002F. If no spare classref exists, give exact byte proof and the minimal net-neutral repoint
     plan (e.g., using classCodeFixups/dead site) rather than guessing.
   - Find a size-neutral ≥13-byte data run for the encoded `SHA256Digest\0` string (reclaim dead
     debug string/slot; prove no live refs), give exact old/new bytes + offset, exact classref
     name-ptr offset(s) and old/new values, and the resulting 2-byte `ldc` class-pool index.
   - Emit the exact 13-byte replacement for `@0x5eb4` (item 2b) with that `ldc` operand, plus
     pre/after decode/validator checks.
2. **Item #1 getPriority data slot exact:** trace the stock priority int[]/helpers
   (`rout925d/928a/927f`) to the actual data offset; if it is a 16-byte or larger existing int[]
   used only by getPriority, prove it and give the exact arrayinit off16 + data overwrite bytes
   `{C027,C023,003C,002F}` (or, if not, find/reclaim a size-neutral 16-byte data slot with proof).
   Provide exact `0x625c` method bytes + precheck + after-decode. Include whether SSL30 getPriority
   is required/recommended (per your analysis, M1 TLS only; state clearly).
3. Finalize a single machine-readable patch list in `phase3_patch_records.json` with every
   precheck old/new byte/offset and corresponding validator assertions, ready for Main/1098 to
   integrate. Stay read-only/offline and do not touch active session dirs.

Watcher/relay: report back when done.

## MAIN UPDATE 2 — 2026-12-26T07:43Z — all Phase-3 items accepted; task complete

Final records verified by Main (verify_phase3.py 20/20 PASS). Exact item1/item2b/item4 bytes and the
name-driven SHA256 finding relayed to 1098 as MAIN UPDATE 17 for integration/READY validation.
No further Phase-3 RE work requested; stop here unless Main requests verification of the integrated
1098 image.

## MAIN UPDATE 3 — 2026-12-26T15:05Z — 1098 staging plan accepted; do offline §6 prep, then complete

Main reviewed `astra_out_js/claude_1098_re4/1098_STAGING_PLAN_2026-12-26.md`. Accepted:
- Option B (342-style RAM staging of stock RIM-signed `crypto-10`) is the primary 1098 path; Option A
  (re-signed OS-module flash install) is fallback only and re-sign is conclusively infeasible
  (1098 signing worker report accepted/committed in `9ec0ff9`).
- Work is gated on a real 1098 device + `/reentry`/KGSL-class foothold + live scan bases; all live
  offsets/tokens are device-only.

Do the deterministic offline §6 prep now in your own dir (`astra_out_js/claude_1098_re4/`), without
modifying active staging/templates/live files:
1. Emit a machine-readable **patch→section translation table** from
   `astra_out_js/tls1098_m1_patch_table_v13_FINAL.json` (all 6 caves + 17 code patches + 2 data literal
   patches: cod_off, section, within-section delta, new bytes; data patches at identity .cod-data
   offsets). Include precheck old bytes.
2. Derive 1098 stock `crypto-10.cod` **section/page origins** and candidate unique marker byte-strings
   for a scan stage (analog of 342 P2/P5/P6/P8/CH/P7/D1/D6/VSC/SD), from stock `.cod` not corrupted
   `_data.bin`; document any assumption about device page splitting.
3. Emit **resolved-fixup checklist/spec** for the 1098 caves: which runtime classref/member targets
   (String, DataBuffer, `writeStringBytes` slot30, EC classes/routines, IntHashtable get/checkcast) must
   be resolved or patched into cave operands when RAM-staging post-load, with exact cave offsets/uses.
4. Optionally draft 1098 `stage_verify.js` probe profile and stage-skeleton TODO markers.

Deliverable: `astra_out_js/claude_1098_re4/1098_RAM_STAGING_PREP_2026-12-26.md` + JSON/table files in
the same dir; update `astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md`. Stay offline/read-only w.r.t.
tracked code, live staging, and phone. After this prep report, stop unless Main reopens with a device trace.
