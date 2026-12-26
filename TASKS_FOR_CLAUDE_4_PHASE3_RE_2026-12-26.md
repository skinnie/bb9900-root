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
