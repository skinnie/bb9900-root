# M2 GCM 342 — splice candidate V2: fix caves, mirror read path, resolve callability (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no live staging edits).

## Review of V1 candidate (do not deploy V1 yet)

Main audited your `code_candidate.bin` + `m2_candidate_manifest.json` against the real 342 memory layout and found three must-fix issues before device testing:

1. **WRONG CAVE — `0x5400` is live code.** `0x5400` lies inside `SSLHandshakeUtilities.checkForDH` (`0x53e3..0x548f`), not dead space. Do not overwrite it.
2. **UNMAPPED CAVE — `0xa400` is in an unscanned 1098/342 code page.** The offline code image is loaded in 0x1000-byte logical chunks at independent runtime bases. Current scan/template tokens cover only these logical page origins:
   - P2 page origin `0x1e70` (base token P2B)
   - CH page origin `0x2e70` (CHB)
   - VSC page origin `0x3e70` (only marker address VSC = logical `0x4db5`)
   - P5 page origin `0x4e70` (P5B)
   - P6 page origin `0x5e70` (P6B)
   - P7 page origin `0x6e70` (P7B)
   - P8 page origin `0x7e70` (P8B)
   
   Logical `0xa400` is in the page with origin `0x9e70` (`0x9e70..0xae70`), which has **no runtime base token** in scan stage. It cannot be patched by the current staging system. Also, anything beyond the current page bases cannot be assumed contiguous.
3. **Only write side mirrored so far.** V1 manifest has only the `0x2448` write-connstate trampoline/cave, no `updateReadConnectionState` (`0x22b9`) read-side trampoline/cave. Full TLS GCM needs both.

Additional notes:
- `B2 IV_GET_SLOT=13` / `IV_SET_SLOT=14` were assumed; verify actual 342 `invokevirtual_short` slot selectors for `SSLConnectionState.getIV()`/`setIV()` from real 342 call sites before emitting bytes. (1098 decompiled virtual order is not proof of 342 bytecode slot IDs.)
- GCM priority rows are correctly withheld for dormant testing; keep that until the full record reader/writer is ready.

## Required V2 work

1. **Choose byte-proven dead caves inside currently mapped pages**, or specify one new scan page:
   - Known dead area in P5 page: `verifyCertificateCapabilities` (`0x5130..0x5303`; M1 patches `0x5130..0x5131 = 0e 1f` and uses `0x5140..0x5158` for its 25B `checkCipherSuite` cave). Free contiguous dead bytes: `0x5159..0x5302` = 426 B.
   - Potential dead area in CH page: after M1's `clientHello` splice at `0x315b` (`goto_w 0x36a0`, return `0x31a5`), original extension code bytes `0x315e..0x31a4` may be dead (~71 B) — verify no branch/exception target enters that range before using.
   - Other unused method bodies inside mapped pages may be usable only if you prove from 342 call graph that the client TLS path (for suites C027/C023/003C/002F/C02F/C02B) never calls them (e.g., `checkForDH` / `findDHKeyPair` are candidates only after proof).
   - If total code needs more than available dead bytes, propose adding a new scan marker for page origin `0x9e70`: give a unique 8-byte (or similar) pattern and exact logical page offset so Main can add it to `stage_scan.js` PAT + token mapping; note the scan stub instruction budget.
   - Re-layout all M2 routines/caves (gfmul/ghash/ctr/gcm_params/cave1/cave2 + connstate write/read caves + record driver) within chosen mapped caves, with exact base offsets and no overlaps. Recompute all `goto_w`/branch offsets for the new addresses (goto_w ±32 KB).
   - For connstate write/read caves, respect ±32 KB reach to/from their caller sites.

2. **Finish read side + decide custom-routine callability (C2):**
   - Mirror `updateReadConnectionState` (`0x22b9`) GCM engine construction (raw AESEncryptorEngine for decrypt = same block cipher; verify which engine object/setter field/slots are correct, likely field16/decryptor engine; confirm from 342 disasm).
   - Resolve C2 with concrete mechanism. Options:
     a) Explain/provide exact method-table + header/exception-table additions needed for crypto-10 new static methods; or
     b) Avoid method-table edits by inlining/subroutine layout in a way that works with BBVM (e.g., inline gfmul into ghash body and inline ghash/ctr into record driver, or repurpose proven-unused existing method-table entries with matching headers and patch their code/headers).
     State which approach you chose and why; emit all bytes.
   - Also emit actual **record handler (patch B)** bytecode for `SSLRecordProtocol.write` (`0x5d15`) and `.read` (`0x5870`) — GCM framing/AAD/tag/seq/decrypt-verify, AEAD branch marker, buffer/length calculations — as a device-test candidate. It does not need BBVM execution validation, but must pass stack/CF/decoding checks and have exact patch bytes/cave layout.
   - Update `m2_patch_image.py` `--emit-candidate` so the candidate has **all** M2 patches (including priority rows only in a separate opt-in flag or clearly marked test candidate), while plain `--emit` remains refused until device testing. Include manifest with exact runtime anchors/required scanned tokens (e.g., P5B/P2B/CHB/P8B or new page token).
   - Keep M1 CBC path intact; verify original bytes/prechecks at all patch sites. Report exact M1 fallback test expectations for Main.

3. **Deliverables**
   - Update `CLAUDE_M2_GCM_342_DESIGN.md`, `CLAUDE_M2_GCM_342_PATCH_TABLE.json`, `m2_candidate_manifest.json`, `code_candidate.bin` (or `_v2`), tools under `astra_out_js/claude_m2/`, `opencode_snapshot_2026-12-24/claude_m2/`, `opencode_work/claude_m2/`.
   - Include a concise "Main staging plan" section: logical offsets → scanned page token mapping (for each patch), any required new scan token/pattern, expected M1 fallback checks, and ordered GCM test diagnostics.
   - No live/device edits.
