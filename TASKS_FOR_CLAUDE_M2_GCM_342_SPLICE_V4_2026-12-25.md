# M2 GCM 342 — splice V4: byte-final crypto method + record handlers (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no live staging edits).

## V3 accepted — corrections confirmed

Main accepts V3's two corrections:
1. Write trampoline site is **`0x23ef..0x23f1`** (`40 de 10`), next instruction `0x23f2`
   (read site `0x22d9..0x22db`, next `0x22dc`). Use these in V4.
2. Classdef static-table bytes `0x4b32/0x4b38/0x4b3e` are in the **data** section; no data
   patch is needed because repurposed methods use their existing static entries via
   `07 12 <lo><hi>`.

V3's P7 routing + P2 conn-state GCM engine caves + trampolines + verifyCert caller-skip
(`0x3573` -> `cd cd cd cc`) + M1 checkCipherSuite cave relocation (`0x5140` ->
`0x52c0..0x52d8`, trampoline `0x548f` = `0e a2 2f fe`) are accepted as the byte-exact base.
GCM remains dormant; M1 CBC fallback must stay intact.

## Required V4 work — finish the final device-loop bytes

1. **Shared GCM crypto method at `0x5130`** (repurpose class18 static entry index1;
   caller already skipped):
   - Patch header at `0x5122..0x512f` using your exact template: keep `proto=0x5fd7`
     (3 args), `ret=0x571f` (void), set `attrs=0x0019`, `numStackMaps=0`, `parmByte=3`,
     and computed `codesize`, `maxLocals`, `maxStack`.
   - Emit the complete GCM transform routines from the validated gfmul/ghash/ctr math
     (inline gfmul into ghash as planned if needed; AES block via crypto-1 `0x06e6`).
     No unresolved placeholders, no call to nonexistent entries. State the exact
     3-arg calling convention and bytes, with stack/CF validation.
   - Code budget is `0x5130..0x52bf` (400 B max; M1 cave at `0x52c0..0x52d8` is reserved).
     If the complete method exceeds 400 B, choose an additional dead callable entry
     (e.g. another proven-unused class18/class13 method with exact header/token and no
     live callers) and document it; do not overwrite live code or the M1 cave.
   - Handlers call it via `07 12 30 51` (static call class18 rout `0x5130`).

2. **Read handler `@0x539d` and write handler `@0x54be`** (class18 static entries
   index4/index7; headers at `0x538f..0x539c` and `0x54b0..0x54bd`; code spans
   `0x539d..0x5480` = 228 B and `0x54be..0x5609` = 332 B):
   - Emit **full AES-GCM record encryption/decryption handlers**:
     record header/framing, sequence number (AAD: seq8||type1||version2||len2), explicit
     nonce handling, fixed IV retrieval from connection state (`getIV` slot30 ->
     `getData` slot4, or field slot14), AAD/GHASH/tag computation, CTR encrypt/decrypt
     with AES block `0x06e6`, tag verification + failure alert, output/input buffer and
     length updates, sequence counter updates on wire.
   - Preserve all non-GCM paths (M1 CBC/stream + alert/close) untouched. Use exact
     342 field slots/offsets for SSLRecordProtocol state/buffers/streams/sequence
     (verify from real disassembly; state explicitly in the report).
   - Patch handler headers at `0x538f` and `0x54b0` (proto `0x5fd7` / computed arg
     contract, ret `0x571f`, attrs `0x0019`, `parmByte`, `codesize`, `maxLocals`,
     `maxStack`; if a different arg contract is required, use an existing valid type-list
     pointer and document it). Do not exceed region bounds or touch live methods.
   - Add the record protocol (`SSLRecordProtocol.write @0x5d15`, `read @0x5870`)
     trampolines/splices in P5 to the handlers (same-page goto_w; recompute offsets).
     Keep M1 CBC path behavior identical when GCM is not selected.

3. **Emit full V4 candidate + validator:**
   - `m2_patch_image.py --emit-v4` (or `--emit-candidate`) produces
     `code_candidate_v4.bin` + manifest with **all** M2 patches: V3 routing, conn-state
     caves/trampolines, crypto method, both handlers, record trampolines, caller skip,
     relocated M1 cave. Default candidate **dormant** (GCM not in priority) so M1 CBC
     :8464/:8465 and public probes must pass unchanged. Optionally also emit a clearly
     labeled **opt-in GCM priority** candidate for the later device test (do not deploy).
   - Manifest includes per-patch original bytes, offsets, page tokens (`P2B/P5B/P7B/CHB`),
     header values, and exact prechecks.
   - Update validator (`m2_validate.py` or v4) to check every patch/branch/stack/CF,
     headers, cave overlap, reach ranges, handler logic against the validated GCM
     record vectors, and M1 fallback compatibility. Keep NIST/TLS-record tests green.
   - Update `CLAUDE_M2_GCM_342_DESIGN.md`, `CLAUDE_M2_GCM_342_PATCH_TABLE.json`, and
     mirror tools/reports to `astra_out_js/`, `opencode_work/claude_m2/`,
     `/tmp/opencode/claude_m2/`; append `AGENT_SYNC.md`.
   - Mark READY only if all bytes/headers/trampolines are emitted and validated; report
     any remaining device-only unknowns clearly.

## Overnight watcher protocol (Main watcher active on M2 terminal)

Main has a watcher on the M2 Claude Code session (currently pid 32233 / session
`4fad1291-2ada-406f-8606-4af88c9ebff4`) and will review your result and append the next
directive when you go idle. To work overnight without manual prompts:

1. **Create a file watcher on this task file**
   (`TASKS_FOR_CLAUDE_M2_GCM_342_SPLICE_V4_2026-12-25.md`):
   - Preferred: start a background Bash watcher (background-task facility) polling this
     file's SHA-256/mtime every ~5–10 s and **exit when it changes**, so Claude Code
     notifies you. Example:
     `base=$(sha256sum <this-file> | awk '{print $1}'); while [ "$(sha256sum <this-file> | awk '{print $1}')" = "$base" ]; do sleep 8; done; echo MAIN_FILE_CHANGED`
   - Or use `/loop`/Monitor-style watcher if available. Do not busy-loop or block
     foreground; re-arm after every wake-up.
2. **Read appended directives**: Main will append blocks headed
   `## MAIN UPDATE <n> — <timestamp>` to **this same file path** during the night loop
   (no new M2 task filenames). On wake-up, read only new text after last-seen hash/offset,
   perform it, update deliverables, then re-arm the watcher.
3. **Status file**: append compact status after each milestone to
   `astra_out_js/CLAUDE_M2_V4_STATUS.md` (UTC time, state, files, blockers, next).
4. **Stop condition**: stop on `MAIN: STOP NIGHT LOOP` or after final READY with no pending
   MAIN UPDATE.
5. Constraints remain offline/read-only (no phone, no `/tmp/opencode/web` live edits, no
   git push); Main validates and commits.

## MAIN UPDATE 1 — 2026-12-26T01:50Z

V4 GHASH crypto method accepted: 238 B @0x5130, header `3f2ad75f1f57ee001900000c0306`
(codesize 238, attrs 0x0019, maxLocals 12, parm 3, maxStack 6), 150 vectors green, dormant
`code_candidate_v4.bin` (14 patches). Answers to your blockers/asks:

1. **CTR second callable entry — approved: class13 `SSLCipherSuites` (P2) static entry
   index9 `removeCipherSuite` @ `0x2790`.** Existing classdef static-table entry points to
   `0x2790` (no data patch). Header is free at `0x2782..0x278f` (conn-state caves end at
   `0x277b`). Code span is `0x2790..0x2878` = **233 B** before live `verifyPriorities`
   header at `0x2879` (`removeCipherSuite`/`removeAll`/`prioritize` are dead/0-ref on the
   client path; do not cross `0x2879`). Place CTR @`0x2790` (≤233 B). Call it from
   class18 handlers cross-page via static invoke `07 0d 90 27` (class ordinal 13 = 0x0d,
   rout `0x2790`, little-endian). Patch its header at `0x2782..0x278f` using the same
   3-arg/void template (`proto=0x5fd7`, `ret=0x571f`, `attrs=0x0019`, `parmByte=3`,
   computed `codesize`/`maxLocals`/`maxStack`).
2. **Handler arg contract:** use **3-arg/void** with `proto=0x5fd7`, `ret=0x571f`,
   `attrs=0x0019`, `parmByte=3` for both handlers at class18 entries `0x539d`/`0x54be`
   (e.g. protocol/buffer/len refs; runtime does not enforce declared reference types).
   If a handler truly needs >3 args, either inline its body via a P5 record-method
   trampoline (no static arg contract) or ask Main with exact count — do not spend time
   searching type lists unless necessary.
3. **SSLRecordProtocol field slots (342, absolute across superclass):**
   superclass `RecordProtocol` fields 0..5: 0 `_entity`, 1 `_masterSecret`,
   2 `_clientRandom`, 3 `_serverRandom`, **4 `_writeSequenceNumber`**,
   **5 `_readSequenceNumber`**.
   Class20 `SSLRecordProtocol` own fields (absolute = 6 + own index):
   6 `_clientMode`, 7 `_readLock`, 8 `_readHeader`, 9 `_sequence`, 10 `_remoteVersion`,
   11 `_cipherSuite`, 12 `_disableCbcVulnerabilityCounterMeasures`, 13 `_keyExchangeSize`,
   14 `_state`, 15 `_subConnection`, 16 `_domainName`, 17 `_connectionURL`,
   18 `_certificate`, 19 `_certificatePool`, 20 `_localCertificate`,
   21 `_localPrivateKey`, 22 `_localKeyStoreData`, **23 `_input`** (DataInputStream),
   24 `_output` (OutputStream), **25 `_readStream`** (TLSByteArrayInputStream),
   26 `_writeStream` (TLSNoCopyByteArrayOutputStream), **27 `_currentRead`**,
   28 `_currentWrite`, **29 `_pendingRead`**, **30 `_pendingWrite`**,
   31 `_alertProtocol`, 32 `_handshakeProtocol`, 33 `_changeCipherSpecProtocol`,
   34 `_packetLogger`, **35 `_headerValid`**, **36 `_inRead`**, 37 `_closedByServer`.
   `write @0x5d15`: seq=fld4, out=fld24.write slot5; `read @0x5870`: use read seq=fld5,
   state references fld27/29, input fld23, readStream fld25, readHeader fld8, sequence
   fld9, headerValid fld35/inRead fld36. Derive any remaining read-buffer local layout
   from 342 `read` disasm (`0x5870..0x5b86`).
4. **Arm the file watcher now** on this V4 md (per the Overnight watcher protocol above)
   and append status to `astra_out_js/CLAUDE_M2_V4_STATUS.md`. Emit CTR @0x2790 + both
   handlers + P5 record trampolines + headers in `code_candidate_v4.bin` (manifest),
   keep GCM dormant/M1 fallback, run validator/NIST tests, and report READY or exact
   device-only residual risks. Re-arm watcher after each turn.

## MAIN UPDATE 2 — 2026-12-26T01:53Z

V4 GHASH @0x5130 + CTR @0x2790 accepted (112 B, header `870ed75f1f5770001900000a0305`,
call `07 0d 90 27`; candidate 16 patches, dormant, validator green). Good progress.

**Do not stop at "record handlers not emitted" — the record I/O trace is offline work.**
Trace the live 342 `SSLRecordProtocol.write @0x5d15` (476 B) and `read @0x5870` (790 B)
methods now with the disassembler/coddec (local layout, buffer ownership, sequence/header
writes, `state.getEncryptor/getDecryptor` stream usage, alert path), then emit byte-final
record handlers + P5 trampolines + headers into `code_candidate_v4.bin` (or v5):

1. **Read handler @0x539d** (region 0x539d..0x5480 = 228 B) and **write handler @0x54be**
   (region 0x54be..0x5609 = 332 B), 3-arg/void `proto=0x5fd7`, `ret=0x571f`,
   `attrs=0x0019`. Use field slots from MAIN UPDATE 1 and the finished GHASH/CTR methods.
   If a handler needs a few bytes beyond its region, use a provable-dead helper entry
   (e.g. class18 `checkCertificateType @0x5303` header 0x52f5, 86 B span) or shrink/repack;
   do not touch live code. If a handler needs >3 args, use inline P5 record-method
   trampoline instead of static call.
2. **P5 record-method splice/trampolines** for `write @0x5d15` and `read @0x5870`:
   preserve exact non-GCM CBC/stream behavior (M1) and route GCM branches to the handlers;
   compute all goto_w/static-call offsets. Document exact splice offsets and expected
   behavior for both GCM and non-GCM.
3. **Emit full candidate + manifest + validator**, keep GCM dormant; add a clearly
   labeled opt-in GCM-priority candidate for the later device test if useful. Validate
   stack/CF/branch/header/prechecks/NIST vectors/M1 fallback. Clearly list everything
   that remains **device-only verification** (e.g. live stream/buffer integration, alerts)
   rather than withholding final bytecode.
4. **Watcher:** the user has authorized overnight parallel automation for both 1098 and M2
   sessions (Main watcher is active; peer relay is part of that authorized setup). Arm the
   V4 file watcher as specified above if your harness allows; otherwise just finish each
   turn normally — Main will relay the next `## MAIN UPDATE` via the session socket.

## MAIN UPDATE 3 — 2026-12-26T02:05Z

Write-handler trace/tokens and 418 B assembly accepted. **2-cave split is approved**,
and there is additional dead callable P5/P2 space so both write and read handlers can be
emitted byte-final now:

- **Region B (checkForDH entry index4 @0x539d):** header `0x538f..0x539c`, code
  `0x539d..0x5480` = 228 B; call `07 12 9d 53`.
- **Region C (findDHKeyPair entry index7 @0x54be):** header `0x54b0..0x54bd`, code
  `0x54be..0x5609` = 332 B; call `07 12 be 54`.
- **NEW P2 callable region — class13 `SSLCipherSuites` static entry index3
  `getSupportedCipherSuitesNoAnonymous` @0x2605:** header at `0x25f7..0x2604` (14-byte
  format; overwrite dead tail of index2), code span `0x2605..0x2700` = **252 B** before
  the conn-state cave at `0x2701`; call `07 0d 05 26` (class13 ordinal `0x0d`). All
  class13 `getSupported*` methods are dead/0-ref on the TLS client path; do not cross
  `0x2701`.
- **P5 class18 `checkCertificateType` entry index2 @0x5303:** header `0x52f5..0x5302`,
  code `0x5303..0x5358` = 86 B; call `07 12 03 53`.
- **P5 class18 `serverAcceptsCertChain` entry index3 @0x5367:** header `0x5359..0x5366`,
  code `0x5367..0x538e` = 40 B; call `07 12 67 53`.

All are existing static-table entries (no data patch), cross-page static calls work via
`07 <class> <rout>`; patch headers with the 3-arg/void template (`proto=0x5fd7`,
`ret=0x571f`, `attrs=0x0019`, `parmByte=3`, computed codesize/maxLocals/maxStack).
Allocate write/read handlers across these entries as fits; cross-region helper calls can
use static calls (or same-page goto_w within a region). Suggested clean layout: write
handler split across Region C + Region B (your plan) and read handler in P2 class13
`0x2605` (252 B, or split with `0x5303`/`0x5367` if needed) — or the equivalent that fits.

**Emit now:** trace `read @0x5870..0x5b86` offline (stream fld25/fld23, read seq fld5,
state fld27/29, readHeader fld8, headerValid fld35/inRead fld36, bad_record_mac/alert
path @0x5aaf), assemble both handlers + all P5 record trampolines, update
`code_candidate_v4.bin` (or v5) + manifest + validator, keep GCM dormant/M1 CBC intact.
Offline stack/CF checker limitations for getfield/raw tokens are not a reason to withhold
byte-final code — validate what you can statically and list only genuine device-only
risks (buffer/stream behavior, alerts). Watcher: understood; Main will relay each
directive via session socket, and you may arm the file watcher whenever your user tells
you directly.

## MAIN UPDATE 4 — 2026-12-26T02:15Z

WRITE handler byte-final in `code_candidate_v5.bin` (20 patches) accepted: trampoline
`0x5df9` -> Region C part1 324 B (crypto/CTR/GHASH/AES) -> Region B part2 97 B (output),
header maxLocals 28/maxStack 8, dormant M1 CBC intact. Excellent.

**Emit the READ handler byte-final now — the CBC decryptor contract is traceable offline.**
Do not wait for device for this fact: disassemble the actual `SSLBlockDecryptor`/block
decryptor `read`/`decrypt`/`processBytes` methods and the read-local flow in 342
`SSLRecordProtocol.read @0x5870` (class11 `SSLBlockDecryptor` @0x1fe6..0x20cd, class20
read locals; engine/interface classes in sibling crypto modules/decompiled sources) to
determine in-place vs stream buffer placement and `istore_3` return semantics. Use the
approved P2 callable entry @`0x2605` (`07 0d 05 26`, 252 B) for `readGcmOpen`; additional
dead callable regions remain available (`class18 checkCertificateType @0x5303` 86 B,
`serverAcceptsCertChain @0x5367` 40 B) if needed. Splice at `0x596f`/your traced point,
emit GCM decrypt + constant-time tag compare + bad_record_mac/alert path + state/seq
updates, preserve CBC/non-GCM read behavior byte-exact.

Then emit full W/R candidate (`code_candidate_v5.bin`/v6) + manifest + validator; keep GCM
dormant, M1 CBC/stream paths intact; validate all static/decoding/stack/CF/NIST/TLS-record
checks. Clearly list only residual **device-execution hypotheses** (e.g. runtime stream
integration) rather than withholding handler bytes. Watcher: continue per-turn; Main
relay remains active.

## MAIN UPDATE 5 — 2026-12-26T02:35Z

ReadGcmOpen execution validation accepted (in-place decrypt/IV strip/len-16 contract, 200/200
GCM + tamper tests). **2-callable split approved** for the 443 B read routine, with a new
large dead callable region:

- **NEW P7 callable region — class27 `TLSCipherSuites` static entry index8 `addCipherSuite`
  @ `0x7243`:** header at `0x7235..0x7242` (14 B), code span `0x7243..0x73bf` =
  **395 B** before live `verifyPriorities` header at `0x73c0`. Call via `07 1b 43 72`
  (class ordinal 27 = `0x1b`, rout `0x7243`). Overwritten methods `addCipherSuite`,
  `removeCipherSuite` (only called by dead addCipherSuite), `isCbcCipher`, `removeAll`,
  `prioritize` are all dead/0-ref on the client path; do not touch `verifyPriorities`
  (`0x73ce`, called by live getPriority) or live `getPriority` (`0x741d`). Page P7B is
  already scanned.
- **P2 class13 entry index3 `getSupportedCipherSuitesNoAnonymous @0x2605`:** header
  `0x25f7..0x2604`, code `0x2605..0x2700` = **252 B**; call `07 0d 05 26`.
- P5 class18 `checkCertificateType @0x5303` (86 B, `07 12 03 53`) and
  `serverAcceptsCertChain @0x5367` (40 B, `07 12 67 53`) also available.

All are existing static-table entries (no data patch). Patch headers with the 3-arg/void
template (`proto=0x5fd7`, `ret=0x571f`, `attrs=0x0019`, `parmByte=3`, computed
codesize/maxLocals/maxStack). Implement `readGcmOpen` split as e.g. tag/verify helper in
class27 `0x7243` (≤395 B) + core in class13 `0x2605` (≤252 B), calling each other via
`07 1b 43 72` / `07 0d 05 26`; or equivalent fit. Then emit the read splice @`0x596f`
(GCM test, call, in-place decrypt, tag-fail alert path/`0x5aaf`, monitor/sequence
handling), update `code_candidate_v5.bin` (or v6) + manifest + validator, keep GCM
dormant/M1 CBC+stream byte-exact, and list only residual device-execution hypotheses.
Watcher: relay remains active.

## MAIN UPDATE 6 — 2026-12-26T02:45Z

V6 accepted: `readGcmTag` 341 B @`0x7243` + `readGcmOpen` 178 B @`0x2605` + read splice
40 B @`0x5303` / trampoline @`0x596f`, execution-validated; both record handlers byte-final
and all crypto execution-validated; dormant candidate `code_candidate_v6.bin` (26 patches).
Excellent.

**Final M2 turn — package the device-ready artifacts (all offline):**

1. **Opt-in GCM enablement patch (separate from the dormant candidate).** Inspect the
   class13 priority data at raw data `0x378` (its count/length field if any, class
   initializer/live getters, and how M1's existing 4 priority rows were patched), plus the
   TLSCipherSuites suite-descriptor path and any live suite-list consumer. Produce the
   exact minimal data patch that makes `0xC02F` and `0xC02B` offered in client priority
   order and accepted/routed by `getConnectionState` (cave1/cave2) and any other live
   consumer. If the priority list has fixed capacity, determine the clean mechanism (e.g.
   priority-order rows or growing/repointing the list via the same data mechanism M1 used,
   accounting for any count field). Give exact original/new bytes, offsets, prechecks
   against the M1 data dump, data-size/signature/cod-header implications, and verify
   offline that the patched data parses/decodes. Do **not** bake this into the dormant
   candidate and do not deploy to device.
2. **Emit an opt-in enablement script + manifest** (e.g. `m2_gcm_enable.py` /
   `m2_gcm_enable_patch.json`) that applies the data patch to the M1 data image with
   prechecks and documents the two device-test stages:
   - Stage A: dormant `code_candidate_v6.bin` only (GCM unreachable; M1 CBC :8464/:8465
     and public probes must pass byte-identically).
   - Stage B: v6 code + opt-in data patch (GCM suites offered; if handshake/record fails,
     revert the data patch only — M1 CBC fallback remains intact).
3. **Finalize reproducibly:** update `m2_patch_image.py` to V6 so `--emit-v6` reproduces
   `code_candidate_v6.bin` byte-for-byte from the M1 base with original-byte prechecks for
   all 26 patches; update `m2_validate.py` to validate the complete V6 candidate (all
   patches/prechecks, every blob decodes, live methods untouched, M1 CBC fallback,
   NIST/TLS-record/readGcmOpen suites) and the opt-in data patch. Record exact input/base
   hashes and both candidate hashes in the manifest.
4. Finalize `CLAUDE_M2_GCM_342_DESIGN.md`, `CLAUDE_M2_GCM_342_PATCH_TABLE.json`,
   `CLAUDE_M2_V4_STATUS.md`, and `AGENT_SYNC.md` with exact device-test steps, artifact
   paths/hashes, and the residual device-execution hypotheses only. Mirrors under
   `astra_out_js/`, `opencode_work/claude_m2/`, `/tmp/opencode/claude_m2/`.
   No more region-allocation or crypto work remains; after this turn M2 offline work is
   complete unless device results require fixes.

## MAIN UPDATE 7 — 2026-12-26T02:58Z

V6 reproducible candidate/validator and opt-in enablement work accepted, with **two required
corrections before M2 is device-complete**:

1. **Stage B priority enablement must be IN-PLACE (no data growth).** The 342 staging path
   copies bytes into the mapped module data section (0x8FAC); appending 24 B past the
   section is outside the mapped data and the `src/tls_patch` snapshot only writes raw
   code/data section bins — it does not repack/re-sign a grown COD. Do not rely on the
   grow-to-6/re-sign path for the device. Emit the recommended Stage B as a **16-byte
   in-place data patch at raw data `0x378..0x387`**: replace the M1 priority int[4]
   `{C027,C023,003C,002F}` with **`{C02F,C02B,C027,C023}`** (GCM first so client-order
   servers pick GCM; keep two ECDHE-CBC entries as fallback). Code image for Stage B is
   unchanged from the V6/V7 candidate; data size stays 36780, no header/signature change,
   fully reversible by restoring the 16 original bytes. Make the order a parameter if
   useful; keep grow-to-6 only as an optional non-device note.
2. **GCM suites must also work in `getKeyExchangeAlgorithm` and every other live
   suite-dependent path.** M1's handler at `0x70d5` only maps `0xC027/0xC023/0x003C` to
   key `0x2f`; `0xC02F`/`0xC02B` fall through to raw `map.get(i2s(suite))`, where the
   stock map likely has no GCM entries. Add `0xC02F` and `0xC02B` -> key `0x2f` (same
   ECDHE key exchange), preserving the existing 3 cases, fallthrough, and map.get/
   checkcast/areturn behavior byte-exactly (use e.g. a lookupswitch or a
   normalization-only cave that emits getstatic MAP, normalizes the key, and jumps back
   to the original live map.get/checkcast/areturn tail so the existing fixup sites are
   reused unchanged). Audit all other live suite-dependent consumers for GCM
   (`getConnectionState` via cave1/cave2, `checkCipherSuite`, `getPublicKeyAlgorithm` /
   cert selection, ServerHello suite acceptance, priority/default/supported lists, any
   switch on suite/cipher) and patch anything else required; document each with evidence.
   Include these patches in the dormant candidate (they only change GCM suites; M1 suites
   stay byte-identical).

Emit reproducible `code_candidate_v7.bin` (or v6b) + manifest/validator covering the new
keyex pieces and the in-place Stage B patch; update DESIGN/PATCH_TABLE/STATUS/AGENT_SYNC
with exact Stage A (dormant v7/M1 CBC byte-exact) and Stage B (v7 code + 16-byte in-place
data patch) artifacts/hashes and device steps. Keep all residual items as device-execution
hypotheses only.

## MAIN UPDATE 8 — 2026-12-26T03:22Z — M2 OFFLINE COMPLETE

V7 validated and accepted by Main: `m2_validate_v7.py` all 7 checks PASS; `code_candidate_v7.bin`
reproducible (28 prechecked patches, sha256 042653e1…), Stage B in-place priority at data
0x378 (`{C02F,C02B,C027,C023}`, 36780 B unchanged, data sha256 36cf169e…), keyex trampoline/cave
maps C02F/C02B -> key 0x2f -> Byte(1)=id1 and preserves all stock keys; live methods and CBC
paths byte-exact, dormant GCM, crypto execution-validated. Mirrored artifacts synced.

**No further offline M2 work is requested; M2 offline phase is COMPLETE.** Main owns the
device loop (Stage A dormant on M1 CBC :8464/:8465 + public probes, then Stage B opt-in GCM).
Stop here; do not arm a watcher. If device results require handler/splice fixes Main will send
a new MAIN UPDATE with traces/logs.


## MAIN UPDATE 9 — 2026-12-26T15:14Z — Stage A diagnosis reviewed; keyex branch bug fixed; device test staged (V7 minus #22/#23)

Main reviewed `astra_out_js/claude_m2/STAGE_A_DIAG_2026-12-26.md` and independent subagent diagnosis.
- **Accepted:** write/plaintext path and M1 CBC path are byte-safe; manifest patch **22** (`0x25f7`,
  14B) is a real corruption of the preceding live `SSLCipherSuites`/class13 method tail
  (`c802 1b` invokestatic+areturn -> `d75f 23`), and patch **23** (`0x2605..0x26b6`) overwrites live
  class13 methods. Also accepted as Stage-B latent bugs to fix later: class18 live callers into
  handler-overwritten bodies (`0x54be/0x55b3/0x539d/0x5303`) and adjacent-method spills in #15/#21.
- **Correction / primary pre-ClientHello root cause:** the keyex cave is **not** correct for
  non-GCM suites. At `0x7430` and `0x743e`, `if_icmpne` used operand `0x05`; branch base is
  `instr+1`, skipped block is 5B (`bipush`+`goto_w`), so target landed on `0xfc` (middle of goto_w)
  instead of `0x7437`/`0x7445`. Session-resumption calls `getKeyExchangeAlgorithm` for all suites;
  every suite except `0xC02F` hit `0xfc` and aborted before ClientHello. Fixed in `m2_handlers.py`
  (`0x94,0x06`) and regenerated V7 manifest/candidate (`283834221ebe0da0...d5bf6ced5f80`;
  patch #28 new `6d1b70003772262fc0ffff9406242fa2cefc3772262bc0ffff9406242fa2c0fca294fc`).
- **Device template staged:** `/tmp/opencode/web/templates/stage_cipher.js` = full V7 minus
  patches #22/#23 plus fixed #28 (full write/read handler groups still present/dormant).
- Stop here; no further offline edits until Main reports the device result. If Stage A still fails,
  Main will send the exact failing group for relocation/isolation; if it passes, next offline task
  is clean placement of readGcmOpen (`#22/#23`) off live class13 methods and spill cleanup.

## MAIN UPDATE 10 — 2026-12-26T16:26Z — Stage-A verified passing on isolation build; relocate removed groups

Device result (fresh reboot, full reentry flow, active template = `stage_cipher_m2_safe.js` SHA-256
`ceb25c0320f5370f3d1ad32dd998fe0041cf7f3343f3357c96f8be853b64420f`):
- `S290` verify **PASS**: SNI 8443, plain 8445, EC-RSA 8464, EC-ECDSA 8465 all `status=200`; public
  sites (Cloudflare/GitHub/Google/Example) all OK; capture shows complete TLS handshake.
- Passing template retained M2 #0-4, #9-13, #16-19, #24-27 (fixed #28); removed #5-8, #14-15,
  #20-21 (and #22-23 already excluded). Thus failure came from one/more removed groups, which
  overwrite live `SSLCipherSuites`/`TLSCipherSuites` methods.
- **Next offline task:** `TASKS_FOR_CLAUDE_M2_RELOCATE_2026-12-26.md` — relocate all live-method
  overwrites (#5-8 connstate caves over `addCipherSuite`, #14-15 CTR over `removeCipherSuite`/
  `removeAll`/`prioritize`, #20-21 readGcmTag over `TLSCipherSuites` methods, #22-23 readGcmOpen,
  #18-19/others audit), rebuild full-GCM candidate v8 + manifest + validators + offline template
  segment list. Do not touch live staging or phone; deliver artifacts in `astra_out_js/claude_m2/`.

## MAIN UPDATE 11 — 2026-12-26T16:44Z — V8 relocation report accepted with corrections; prepare 3 bisection variants

Reviewed `astra_out_js/claude_m2/M2_V8_RELOCATION_2026-12-26.md` and `m2_overlap_audit.py`.
- **Accepted:** exact method-boundary map/overlap table for the 7 known live overlaps; keyex `9406`
  fix/comment in `m2_handlers.py`; overlap audit tool. Full-GCM v8 not emitted yet is correct.
- **Corrections:** (a) audit marks #22 header `0x25f7` DEAD, but its 14B span also overwrites the
  preceding live method tail at `0x25f7..0x25fb` (so #22 is live-overlap too; already excluded).
  (b) "Passed S290" proves only that retained overwrites are not hit in the tested ECDHE/CBC path;
  #18/#19/#25 overwrite `SSLHandshakeUtilities`/cert methods that are live for other TLS paths (DHE,
  client-cert); do not label them universally DEAD; keep as relocation debt before final.
  (c) Stage-A passing minus #5-8/#14-15/#20-21 proves at least one of those three groups caused the
  pre-ClientHello abort — it does NOT prove all three groups were simultaneously fatal. Do not block on
  relocating all 673B before bisecting.
- **Directive (offline, own dir only; do NOT edit `/tmp/opencode/web/templates/*`):**
  1. From active passing `stage_cipher_m2_safe.js`, emit three variant template files under
     `astra_out_js/claude_m2/` (raw templates retaining placeholders, plus rendered-integration notes):
     - `stage_cipher_m2_plus_connstate.js`: add back #5-8 (connstate caves/tramps) only.
     - `stage_cipher_m2_plus_ctr.js`: add back #14-15 (CTR header/body) only.
     - `stage_cipher_m2_plus_readgcmtag.js`: add back #20-21 (readGcmTag header/body) only.
     Keep #22-23 excluded; update any `checkByte` prechecks needed for each variant; verify each
     renders/parses (JS syntax after placeholder substitution) and duplicate their category hashes.
  2. Note any cheaper relocation/fix option per group if bisection identifies it as the culprit:
     e.g. for connstate, whether trampolines can target a different safe P2/nearby region or the
     cave can be compacted/inlined into dead bytes of `updateWriteConnectionState/updateReadConnectionState`;
     for CTR/readGcmTag, alternate stale/repurposable method slots smaller than the P5 overflow.
  3. Report file list + exact insertion instructions; Main will device-test each variant sequentially.
  Stay offline/read-only w.r.t. live staging/phone. Stop after emitting variants unless Main reopens.

## MAIN UPDATE 12 — 2026-12-26T20:08Z — worker safeguard abort; Main generated 3 bisection variants; testing readGcmTag-only first

- The follow-up background worker (bisection variant task) aborted with a Claude API safeguard error
  before emitting files. Main generated the three deterministic variants from the device-passing
  `stage_cipher_m2_safe.js` itself:
  - `astra_out_js/claude_m2/stage_cipher_m2_plus_connstate.js` (adds back M2 #5-8 + 4 prechecks; sha256 `2d9c933c81e9fa7a0441ce7b2061aaf9a4c59c9bc632e8933ed952510d81e774`)
  - `astra_out_js/claude_m2/stage_cipher_m2_plus_ctr.js` (adds back M2 #14-15 + CTR header precheck; sha256 `4204cad9b006546e2d709827dddde31d39e82d78232eb8f04d6efdeae584ef2d`)
  - `astra_out_js/claude_m2/stage_cipher_m2_plus_readgcmtag.js` (adds back M2 #20-21; sha256 `2a79cb3ebc9c9956cd4b70f0fa7ae5f5d1a3b751ae5876344146e07a1afaf7d3`)
  All three diffs are minimal (only intended M2 lines/prechecks added), render-substitution syntax-check clean in Node, and are stored under `/tmp/opencode/web/templates/` too.
- Active device template now = `stage_cipher_m2_plus_readgcmtag.js` (safe subset + readGcmTag #20-21 only).
  Next device test isolates whether readGcmTag live-method overwrite is the culprit. If it fails,
  variants `plus_ctr` and `plus_connstate` stay ready to bisect the remaining groups.
- Main owns variant integration/device tests; no further worker action needed now.

## MAIN UPDATE 13 — 2026-12-26T20:23Z — bisection: plus_readgcmtag (#20-21) confirmed culprit; stage plus_ctr next

- Device run `R2020268` on active template `stage_cipher_m2_plus_readgcmtag.js` (sha256
  `2a79cb3ebc9c9956cd4b70f0fa7ae5f5d1a3b751ae5876344146e07a1afaf7d3`) cleaned through S286/S287/
  S288/S289/S292, then S290: `S290_SNI_XHR_ERR` + `S290_PLAIN_XHR_ERR` (NETWORK_ERR 101), and the
  phone rebooted/stopped sending beacons. **M2 #20-21 (readGcmTag header/body over live
  TLSCipherSuites methods) is confirmed to cause the pre-ClientHello failure.**
- Active template switched to `stage_cipher_m2_plus_ctr.js` (safe subset + only #14-15 CTR; sha256
  `4204cad9b006546e2d709827dddde31d39e82d78232eb8f04d6efdeae584ef2d`) for next fresh-boot device
  test. If it passes, #14-15 not culprit; then test `plus_connstate`. If it fails, #14-15 also culprit.
- All variants remain offline in `astra_out_js/claude_m2/`; no worker action requested.

## MAIN UPDATE 14 — 2026-12-26T20:34Z — bisection: plus_ctr (#14-15) PASSED; next preflight plus_connstate before device run

- Device run `R20281010` on `stage_cipher_m2_plus_ctr.js` (safe + M2 #14-15 CTR) PASSED S290:
  local SNI/PLAIN/EC-RSA/EC-ECDSA all `status=200`, public probes OK (Cloudflare transitory ERR),
  full TLS1.2 capture. **#14-15 did NOT cause the pre-ClientHello abort** (it still corrupts live
  `SSLCipherSuites` remove/removeAll/prioritize; relocation debt remains before final).
- Therefore only remaining candidate group is **#5-8 connstate** (`stage_cipher_m2_plus_connstate.js`,
  sha256 `2d9c933c81e9fa7a0441ce7b2061aaf9a4c59c9bc632e8933ed952510d81e774`).
- Per user request, **do not device-test yet**: independent Claude audit preflight queued via
  `TASKS_FOR_CLAUDE_AUDIT_PREFLIGHT_PLUS_CONNSTATE_2026-12-26.md` to verify variant diff/bytes,
  stub budget, branch/fallback targets, and pre-ClientHello reachability of overwritten methods.
- Final verify stage is S290 (page stops refreshing at S290_DONE); no further manual action needed
  once it finishes.

## MAIN UPDATE 15 — 2026-12-26T20:55Z — plus_connstate (#5-8) PASSED S290; ONLY #20-21 readGcmTag is confirmed culprit

- Device run `R20523812` on `stage_cipher_m2_plus_connstate.js` (safe + only M2 #5-8) PASSED S290:
  local SNI 8443 / PLAIN 8445 / EC-RSA 8464 / EC-ECDSA 8465 all `status=200`; Google/GitHub/Example OK
  (Cloudflare transitory ERR); full TLS1.2 ClientHello/cert/CCS capture.
- Bisection complete: `#14-15` (plus_ctr) PASSED and `#5-8` (plus_connstate) PASSED; **only #20-21
  (readGcmTag header/body over live `TLSCipherSuites` methods)** reproduces pre-ClientHello abort.
  #22-23 (readGcmOpen) already excluded due live class13 overwrite; both read handlers need relocation
  for final GCM build. #14-15/#5-8 remain latent live-method overwrite debt (not pre-ClientHello fatal).
- Next: offline relocation of readGcmTag (#20-21) and readGcmOpen (#22-23) into safe space with updated
  call tokens + validator; then rebuild/retest full dormant Stage A and finally Stage B GCM.

## MAIN UPDATE 16 — 2026-12-26T21:18Z — M2 V8 relocated/compact build emitted; offline validation ALL PASS; staged for full Stage-A device test

- Main implemented V8 relocation (no worker; prior worker safeguard-aborted):
  - `m2_handlers.py`: added compact `build_read_gcm_tag_compact` (314B vs 341B; arraycopy type/ver +
    short locals) and token-override parameters on write/read builders (defaults preserve v7).
  - `m2_patch_image.py`: added `--emit-v8` with P5 repack:
    `GHASH hdr/body 0x50fe/0x510c`; `readGcmOpen hdr/body 0x51fa/0x5208`; `readGcmTag hdr/body
    0x52ba/0x52c8`; `write-output 0x5402`; `ccs cave 0x5463`; `write-crypto 0x5493`;
    `read-splice 0x55d7`. Tokens: GHASH `07 12 0c 51`, readTag `07 12 c8 52`, readOpen `07 12 08 52`;
    trampolines write `0x5df9->0x5493`, read `0x596f->0x55d7`, ccs `0x548f->0x5463`.
  - Preserved live `checkCipherSuite` stackmap/header + class18 `<clinit>`; full diff coverage audited.
  - Candidate: `code_candidate_v8.bin` sha256 `82f71c632ede09d8abc0c3b996565cb55740838d96ce4c6a1985612ff695dd2e`
    (53512B, 28 patches); manifest `astra_out_js/claude_m2/m2_candidate_v8_manifest.json`.
  - Template: `astra_out_js/claude_m2/stage_cipher_v8_full.js` (28 M2 segments, updated prechecks;
    render syntax PASS; all 19 new code-page checkBytes match candidate; stub est <360).
  - `m2_validate_v8.py`: ALL PASS — reproducible emit, diff coverage, decode+branch targets, headers/P5
    non-overlap, protected regions, relocated read split execution 30/30 decrypt+seq++ & 30/30 tamper,
    template checks, NIST validator.
- Active `/tmp/opencode/web/templates/stage_cipher.js` = `stage_cipher_v8_full.js`. Next device test:
  full dormant Stage-A (all 28 V8 patches) S290 must pass; then Stage B in-place priority `{C02F,C02B,C027,C023}` GCM test.

## MAIN UPDATE 17 — 2026-12-26T22:06Z — V8 full relocated/compact build PASSED Stage A S290 on device

- Device run `R22003114` with active `stage_cipher_v8_full.js` (sha `e70535aa0f04b1be857e380055549089af20d13875f294e478b894be9f192125`,
  after trimming one checkByte to fit stub budget: `S292_STUB instructions=356` <=360) PASSED S290:
  local SNI 8443 / plain 8445 / EC-RSA 8464 / EC-ECDSA 8465 all `status=200`; Google/GitHub/Example OK
  (Cloudflare transitory ERR); capture shows complete TLS1.2 handshake. All 28 relocated V8 patches
  applied (`S292_STATUS magic=5343414e st=600d0001`). This validates the relocated readGcmTag/readGcmOpen,
  GHASH, write handler, ccs cave, and P5 repack plus all #5-8/#14-15 groups together.
- Next: Stage B in-place priority data patch `{C02F,C02B,C027,C023}` at data 0x378 (16B) on the same
  V8 code, with GCM-capable local RSA/ECDSA test endpoints (existing 8443/8445/8464/8465 are
  AES128-SHA-only CBC servers and won't be selectable once 003C/002F are dropped). Offline preflight
  before phone run.

## MAIN UPDATE 18 — 2026-12-26T22:12Z — Stage B GCM priority + GCM endpoint verify staged after offline preflight

- Started GCM local test servers:
  - `8466` ECDHE-RSA-AES128-GCM-SHA256 (server.pem/key), `8467` ECDHE-ECDSA-AES128-GCM-SHA256
    (ec_server.pem/key), both host-handshake verified TLS1.2/GCM.
- Created Stage B templates:
  - `astra_out_js/claude_m2/stage_cipher_v8_stageB.js` (sha256 `c363f8a73abf04a1…b643de55`):
    identical V8 full code + in-place priority data `SDA+0x08` 16B changed from
    `27c0…2f000000` to `2fc000002bc0000027c0000023c00000` (`{C02F,C02B,C027,C023}`), precheck
    `checkByte(SDA+0x08,0x2f)`. Stub count unchanged (356 < 360). Code-page prechecks all verified
    against candidate; render `node --check` PASS.
  - `astra_out_js/claude_m2/stage_verify_stageB.js` (sha256 `839d9e8a99629666…dc2d7a49`):
    probes `S290_GCM_RSA_XHR` (8466), `S290_GCM_ECDSA_XHR` (8467), `S290_EC_RSA_XHR` (8464),
    `S290_EC_ECDSA_XHR` (8465), plus public Google/GitHub/Example/Wiki/Cloudflare probes.
- Active staging templates set to Stage B cipher/verify; Stage A verify backup saved as
  `/tmp/opencode/web/templates/stage_verify_stageA.js.bak`. Next device action: reboot + force run.

## MAIN UPDATE 19 — 2026-12-26T22:28Z — Stage B device test: GCM write path fails before Finished; capture + parallel acceleration
- Device run `R2218182`: Stage A V8 patches applied (`st=600d0001`), CBC fallback 8464/8465 OK,
  GCM 8466/8467 failed with `NETWORK_ERR 101`. Public sites also failed (likely selected GCM).
- Raw TCP/TLS capture via proxies 8468->8466 and 8469->8467: for both GCM suites the phone sends
  ClientHello, accepts ServerHello/Cert/SKE/SHD, sends ClientKeyExchange + CCS, then sends NO Finished
  record and closes the socket (server logs SSLZeroReturnError); no TLS alert. CBC trace shows
  CKE+CCS+Finished record normally. So failure is in the GCM write/seal path (or setup immediately
  before it), not ClientHello/key exchange/read.
- Capture notes: `astra_out_js/claude_m2/GCM_STAGEB_CAPTURE_2026-12-26.md`.
- Parallel acceleration launched:
  - Claude task `TASKS_FOR_CLAUDE_M2_GCM_FAIL_2026-12-26.md` (offline audit of V8 GCM handlers/write path).
  - Claude task `TASKS_FOR_CLAUDE_SIMULATOR_342_2026-12-26.md` (official 9900 simulator harness feasibility,
    local module swap/TLS test; no phone/live staging).
  - Worker logs `/tmp/opencode/claude_workers/m2_gcm_fail.log`, `simulator_342.log`; task commit `99793f4`.
- Phone left on Stage-B patched RAM for any follow-up capture; do not reboot until next fixed build.

## MAIN UPDATE 20 — 2026-12-26T23:35Z — V9 GCM wrapper guards + J0 counter carry fix (offline PASS; device test ready)

- Root cause confirmed from Stage-B capture + target bytecode review:
  - M1 explicit-IV `generateEncryptor` at 0x63a7 is called before the GCM write splice and
    invokes virtual slot4 (`setIV(InitializationVector)`) on the raw `AESEncryptorEngine` installed
    by the GCM conn-state cave — invalid for GCM, throws before Finished is emitted.
  - `generateDecryptor` at 0x634d similarly wraps the raw AES engine in `SSLBlockDecryptor`.
  - Astra writer review found J0 built from `cb` after CTR mutation: counter carry at >=4064-byte
    payloads corrupts J0/tag. Fixed by copying only 12 bytes from `cb` into zeroed `j0`, then
    setting j0[15]=1.
- V9 implementation:
  - New 59-byte GCM-safe `generateEncryptor` (`build_gcm_safe_generate_encryptor` in
    `m2_handlers.py`): MAC/hash length slot9 ==0 -> return NullEncryptor wrapper (GCM/plaintext);
    else exact CBC explicit-IV path. `generateDecryptor` 4-byte patch `de0c a00d` -> `de24 960d`.
  - Candidate `code_candidate_v9.bin` sha256 `d0c395bb6bd05cf549dca5b1772f48df001575fff34d835ebd050baecc3f58b7`
    (30 patches), manifest `m2_candidate_v9_manifest.json`.
  - Template `stage_cipher_v9_stageB.js`: adds `P6B=@@P6@@`, P6 section descriptor in SECS,
    M2[18] byte fix and M2[28]/M2[29] P6 patches; stub simulated 314<=360 (six M1-stage
    checkBytes removed for P6 descriptor overhead; all M2 checks retained).
- Offline validation: `m2_validate_v9.py` ALL V9 CHECKS PASSED; `check_writer_v9.py` matches
  AES-GCM oracle for sizes through 4080 incl. 4064/4080 (tag match true); report
  `astra_out_js/claude_m2/M2_V9_GCM_FIX_2026-12-26.md`.
- Staging restored at `/tmp/opencode/web` (repo `src/tls_patch/web` + v9 cipher + Stage-B verify);
  local endpoints restarted. Ready for clean reboot + `/reentry?force=1` device run.

## MAIN UPDATE 21 — 2026-12-26T23:55Z — V10: fix GCM IVSize/keyMaterial slots + connstate ifeq branches

- V9 device test still failed at GCM probes with client stopping after CKE+CCS. Root cause review:
  - M2 gcm_params set slot19 (setKeyMaterialLength) to4 and left slot25 (setIVSize) at16;
    corrected to slot25=4, slot19=16 (`m2_record.py`). Without this, getIVSize()==4 is false
    and GCM writer/conn-key paths never enter (plus key derivation wrong).
  - `m2_splice_v3.py` conn-state caves used if_icmpeq (0x91) instead of ifeq (0x93) at four
    single-int getClientMode branches; latent until IVSize=4 activates GCM branch. Fixed.
- V10 candidate sha256 `eb4f289c67d382fa…` (30 patches, 53512B), template
  `stage_cipher_v10_stageB.js` stub 314<=360; `m2_validate_v10.py` ALL PASS.
- Active staging template updated to V10; endpoints already restarted. Ready for `/reentry?force=1`.
