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
