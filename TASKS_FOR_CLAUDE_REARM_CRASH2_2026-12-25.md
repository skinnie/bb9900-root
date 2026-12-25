# Offline follow-up — seq v4 crash moved BEFORE ENC_STUB (2026-12-25 03:40 UTC)

Read-only/offline. Do not touch phone/staging/logs, do not edit `astra_out_js/AGENT_SYNC.md`.
Write only `astra_out_js/CLAUDE_REARM_CRASH2_AUDIT.md`.

## What changed and what happened

Claude's previous fix was applied to `/tmp/opencode/web/build_seq.py` / `templates/stage_seq.js`:
- reverted the polluted snapshot-restore hack back to the original `stage_baseline.js` cleanup restore;
- added `B[15000]=(DBUF*MIN);` as the FIRST statement of `doStage` (before the `S293_<NAME>_STUB` log and
  before the `writeDB` stub-write loop).

Fresh-boot test (beacons `/tmp/opencode/web/beacons.log` 03:31:35–03:38 UTC; served `/tmp/opencode/web/served.log`):
```
03:31:35 S293_LOADED
03:31:37 S293_B1 len=312, B2 294, B3 318, B4 346
03:31:37 S293_BASE_STUB instructions=312 bytes=1248
03:31:37 S293_BASE_P1
03:31:38 S293_BASE_P2
03:31:38 S293_BASE_READY
03:31:38 S293_BASE_DONE d=undefined
03:31:38 S293_BASE_STATUS st=600d0001
(silence — NO S293_ENC_STUB)
```
Previously (without the new line) `ENC_STUB` was logged and it died in the writeDB loop before `ENC_P1`.
Now with `B[15000]=(DBUF*MIN);` before the `ENC_STUB` log, the crash happens **even earlier** — after
`BASE_STATUS` and before `ENC_STUB` is logged. So the crash is at/around the `B[15000]=(DBUF*MIN)` store
itself (or the transition from `BASE_STATUS` into the next `doStage` call), not only in the `writeDB` loop.
Phone stays alive; browser tab dies; server retries.

## Questions

1. Why does writing `B[15000]` (or entering `doStage("ENC", sEnc)` right after reading `BASE_STATUS`)
   crash post-trigger? Re-examine the leak/sort setup and code[] cleanup in
   `/tmp/opencode/web/templates/stage_baseline.js` and the generated `/tmp/opencode/web/templates/stage_seq.js`.
   - Does `B`'s JSArray vector/length overlap C/D header fields that cleanup writes
     (`C_addr+0`, `C_addr+8..+0xf`, `C_addr+0x2c`, `D_addr+0`, `D_addr+8..+0xf`)? If cleanup changes a
     field that `B[15000]`'s write path validates/grows, that store would crash.
   - Is `B[15000]=(DBUF*MIN)` even the exact crash line, or could the JS engine crash on the next function
     call/return (`doStage("ENC", sEnc)`) due to C/D restored state? Suggest a concrete diagnostic
     (e.g., beacon immediately before/after B write via a pre-created single beacon, without allocation
     between, or reorder lines) if needed.
2. Concrete revised fix to make sequential re-arm viable at `STUB=V+0xA40`, e.g.:
   - Adjust code[] cleanup restore values/fields so B and C/D remain writable (what exact bytes/fields
     does the leak-state C/D need? Can we capture them without polluting via `readRaw`? e.g. capture in
     the kernel stub itself from raw memory into OUT slots, or hardcode invariants).
   - Or leave C/D armed (skip cleanup restore) and arrange triggers without JS indexed writes, e.g.
     stub-side next-stub copy + cache clean + jump chain (previous suggestion), with instruction budget
     analysis for 312/294/318/346 vs 360 limit.
3. If sequential re-arm still looks fragile, say so; safest fallback remains the proven multi-stage
   page flow.

Deliverable `astra_out_js/CLAUDE_REARM_CRASH2_AUDIT.md`: 10-line summary, exact root cause with
file/offset evidence from the v4 result, and one concrete implementable fix/pseudocode.
