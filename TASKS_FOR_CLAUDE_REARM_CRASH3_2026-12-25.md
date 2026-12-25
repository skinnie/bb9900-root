# Offline follow-up — origC8 fix applied; crash still at first post-trigger B[15000]/doStage (2026-12-25 04:15 UTC)

Read-only/offline. Do not touch phone/staging/logs, do not edit `astra_out_js/AGENT_SYNC.md`.
Write only `astra_out_js/CLAUDE_REARM_CRASH3_AUDIT.md`.

## Applied fix (v5)

Implemented Claude's `origC8/origD8` fix in `build_seq.py` / `stage_seq.js` before building the
four sc arrays (replacing the line `var oC8lo=0, oC8hi=0, oD8lo=0, oD8hi=0, oVLhi=0;` at ~line 148):
```js
var origC8=readRaw((C_addr+0x08)>>>0,400);
var origD8=readRaw((D_addr+0x08)>>>0,400);
var oC8lo=origC8?origC8[1]:0; var oC8hi=origC8?origC8[2]:0;
var oD8lo=origD8?origD8[1]:0; var oD8hi=origD8?origD8[2]:0;
var oVLhi=0;
```
Also kept `B[15000]=(DBUF*MIN);` as the FIRST statement of `doStage` (v4 change).

## Result (fresh seq v5 run, beacons `/tmp/opencode/web/beacons.log` 04:10:48–04:12 UTC)

```
S293_LOADED ... B1 len=312, B2 294, B3 318, B4 346
S293_BASE_STUB instructions=312 bytes=1248
S293_BASE_P1
S293_BASE_P2
S293_BASE_READY
S293_BASE_DONE d=undefined
S293_BASE_STATUS st=600d0001
(silence — NO S293_ENC_STUB)
```
Exact same stop point as v4:
- v3 (no `B[15000]` reset at doStage start, no origC8): logged `ENC_STUB`, then died in/after the `writeDB` stub loop (no `ENC_P1`).
- v4 (added `B[15000]` reset first, but oC8/oD8 still 0): died before `ENC_STUB`.
- v5 (origC8/origD8 + B reset): still dies before `ENC_STUB`.

So after trigger #1, execution reaches `BASE_STATUS` (read via `C[OIDX+14]` works), returns from
`doStage("BASE")`, enters `doStage("ENC", sEnc)`, and dies at/around the first line
`B[15000]=(DBUF*MIN);` (or the immediate `log("S293_ENC_STUB...")` right after it). Phone stays up;
browser tab dies.

## Questions

1. Is `origC8` actually the real butterfly pointer? At line 148 the previous statement was
   `readRaw((DBUF+8),400)` (line 147). If the B[15000] alias field is C+8 (or reaches it via
   readRaw), then `readRaw(C_addr+8)` overwrites the field with its own PP before reading it, so
   `origC8` would be the polluted PP, not the true pointer. Verify from the exploit mechanism.
   If polluted, how can the true pre-trigger C/D header bytes be captured without readRaw
   corrupting them (e.g., via kernel stub reading raw memory before patching, or known constants)?
2. Why exactly does `B[15000]=(DBUF*MIN)` crash post-trigger even after restoring C/D? Does the
   B[15000] store depend on C/D fields that `code[]` cleanup or our restore changes? Could the
   crash instead be at the first JS allocation/beacon after B write (e.g. GC with restored C/D)?
3. Concrete fix options:
   - exact C/D restore values/fields that make B and C/D writable post-trigger;
   - or avoid JS writes between triggers entirely:
     * stub-side chaining (each stub copies next stub from DBUF data to V+0xA40, DCCIMVAC +
       DSB + ICIALLU + DSB + ISB, restores regs/lr, branches to STUB; JS triggers D.zzz 4x with
       no writes; keep C/D armed by skipping code[] cleanup restore - check GC/safety), with
       360-instr budget per stub (312/294/318/346; need copy+flush+jump count, what to trim);
     * or accept proven multi-stage flow (10 reopens) as final.
4. Honest recommendation: is further seq work worth it vs implementing ECDHE/GCM for real app
   coverage?

Deliverable `astra_out_js/CLAUDE_REARM_CRASH3_AUDIT.md`: 10-line summary, root cause, concrete fix.
