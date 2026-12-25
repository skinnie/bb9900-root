# Offline task — why does post-trigger writeDB crash in sequential one-page flow? (2026-12-25 03:12 UTC)

Read-only/offline. Do not touch phone/staging/logs, do not edit `astra_out_js/AGENT_SYNC.md`.
Write only `astra_out_js/CLAUDE_REARM_CRASH_AUDIT.md`.

## Current situation

The sequential one-page stage `stage_seq.js` (`build_seq.py`) does:
- baseline leak/exploit prefix once, prebuilds four sc arrays (base 312, enc 294, sni 318, cip 346 instr)
- `doStage(name, sc)`:
  1. `log S293_<N>_STUB`
  2. writes `sc` to `STUB` (`V+0xA40`) via `writeDB((STUB+wi*4)>>>0, sc[wi], sc[wi+1])`
  3. logs `_P1`, rewrites V+0x10/0x48/0x58, putStr(STR,"/dev/null"), logs `_P2`
  4. `writeQ` x4 arm C/D headers, `B[15000]=(DBUF*MIN)`, logs `_READY`
  5. `var dzz=D.zzz; var czz=C.zzz;` trigger (code[] at V+0x80 → /dev/null handler = STUB)
  6. reads status via `C[OIDX+(0x70/8)]`, logs `_DONE`, `_STATUS`
- runs BASE → ENC → SNI → CIP.

### Observed (v1, v2, v3 all the same failure point)

Latest v3 run beacons (`/tmp/opencode/web/beacons.log` around 03:09:55–03:10:08 UTC):
```
S293_LOADED ... S293_LAY V=0xe07f6000 ... S293_B1 len=312, B2 294, B3 318, B4 346
S293_BASE_STUB instructions=312 bytes=1248
S293_BASE_P1
S293_BASE_P2
S293_BASE_READY
S293_BASE_DONE d=undefined
S293_BASE_STATUS st=600d0001      <-- first trigger works and status read via C[OIDX+14] works!
S293_ENC_STUB instructions=294 bytes=1176
(silence; browser tab dies; phone stays up; server retries page)
```
So BASE (trigger #1) succeeds, re-reading status from C works, `ENC_STUB` beacon (a beacon allocation after trigger) succeeds,
but `ENC_P1` (logged immediately after the `writeDB` loop that writes the ENC stub to `STUB`) never arrives.
v1 (before `_P1` marker, original cleanup restore) also died after `ENC_STUB` and before `ENC_READY`.
v2 added prebuild-all-stubs + freeing leak arrays (`strings`, `spr`, `mapSpray`, `code`, `bits`, ... =null) + P1/P2 beacons; same failure.
v3 additionally tried to snapshot C/D leak-state header words during code[] generation via `readRaw(C_addr)`,
`readRaw(C_addr+8)`, `readRaw(D_addr)`, `readRaw(D_addr+8)` and have code[] cleanup restore those exact 8-byte pairs
instead of `0xd4b724`/0/12000. Still dies at the same place (before ENC_P1).

## Questions

1. **What exactly breaks `writeDB` after trigger #1?** Debug via static reading of the templates:
   - Read `/tmp/opencode/web/build_seq.py`, `/tmp/opencode/web/templates/stage_seq.js`.
   - Read `/tmp/opencode/web/templates/stage_baseline.js` (leak/setup, readRaw/writeQ/writeDB/B[15000] alias,
     code[] building incl. cleanup restore block, trigger setup).
   - Focus on how `B[15000]=PP*MIN; C[ii]` implements arbitrary read/write (which C/D object field is the alias?
     why cleanup writes C+0=0xd4b724, C+8..+0xf=0, C+0x2c=12000, D+0=0xd4b724, D+8..=0).
   - Is our v3 snapshot polluted by `readRaw` itself (readRaw sets B[15000] before reading each address)?
     What are the true required C/D bytes/fields post-trigger to make `writeDB` and `writeQ` work again?
   - Could the death be at `_P1` beacon (GC with corrupted C/D) rather than in the loop? Suggest a concrete
     low-risk diagnostic variant (e.g., log marker before loop / write one word / skip loop) if still ambiguous.

2. **Concrete fix for sequential re-arm** (preferred): give exact JS/shellcode changes so after trigger #1,
   `writeDB` and `writeQ` work again and triggers #2–#4 execute at `STUB=V+0xA40`.
   Candidates to evaluate:
   - Correct snapshot/restore values (from stub-side snapshot: stub runs in kernel mode and could copy raw
     C/D header bytes into OUT before returning; code[] cleanup restores them — but C/D are armed by writeQ at
     trigger time, so need pre-arm vs armed distinction; maybe stub can be given desired bytes as constants
     or restore after code[] runs?).
   - Skip code[] cleanup's C/D restore and modify stub(s) to restore C/D to a writable state (or leave armed
     for repeated D.zzz triggers).
   - Kernel-side stub chaining: store stub2/3/4 instruction arrays in DBUF data area (e.g. `DBUF+0x11000` is
     writable data, just not executable), have each stub's epilogue copy the next stub into `V+0xA40`,
     DCCIMVAC the copied lines + DSB + ICIALLU + DSB + ISB, restore regs and branch to STUB; JS then just
     triggers `D.zzz` repeatedly with no writes between (keep C/D armed by removing cleanup restore).
     Check instruction budget: 312/294/318/346 instr vs 360 limit; cipher has 14 instr headroom, so quantify
     how many instructions the copy+clean+jump chain needs and what can be trimmed/optimized.
   - Any simpler method to fire four different <=360-instruction stubs with only one leak.

3. **Safety**: ensure proposal cannot kernel-panic (avoid executing outside `V` page; avoid corrupting kernel state).

Deliverable `astra_out_js/CLAUDE_REARM_CRASH_AUDIT.md`: 10-line summary, root cause of writeDB post-trigger crash
with exact offsets/fields, and a concrete implementable design (JS/shellcode pseudocode) for MAIN to build.
