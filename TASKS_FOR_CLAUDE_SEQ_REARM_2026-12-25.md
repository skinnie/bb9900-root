# Offline follow-up — relocation ruled out, validate sequential re-arm design (2026-12-25 02:46 UTC)

Read-only/offline. Do not touch phone/staging/logs and do not edit `astra_out_js/AGENT_SYNC.md`.
Write only `astra_out_js/CLAUDE_SEQ_REARM_AUDIT.md`.

## New empirical result (invalidates your cache-as-primary theory)

We tested a **relocated baseline-only stage**: `stage_baseline_reloc.js` is identical to the
proven `stage_baseline.js` except `STUB = DBUF+0x11000` instead of `V+0xA40`.
Baseline has **no ICIALLU** and only 312 instructions.

Run R0242051A on a fresh boot (beacons in `/tmp/opencode/web/beacons.log` at 02:42:36–39):
- `S287_LOADED ... S287_LAY V=0xe0566000 ... S287_STUB instructions=312 bytes=1248`
- `S287_WR ... STUB=0xe0573008` (DBUF=0xe0562008, DBUF+0x11000)
- `S287_READY`
- phone **shut down/rebooted** during the trigger (`var dzz=D.zzz;`), no `S287_M1M2_DONE`.

Therefore executing the kernel stub at `DBUF+0x11000` is fatal even with a 312-instruction,
ICIALLU-free stub, while the identical stub at `V+0xA40` works reliably. Also, the merged
`stage_mega.js` instruction stream was verified in Node (`dump_sc.js`) byte-for-byte identical
to the four original bodies with only abort-branch targets re-aimed (1140 instr total).

## What I need from you

1. **Why is `DBUF+0x11000` fatal to execute while `V+0xA40` works?** Examine the template's
   buffer assumptions (`DBUF` from `D_addr+0x34`, header observed `hdr=00001f40,00000002`,
   `vC=15000/vD=12000`, `inAlloc` checks, `V=(DBUF+0x4000)&~0xfff`, `OUT=DBUF+0x10000`,
   `SCR2=0x13000`, `RAW2=0x14000`, zeroing at `0x15000`). Is the second page outside the real
   allocation / a different VMA / non-executable / overwritten? Note `0xe0566000` vs
   `0xe0573008` are in the same 1MB section, so section-level NX doesn't explain it. Give the
   most likely mechanism and any safe executable addresses (if any) inside the proven region.

2. **Validate the sequential small-stub re-arm sequence** (one leak, then baseline/encdec/
   snitrust/cipher stubs each <=360 instr one after another, all at the proven `V+0xA40`):
   read `code[]` in `stage_baseline.js` (lines ~180-373) and the JS after the stub
   (`putStr`, `writeQ`, `B[15000]`, `D.zzz/C.zzz`, `getW`). Determine exactly what survives
   after trigger #1 and what must be redone before trigger #2:
   - cleanup zeroes/restores: `RES`, `HOBJ`, `MEMDESC`, `DST`, `FORGED`, `SRC`, `SCR2`, `RAW2`,
     `DBUF+0x15000`, `STR`, and C/D fields (`C_addr/+8/+0x2c`, `D_addr/+8`);
   - does `writeDB`/`writeQ` still work after cleanup (C vector pointer / B[15000] alias)?
   - does `code[]` itself remain valid at `V+0x80`, and `V+0x10/0x48/0x58` fake fields?
   - any JS-global/`STAGE_OK`/GC issue with four sequential triggers in one document?
   Propose the exact minimal re-arm function (JS) and where the four stage builders run.

3. **Risk check**: anything in re-triggering that could kernel-panic (vs browser crash)?

Deliverable: `astra_out_js/CLAUDE_SEQ_REARM_AUDIT.md` with a 10-line summary, exact
file/line evidence, and a concrete implementation sketch for `stage_seq.js`
(shared leak prefix + 4 build/fire cycles + status beacons S293_BASE/ENC/SNI/CIP + final
`S293_STATUS st=...` + `S293_REOPEN`).
