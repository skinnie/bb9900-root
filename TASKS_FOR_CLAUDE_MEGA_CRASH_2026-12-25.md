# Offline task for Claude — diagnose mega-stage reboot (2026-12-25 02:25 UTC)

Read-only / offline static analysis. Do NOT touch the phone, the staging server,
or the running logs. Do NOT append to `astra_out_js/AGENT_SYNC.md` (another session
may be writing there); write only your report file below.

## Context

TLS 1.2 full chain is verified working on stock BB 9900 7.1.0.342:
`S286 scan -> S287 baseline -> S288 encdec -> S289 snitrust v5 -> S292 cipher 0x003C -> S290 verify`
(S290 GitHub/Google/Cloudflare OK; S289/S292 `st=600d0001` on 2026-12-25 02:06 UTC).

The remaining problem is one-tap reliability: the BB browser process dies after
~2 heavy stage pages. To cut to ONE heavy page, Main built a merged "mega" stage
(`stage_mega.js`) that does the exploit/leak ONCE and applies all four patch
payloads (baseline + encdec + snitrust + cipher) in a single merged kernel stub.

The merged stub ran on the phone and **rebooted the phone** during the trigger.

## Files to read (all read-only)

- `/tmp/opencode/web/build_mega.py` — generator for the mega template.
- `/tmp/opencode/web/templates/stage_mega.js` — generated template (tokens `@@...@@`).
- `/tmp/opencode/web/templates/stage_baseline.js` — common exploit core + baseline payload.
- `/tmp/opencode/web/templates/stage_encdec.js`, `stage_snitrust.js`, `stage_cipher.js` — payloads merged.
- `/tmp/opencode/web/templates/stage_scan.js`, `stage_verify.js` — scan/verify.
- `/tmp/opencode/web/dyn_server_v2.py` — `MEGA_FLOW` env enables scan→mega→verify (currently disabled/safe flow).
- `/tmp/opencode/web/dump_sc.js` — Main's in-progress Node harness to dump `sc` instruction arrays
  (currently fails: `encMovW is not defined` because the slice starts at `var OUT=...` but `encMovW`
  is defined earlier in the template; fix by slicing earlier or defining it).
- Live evidence logs: `/tmp/opencode/web/beacons.log` (grep `S293_` around 02:20 UTC),
  `/tmp/opencode/web/served.log` (tail), `/tmp/opencode/web/dyn_server_v2.log`.
- Reports: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/FINDINGS_2026-12-24.md`,
  `astra_out_js/CLAUDE_R5_ONETAP_AUDIT.md`, `astra_out_js/CLAUDE_EXTRA_LANDED_PATCH_AUDIT.md`.

## Exact observed sequence (run R0218021M, 02:19:59–02:20:03 UTC)

Served log: `/reentry?go=1 stage sid=R0218021M` at 02:19:59.
Beacons (last lines before silence; phone rebooted):
- `S293_LOADED`
- `S293_LEAK_FOUND 36`, `S293_ADDR0 D=0xe00a0180 C=0xe00a0140`
- `S293_S1 AS=0xe0746b60 Alen=100 A0=1003`
- `S293_SPRAYED n=844`, `S293_BSORT Blen=19998 B0=2002`
- `S293_COBJ vt=0x00d4b724 st=0xe0487620`, `S293_DOBJ ... same`
- `S293_VL C=15000 D=12000 ok=true`
- `S293_HTTPS_TRIGGER_START`, `S293_HTTPS_XHR_OK status=200`, `S293_HTTPS_TRIGGER_DONE`
- `S293_ORIG zeroed`
- `S293_RG 6800b510,688a6901 RP=41f0e92d,181cf24f DBUF=0xe078bbb0 hdr=00001f40,00000002 sp=00000000,00000000 V=0xe078f000 STR=0xe0791bb0 RES=0xe0793bb0 in=true`
- `S293_LAY V=0xe078f000 P=0xe078f040 SHELL=0xe078f080 V2=0xe00a00f0`
- `S293_STUB instructions=1140 bytes=4560`
- `S293_WR shellN=306 M=0 D=0 F=0 V=0 STUB=0xe079cbb0`
- `S293_READY`
- (silence; phone reboots during trigger `var dzz=D.zzz; var czz=C.zzz;`)

An earlier mega page load at 02:18:20 produced no `S293_` beacons at all (tab closed
loading the page); the 02:19:59 load ran fully to READY and then reset the phone.

## What changed vs the four proven stages

Each original stage builds its own kernel stub `sc` at
`STUB = V + 0xA40` (e.g. V=0xe078f000 -> STUB=0xe078fa40), with sizes:
baseline 312, encdec 294, snitrust 318, cipher 346 instructions (limit 360,
1440 bytes because V+0xA40..V+0x1000 is the remaining space in page V).

The mega stage:
- concatenates the four payload bodies into one stub (1140 instructions / 4560 bytes),
- moves `STUB` to `DBUF + 0x11000` (= 0xe079cbb0 in this run; region between
  `OUT=DBUF+0x10000` zeroed 0x1000 bytes by the stub prologue and `SCR2=DBUF+0x13000`),
- raises the size check from 360 to 2000 instructions.

## Hypotheses to evaluate (rank and prove/disprove from code)

1. **STUB relocation invalid**: is `DBUF+0x11000` actually mapped/executable in the
   environment the kernel `/dev/null` read handler runs in? Is the D-vector allocation
   only a subset of `[DBUF, DBUF+0x17718)` (header at DBUF reads `00001f40,00000002`)?
   Is `V` page special (e.g. mapped from a different allocator region / executable
   mapping) versus `DBUF+0x11000`? Original stages only ever execute at `V+0x80`
   (code[]) and `V+0xA40` (stub). Check `zeroWords`/`writeDB`/`inAlloc` bounds and whether
   the heap block can span multiple VMAs with different permissions.
2. **Cache maintenance for the stub itself**: the stub is written via JS data stores
   then executed by the kernel without an explicit D-cache clean / I-cache invalidate
   for its own code (original stages did not either, but only 294-346 instr).
   The merged stub also executes `ICIALLU` (inside encdec/snitrust/cipher bodies)
   while still fetching later instructions from the same newly written stub region;
   check whether this is a viable reset cause and what minimal safe sequence
   (DCCIMVAC range for STUB + DSB + ICIALLU or use cleaned page) would fix it.
3. **Merged stub logic bug**: register clobbers (r10=TTBR0, r11=OUT), descriptor
   slot conflicts, ABI stack, instruction encodings, branch offsets. In particular
   inspect the shared epilogue in `stage_mega.js` (same as baseline):
   `bDone -> endLbl` where `endLbl` is the START of the abort-branch table, and the
   abort handler `abortLbl` falls through into that table. If any check fails, does
   the abort path infinite-loop in kernel mode (watchdog reset) rather than return?
   Compare merged instruction stream against the four original stubs with a fixed
   Node harness (dump `sc` arrays and diff).
4. **Already-patched RAM / check failure**: the phone had all four patch sets applied
   from earlier runs before the mega test. Verify every pre-check and post-check in the
   merged order still passes on already-patched RAM (VSC pre-check `0x0e`, SD `0x1a`,
   P8/D1/D6/ENC/DEC post-checks, descriptor AP `(desc&3)==2` after prior restores, etc.).
   If a check fails, which one and why only in merged order?
5. **Sequential small stubs in one page** as an alternative one-page architecture:
   can the exploit be triggered multiple times in the same page (reusing the leak/
   addresses) with the original <=360-instr stubs? Read what `code[]` restores/zeroes
   at the end (C/D headers, HOBJ, MEMDESC, buffers) and what JS needs to redo between
   triggers (writeQ, writeDB(V+...), putStr, stub rewrite, B[15000]). If feasible,
   give the exact minimal re-arm sequence.

## Deliverable

`astra_out_js/CLAUDE_MEGA_CRASH_AUDIT.md`:
- Ranked root-cause assessment with concrete code evidence (file + line/logical offset).
- Local instruction-stream diff/result if you fix & run the Node harness (write any
  scratch under `/tmp/opencode/web/claude_scratch/` only).
- Concrete recommended fix or next safe experiment, designed to avoid another phone
  reboot (e.g. abort-loop fix + diagnostic marks + one small relocation test first).
- Top 10-line summary.
