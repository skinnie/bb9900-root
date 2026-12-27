# Persistence re-challenge — live JVM secure flags read (2026-12-27)

Scope: re-test the "true persistence across reboot" route starting with the 9930/1098
JVM secure-flag lead (`docs/PERSISTENCE_ROADMAP.md`, `TASKS_FOR_PERSISTENCE_CHALLENGE_2026-12-27.md`).
Device: BB 9900 running 7.1.0.342 / 5.1.0.276 (working phone, no flash/write performed),
browser exploit via host kit (`reentry/start.sh`, 192.168.1.75:8080).

## Result: hardware secure flag is ON; software secure flags are already OFF

Read-only diagnostic was added temporarily to `reentry/web/templates/stage_scan.js`
(restored immediately after the run; template in git is clean). The kernel-mode scan
stub checked page mapping with VATOP/PAR before dereferencing, then read the JVM
context from global `0x47800390` (ctx pointer = `0x47800398`).

Beacon output 2026-12-27 20:11:36 UTC (`reentry/web/beacons.log` around line 851):

```
S286_DIAG par1=0x4780017c gctx=0x47800398 par2=0x4780017c
          w70=0x00001201 w74=0x000000a9 b78=0x00000000 b79=0x00000000
```

Decoded on 342 (ctx base = `0x47800398`):

| ctx field | value | meaning |
|---|---|---|
| `ctx+0x70` | `0x01` | hardware/secure-debug flag = **1 (enforced)** |
| `ctx+0x71` | `0x12` | mode byte (volume/key table selector) |
| `ctx+0x74` | `0x000000a9` = **169** | value from bootrom/hardware-info/branding path (`0x40235f78`); BORK gate requires 1..99 -> **blocked** |
| `ctx+0x78` | `0x00` | hashed DEV secure property = **already 0** |
| `ctx+0x79` | `0x00` | hashed APP secure property = **already 0** |

Secure helper (`0x401a45a8`): `secure = (ctx+0x70 != 0) ? 1 : (ctx+0x78 != 0)` = **1**,
driven solely by `ctx+0x70`.

## Consequences

1. **Property 0x32 / BORK / volume backdoor cannot unlock signing on this device.**
   - `ctx+0x78`/`ctx+0x79` are already 0; clearing them with BORK commands changes nothing.
   - BORK gate `0x401a45f0` requires secure==0 OR `(0x70==0 && 0x78!=0)` OR `1 <= ctx+0x74 <= 99`.
     Here 0x70=1 and 0x74=169 -> gate fails. Confirmed on USB: JavaLoader opcode 0x9A
     (BORK) with `Uptime`, `VM Stats`, `HELP`, `Secure Device Mode Off` all returned 0x71.
   - Volume backdoor D,U,D,U,D + BORKV produced nothing on home screen or inside the
     Java Reentry app (also gated by `0x402215c0` / BORK gate).
   - 9930 session-18's "property 0x32" claim does not apply to 342: property 0x32 is the
     tick/time offset (`ctx+0x198`); secure gate is `ctx+0x70/0x78`, same layout as 1098.
2. **Runtime RAM patch of ctx+0x70=0 is possible** via the browser kernel stub (the
   address is mapped in browser context; the read worked without reboot). This could
   let an exploit boot accept dummy-signed modules / BORK commands for that boot, but
   is lost on reboot unless the source of `ctx+0x70` (hardware-info byte +0x3c) or the
   boot/JVM code can be made persistent.
3. Earlier reboot at 286 was not the JVM ctx read itself: the first attempt read
   `0x47800390` directly and moved STUB to `DBUF+0x12000`; the failed run occurred
   before any safe VATOP check. With STUB at original `V+0xA40` and VATOP/PAR guard,
   the read succeeded cleanly.

## Remaining persistence paths (next)

- Determine whether `RimGetDeviceHardwareInfo` byte +0x3c (`ctx+0x70` source) is a
  writable/persistent value (config/NVS) or hardware fuse; if writable, clearing it
  persistently would make secure=0 at every boot and allow patched `net_rim_crypto-10`
  (stale-sig) / unsigned modules to load.
- Boot-chain/SFI verifier parser re-test (metadata signature/count/root-hash paths,
  not just validator functions) on a spare unit.
- PC-tethered boot / Loader CFP RAM-command path (PSIRT 000036557 lineage).
- Runtime kernel-stub write tests (reversible) to validate secure==0 effects before
  any flash/install work.
