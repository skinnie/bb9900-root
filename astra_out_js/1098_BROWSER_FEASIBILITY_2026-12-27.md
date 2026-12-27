# 1098 vs 342 browser/WebKit/JSC comparison — offline verification (2026-12-27)

Direct comparison of the native browser modules extracted from both firmwares (no device):
- 1098: `firmware/UMTS/rim0x07001204.sfi` (OS 7.1.0.1098, PL 5.1.0.705, build stamp Oct 21 2013)
- 342: `chevka_extract/chevka_payload.bin` (OS 7.1.0.342, build stamp Mar 10 2012)

Both contain the same four ELF modules at the same ELF layout (single exec PT_LOAD at file 0x34):

| module | 342 payload off / size | 1098 SFI off / size | RO VA base |
|---|---|---|---|
| mod0 (NFC) | 0x102c7d1c / 0x9059c | 0x3128a40 / 0x9044c | 0x2000 |
| mod1 (OWK / WebKit) | 0x10358528 / 0x50a2c8 | 0x31b90fc / 0x50b2c8 | 0x2000 |
| mod2 (JSC) | 0x10862a60 / 0x7ae2c4 | 0x36c4634 / 0x7af2c4 | 0x630000 |
| mod3 (EGL / KGSL / Bridge) | 0x11010d68 / 0x3722c8 | 0x3e7393c / 0x3732c8 | 0x2000 |

(`sfi_extract/anon_sec3_elf` = 1098 JSC, `anon_sec3_elf_342` = 342 JSC,
`sfi_extract/OlympiaWebKit.elf` = 1098 OWK, `SaaS.elf` = 1098 mod3.)

## "Same browser" = same codebase/bug, NOT byte-identical builds

- 1098 builds are 18 months newer; OWK/JSC/mod3 RO grew by ~0x1000 each; many functions shifted
  by varying amounts (+0x7e, +0x198, +0xe80, ...). Sampled exact-code chunks: OWK ~76% of 342
  chunks present verbatim in 1098, mod3 ~76%, JSC ~43% (shifted/rebuilt/js strings), NFC ~51%.
- The exploit-critical code is the same source and still vulnerable in 1098:

| item | 342 | 1098 | notes |
|---|---|---|---|
| `JSArray::sort` (comparator path, UAF) | `0x68648c` | `0x68650a` | 1098 verified: caches `m_storage` (`ldr r5,[r0,#0x34]` @0x68650e), dense path keeps stale r5 (`ldr.w sl,[r5,#8]` @0x6867e4 / `beq 0x686896`), sparse path reloads at `0x686826`; writeback `str ... [r2,#0x18/#0x1c]` @0x686918/0x68691a |
| `JSArray` layout | `+0x2c` vectorLength, `+0x34` m_storage | same | confirmed in 1098 disasm |
| `ArrayStorage` layout | `+0x08` sparse map, `+0x18` payload, `+0x1c` tag | same | same source |
| JSArray vtable | `0xd4b724` | **`0xd4cb68`** | 1098 slots `+0x58`=`0x685393`, `+0x5c`=`0x685187` (same VA as 342) |
| OWK callback gadget | `0x39de94` (Thumb `0x39de95`) | **`0x39ed14`** (Thumb `0x39ed15`) | identical 8-instruction gadget; also 3 more instances at `0x39ee20/0x39ee2e/0x39ee6a` (342: `0x39dfa0/ae/ea`) |
| JSC `reprotectRegion` | `0x6542fc` (Thumb `0x6542fd`) | **`0x6542fc`** (same) | logic identical; only GOT addrs shifted (0xdcf11c→0xdd011c, 0xdcf050→0xdd0050) and its `blx` target is 1098 OWK syscall stub |
| OWK mprotect syscall stub (`mov ip,#0x3d; svc #0; bx lr`) | `0x25e970` | **`0x25f7f8`** | same stub, shifted +0xe88 |
| `Array.prototype.sort` builtin | `0x6782e4` | `0x6782e4` | same VA/prologue (internal call offsets differ) |

## What still needs 1098-specific derivation

- The 342 exploit stage (`reentry/web/templates/stage_*.js`) hardcodes the 342 addresses above plus
  OWK KGSL wrapper function entries (`driver_enter 0x1a69ed`, `device_start 0x1a6ad3`,
  `sharedmem_alloc 0x1a7401`, `sharedmem_read 0x1a77cd`, `sharedmem_write 0x1a7851`) and kernel-side
  addresses used for self-test/VFS (`/dev/null` read slot `0x4be375fc` → `0x4a1fa945`, marker
  `0x4be2bd78`). The OWK KGSL wrappers exist in 1098 OWK but moved (1098 OWK at 0x1a69ed is string data,
  e.g. `...ioctl_driver_open...`); kernel/Nessus addresses also differ between 342 and 1098.
- Needed for 1098 stage bring-up: remap the 5 KGSL wrapper addresses in 1098 OWK/mod3, replace the
  342 kernel VFS/marker self-test addresses with 1098 ones (or scan/generic self-test), and derive
  MMU/TLB page-table addresses at runtime as 342 already does.
- No new browser vulnerability is required: the same `Array.prototype.sort` comparator-reentrancy UAF
  (CVE-2012-3748 class) is present in 1098; the addrof/fake-vtable/code-exec technique transfers with
  remapped constants.

## Impact on feasibility

The injection-primitive risk drops from "medium/main unknown" to "same bug/chain, address remap +
1098 KGSL/kernel constants needed". This significantly raises the odds of PC-assisted M1/M2 RAM
staging on 1098 once a handset is available; the remaining unknowns are the 1098 KGSL wrapper/kernel
addresses (partly derivable offline from the 1098 OWK/mod3 and kernel image, final confirmation on device).

## Addendum (same day): remaining 1098 exploit constants derived offline

`astra_out_js/claude_1098_exploit/derive_1098_exploit_constants.py` -> `1098_EXPLOIT_CONSTANTS.json`
(all checks true) + `1098_EXPLOIT_CONSTANTS.md`:
- OWK KGSL wrappers shifted -0x420: driver_enter `0x1a69ed` -> **`0x1a65cd`**; device_start `0x1a6ad3` ->
  **`0x1a66b3`**; sharedmem_alloc `0x1a7401` -> **`0x1a6fe1`**; sharedmem_read `0x1a77cd` -> **`0x1a73ad`**;
  sharedmem_write `0x1a7851` -> **`0x1a7431`** (mnemonic sequences match 51-55/55-55).
- 1098 kernel `/dev/null` extra file-ops pointer from SFI device table `0x4be3948c` -> read slot
  **`0x4be39494`** (342 `0x4be375f4` -> `0x4be375fc`; same file_ops layout).
- 1098 OWK syscall trampoline numbers unchanged (open 0x5f @0x25f818, read 0x48 @0x25f824, close 0x5a
  @0x25f808, mprotect 0x3d @0x25f7f8).
- Mechanically adapted scaffold templates: `claude_1098_exploit/templates_1098/` (constant substitutions,
  saved-slot restore, 9-marker 1098 scan PAT, scanner stub 278 <= 360 instructions). Remaining manual pieces
  (1098 server/calibration flow + staging-write integration) are listed in `templates_1098/README.md`.
