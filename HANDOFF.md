# BB 9900 Handoff — 2026-12-22

> Current snapshot: [STATUS.md](STATUS.md). Latest findings:
> [FINDINGS_2026-12-22.md](FINDINGS_2026-12-22.md) and
> [FINDINGS_2026-12-21.md](FINDINGS_2026-12-21.md).

## Late update (2026-12-22)

- Reboot-persistent `/store` and NVS writes verified; USB mass storage must be
  disconnected for `/store` alias access.
- NVS tag `0x32` is a time offset, not the signing policy flag.
- Unsigned module auto-start remains blocked by the RRT signature gate; dummy
  signatures are rejected (`0x6f`).
- **Reboot-persistent one-tap root re-entry is proven**: home-screen shortcut
  in DB `0x41` → `http://192.168.1.73:8080/reentry`; after clean
  shutdown/power-on, tapping it runs the full browser exploit chain
  (`REENTRY_DONE`). Browser history also persists.
- Practical persistent-control progress: ~90%. Fully automatic zero-touch
  boot root remains blocked by the RRT gate.

## Current status (2026-12-22)

- **Browser exploit → kernel code execution is confirmed.** The sort-UAF
  shellcode can install a short ARM stub in the RX page and invoke it in
  kernel mode by redirecting `/dev/null`'s read slot; stage 96 wrote
  `0xdeadbeef` to `0x4be2bd80`, verified it through KGSL, and restored the
  marker and handler cleanly.
- **Arbitrary kernel read/write** remains available via KGSL forged
  `memdesc` calls.
- **Safe `/store` access is working.** Temporarily renaming the live
  `media/mmc` mount entry to `tmp/mmc12` lets the browser open mmc1 paths;
  restore happens before reads. `/store` and `/system` are backed by
  `/dev/mmc1` and `/dev/mmc2` respectively.
- **Live structures mapped:** device table at `0x4be2bd54` (15 entries),
  device file-ops slot order, `/dev/null` read slot `0x4be375fc`, FAT ops
  table `0x4be2c144`, volume objects `0x4af170d0`/`0x4af1712c`, and the
  per-fstype dispatch table `0x4be08448`.
- **Remaining gap:** reboot-persistent root/control. Overall progress toward
  the final aim is roughly **75–80%**; the unresolved work is raw block/NAND
  or NVS/module-store access and a persistent startup trigger. Next target:
  resolve backend objects `0x4ab97344` / `0x4ab97234`.
- Detailed live notes: [astra_out_js/KERNEL_RW_ROOT_PROGRESS.md](astra_out_js/KERNEL_RW_ROOT_PROGRESS.md).

## Device

- BlackBerry Bold 9900 (Dakota), HWID `0x07001204`.
- Stock chevka **7.1.0.342 / OSBL 5.1.0.276** (build `Mar 10 2012 17:44:15`).
- Recovered 2026-12-20 with stock chevka autoloader on P5Q; currently boots
  BBOS and enumerates `0fca:8004`. DFTP reads `CreationInfo` = `7.1.0.342`.
- Recovery: `C:\Users\Andre\Downloads\autoloader_9900_for_chevka.exe` on
  P5Q. X230 is USB host for libusb scripts; P5Q accessed via SSH.

## What works on stock firmware

- DFTP read/write on `/system/` and `/store/` (`dftp.py`); `/SDCard/` only
  when a card is mounted (DFTP 500 error 1003 otherwise).
- Unsigned COD loading via `bjavaloader` (no native/secure APIs).
- `bbtls.cod` standalone TLS 1.2 app.
- RAMLoader LDR upload/write sequence (`EE` mode=2 → 5×`FD` → `C0` → `EF`),
  DC CRC32 block oracle, full stock OS-image restore helper
  `ldr_restore_full.py`.

## Closed / dead ends

- Patched OSBL flash (v7, v9, v10, v11) — all verified in NAND writes but
  rejected at boot (5 red blinks, `0fca:0001`). RIMOS signature enforcement
  in the boot chain. `verifySigsBeforeLoad` (VA `0x401ACEA0`),
  `Ce_CodeSigning_verify` (`0x401AD42C`), `hash_verify_loop`
  (`0x401AC46C`), `validate_code` (`0x4018D210`) are only reachable after
  image acceptance.
- E5/CREAD read — session transform key not returned/derivable; not raw NAND.
- Unsigned `LDRAppend` / post-EOW RAM patch — rejected at JUMP (`0001`).
- Qualcomm dload `05c6:9008` — unreachable.
- DC overflow/start probes — no wrap into hidden blocks `0x0..0x48`.
- RAMLoader command fuzz — `0xd1` no reply, `0xd2` wedges session.

## Open leads

1. **Browser Olympia JavaScriptCore `Array.prototype.sort` UAF**
   (CVE-2012-3748 class; WebKit bug 97603). Present in 342 and 1098
   (byte-identical `0x68650a`); now **exploited end to end to native ARM
   code execution on stock 342**:
   - addrof + `A_S` leak + fake `SparseArrayValueMap` arbitrary read/write,
   - fake `JSArray` vtable named-property slot **`+0x58`** -> OWK callback
     gadget `0x39de94`, then JSC `reprotectRegion` (`0x6542fc`) -> syscall
     `0x3d` at OWK `0x25e970` (`prot=5`, RX),
   - ARM shellcode in the reclaimed `A_S` page restored `C`'s vtable, wrote
     marker `0x12345678` into `C[0]`, returned to JSC, and read back
     `S16_GOT 305419896` / `S16_SUCCESS`.
   - Next: OS/root escalation from browser native execution. See
     `FINDINGS_2026-12-21.md`, `astra_out_js/sort_codeexec_stage16.js`,
     `astra_out_js/JS_SORT_REVIEW.md`, and `STATUS.md`.
2. **Code-signing policy getter** at VA `0x401a45a8` reading
   `obj = *(0x47800390)`: `[obj+0x70] ? 1 : [obj+0x78]`; `CeCS` calls it at
   `0x401ad8ac` and falls back to `0x401ad3e0` when 0. Writers at
   `0x4019c89c`, `0x401a016c`, `0x401a01f8`; init/persistence source unknown.
3. **Other Olympia/OlympiaWebKit bugs** (Range reentrancy, SVG SMIL) listed
   in pwn.dog 2026 write-up; not yet examined in our 342 JSC ELF.

## Key files

- `STATUS.md` — canonical current status.
- `FINDINGS_2026-12-22.md` — latest findings (kernel code execution, safe
  `/store` mount alias, VFS/device/FAT structure map).
- `astra_out_js/KERNEL_RW_ROOT_PROGRESS.md` — live addresses and remaining
  persistence questions.
- `FINDINGS_2026-12-21.md` — full native ARM code-execution chain on stock
  342.
- `FINDINGS_2026-12-20.md` — prior day's findings (hardware UAF confirmation,
  1098 comparison, restore incident, policy getter).
- `FINDINGS_2026-12-19.md` — previous day's findings (v9/v10/v11, DC, E5).
- `astra_out_js/JS_SORT_REVIEW.md` + `js_sort_map.py` + test HTML pages.
- `astra_out/` — SFI metadata map, DC oracle notes, factory image map.
- `CONCLUSIONS_2026-12-18.md` — earlier consolidated conclusions (boot-chain
  verification, LDR mechanics); see STATUS.md for superseding updates.
- `COORD.md` — historical multi-agent log (archive only).
- `rules.md` — operational rules (partially historical).
- Core tools: `bb_ldr_group.py`, `ldr_restore_full.py`, `dftp.py`,
  `bb9900_root.py`, `bb9900_rootkit.py`, `bb_ramload.py`, `bb_ldr_group.py`,
  `ldr_dc_scan.py`, `astra_out_js/js_sort_map.py`.

## Post-exploit browser sandbox findings (2026-12-21)

- Native syscall harness now stable and GC-safe (restore C/D vtables+fields,
  set `C.m_vectorLength=12000` in shellcode). Confirmed syscalls:
  open `0x5f`, close `0x5a`, read `0x48`, write `0x4b`, stat `0x60`,
  fstat `0x61`, lseek `0x47`, readdir `0x4d`, mkdir `0x4c`, unlink `0x4a`,
  rmdir `0x69`, mprotect `0x3d`, ftruncate `0x24`, isatty `0x26`,
  mmap `0x77`, poll `0x65`.
- Browser sees an ephemeral sandbox root: `/app` empty, `/etc/default` and
  `/usr/lib` only `locale`, `/var/log` empty, `/tmp`+`/etc` writes vanish on
  reboot. `/dev` has 21 entries including `root/system/channel/filemap/debug/
  sock/mmc1/mmc2/usd1`. `/services` has `jvm`, `RemoteControl`,
  `windowmanager`, `bugdisp`, `mux`, `nfc`, `input`, `dhcpd`.
- **Unsafe operations confirmed on hardware:** `open("/services/*")` shuts
  the phone down; stat/open on `/media/*` shuts it down; `readdir` on
  `/dev/system` freezes it. Device-node opens are safe but `read()` returns
  `-1` and `mmap(/dev/mmc1)` fails.
- Address `0x40000000` (OS image / signing policy globals) is not mapped in
  the browser process. Static interface review of NVS/config and VFS roots
  is in progress in `astra_out_js/NATIVE_VFS_NVS_REVIEW.md`.

## Device operation notes

- Only one host/agent should claim USB at a time; `0fca:8001` sessions wedge
  and require battery pull for a fresh `0fca:0001` BootROM window.
- Do not let `bb_ldr_group.py` fall through to its default replay branch
  (it replays `/tmp/opencode/ram_out.txt`, an old 1098 flash capture).
- For on-device browser tests, `python3 -m http.server 8080 --bind 0.0.0.0`
  serving `astra_out_js/` worked; phone fetched from X230 LAN IP.
  No SD card currently mounted; `/store/` is writable via DFTP.
