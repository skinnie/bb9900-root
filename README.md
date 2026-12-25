# BB 9900 Root Tools

> **Work in progress** — active research project, expect changes.

> **Quick start — re-applying TLS 1.2 after reboot:** see [REENTRY.md](REENTRY.md).
> Open `http://<host>:8080/reentry` on the phone and reopen the tab whenever the
> BlackBerry Browser closes it until `S290_GITHUB_OK` / `S290_DONE` appears in the
> staging log.

Linux tools for low-level access to the BlackBerry Bold 9900 (Dakota) over USB.

This is a research project documenting the BB 9900's USB protocols,
code signing behavior, and filesystem access — all from Linux,
no Windows or BlackBerry Desktop Manager required.

## Current Status (2026-12-24)

- **Device baseline:** BlackBerry Bold 9900 (HWID `0x07001204`), stock
  chevka **7.1.0.342 / OSBL 5.1.0.276**; recoverable with the stock
  `autoloader_9900_for_chevka.exe` on Windows.
- **Bootloader/OSBL patching is closed on the current evidence:** patched
  OSBL builds v7/v9/v10/v11 flash correctly but are rejected at boot
  (5 red blinks, `0fca:0001`); the boot chain enforces the RIMOS signature
  trailers. E5/CREAD is session-encrypted with a non-recoverable key;
  unsigned/patched LDRAppend is rejected at JUMP; DC is a CRC32 block oracle
  with no fallback OSBL copy in readable NAND.
- **Browser engine exploit — native ARM code execution (2026-12-21):**
  the Olympia JavaScriptCore `Array.prototype.sort` comparator-reentrancy
  UAF (CVE-2012-3748 class, WebKit bug 97603) is present in both 342 and
  1098. On stock 342 the full chain now works live on hardware: addrof,
  fake `SparseArrayValueMap` arbitrary read/write, fake `JSArray` vtable
  dispatch through OWK callback gadget `0x39de94`, JSC `reprotectRegion`
  (`0x6542fc`) -> syscall `0x3d` at OWK `0x25e970` (`prot=5`, RX), ARM
  shellcode execution from the reclaimed `A_S` heap page, clean return to
  JavaScript, and marker readback (`S16_GOT 305419896` / `S16_SUCCESS`).
- **Kernel code execution + safe `/store` access (2026-12-22):**
  KGSL shared-memory forged `memdesc` gives arbitrary kernel read/write.
  Redirecting `/dev/null`'s read handler (`0x4be375fc`) to a stub in the RX
  page executed code in kernel mode; the stub wrote `0xdeadbeef` to kernel
  data `0x4be2bd80`, then the handler and marker were restored. A safe
  reversible rename of the live `media/mmc` mount entry to `tmp/mmc12`
  provided native `/store` (mmc1) access alongside `/system` (mmc2).
  Remaining gap: reboot-persistent zero-touch autostart (RRT signing gate).
- **Reboot-persistent one-tap root re-entry (2026-12-22):** a home-screen
  shortcut in DB `0x41` points to the local `/reentry` browser page; it
  survives reboot and re-runs the full browser exploit chain. `/store` and
  NVS writes also persist.
- **System-wide TLS 1.2 in-place patch (2026-12-24, explicit-IV working):**
  stock `net_rim_crypto-10` is patched in RAM (PRF SHA-256, Finished hash
  length, digest/classref data) and now runs TLS 1.2 with explicit-IV CBC
  records end-to-end against the test server. `analyze3` verifies
  `dig sha256`, `mac sha1`, `iv 16 explicit`, `macok True`,
  `vdmatch True` (Finished `len=64`); `/8445` completes TLS 1.2
  (`AES128-SHA`) and receives the full HTTP request across multiple records.
  Key fix: patch only the true method extents (`generateEncryptor` 59 bytes,
  `SSLBlockDecryptor.read` 51 bytes) — earlier 68/87-byte writes corrupted
  the adjacent method header. Remaining for real public HTTPS: SNI
  ClientHello extension, unpredictable per-record IV, modern suites/trust.
  See [FINDINGS_2026-12-24.md](FINDINGS_2026-12-24.md) and `tls342/`.
- **Post-exploit browser sandbox (2026-12-21):** native syscall harness now
  covers `open/close/read/write/stat/fstat/lseek/readdir/mkdir/unlink/rmdir/
  mprotect/ftruncate/isatty/mmap/poll`; root is an ephemeral sandbox
  (`/etc`+`/tmp` writes vanish on reboot). Safe boundaries recorded:
  `open("/services/*")` and `/media/*` access shut the phone down;
  `readdir` on `/dev/*` nodes freezes it. OS image/policy globals at
  `0x40000000` are not mapped in the browser process.
- **Detailed current snapshot:** [STATUS.md](STATUS.md).
- **Latest findings:** [FINDINGS_2026-12-24.md](FINDINGS_2026-12-24.md),
  [FINDINGS_2026-12-22.md](FINDINGS_2026-12-22.md),
  [FINDINGS_2026-12-21.md](FINDINGS_2026-12-21.md),
  [FINDINGS_2026-12-20.md](FINDINGS_2026-12-20.md),
  [astra_out_js/KERNEL_RW_ROOT_PROGRESS.md](astra_out_js/KERNEL_RW_ROOT_PROGRESS.md),
  and [astra_out_js/JS_SORT_REVIEW.md](astra_out_js/JS_SORT_REVIEW.md).

## Key Findings

### Code signing is a warning, not fatal

Unsigned `.cod` files **load and run** on the BB 9900.
The JVM logs signing warnings but does not block execution.
Apps that use only standard JSR-179 and basic BB UI APIs work fine.
**Controlled APIs** (`DeviceKeyStore`, `BlackBerryCriteria`,
`GPSSettings`, `GPSInfo`) enforce signing with a fatal `VerifyError` —
the workaround is to avoid these APIs entirely.

### Full filesystem read/write via DFTP

The DFTP channel (opened alongside Desktop and Bypass modes)
provides HTTP-like access to all three filesystem roots:

| Root | Size | Access |
|------|------|--------|
| `/system/` | 100 MB flash | Read/Write |
| `/store/` | 6 GB device storage | Read/Write |
| `/SDCard/` | SD card | Read/Write |

Commands: `LIST`, `GET`, `PUT`, `DELETE`, `STAT`, `GETENCMODE`.

### Desktop channel protocol

128+ databases readable via the Desktop channel, including
Device Options, Policy, Application Permissions, Handheld Configuration,
and Code Module Group Properties.  Protocol uses a double-ACK handshake
after `INFO_REQUEST`.

### Bypass / BbDevMgr

The Bypass channel opens from Linux (Desktop mode must be opened first).
`INFO_REQUEST` returns device info and a "GME Data" muxer, but
the sub-channel open protocol is unknown — no captured traffic
shows it being used beyond INFO.

### BootLoader / RAMLoader (flash protocol)

Decoded from USB captures of AppLoader (Loader.exe).
The BootLoader uploads a RAM loader binary in 256-byte chunks,
then the RAMLoader handles flash erase (cmd `0xEE`) and
write (cmd `0xFD`, 16 KB pages).  No NVS operations in this path.

## Tools

### Flash / analysis / browser-test additions (2026-12-19/20)

- `ldr_dc_scan.py`, `ldr_dc_full.py`, `ldr_dc_gap.py`, `ldr_dc_prefix100.py`,
  `ldr_dc_overflow.py` — RAMLoader DC CRC32 oracle mapping/probing.
- `ldr_restore_full.py`, `ldr_restore_stock.py` — LDR stock-block restore
  helpers (see STATUS.md warning about the fallback replay path).
- `ldr_cread_probe.py`, `ldr_e5_map.py`, `ldr_nand_dump.py` — E5/CREAD probes.
- `build_v9_opencode.py` .. `build_v11_opencode.py` — patched autoloader
  builders (all rejected at boot).
- `astra_out/` — SFI metadata / DC oracle / factory image static analysis.
- `astra_out_js/` — JavaScriptCore `Array.prototype.sort` review, function
  map, on-device browser test pages (`sort_reentrancy_test.html`,
  `sort_reclaim_test.html`, `sort_addrof_test.html`), and the full
  native-code-execution page (`sort_codeexec_stage16.js` / `.html`).


### bb9900_rootkit.py

All-in-one Linux toolkit.  Opens Desktop, Bypass, and DFTP channels,
reads all databases, probes the BbDevMgr muxer, explores the filesystem,
and tests write access.  Logs everything to `bb9900_rootkit.log`.

```
python3 -Iu bb9900_rootkit.py
```

### bbdevmgr_v31.py

Focused Bypass mode script.  Implements the Desktop-first handshake
that makes Bypass mode accepted from Linux, then sends BbDevMgr
INFO and probes muxer sub-channel open commands.

### bb9900_root.py

BootROM-level root attempt tool (targets the brief PID `0x0001` window
on power-up).  Includes device info read, BootROM command scanning,
and NVS property probing.

### bb_wipe_reload.py

Wipes all JVM apps (JL opcode `0x8D`) and reloads OS `.cod` files
from a firmware directory.  Useful for recovering from 507 errors
when `bjavaloader`'s interactive prompt can't be used.

### win_nvs_write.py

Windows NVS property write attempt via BbDevMgr.  Requires Zadig
WinUSB driver.  Included for completeness — the Linux tools above
are preferred.

## On-device apps

Java apps that run **unsigned** on the BB 9900 (built with BB JDE 5 SDK).
All avoid controlled APIs so no code signing is needed.

### User-facing apps

- **apps/gpsfix3/** — GPS Status with satellite sky view (polar plot),
  signal strength bars, position/accuracy display, and 3G-assist vs
  GPS-only toggle.  Uses standard JSR-179 + NMEA parsing.
- **apps/hello/** — Minimal unsigned test app (confirms unsigned code runs).

### Research/probe apps

- **apps/nvshack/** — Probes for NVS-related classes, system properties,
  and device configuration.  Logs results to the event log.
- **apps/probeapp/** — Scans 40+ internal/private BB API classes to map
  what's accessible from unsigned code.
- **apps/testapp/** — General test harness for device APIs.

### Retired (hit VerifyError — controlled APIs)

- **apps/certfix/** — Root CA installer (uses DeviceKeyStore — controlled)
- **apps/gpsfix/** — GPS app v1 (uses BlackBerryCriteria — controlled)
- **apps/gpsfix2/** — GPS app v2 (intermediate, replaced by gpsfix3)

Build any app with `cd apps/<name> && bash build.sh`
(requires JDK 8 and BB JDE 5 SDK, paths in build.sh).

## Protocol Documentation

See [docs/bbdevmgr_protocol_decode.md](docs/bbdevmgr_protocol_decode.md)
for the BbDevMgr.exe reverse engineering notes (dispatch table,
30 opcodes, COM interface, auth protocol).

### USB channel summary

| Channel | Name | Purpose |
|---------|------|---------|
| Desktop | `RIM Desktop` | Database read/write, device info |
| Bypass | `RIM Bypass` | BbDevMgr muxer (INFO only from Linux) |
| DFTP | `RIM_DFTP` | Filesystem access (all roots, read/write) |
| JavaLoader | `RIM_JavaLoader` | Load/erase `.cod` modules |
| BootLoader | `RIM-BootLoader` | Upload RAM loader binary |
| RAMLoader | `RIM-RAMLoader` | Flash erase + write |
| JVMDebug | `RIM_JVMDebug` | JVM debugging interface |

### Barry protocol

All channels use the Barry USB protocol:

1. ECHO + attribute negotiation + ExtProp
2. `SELECT_MODE` to open a named channel
3. `OPEN_SOCKET` on the assigned channel
4. Data exchange using Barry framing: `[socket:2LE][size:2LE][data...]`

Desktop mode must be opened **before** Bypass mode (the device rejects
Bypass without an active Desktop session).

## Requirements

- Linux with USB access
- Python 3.6+ with `pyusb` (`pip install pyusb`)
- BB 9900 connected via USB (VID `0x0FCA`)
- udev rule or root for USB access

## NVS Property 0x32

Earlier notes described NVS property `0x32` as a code-signing/JVM-secure
flag. Live 9900 testing later corrected this: on 7.1.0.342, tag `0x32` is
read as a clock/time offset and is **not** a signing bypass — do not write
it as one. Unsigned custom apps still run when manually launched (except
controlled APIs), but unsigned system modules/autostart are blocked by the
native RRT signature gate. See `STATUS.md` and `FINDINGS_2026-12-24.md`.

## Acknowledgments

All protocol reverse engineering, pcap analysis, tool development,
and documentation in this repository were done by
[Claude](https://claude.com) (Anthropic's AI assistant),
working interactively with the device owner across multiple sessions.

## License

MIT
