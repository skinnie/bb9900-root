# BB 9900 Root Tools

> **Work in progress** — active research project, expect changes.

Linux tools for low-level access to the BlackBerry Bold 9900 (Dakota) over USB.

This is a research project documenting the BB 9900's USB protocols,
code signing behavior, and filesystem access — all from Linux,
no Windows or BlackBerry Desktop Manager required.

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

NVS property `0x32` controls code signing enforcement at the bootrom level.
Setting it to `0` would be a full signing bypass.  However:

- NVS is not accessible via DFTP or the Desktop channel databases
- The BbDevMgr muxer sub-channel protocol (needed for NVS) is undocumented
- AppLoader/Loader.exe never touches NVS during flash operations
- **In practice, NVS 0x32 is not needed** — unsigned apps already run

## Acknowledgments

All protocol reverse engineering, pcap analysis, tool development,
and documentation in this repository were done by
[Claude](https://claude.com) (Anthropic's AI assistant),
working interactively with the device owner across multiple sessions.

## License

MIT
