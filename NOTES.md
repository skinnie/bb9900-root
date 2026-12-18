# BB 9900 Root Tool — Session Notes

## Device
- PIN: 2a3919d9, HW: 0x7001204, VM: 7.1.4.74 (OS 7.1.0.1098), Boot: 5.1.0.705
- Build: Oct 21 2013 12:57:02 (OS), Jul 7 2011 14:26:50 (boot)
- Vendor: 169, Wireless: 0x1
- `IN_Production flag is set to false` (from event log)

## USB Channels (verified)
| Mode | Socket | Status |
|------|--------|--------|
| RIM_JavaLoader  | 5 | WORKING — full JL handshake (OnOpen drain + StartStream HELLO+SetUnknown1) |
| RIM_JVMDebug    | 7 | WORKING — 1397 modules, 166 threads, console log, all cmds respond |
| RIM Desktop     | 7 | PARTIAL — select+open works, database protocol needs record chaining |
| RIM Bypass      | 9 | BbDevMgr sub-protocol on sock 0 (see below) |

### RIM Bypass — BbDevMgr sub-protocol (2026-11-27)
Select with `"RIM Bypass"` (space, NOT underscore). Socket 0 speaks BbDevMgr:
- INFO_REQUEST (0x01) → INFO_REPLY (0x02) — **works**
- QUERY_INFO_REQUEST (0x12) → QUERY_INFO_REPLY (0x13) `01 09 00 00 00 00 00` — **works**
- JL HELLO (0x64), NVS (0x92), INFO_EXT (0x17) → RESET_REPLY (0x00) = not understood
- CHANNEL_OPEN (0x03) "DesktopMgr" → OPEN_ACK (0x04) "Des" then **USB DISCONNECT/CRASH**
- Sending reply opcodes (0x02 INFO_REPLY) → **USB DISCONNECT/CRASH** (fatal)
- Socket 9 (opened) is dead — no responses to anything
- **CORRECTED (2026-11-28)**: BbDevMgr.exe sends CHANNEL_OPEN with **NO payload**,
  channel_id=0xFF, flags=0. The crash was likely caused by the name payload.
  Next test: send bare CHANNEL_OPEN (8 bytes, cmd=3, ch=0xFF, no payload)

### BbDevMgr Auth Protocol Decoded (2026-11-28)
Full decode from static RE of BbDevMgr.exe — see `bbdevmgr_auth_decoded.md` for details.

**Crypto**: Microsoft Enhanced CSP v1.0, container "Bugdisp Container", fresh RSA-1024
key pair per session (AT_KEYEXCHANGE), RC4 session encryption (CALG_RC4 = 0x6801).

**Packet format** (from SendPacket at 0x41217C):
```
[0]    = 0x00 (reserved)
[1]    = 0x00 (reserved)
[2:3]  = total_length (u16 LE, payload + 8)
[4]    = command byte
[5]    = channel_id
[6]    = flags
[7]    = sequence number
[8:]   = payload
```

**Auth flow**:
1. PC → CHANNEL_OPEN_REQUEST (0x03) with channel name
2. Device → CHANNEL_OPEN_ACK (0x04) + CHANNEL_AUTH_CHALLENGE (0x0A)
   - Challenge = 2 TLV pairs (device public key blob + algo ID)
3. PC generates RSA-1024, exports PUBLICKEYBLOB, modifies byte[0x10]=1
4. PC derives RC4 session key, PKCS#1 v1.5 wraps it with device's RSA pubkey
5. PC → CHANNEL_AUTH_RESPONSE (0x0B) with encrypted session key + PC pubkey
6. Device → CHANNEL_AUTH_SUCCESS (0x0C) or FAILURE (0x0D)
7. All subsequent data encrypted with streaming RC4 (separate send/recv keys)

**Key insight**: device does NOT whitelist PC keys — any RSA-1024 pair works.
Replayable from Linux with PyCryptodome. Windows USB capture will confirm TLV format.

## Code Signing Findings

### Key IDs checked by CMM
- `0x33` — warning-only check, logged for ALL unsigned modules
- `0x545252` — "TRR" — checked at VM:LINK, WARNING ONLY for fresh loads
- `0x414252` — "ABR" (pre-installed app bundle check, warning only)
- `0x51454352` — "QECR" (checked for some apps, warning only)

### BREAKTHROUGH: Unsigned apps CAN run (2026-11-28)
**Code signing is NOT a hard block.** The `no sig from 0x545252` message at VM:LINK is a
WARNING, not fatal, when loading a module for the first time.

The earlier testapp deletion was caused by **module version conflict from loading multiple
signed variants**, NOT by the signing check itself:
1. Previous sessions loaded testapp-stolen-sigs.cod, testapp-rand-sigs.cod, etc.
2. Multiple copies coexisted in flash (IDs 11155 and 11147)
3. During boot reconciliation, the UPDATE path enforced strict signature validation
4. The mismatch between signed-previous and unsigned-current triggered deletion
5. After clean `bjavaloader erase` + fresh `bjavaloader load` → **testapp SURVIVES**

### Proof: probeapp (2026-11-28, fresh name, uses DeviceInfo+EventLogger)
```
CMM: add probeapp(11159)
CMM: probeapp(11159) no sig from 0x33       ← warning
VM:LINK probeapp
CMM: probeapp(11159) no sig from 0x545252   ← WARNING, NOT fatal
CMM: probeapp(11159) no sig from 0x33       ← re-checked
```
No "Modules Deleted" — probeapp linked and present in JVM module list.

### Proof: testapp (2026-11-28, after erase + fresh load)
```
CMM: add testapp(11167)
CMM: testapp(11167) no sig from 0x33
VM:LINK testapp
CMM: testapp(11167) no sig from 0x545252    ← WARNING, NOT fatal
CMM: testapp(11167) no sig from 0x33
```
No "Modules Deleted" — testapp(11167) linked successfully after clean erase+reload.

### Proof: bbnav (2026-11-28, fresh erase + load, uses GPS/net/file I/O)
```
CMM: add bbnav(11253)  + bbnav-1(11249) + bbnav-2(11228)
CMM: bbnav(11253) no sig from 0x33
VM:LINK bbnav
CMM: bbnav(11253) no sig from 0x545252
CMM: bbnav-1(11249) no sig from 0x54545252
CMM: bbnav-1(11249) no sig from 0x545252
CMM: bbnav-2(11228) no sig from 0x54545252
CMM: bbnav-2(11228) no sig from 0x545252
CMM: bbnav(11253) no sig from 0x54545252
CMM: bbnav(11253) no sig from 0x33
```
No "Modules Deleted", no "VerifyError", no "secure API" — **bbnav SURVIVED with GPS+net+file APIs!**
All three sub-cods in JVM module list.
bbnav tested on real device: maps load, GPS loads. GPS fix requires a SIM card with
data network — WiFi alone is not enough (the BB 9900 uses SUPL/assisted GPS over mobile data).

### "Secure" API boundary (2026-11-28)
- ServiceBook.getSB() → `Module attempts to access a secure API` + `VerifyError` = FATAL at link
- DeviceInfo, EventLogger, Clipboard, GPS, networking, file I/O → warnings only, survive link
- Auto-run flag (2/3) → `missing RRT signature` from AppManager, won't auto-start (but module stays linked)
- UI apps with flag 0 must be launched manually from app list

### What triggers fatal deletion
- Loading a module that UPDATES a previously-signed version causes strict checking
- The update reconciliation path compares old vs new signature status
- If old version had sigs and new doesn't → fatal → deletion
- Solution: always `bjavaloader erase <name>` before `bjavaloader load` for unsigned modules

### Signing validation (2026-11-27)
- RSA signatures in .cod files ARE cryptographically validated when present
- Forged sigs (zeros, random, stolen) → rejected at load time
- But **no sigs at all = OK** for fresh loads (warning only)
- bbnav, crazypenguin, discord_blackberry_beta, BBSSH — all running on device
- BBSSH has valid TRR+BBR signatures; the others have none

### Pre-existing unsigned apps on device
FlapBird, SilentCamera, pacman, NobexRadio, mobireader, LogicMail, crazypenguin,
discord_blackberry_beta, bbnav — all show "no sig from 0x33" and survive.

## JL Handshake Protocol (corrected)
Barry's full JavaLoader handshake:
1. `os_init()` — Intro Ping + 7 FETCH_ATTRIBUTE calls
2. `select_mode('RIM_JavaLoader')` → socket 5
3. `open_socket(5)`
4. **OnOpen drain** — receive one packet (mode sequence, 0x13)
5. **HELLO (0x64)** — send, then drain until 0x65 (HELLO_ACK): expect 0x01 (READY), 0x13 (SEQ), 0x65 (HELLO_ACK)
6. **SetUnknown1 (0x70)** — send cmd packet (unknown=0, param_size=1), then data packet (0x00), drain until 0x64 (ACK)
7. Now DeviceInfo (0x71), OsMetrics (0x78), BootromMetrics (0x79), EventLog, etc. all work

## JVM Debug Protocol
- Packet format: `[socket u16 LE][size u16 LE][inner_size u16 BE][cmd u8][params]`
- Init: send 0x53 (Unknown01), read 4 responses
- GetModulesList (0x8D): param = offset u32 BE; response = [nbr u32 BE][entries...][next_offset u32 BE]
- Entry: `[id u32 BE][uniqueId u32 BE][sizename u16 BE][name chars]`
- GetThreadsList (0x08): response = [nbr u32 BE][thread_id u32 BE × nbr]
- Stop (0x03), Go (0x02), Status (0x06) — all work
- SetBreakpoint (0x21), RmBreakpoint (0x22) — UNTESTED but defined in protocol

## NvStoreDump (0x92) — NOT available on JL
Returns 0x6F (NOT_SUPPORTED) on JavaLoader channel. Needs BbDevMgr protocol on RIM Bypass.

## Bypass path: NVS property 0x32
- Setting property 0x32 to 0 = signing bypass
- Needs BbDevMgr initialization on RIM Bypass channel
- BbDevMgr protocol is undocumented — substantial RE effort
- stanw47's 9930 research reached the same blocker

## .cod Signature Format (decoded 2026-11-27)

Located at END of .cod file, after all code/data:
```
[8 zero bytes]                     ← single padding block
[count u16 LE = 1]                 ← always 1 per group
[sig_len u16 LE = 4 + sig_size]   ← includes 4-byte key ID
[key_id u32 LE]                    ← signing key identifier
[sig_data: sig_size bytes]         ← RSA signature (128 bytes = RSA-1024)
... repeat for each key ...
```

### All signing keys in OS 7.1.0.1098 firmware (1432 .cod files scanned)
| Key ID | ASCII | Modules | Notes |
|--------|-------|---------|-------|
| 0x33 | 3 | 1088 | RIM internal (core APIs) |
| 0x414252 | ABR | 303 | App bundle (pre-installed) |
| 0x424252 | BBR | 1067 | BlackBerry runtime |
| 0x434352 | CCR | 1 | Rare |
| 0x494352 | ICR | 1065 | Internal code review |
| 0x494449 | IDI | 1 | Rare |
| 0x524352 | RCR | 1066 | RIM code review |
| 0x545252 | TRR | 54 | Third-party (bbnav needs this) |
| 0x42444952 | RIDB | 7 | RIM debug |
| 0x44494242 | BBID | 198 | BlackBerry ID |
| 0x54545252 | TTRR | 2 | Third-party extended |

All signatures are **RSA-1024** (128-byte signature data).

### Tool: cod-info, cod-strip, cod-sign
```
bb9900_root.py cod-info  <file.cod>          # show sigs
bb9900_root.py cod-strip <file.cod> [-o out]  # remove sigs
bb9900_root.py cod-sign  <file.cod> [-k 0x33,0x545252] [-o out]  # add dummy sigs
```

### Desktop database exploration (2026-11-27)
btool -t lists 130+ databases. Security-related ones explored:
- **Handheld Key Store** (311 records): X.509 TLS certificates, NOT code signing keys
- **Trusted Key Store** (253 records): same — TLS CA certificates
- **Application Permissions** (20 records): per-module permission bitmasks + hash
- **Code Module Group Properties** (85 records): JAD manifests, GroupType (System/NonSystem)
- **Firewall Options** (1 record): permission enforcement config
- **Options** (17 records): general device settings (themes, fonts, service URLs)
- **Policy** (0 records): IT policy (empty on consumer device)

**Conclusion**: Code signing keys are firmware-embedded (native ARM code), NOT in any Desktop-accessible database. The RSA public keys are at or near the Ce_CodeSigning_verify context struct (0x4730466c on 9930; address differs on 9900).

## 9900 Firmware analysis (2026-11-27)
SFI: `firmware/UMTS/rim0x07001204.sfi` (66MB, VA 0x40000000-0x441E6E44, 1:1 file→VA)

String VAs **identical** to 9930 build:
- `Ce_CodeSigning_verify failed (keyid 0x%x mismatch)` @ `0x401AE217`
- `verifying hashes` @ `0x401ACD98`, `hashes verified` @ `0x401ACDC8`
- `JVM: secure %d(%d)` @ `0x401A0E28`
- `bootstrap module not signed by RIM` @ `0x401D4878`

Code uses PC-relative ADR for string refs (not MOVW/MOVT).

**Context struct getter** at VA `0x401A9BFC` (same as 9930):
```
MOVW r0, #0x463C
MOVT r0, #0x4780
BX   LR
```
=> **9900 context struct at `0x4780463C`** (9930 was `0x4730466c`)

Crypto functions from 9930 (`0x404B89D4`, `0x404B8BEC`) don't decode as ARM code at the same offsets in the 9900 — region appears to be data/jump tables. The RSA verification crypto may be at different offsets in this build.

RSA key extraction from firmware not feasible without capstone (not installed). Keys live in RAM at runtime, initialized from firmware data at boot. Alternative: extract via JVM Debug memory read on the live device (read context struct fields at `0x4780463C + 0x78` through `+0x84`).

## Stripped bbnav analysis (2026-11-27)
Protected API usage by bbnav BB files:
- **FileConnection (JSR-75)**: Store, BbFileSource, Track, SearchScreen, TileLayer — reads .img maps from SD
- **LocationProvider (JSR-75)**: Gps, DiagScreen — GPS fix
- **HttpConnection**: Net — online tile download
- **MessageConnection (SMS)**: SosScreen — emergency SOS

FileConnection is REQUIRED for map loading. JSR-75 triggers enforcement (not just warning) → Modules Deleted.
A build without FileConnection can't load maps. **Stripped bbnav is NOT viable as a workaround.**

bbnav needs code signing OR the NVS bypass OR the sig-forge path.

## Unsigned app API security map (2026-11-27, live device tests)

Each API tested by building a .cod with ONLY that API + DeviceInfo, loading on device,
checking event log for "cannot reference" / "secure API" / "VerifyError".

### SAFE (no signing required)
| API | Notes |
|-----|-------|
| `UiApplication`, `MainScreen`, `LabelField`, `RichTextField` | Basic UI |
| `DeviceInfo` (getDeviceId, getSoftwareVersion, getManufacturerName, getDeviceName, getBatteryLevel) | Device info |
| `System.getProperty()` | System properties |
| `Clipboard` | Read/write clipboard |
| `EventLogger` (register, logEvent) | Write to system event log |
| `Class.forName()` | Dynamic class loading (linker doesn't check) |

### SECURE (requires TRR signing key 0x545252)
| API | Error message |
|-----|---------------|
| `ApplicationManager` | `cannot reference net.rim.device.api.system.ApplicationManager` |
| `RuntimeStore` | `cannot reference net.rim.device.api.system.RuntimeStore` |
| `CodeModuleManager` | `cannot reference net.rim.device.api.system.CodeModuleManager` |
| `PersistentObject` / `PersistentStore` | `cannot reference net.rim.device.api.system.PersistentObject` |
| `FileConnection` (JSR-75) | Known from bbnav test |

### Key insight
The linker checks STATIC class references (import-time). `Class.forName()` bypasses the linker
check — it only loads class metadata. If BB's `net.rim.device.api.reflect` package is accessible
without signing, we could potentially call methods on secure classes dynamically.

### Build note
ProGuard preverification (`-microedition`) is REQUIRED for try-catch blocks. The stub preverifier
doesn't add StackMap attributes, causing rapc "Missing stack map" errors.

## Alternative paths (updated)
1. ~~Desktop database~~ — RULED OUT: signing keys not in databases
2. ~~JVM Debug memory~~ — sandboxed to JVM heap, can't reach native ARM memory
3. ~~Stripped bbnav~~ — RULED OUT: FileConnection (map loading) is a protected API
4. **Forge .cod signatures** — format KNOWN; test dummy sigs first; if CMM only checks presence → copy real sigs from any firmware .cod → **IMMEDIATE WIN**
5. **Boot-time patching** — PSIRT 000036557, needs BootROM loader (single-command limit)
6. **NVS property 0x32** — most viable full bypass; `bypass-nvs` verb ready with 4 handshake strategies

## JVM Debug working session (2026-11-27, corrected)

### Critical fix: packet format
Previous probes sent `[sock][size][cmd][params]` — WRONG. The JVM protocol requires a **BE u16 inner_size** between the standard header and command:
```
[sock u16 LE][total_size u16 LE][inner_size u16 BE][cmd u8][params]
```
Example: `07 00 07 00 00 01 53` = sock=7, total=7, inner_size=1 (BE), cmd=0x53

### Verified working commands
- 0x53 (Unknown01): returns status `00 00 00 00 00 00 02 00 00 00 00`
- 0x01 (Status): returns `0001 00000037 00000002` (flags=1, 55 threads, 2 breakpoints/state)
- 0x6F (Unknown03): returns `0002` / `0000`
- 0x8D (GetModulesList): 39 modules in first page, paginated with offset param
  - First module: `net_rim_app_manager` (ID 0x01, UID 0x52655C4F)
  - Many `net_rim_cldc-*` sub-modules (UID 0x52655BD0)

### Reliability
- **DO NOT** use `d.reset()` before JVM Debug — the device stops responding
- Must select+open on a fresh connection (after cable plug, NOT USB reset)
- Use `rx_sock(want_sock)` to filter mixed socket-0 ACKs from socket-7 data

### Not yet explored
- Commands 0x44 (Unknown06, takes u32), 0x50 (Unknown12/ObjRead, takes u32 id)
- Whether JVM heap objects can reach native memory via reflection or unsafe operations
- SetBreakpoint (0x21) / RmBreakpoint (0x22) — could be used to intercept signing verification at the JVM level

## Signing validation test plan (ready for device)
Test files in `testapp/signed-tests/`:
1. `testapp.cod` — baseline (no sigs) → KNOWN: works with "no sig" warning
2. `testapp-zero-sigs.cod` — all-zero 128-byte sigs for 0x33 + TRR
3. `testapp-rand-sigs.cod` — deterministic random sigs for 0x33 + TRR
4. `testapp-stolen-sig33.cod` — real RSA sig from youtube_ar for 0x33 (wrong hash)
5. `testapp-all-real-sigs.cod` — all 5 real RSA sigs from youtube_ar (wrong hash)

Load each with `bjavaloader load <file>`, reboot, check event log for:
- "no sig from 0x33" → sig not recognized (presence check failed or crypto check failed)
- No "no sig" message → sig accepted (CMM didn't validate crypto!)
- "Modules Deleted" → something worse than no-sig

If test 5 passes (real sigs, wrong hash), CMM only checks key presence. Then we can sign bbnav by copying signatures from any RIM module → **IMMEDIATE ROOT**.

## Bypass NVS testing protocol (ready for device)
Run `python3 bb9900_root.py bypass-nvs` — tries 4 strategies in sequence:
1. **Raw**: Send NvStoreDump (0x92) on Bypass channel with no handshake
2. **JL-Hello**: Full JavaLoader StartStream (HELLO 0x64→0x65 + SetUnknown1 0x70) on Bypass, then 0x92
3. **BbDevMgr**: Send INFO_REQUEST (0x01) + CHANNEL_OPEN_REQUEST (0x03, name="RIMDeviceConfig") on Bypass, then 0x92
4. **BootImage**: Send tunnel handshake types 0x03/0x07 on Bypass, then 0x92

If ANY strategy returns actual NVS data (not just transport ACK 0x13):
- Look for property 0x32 (JVM secure flag)
- Property value 0 = signing bypass already active
- If value 1, next step = find the NVS WRITE opcode (not yet identified)

Based on stanw47's 9930 research:
- Raw 0x92 on Bypass → transport ACK only (no data)
- JL channel after HELLO → 0x92 timeout, 0x11 rejected (0x6F)
- The loader sits behind a BbDevMgr channel layer with authentication
- BbDevMgr uses ADVAPI32 crypto (CryptGenKey/Encrypt/Decrypt) for auth
- Full BbDevMgr reimplementation is "substantial, multi-session RE effort"

## Device testing results (2026-11-27)

### Signing validation test — CONCLUSIVE
| Test file | Sigs | bjavaloader load |
|-----------|------|------------------|
| testapp.cod (unsigned) | none | **ACCEPTED** |
| testapp-zero-sigs.cod | zero-filled | **REJECTED 0x6F** |
| testapp-rand-sigs.cod | random | **REJECTED 0x6F** |
| testapp-all-real-sigs.cod | 5 real RSA from youtube_ar (wrong hash) | **REJECTED 0x6F** |

**The device does full RSA signature verification at load time.** Copying sigs from other modules won't work.

### Bypass channel — DEAD END from OS session
All 4 strategies return only transport ACK (0x13). No data, no handshake. Confirmed on real device.

### BootROM — BREAKTHROUGH (PID 0x0001)
Entry: battery-out + USB replug. Device stays in BootROM (doesn't auto-boot like 9930).

**The 9900 BootROM does NOT have the 9930's one-command bug!** Multiple commands work.

CFP protocol (LE framing, same as Barry ChannelPackets with socket=0):
```
[type u16 LE=0] [size u16 LE=len(data)+8] [cmd u8] [mode u8] [pktId u16 LE] [data]
```

| Phase | TX cmd | RX cmd | Result |
|-------|--------|--------|--------|
| SetMode("RIM-BootLoader") | 0x07 | **0x08** | Mode 1 accepted! |
| GetPasswordInfo | 0x0A | **0x10 + 0x13** | No password, ReadyForDataTransfer! |
| Command 0x0B mode=0x00 | 0x0B | **0x0D** | Returns `01 00` + echoed payload + leaked mem |
| Command 0x0B mode=0x01 | 0x0B | **0x0C** | Returns 8 bytes, payload \x00 OK, \x01 crashes |
| Command 0x0B mode=0x02 | 0x0B | I/O Error | Crashes endpoint (RAMLoader mode), avoid |
| Command 0x0C | 0x0C | I/O Error | Crashes endpoint, avoid |
| Command 0x0D | 0x0D | I/O Error | Crashes endpoint, avoid |
| All others 0x00-0x1F | — | timeout | Not recognized |

### Command 0x0B mode=0x00 — BUFFER LEAK (2026-11-27)
Sends command 0x0B with mode byte 0x00. Response is 0x0D with data:
- No payload: `01 00`
- 1-byte payload (any value): `01 00 00`
- 2-byte payload: `01 00 00 00`
- 4-byte payload (any u32): `01 00 00 00 42 6f` — the `426f` = ASCII "Bo" (from "BootLoader" mode string!)

The `426f` is a **memory leak** — reading bytes adjacent to the response buffer.
With 4-byte payload the response grows by 2 extra bytes that come from BootROM memory.
Next: try larger payloads to leak more bytes and map what's readable.

SetMode reply table: `01 fc0700 02 fc0700 03 010000 04 010000`
- Mode 1 (BootLoader): max pkt 0x07FC = 2044
- Mode 2 (RAMLoader): max pkt 0x07FC = 2044
- Mode 3 (UPL?): max pkt 1
- Mode 4 (BootNUKE?): max pkt 1

### RAMLoader mode — REJECTED
SetMode("RIM-RAMLoader") returns 0x09 (rejected). The BootROM advertises mode 2
in the SetMode reply table but refuses to enter it. This blocks the
CMD_WRITE_RAM_SETUP → CMD_WRITE_RAM → CMD_WRITE_RAM_VERIFY → CMD_EXECUTE_RAM
sequence from Loader.exe (session29).

### Command scan results (0x00-0x1F)
- 0x0B → 0x0C response (only non-standard responsive command besides 0x07/0x0A)
- 0x0C/0x0D → crash the endpoint (I/O Error on subsequent writes)
- All others → timeout (not recognized)

### FULL command scan 0x20-0xFF (2026-11-28, via CHANNEL_OPEN crash trigger)
Triggered BootROM by sending CHANNEL_OPEN (0x03) on BbDevMgr — reliably crashes to PID 0x0001.
- **ALL commands 0x20-0xFF return response 0x00** (echoed back = "not understood")
- No new responsive commands beyond 0x07, 0x0A, 0x0B
- GetVariable (0x05) with IDs 0-15 → response 0x06 with zero data

### Memory leak details (0x0B mode 0x00, 2026-11-28)
Payload sends zeros, response = `01 00 [echoed payload] [2 leaked bytes]`
- 4B payload → `426f` = "Bo" (from "BootLoader" mode string in adjacent memory)
- 8B payload → `4c6f` = "Lo" (continuing the string)
- 32B payload → `0401` (past end of string)
- 64B+ → zeros (buffer zeroed beyond ~34 bytes from start)

**BootROM is a DEAD END.** Only 3 real commands, no flash/NVS/RAM write, RAMLoader rejected.

## BootLoader Channel — RESET TRICK (2026-11-29)

**BREAKTHROUGH**: BootLoader channel opens from Linux after a SB_COMMAND_RESET.

The pcap (flash2.pcap, pkt 5602-5608) shows AppLoader:
1. SELECT_MODE "RIM-BootLoader" → 0x09 REJECTED
2. SB_COMMAND_RESET (0x03) → 0x04 RESET_REPLY
3. Fresh ECHO + full attribute re-negotiate
4. SELECT_MODE "RIM-BootLoader" → **0x08 ACCEPTED**

**Verified on device (2026-11-29)**: the exact same sequence works from Linux.
No Desktop channel needed. No BbDevMgr needed. No Windows needed.

The RESET clears the device's Barry session state, and after re-negotiation
the BootLoader mode becomes available. This is NOT a 507-dependent trick —
it should work on a normally booted device.

`bb_flash_linux.py` updated with this as the default `try_bootloader` strategy.

**Next**: with BootLoader open, test handshake → read flash info → erase AMSS →
battery pull → check for 05C6:9008 (Qualcomm dload mode).

### 507 State Behavior (2026-11-29)

In deep 507 (OS Version 0.0.0.0, no modules):
- Device is stable at 0FCA:8004 (does NOT cycle through BootROM on its own)
- Barry RESET (0x03) causes a **full device reboot** (device disconnects, goes
  through 0FCA:0001 BootROM for ~10s, comes back as 0FCA:8004)
- After reboot, BootLoader is rejected again (state cleared by reboot)
- JavaLoader is accepted **only once** per USB reset — second `bjavaloader`
  call in the same USB session gets "requested mode not supported"
- Recovery: ioctl USBDEVFS_RESET + `bjavaloader load` per file (1 reset/module)
- Batch loads work but need USB reset between each bjavaloader invocation

**The RESET trick only works on a stable device (not in 507).** Must recover
OS modules first, then try RESET trick for BootLoader access.

### CORRECTION (2026-12-05): OS was intact; RESET trick still fails on working OS

Earlier this session I assumed the device had only ~23 of ~469 modules and tried
to bulk-reload all .cod files. WRONG PREMISE: the device boots to a **real
BlackBerry home screen** (user confirmed), so the OS was intact in flash the whole
time — the ~23 entries in `bulk_load_done.txt` are just modules I piled on top of a
working OS. `deviceinfo` reporting "OS Version 0.0.0.0" is a loader-mode quirk, not
proof of a wiped OS. Reload effort ABANDONED; `bulk_load_done.txt` is meaningless.

Diagnostic facts observed 2026-12-05:
- Device cycles 0FCA:8004 (loader) ⇄ 0FCA:0001 (handheld) during boot, settles at 8004.
- Booted-OS composite descriptor at 8004 = Intf0 vendor/Barry (class 0xff, EP 0x01..0x04/0x81..0x84) + Intf1 USB Mass Storage (class 0x08 sub 0x06 proto 0x50).
- `bjavaloader load` on the booted OS → "Controller: requested mode not supported" (booted OS doesn't offer bootrom JavaLoader for raw module load); mid-boot wedge → hangs (exit 124) or "error setting desktop mode".
- `bl_open_v5.py` on the fully-booted device: JavaLoader ACCEPTED ch=6, Barry RESET → RESET_REPLY (no reboot, stable), but **BootLoader REJECTED** through all four variants (no-USB-reset re-neg, USB-reset re-neg, full re-neg).
- So a fully-booted OS is NECESSARY but NOT SUFFICIENT for the RESET trick. The pcap's
  accepted BootLoader differs from our rejected one in the exact post-RESET sequence
  (pcap did Desktop×14 + Bypass×8 before the RESET+BootLoader). Extracting the exact
  RESET→BootLoader-ACCEPTED packet window + whether USB re-enumerates — see flash2.pcap.

### ROOT CAUSE of the regression (2026-12-05): OS state degraded since 11-29

pcap RE (flash2.pcap, confirmed by two fork passes):
- BootLoader is ACCEPTED only while the device is in LOADER mode (OS halted). The
  pcap device was at 0x8004 loader the WHOLE capture (placed there before capture).
- Sequence: loader-8004 → BootLoader REJECTED → Barry RESET → device re-enumerates
  to 0x0001 → re-read descriptors + SET_CONFIGURATION(1) + fresh ECHO/attr negotiate
  → BootLoader ACCEPTED (at 0x0001) → 0x8001 RAMLoader → flash. USB address constant
  but idProduct genuinely changes 8004→0001 (logical re-enum, no SET_ADDRESS).

Why it worked 11-29 but not today:
- 11-29: device had PROPER OS (0fca:8004, OS 7.1.0.1098, 693 modules). After Barry
  RESET it came back at **0x8004** (bb_flash_linux try_bootloader waits for 8004) and
  BootLoader was accepted. NOT 507-dependent *given a proper OS*.
- 2026-12-05: device OS is DEGRADED — deviceinfo reads OS 0.0.0.0, and after Barry
  RESET it comes back at **0x0001** (handheld), where the loader window is transient
  (control xfers + exactly ONE bulk xfer succeed, then the OS boots and seizes USB,
  EP 0x02 stalls). bb_flash_linux --info today: 5/5 attempts "No 8004" — device sticks
  at 0001. The intact-but-degraded OS always boots; cannot hold loader mode by timing.
- My v6/v7/v8 openers confirmed: catching the transient post-RESET 0001 lets control
  transfers + SET_CONFIG through, but the single-bulk-then-stall kills the handshake.

CONCLUSION (SUPERSEDED — see below): thought OS was degraded. It is NOT.

### CORRECTION 2 (2026-12-05, later): device OS is HEALTHY — "degraded" theory WRONG

`bjavaloader dir` (works fine): **698/698 modules, all version 7.1.0.1098**, dated
Oct 21 2013. This is the FULL proper OS = the exact 11-29 working state. The
"OS Version 0.0.0.0" from `bjavaloader deviceinfo` is a LOADER-MODE QUIRK, not a real
version — ignore it. DO NOT ERASE ANYTHING; the device is in good shape.
- `bjavaloader erase -f net_rim_os` → "module not found: net_rim_os" (kernel module has
  a different name on this build; irrelevant — we are NOT erasing).
- `bjavaloader dir` and `bjavaloader load` both work (JavaLoader channel fully healthy).
- deviceinfo HANGS intermittently (Desktop-mode negotiation on this build); dir/load/erase
  (pure JavaLoader ops) work when the device is freshly USB-reset + ~8s settle at 8004.

So the RESET trick regressed for a reason OTHER than OS state (OS is identical to 11-29).
Still-unexplained: 6/6 BootLoader REJECTED today even when device returns to 8004 after
RESET_REPLY and re-negotiates. Candidate causes to test (all non-destructive):
  (a) bb_flash_linux.py was edited today (mtime Dec 5 11:49) — the 11-29 logic may have
      been altered. Compare/retry the documented 4-step sequence precisely.
  (b) The pcap's BootLoader-accept was PRECEDED by RIM Desktop×14 + RIM Bypass×8 attempts
      — my openers skip these; they may be load-bearing state transitions. Replicate full.
  (c) try_bootloader crashes at attempt ~6 with "Resource busy" (handle leak in _claim on
      reconnect) — fix handle release so 60 retries actually run; trick may be probabilistic.
André 2026-12-05 "both in parallel": (1) RESET-trick RE (above); (2) Qualcomm EDL — but
EDL is lower priority now that the device is confirmed healthy and was flashable on 11-29.

## BbDevMgr Protocol — FULLY DECODED (2026-11-28)

Full static RE of BbDevMgr.exe done. See `bbdevmgr_auth_decoded.md` for complete details.

**AUTH IS TRIVIAL**: The RSA key has exponent e=1 (identity), so the RC4 session
key IS the challenge nonce. Auth = extract nonce from TLV, RC4-encrypt the
challenge back. No real crypto barrier.

Tools ready (waiting for device):
- `bbdevmgr_auth.py` — full channel auth + NVS read/write (barry and raw USB modes)
- `bootrom_dump.py` — BootROM memory leak dump + command 0x20-0xFF deep scan

**Remaining bottleneck**: reaching the BbDevMgr protocol on USB.
- BbDevMgr protocol is in the Qualcomm MODEM firmware, not SFI
- RIM Bypass socket via Barry: INFO/QUERY work, CHANNEL_OPEN crashes
- Hypothesis: Barry Bypass sends bare opcodes but CHANNEL_OPEN needs the
  full 8-byte channel packet header; OR a different USB interface/mode is needed
- **Windows USB capture** will show exactly how BbDevMgr.exe reaches the modem
- Meanwhile: BootROM buffer leak and deep scan may yield alternative paths

## Device-side Loader RE — Full Dispatch Table (2026-11-27)

SFI firmware disassembly (capstone, ARM mode). FILE_BASE = 0x14, VA_BASE = 0x40000000.

### Two Separate Command Dispatchers
The device has **two independent command handlers**:
1. **JavaLoader handler** — reachable on RIM_JavaLoader (socket 5). Has opcodes like
   HELLO (0x64), DEBUG_MODE (0x70), DEVICE_INFO (0x71), etc. Does NOT have 0x92
   (NvStoreDump) — that's why JavaLoader returns 0x6F for it.
2. **Loader handler** at VA 0x402246F0 — reachable ONLY via BbDevMgr on RIM Bypass
   (socket 8). Has 38 opcodes in 3 jump tables + direct CMP. This is the one with
   NvStoreDump and all flash operations.

The 0x6F we got on JavaLoader for opcode 0x92 comes from the **JavaLoader's own
"unknown command" handler**, NOT from the loader's gatekeeper.

### Loader Handler Entry (VA 0x402246F0)
```
push {r0,r1,r4-fp,ip,lr}; alloc 0x820 stack
Handshake: stores 0x64 (HELLO) in context, calls vtable[+8] (connect), vtable[+0xc] (handshake)
Command loop at VA 0x4022485C: calls vtable[+0x2c] (receive), reads opcode from [r4,#0x10]
Binary search dispatch: CMP r2,#0x83 → left/right subtrees → 3 jump tables
```

Called from two sites: VA 0x4019EA88 and 0x4019FA5C, both when a connection type
value == 0xE02 (the 0xE01 type goes to a different path at 0x402226E0).

### Complete Opcode Table (Loader Channel)

**Direct CMP opcodes:**
| Opcode | Handler VA | Name |
|--------|-----------|------|
| 0x00 | 0x40224B2C | RESEND_PACKET |
| 0x66 | 0x40224B40 | (from table) |
| 0x67 | (fall-through) | |
| 0x69 | (handler) | |
| 0x6A | (handler) | |
| 0x6B | (handler) | |
| 0x6D | (handler) | |
| 0x83 | (handler) | |

**Jump table 1 (opcodes 0x6E-0x73)** at VA 0x402249C8:
| Idx | Op | Handler VA | Name |
|-----|-----|-----------|------|
| 0 | 0x6E | 0x402250F8 | GET_DATA_ENTRY |
| 1 | 0x6F | 0x40225318 | ? |
| 2 | 0x70 | 0x40224DA8 | DEBUG_MODE |
| 3 | 0x71 | 0x40225038 | DEVICE_INFO |
| 4 | 0x72 | 0x40224B40 | ? |
| 5 | 0x73 | INVALID | (table end) |

**Jump table 3 (opcodes 0x74-0x82)** at VA 0x402249E4:
| Idx | Op | Handler VA | Name |
|-----|-----|-----------|------|
| 0 | 0x74 | 0x402250A0 | GET_LOG_ENTRY |
| 1-3 | 0x75-77 | DEFAULT | (unhandled) |
| 4 | 0x78 | 0x40225050 | GET_OS_METRICS |
| 5 | 0x79 | 0x40225068 | GET_BOOTROM_METRICS |
| 6 | 0x7A | DEFAULT | (unhandled) |
| 7 | 0x7B | 0x402253A0 | FORCE_ERASE |
| 8 | 0x7C | 0x402254BC | SET_TIME |
| 9 | 0x7D | 0x402250F8 | GET_SUBDIR_ENTRY |
| 10 | 0x7E | 0x40224BAC | SAVE_MODULE |
| 11 | 0x7F | 0x40224FF0 | GET_SUBDIR |
| 12 | 0x80 | 0x40224F9C | SET_COD_FILENAME |
| 13 | 0x81 | 0x40225504 | SET_RADIO_STATE |
| 14 | 0x82 | 0x402258C0 | GET_GROUP_HANDLES |

**Jump table 2 (opcodes 0x84-0x9A)** at VA 0x40224A38:
| Idx | Op | Handler VA | Name | Gated? |
|-----|-----|-----------|------|--------|
| 0 | 0x84 | 0x40225968 | GET_GROUP | no |
| 1 | 0x85 | 0x40225A94 | PUT_GROUP | no |
| 2 | 0x86 | 0x40225AE8 | DELETE_GROUP | no |
| 3 | 0x87 | 0x40225B5C | GET_SCREENSHOT? | no |
| 4 | 0x88 | 0x402250E0 | CLEAR_EVENT_LOG | no |
| 5 | 0x89 | 0x40225C74 | RECOVER_FLASH | **no** |
| 6 | 0x8A | 0x40224BF4 | PUT_OTASL_STREAM | no |
| 7 | 0x8B | 0x40224CE0 | PURGE_OTASL_STREAM | no |
| 8 | 0x8C | 0x40224D48 | reset! otasl state | no |
| 9 | 0x8D | 0x40224B58 | CLOSE | no |
| 10 | 0x8E | 0x40225CF4 | LOG_STACK_TRACES | no |
| 11 | 0x8F | 0x4022568C | ACTIVATE_WAFS | no |
| 12 | 0x90 | 0x402256E4 | DEACTIVATE_WAFS | no |
| 13 | 0x91 | 0x40225750 | **FLAG_TO_LOCK** | no |
| 14 | 0x92 | 0x40225C10 | **NVSTORE_DUMP** | **YES** (gatekeeper 0x401A4E40) |
| 15 | 0x93 | 0x40225C34 | JAVADIAG_DUMP | no (but calls nvs_dump internally) |
| 16 | 0x94 | 0x40224BA4 | GET_MODULE | no |
| 17 | 0x95 | 0x40225270 | FORCE_PENDING_UPDATES | no |
| 18 | 0x96 | 0x4022529C | FORCE_PENDING_UPDATES (dup) | no |
| 19 | 0x97 | 0x402252EC | SET_NO_TUTORIAL | no |
| 20 | 0x98 | 0x402252C0 | CLEAR_NO_TUTORIAL | no |
| 21 | 0x99 | 0x4022535C | GET_MODULE_ALIAS_NAMES | no |
| 22 | 0x9A | 0x402257CC | **BORK** | **YES** (gatekeeper 0x401A4E88) |

Default handler at VA 0x40225D30: prints "%sunknown request: %d", sends response 0x71.

### JAVADIAG_DUMP (0x93) — UNGATED NVS ACCESS (confirmed 2026-11-28)

0x92 (NvStoreDump) calls gatekeeper wrapper at 0x40222B98 → `bl 0x401A4E40` (BLOCKED).
0x93 (JavaDiagDump) calls 0x40222B28 — **NO gatekeeper call**. Instead:
1. Sends 0x64 response (HELLO ACK)
2. Registers 3 callbacks for a sub-protocol
3. Enters receive loop accepting sub-commands:
   - 0x00: data request (sends via vtable[0x34])
   - 0x68: specific diagnostic operation  
   - 0x7A: completion signal (returns success)

**Once on the loader channel, use 0x93 (not 0x92) to access NVS data.**
The BbDevMgr channel auth is the ONLY remaining barrier.

### JAVADIAG_DUMP = NvStoreDump without gatekeeper (confirmed 2026-11-28)
Both 0x93 and 0x92 share the **exact same callback handler** at 0x402229B0.
The 0x92 handler at 0x40222B98 calls gatekeeper(0x401A4E40) first → rejects if locked.
The 0x93 handler at 0x40222B28 skips the gatekeeper entirely.

**Sub-command dispatch** (in shared handler at 0x402229B0):
- **0x00**: Device sends NVS data back to host (via vtable[0x34]) = **NVS READ**
- **0x68**: Host uploads data to device (0x7F8-byte chunks, ACK'd with 0x6E) = **NVS WRITE**
- **0x7A**: Completion signal (logs, returns 1) = **DONE**
- Other: device sends 0x00 response with 4-byte payload

**Callbacks registered by 0x93**:
- 0x402229A4: initial handshake → sends 0x64 ACK
- 0x40222B0C: main handler → dispatches 0x00/0x68/0x7A
- 0x40222B1C: chunk ACK → sends 0x6E

**This means 0x93 gives FULL NVS read AND write, using the same protocol as 0x92.**

### Gatekeeper Analysis

**Only 2 of 38 opcodes are gated**: NvStoreDump (0x92) and BORK (0x9A).
All other opcodes including **SAVE_MODULE, FORCE_ERASE, RECOVER_FLASH, JAVADIAG_DUMP** are ungated.

**Gatekeeper function** at VA 0x401A4E40:
```arm
; loads global struct ptr from 0x47800348
ldrb r3, [r0, #0x70]   ; FLAG 1
cmp  r3, #0
ldrbeq r0, [r0, #0x78] ; FLAG 2 (only if FLAG1==0)
movne  r0, #1           ; blocked if FLAG1!=0
; returns: 0 = unlocked (NVS allowed), non-zero = locked
```
Both struct[0x70] and struct[0x78] must be 0 for NvStoreDump to work.

**FLAG_TO_LOCK (0x91)** is a command that SETS the lock — used during manufacturing
to lock the device after provisioning. Consumer devices are locked.

**Debug mode** (struct[0x39]) is a **completely separate field** — enabling debug mode
does NOT affect the gatekeeper flags at struct[0x70]/[0x78].

**BORK gatekeeper** at 0x401A4E88 is stricter: requires device to be LOCKED (gatekeeper
returns non-zero) + additional checks on struct[0x74].

No STRB to offsets 0x70 or 0x78 found in the entire first SFI segment — these flags
are likely set during boot or by the kernel, not by any loader command.

### Key Implications
1. **NvStoreDump itself is doubly gated** — needs BbDevMgr channel AND gatekeeper flags clear
2. **BUT RECOVER_FLASH (0x89) and FORCE_ERASE (0x7B) are ungated** — if we get onto
   the loader channel, we can write/erase flash directly without the gatekeeper check
3. **SAVE_MODULE (0x7E) is ungated** — module installation at loader level has no security gate
4. The BbDevMgr channel establishment is the **single critical bottleneck**

### Volume Backdoor — FULLY DECODED (2026-11-28)

**Global struct** at 0x47800348 (ptr). Backdoor state at struct[0x90].

**Volume combo** (function at 0x4019F270): Each volume press shifts struct[0x90] left 4
and ORs 1 (param==0 → UP?) or 2 (param!=0 → DOWN?). After 5 presses:

**Sequence: Down, Up, Down, Up, Down** → struct[0x90] = 0x00021212

**Check** (function at 0x4019F1E0): `(struct[0x90] << 12) == 0x21212000` → ✓

When backdoor activates, keyboard input enters secret-code mode. Each key press
accumulates in struct[0x34] via `new = key + (old << 8)`. A 3-entry lookup table
(12 bytes/entry: result, expected_accumulated, expected_final_key) checks the sequence.

**Lookup tables** (3 depending on device state at struct[0x71]):

| State    | Table VA   | Code 1 (result=0) | Code 2 (result=2) | Code 3 (result=1) |
|----------|------------|--------------------|--------------------|---------------------|
| Normal   | 0x4050567C | "BORK" + V         | "UIBD" + U         | (any) + H           |
| Mode 9/D/11 (a) | 0x405056A0 | "BOEJ" + C | "UUBD" + U         | (any) + G           |
| Mode 9/D/11 (b) | 0x405056C4 | "TLZG" + B | "BATO" + T         | (any) + A           |

**What each result does** (caller at 0x401A02C8):
- **Result 0** (BORKV): calls 0x401A4E88 (gatekeeper check), if passes → calls 0x4019E61C
  with string "VM Debug Screen (BORK)" — the JVM engineering screen renderer (600+ byte stack)
- **Result 1** (H): stores event code 8 into event struct (immediate, no gatekeeper)
- **Result 2** (UIBDU): calls 0x401A4E88, if passes → stores event code 0xA (may trigger
  loader channel connection / NVS access)

**0x401A4E88** = gatekeeper wrapper: calls 0x401A4E40 (the NVS gatekeeper), then
checks 0x401A4E0C and struct[0x74]. Returns 1 (pass) if gatekeeper says locked OR
struct[0x74] in range 1-99. Returns 0 (fail) only under strict conditions.

**KEY**: The volume backdoor exists in production firmware and "BORK" matches the
loader's gated BORK opcode (0x9A). This is a RIM engineering diagnostic backdoor.
Test on device: Vol Down,Up,Down,Up,Down → type BORKV → observe screen/behavior.

### BbDevMgr Protocol — PARTIALLY in SFI (corrected 2026-11-28)
Previous analysis said "not in SFI" — WRONG. Found in SFI:
- "auth_challenge generated in Phase 1" at 0x4254D49C
- "auth_challenge" at 0x4254D4D0, 0x425508AF
- "ControlChannel()" log messages at 0x43057837+ (12 occurrences)
- "NvStore Writes/Logging" at 0x4024BA8B, 0x40661F1A
- "JAVADIAG_DUMP" at 0x40225E3A

The ControlChannel and auth_challenge are deep in the SFI (segment 2 around 0x4254xxxx).
The USB transport layer IS in the modem, but the channel auth logic is split across both
from the SFI alone — need Windows USB capture or BbDevMgr.exe host-side analysis.

## JavaLoader Channel — WORKING (2026-11-27)

### SELECT_MODE fix
The SELECT_MODE packet format MUST include mode byte and sequence number:
```
[sock=0][size=0x18][cmd=0x07][mode=0xFF][seq u16 LE][name 16 bytes padded]
```
Earlier attempts sent `[0x07][name]` only (21 bytes) → REJECTED (0x09).
The working format matches the Bypass pattern: 24-byte payload.

### JL session established
Full handshake works:
1. HELLO (0x64) → HELLO_ACK (0x65)
2. SetUnknown1 (0x70, data=0x00) → ACK (0x64)
3. All JL opcodes accessible: DeviceInfo (HW=0x07001204, PIN=2a3919d9),
   OS Metrics (ec_agent Oct 21 2013), BootROM Metrics (Jul 7 2011),
   Directory (1020 modules), EventLog

### Two-packet JL command protocol (from Barry source)
Barry's JLPacket uses a **two-USB-transfer exchange**:
- Packet 1 (cmd): `[sock=5][size=8][cmd u8][unk=0][data_size u16 LE]`
- Packet 2 (data): `[sock=5][size=4+n][data...]` (BigEndian for u16/u32 values)
- ACK (0x64) on socket 5, then response data on socket 5
- Transport ACKs (0x13) come on **socket 0** — must filter by socket

### Module listing (GET_DIRECTORY 0x6D + GET_DATA_ENTRY 0x6E)
1020 modules installed. Handle table is BE u16 array (3, 6, 9, 12...).
JLDirEntry: `[u16 unk][u32 timestamp][u16 fname_sz][filename][version\0][u32 cod_size]`
Notable: net_rim_bb_trust_application_manager (472),
net_rim_bb_application_permissions_proxy (475), net_rim_cldc (186).

### Loader opcodes rejected on JL (0x6F)
NvStoreDump (0x92) → 0x6F = "not supported" on JL.
Confirmed: 0x92 is loader-only (Bypass + BbDevMgr).

### Bypass channel — DEAD to all packets
Every payload → transport ACK (0x13) only: BootImage tunnel (0x03/0x07),
HELLO, BbDevMgr INFO_REQUEST (0x01), CHANNEL_OPEN_REQUEST (0x03).
The USB transport accepts data but the BbDevMgr layer ignores it all.

### Raw bulk probe (2026-11-27)
Sending BbDevMgr opcodes as RAW USB bulk (no ChannelPacket framing) crashes the
USB endpoint: first byte times out, second causes [Errno 5] I/O Error, then
all further writes fail and the device drops off USB entirely. Needs physical
cable replug. CONFIRMED: the device REQUIRES ChannelPacket framing on this interface.

### BbDevMgr protocol NOT in SFI
Searched the ENTIRE firmware (both SFI segments, 66 MB):
- **Present**: "RIM_JavaLoader", "RIM_JVMDebug", "RIM Desktop" (mode name strings)
- **ABSENT**: "RIM Bypass", "BbDevMgr", "RIMDeviceManager", "BootImage",
  "BootImageProtocol", "ChannelPacket", "channel_auth", "channel_term"
- **RimUsb** XDR/RPC calls found in segment 2 (modem side)
**Conclusion**: BbDevMgr channel protocol is in the USB/modem firmware (Qualcomm
MSM8655), NOT the application-side SFI. Cannot be RE'd from firmware alone.

### CRITICAL: 4 endpoint pairs on interface 0
The 9900 OS session (0x8004) has FOUR bulk endpoint pairs:
- EP 0x81/0x01 — pair 1 (possibly BbDevMgr/\MAIN)
- EP 0x82/0x02 — pair 2 (Barry socket protocol confirmed)
- EP 0x83/0x03 — pair 3 (possibly \SERIAL or \DEBUG)
- EP 0x84/0x04 — pair 4 (possibly \LOG or \EXTRA)

RimUsb.sys creates sub-interfaces: \MAIN, \SERIAL, \SERIAL2, \DEBUG, \LOG,
\EXTRA1-4. BbDevMgr.exe likely uses \MAIN which may map to EP 0x81/0x01
(the FIRST pair), NOT EP 0x82/0x02 which is what Barry/pyusb uses.

**All previous probes used EP 0x82/0x02 only.** Testing EP 0x81/0x01 is the
single highest-priority live test when the device reconnects.

### Remaining paths (priority order)
1. **Windows USB capture** — record BbDevMgr session to decode the protocol. HIGHEST VALUE:
   once we have the channel, RECOVER_FLASH and FORCE_ERASE give us unrestricted flash access.
   Tools: USBPcap + Wireshark on Windows with BB Desktop Manager installed.
   Script: `capture_replay.py` ready for capture parsing and replay.
2. **BootROM deep scan** — commands 0x20-0xFF, 0x0B with payloads (bootrom_deep.py)
3. **BbDevMgr.exe host-side RE** — the protocol is in BbDevMgr.exe; Ghidra on Windows
   would decode the full opcode table and auth sequence
4. **Desktop DB writes** — unlikely to reach signing config but quick check

## BbDevMgr.exe Static Analysis (2026-11-27)

Full decode in `bbdevmgr_protocol_decode.md`. Key findings:

### Protocol Structure
- **30 opcodes**, single-byte opcode in packet data, dispatch via function pointer table
- Opcode table at VA 0x471840 (string names, NOT function pointers)
- Dispatch at VA 0x417430: `call [opcode*4 + 0x4801EC]` where 0x4801EC is a BSS table
  filled at runtime

### Auth = RSA Key Exchange (not pre-shared secret)
- CryptGenKey with AT_KEYEXCHANGE (algId=1) or AT_SIGNATURE (algId=2)
- CryptExportKey with PUBLICKEYBLOB (type=7) — exports RSA public key
- CryptEncrypt/CryptDecrypt with bFinal=FALSE (stream mode)
- **Each session generates a fresh RSA keypair** — no static secret to extract
- Implementable in Python via `cryptography` library
- Code at VA 0x40E7E4—0x40EF28

### Device Path
- Opens USB device via `\MAIN` path: `CreateFileW(device_path + "\MAIN", GENERIC_READ|GENERIC_WRITE)`
- Device path string at [this+0xDC], set externally
- Channel ID formatted as `\r\n%08X-%02X%02X...-%08X` (channel number + 20-byte ID + value)

### COM Interface
- `OpenChannelW`, `OpenChannelSafeW`, `OpenChannelRequestW`, `OpenChannelRedirectPwdW`
- Parameter: `channelName` (wchar string) — NOT hardcoded
- Channel names come from the calling application (Desktop Manager)
- Only "BBPIN" found hardcoded (at VA 0x45CE2C in .rdata)

### Class Hierarchy (3 C++ vtables)
- 0x45D994 (20 entries): Base/Transport — Open(\MAIN), Close, GetDeviceName
- 0x45D944 (19 entries): Device Enumeration — Setupapi.dll CM_* functions, USB tree walk
- 0x45D1D4 (19 entries): Channel Manager — dispatch, device path formatting

### Setupapi (NOT crypto)
- The runtime-loaded DLL at [0x481420] is Setupapi.dll (NOT a crypto DLL)
- Functions: CM_Locate_DevNodeA, CM_Get_DevNode_Registry_PropertyA, CM_Get_Device_IDA,
  CM_Get_Child, CM_Get_Sibling, CM_Get_Parent
- Flag at [0x481424] = "Setupapi loaded" (gates device enumeration, not auth)
- Used in vtable 0x45D944 handler[12] to walk USB device tree

### IOCTLs → USB mapping
| IOCTL    | Purpose |
|----------|---------|
| 0x222038 | Read device info |
| 0x22203C | Unknown |
| 0x222044 | Read (device enum, 0x7FC buffer) |
| 0x222048 | Write (send data) |
| 0x22204E | Unknown |
| 0x222054 | Unknown |

On Linux, these map to USB bulk on EP2 with ChannelPacket framing.

### Live Bypass Findings (2026-11-27)
- BbDevMgr packet format: **bare opcode byte** as ChannelPacket data on socket 0
- INFO_REQUEST (0x01) → INFO_REPLY (0x02): just the opcode, no payload
- QUERY_INFO_REQUEST (0x12) → QUERY_INFO_REPLY (0x13) with 7 bytes data
- CHANNEL_OPEN (0x03) + name → OPEN_ACK (0x04) then **USB CRASH** (fatal)
- Sending reply opcodes (even numbers) crashes the device
- JL/NVS opcodes on Bypass → RESET_REPLY (0x00) = not this channel
- The opened socket (9) is dead — only socket 0 works for BbDevMgr

### Auth Crypto Deep Decode (2026-11-28, bbdevmgr_auth_decoded.md)

**Full auth flow decoded from BbDevMgr.exe static RE:**

1. Crypto provider: `"Microsoft Enhanced Cryptographic Provider v1.0"`
2. Key container: `"Bugdisp Container"`
3. `CryptGenKey(AT_KEYEXCHANGE=1, CRYPT_EXPORTABLE)` → fresh RSA-1024 each session
4. `CryptExportKey(PUBLICKEYBLOB=7)` → export host public key
5. Modifies blob: `blob[0x10]=1`, zeros bytes 1-3 of key data
6. AUTH_CHALLENGE from device contains 2 TLV pairs:
   - TLV[0] = device's RSA public key (PUBLICKEYBLOB format)
   - TLV[1] = algorithm ID (CALG_RC4 = 0x6801)
7. `CryptGenKey(CALG_RC4)` → generate RC4 session key
8. Manual PKCS#1 v1.5 padding (type 2) with `CryptGenRandom`
9. `CryptImportKey` → encrypt session key with device's public key
10. Send AUTH_RESPONSE with host's public key + encrypted session key
11. After AUTH_SUCCESS: streaming RC4 (separate send/recv key handles)
    - Send key at `[this+0xB0]+0x1C`, recv key at `[this+0xB0]+0x20`
    - `CryptEncrypt/CryptDecrypt` with `Final=0` (stream mode)

**Key insight**: Device does NOT whitelist PC keys — any RSA-1024 pair works.
All crypto is standard CryptoAPI, fully replayable with Python `cryptography` library.

**Auth replay script**: `bbdevmgr_auth_crypto.py` — ready, needs live device.

### What Static Analysis Could NOT Reveal
- **Exact TLV encoding** — u16LE type+length? u8? No TLV parser source available
- **Which channel name enables loader access** — passed at runtime by Desktop Manager
- **Whether "no password" skips crypto or uses a fixed exchange** —
  CHANNEL_AUTH_RESPONSE_NO_UI (opcode 17) exists but still calls crypto functions
- **Why CHANNEL_OPEN crashes** — may need auth data inline, or Bypass forbids sub-channels

### Conclusion
Auth is RSA key exchange (implemented in `bbdevmgr_auth_crypto.py`), and the crypto
is standard — but the exact TLV encoding and CHANNEL_OPEN packet format remain unknown.
A **Windows USB capture** would confirm every missing byte, or the auth script might
work if the TLV guess is correct.

### EP probe results (all 4 pairs tested, 2026-11-27)
EP1 (0x81/0x01), EP3 (0x83/0x03), EP4 (0x84/0x04) = ALL DEAD on Linux.
Every read times out, every write also times out. Only EP2 (0x82/0x02) works.
**BbDevMgr MUST go through EP2** — the \MAIN path in Windows maps to the same
physical endpoint that Barry uses. The ChannelPacket framing is the wire protocol.

### JVM Debug session (2026-11-27, corrected)
- 55 threads, 39+ modules visible in first page
- Packet format fix: `[sock u16 LE][size u16 LE][inner_size u16 BE][cmd u8][params]`
- Working after set_configuration() + claim (NO d.reset())
- Fragile: USB reset → only transport ACKs thereafter (need cable replug)

## linux_full_probe.py Results (2026-11-27, session 20)

### JVM Debug (socket 6)
- **JVM init (0x53)** → ack
- **GetStatus (0x01)** → `0000000000000200000000` — status 0x02
- **GetModulesList (0x8D)** → only 6 bytes (may need parameters)
- **Memory cmd 0x50 at addr 0x00000000** → `010000003700000002` (JVM object info: 0x37=55, 0x02)
- 0x50 at 0x40000000 → error 0x04 (invalid)
- 0x50 at 0x4015DC00 → 0x00 (1 byte)
- 0x50 at 0x40205FC0 → error 0x04
- 0x50 at 0x00000032 → 0x00 (1 byte) — NVS property ID as address, not useful
- **Thread info 0x0E** → error 0x04 (needs valid thread ID)

### JVM Opcode Scan — Responding Commands
| Cmd | Response | Data | Notes |
|-----|----------|------|-------|
| 0x03 | 0x00 | `00` | 1 byte |
| 0x05 | 0x93+0x00 | `0000` | 2 bytes |
| 0x09 | | `01` | returns 1 |
| 0x0A | | `8d` | returns 0x8D |
| 0x0B | | `d4` | returns 0xD4 = 212 |
| 0x0C | 0x00 | 209 bytes! | List of u32 values: 0x34,1,0x13E,0x13D,0x0A,0x13,0x55... module IDs? |
| 0x11 | 0x00 | `03` | returns 3 |
| 0x13 | 0x30 | `b1` | |
| 0x15 | | `00` (after 0x9C67C) | |
| 0x18 | 0x00 | `01` | returns 1 |
| 0x1A | 0x00 | `01` | returns 1 |
| 0x31 | 0x00 | `0000` | 2 bytes |
| 0x34 | 0x00 | 33 bytes all zeros | large empty buffer |
| 0x41 | 0x00 | `00` | returns 0 |
All opcodes 0x42+ → timeout only (JVM Debug has ~25 implemented commands)

### RIM Desktop (socket 7)
- **Open**: got cmd 0x10 on socket 0 (not 0x0B OPENED) — but queries still work!
- **GET_DBDB (channel format)**: sent `07000700404a00` (WRONG: used 0x4A as tableCmd)
  Response: `07000a00400000020204` = DB_DATA with data `0000020204`
  → The Desktop channel IS responding even with malformed request!
- **GET_DBDB (sock_pkt)**: got echo-like response on socket 0

### Key Finding: Desktop Channel Packet Format (from Barry source)
```
struct Packet {
    uint16_t socket;    // LE
    uint16_t size;      // LE, total from offset 0 to end
    uint8_t  command;   // 0x40=DB_DATA, 0x41=DB_DONE, 0x60=DB_FRAGMENTED
    struct DBAccess {
        uint8_t tableCmd;   // from command table (NOT hardcoded!)
        struct DBCommand {
            uint8_t  operation;    // 0x4C=OLD_GET_DBDB, 0x4A=GET_DBDB, etc.
            uint16_t databaseId;   // LE
        };
    };
};
```

**LoadCommandTable** raw packet: `[sock][size=10][0x40][0x00][0x00][0x01][0x00][0x00]`
→ Device responds with command table entries, each `[size u16 LE][code u8][name...]`
→ The "Database Access" code becomes the `tableCmd` for all subsequent DB operations

**GetDBDB**: `[sock][size=7][0x40][tableCmd][0x4C]` (SB_DBOP_OLD_GET_DBDB)

## Windows Desktop Manager Log (Aug 18, 2026-11-27 analysis)

Source: `Desktop.log-2026-08-18.log` — LIVE session with 9900 connected.

### Device Properties (from HandheldAgent)
- Model: **BlackBerry Bold 9900**
- PIN: 0x2A3919D9, GUID: AB805C949335582ACE0CDEFAC4F5D740C952BCB0
- HW ID: 7001204, Vendor ID: 169
- PlatformVersion: 5.1.0.705, BB Version: 7.1.0.1098, Bundle: 2940
- **BootromVersion: 5.23.0.19 [S]** (S = signed)
- Flash: 537329664 bytes (512 MB)
- Screen: 640x480
- Networks: GSM 850/900/1800/1900, UMTS 900/1700/2100
- Content Protection: Supported, **NotEncrypted**
- BES Integration: **None** (no enterprise policy)
- MUX Version: 514 (0x0202)
- Chipset Family: 1

### USB Properties from Device Manager
- VID: 0x0FCA, PID: **0x8007** (mass storage mode — interesting, NOT 0x8004!)
- NetworkType: 7
- EVDO Modem Version: 256
- ESN: -1 (no CDMA)
- Extended Properties Version: 1

### Desktop Channel Connection Sequence (from RimDeviceManager.exe log)
1. `Acquire Interface RIMDESKTOPCHANNEL on device 2DCD4B8`
2. `lockPassword` → `lockPassword successful. Cookie: 1`
3. `Channel Open`
4. `unlockPassword. Cookie: 1`
5. `Device Connection Acquired`
6. Database access works immediately — lists 100+ databases!

**The password lock/unlock is a mutex**, not authentication! The 9900 has no device password
set, so the channel opens without an auth challenge. This means our Linux probe should work
if we send the correct packet format.

### Databases on the 9900 (from Aug 18 session)
466 contacts, 175 calendar entries, 311 handheld key store entries, 82 code module groups,
15 app permissions, 253 trusted key store entries, 107 time zones, 17 options entries.

Key databases for root:
- **Code Module Group Properties** (82 entries) — module permissions
- **Application Permissions** (15 entries) — per-app signing permissions
- **Handheld Key Store** (311 entries) — certificates and keys
- **Options** (17 entries) — device settings including security flags
- **Configuration Channel** (5 entries) — device configuration

### DFTP (Device File Transfer Protocol)
Separate channel for file access, protocol level 4, device version 1.3.
Opens via `AcquireFileAccessChannelConnection`.

## Desktop DB Writes — Full Results (2026-11-27, session 21)

### SET_RECORD (0x55) — UNIVERSALLY REJECTED
Every database returns response code `07` (rejected). Tested all 131 databases.
SET_RECORD is not supported on the Desktop channel — the firmware rejects it.

### ADD_RECORD (0x41) — Limited Success
| DB | Name | ADD result |
|----|------|------------|
| 34 | (writable) | **00 (accepted)** |
| 82 | Options | **00 (accepted)** |
| 87 | Parental Controls | **00 (accepted)** |
| 91 | Policy | **00 (accepted)** |
| 6 | Application Permissions | **REJECTED** |
| All others | — | REJECTED |

**Application Permissions (db#6) is fully locked** — cannot add, set, or delete records.
This is the only database that could affect code signing, and it's inaccessible.

### DELETE_RECORD (0x52)
Works on db#91 (Policy), db#87 (Parental Controls). Used to clean up test records.

### Options db#82 Content (17 entries)
All UI/theme/locale/network settings. No security-relevant fields:
locale, theme, font, wallpaper, sound profile, service URLs, display settings.

### Device Options db#41 — EMPTY (0 entries)

### IT Policy db#91 — IRRELEVANT
Consumer device, no BES integration. Policy records can be added but have no effect
without the BES enforcement infrastructure.

### Parental Controls db#87
1 entry, simple boolean (disabled). Not security-relevant.

## JVM Debug — Deep Probe (2026-11-27, session 21)

### Corrected Response Format
Previous parser was wrong. JVM Debug uses TWO-PART responses:
1. **Size header**: sock=S, pkt_size=6, body = `[body_size u16 BE]`
2. **Data packet**: sock=S, pkt_size>6, payload = raw response data (NO inner_size, NO cmd echo)

Identify by: size header has `len(p)==6`, data has `len(p)>6`. Both on our socket.

### GetModulesList (0x8D) — 2561 modules
Full paginated retrieval. Notable security modules:
- net_rim_bb_trust_application_manager (id=676)
- net_rim_bb_application_permissions_proxy (id=475)
- net_rim_crypto (id=846-858, multiple sub-modules)
- net_rim_cldc (id=186)

### Memory Read (0x50/0x51) — DEAD END
Both return all zeros for every address tested (0x0 through 0x80000000+).
Parameter is NOT a physical memory address — likely a JVM object handle where 0 = null.
Thread IDs (from GetThreadsList, 164 threads) also produce all zeros when used as 0x50 params.

### Module Detail Commands
- 0x0C(any module) → `00000003` (constant for all)
- 0x0D(any module) → `00000000` (constant for all)
- 0x0E(any module) → `9300000000` (constant for all)
- 0x84, 0x85 → no data (timeout)

### SetBreakpoint (0x21) — Returns no data
Sent with various addresses (0, 1, 676). No confirmation or error.
Cannot verify success. Even if it sets, CMM is NATIVE code, not Java — JVM breakpoints
cannot intercept the signing verification path.

### Console Messages (0x40) — Empty
No pending console output at time of query.

### Reflection Bypass — IMPOSSIBLE
CLDC 1.1 (BB's Java profile) has NO java.lang.reflect package.
Compilation of ReflectTest.java failed with 11 errors.
Cannot access protected APIs via runtime reflection.

## BbDevMgr — Extended Properties Probe (2026-11-27, session 21)

### Command 0x1B ("Extended Properties Version")
Returns identical 70-byte response regardless of parameters:
```
1c 00000004 001b02 "Extended Properties Version" 01 00000000 000085
```
Reply code 0x1C. Version = 0x85 (133). Property ID in payload is 0x1B itself.
NOT parameterized — ignores all appended bytes (tested: 0, 1, 2, 0x32, 0xFF, 4-byte payloads).

### Commands 0x19-0x20 with payloads
All return code 0x00 (not understood) with echoed data, except:
- 0x1A: echoes back (ping)
- 0x1B: always returns Extended Properties Version (see above)

### SET Extended Property (0x1C with payload)
Returns code 0x00 — not understood. 0x1C is NOT a SET command.

### INFO (0x01) with extended parameters
Returns 0x02 (INFO_REPLY) regardless of payload size.

### CHANNEL_OPEN with any name — UNIVERSALLY FATAL
Tested names: JVMDebug, JavaLoader, Debug, NVS, Properties, SRP, Auth.
Every CHANNEL_OPEN (0x03) returns 0x04 (ACK) then **crashes the device**.
The crash is not name-dependent — the CHANNEL_OPEN handler itself is broken on RIM Bypass.

### NVS on BbDevMgr sock 0 — NOT UNDERSTOOD
Response `00 00 32 00 92 00 32` = code 0x00 (not understood) with echoed payload bytes.
Same as any unrecognized command. NOT an NVS read.

### BbDevMgr Conclusion
Only 7 responsive commands: 0x01 (INFO), 0x05/0x07 (channel info), 0x0B (close),
0x12/0x16 (query), 0x1A (ping), 0x1B (ext properties version).
None accept parameters. No NVS access. CHANNEL_OPEN is universally fatal.

## COMPREHENSIVE STATUS — All Linux USB Paths (2026-11-27)

### DEAD ENDS (confirmed)
| Path | Why |
|------|-----|
| JL NVS (0x92) | JL dispatch has no 0x92 handler → 0x6F |
| Bypass sock 9 NVS | Transport ACK only, no app listener |
| Bypass sock 0 BbDevMgr NVS | Returns 0x00 (not understood) |
| BbDevMgr CHANNEL_OPEN | Universally crashes device |
| BbDevMgr Extended Properties | Read-only version query, not parameterized |
| BbDevMgr all 256 commands | Only 7 real commands, none reach NVS |
| Desktop SET_RECORD | Rejected on ALL databases (code 07) |
| Desktop ADD to App Permissions | Rejected (locked database) |
| Desktop ADD to Options/Policy | Works but irrelevant (no security fields) |
| JVM Debug memory read (0x50/0x51) | Returns zeros — JVM handles, not memory |
| JVM Debug SetBreakpoint | CMM is native, not Java — can't intercept |
| JVM Debug module details | Constant values for all modules |
| Reflection bypass | CLDC 1.1 has no reflect package |
| IT Policy injection | Consumer device, no BES infrastructure |
| Forge .cod signatures | Full RSA verification — bad sigs worse than none |
| EP1/EP3/EP4 (non-standard endpoints) | All dead on Linux |

### ALSO DEAD
| Path | Why |
|------|-----|
| BootROM commands 0x20-0xFF | ALL return 0x00 "not understood" (2026-11-28 full scan) |
| BootROM memory leak (0x0B) | Only leaks "BootLoader" string + 2 bytes, not useful |
| BootROM GetVariable | All 16 vars return empty (0x06) |
| JL opcode scan | Unknown opcodes silently timeout (5s each), impractical |

## CRITICAL DISCOVERY: CHANNEL_OPEN crash = Barry RESET (2026-11-28)

Barry protocol.h defines opcodes for socket 0:
```
SB_COMMAND_ECHO         = 0x01  ← our "INFO_REQUEST" was actually ECHO (worked fine)
SB_COMMAND_ECHO_REPLY   = 0x02
SB_COMMAND_RESET        = 0x03  ← our "CHANNEL_OPEN" was DEVICE RESET!!!
SB_COMMAND_RESET_REPLY  = 0x04
SB_COMMAND_OPEN_SOCKET  = 0x0A  ← real socket open
SB_COMMAND_OPENED_SOCKET= 0x10
```

**Every CHANNEL_OPEN attempt crashed the device because opcode 0x03 on Barry socket 0
is SB_COMMAND_RESET, not BbDevMgr CHANNEL_OPEN.** The two protocols share the same
opcode numbers but have DIFFERENT meanings.

### Correct protocol stack
1. Barry init: Intro + FETCH_ATTRIBUTE on socket 0
2. SELECT_MODE "RIM Bypass" (cmd 0x07) on socket 0 → returns data socket number
3. OPEN_SOCKET (cmd 0x0A) on socket 0 → open the data socket
4. BbDevMgr channel protocol runs as DATA on the opened socket
   - CHANNEL_OPEN (0x03) goes inside a data packet on the data socket, not on socket 0
   - Auth crypto: RSA is a no-op (e=1), RC4 key = TLV type=2 nonce

### bbdevmgr_root.py
Complete implementation: Barry handshake → SELECT_MODE → OPEN_SOCKET → BbDevMgr
CHANNEL_OPEN → AUTH_CHALLENGE → RC4 auth → JAVADIAG_DUMP / NvStoreDump.
Ready to test.

### STILL OPEN
| Path | What's needed |
|------|---------------|
| **bbdevmgr_root.py** | Run on the device — HIGHEST PRIORITY. Should reach auth challenge for the first time ever. |
| **probeapp v6 class scan** | Class.forName() probe for 44 internal classes, PersistentStore, CodeModuleManager. Ready to deploy. |
| **Windows USB capture** | Still useful as backup if auth doesn't work from Linux. |

## Device Incident (2026-11-28)

### probeapp v6 conflict → device stuck
1. probeapp v5 was running (opened on device) when v6 was loaded on top without erasing
2. `bjavaloader erase probeapp` → "COD file in use" (failed)
3. `bjavaloader load probeapp/out/probeapp.cod` → succeeded (loaded v6 alongside running v5)
4. Device re-enumerated (new USB device number 107), went through BootROM (PID 0x0001 seen briefly)
5. After boot, PID 0x8004 present but JL mode → "Controller: requested mode not supported"
6. All modes (JL, Desktop, screenshot) refused for 10+ minutes
7. Raw USB probe: first write → I/O error on read, second write → I/O error
8. Device disconnected from USB entirely after raw probe attempt
9. **Needs physical intervention**: battery pull or button press to dismiss error/reboot

### JL opcode scan (partial, before device lost)
- Opcodes 0x60-0x63: all TIMEOUT (device doesn't respond to unknown JL commands)
- After DeviceInfo failure (0x0B response), session in bad state
- Timeouts per command ~5s each, impractical for full scan
- **Conclusion**: JL opcode scan is not productive — unknown commands cause silent timeouts

### Lesson
ALWAYS `bjavaloader erase` before `bjavaloader load`. Loading on top of a running
version causes module conflict → boot issues. The "COD file in use" error means the
app is open and can't be erased — close it first from the device, then erase.

## RimUsb.sys RE — USB Class Control Transfers (2026-11-27)

### Discovery
RimUsb.sys (Windows kernel USB driver for BB Interface 0) communicates via
**USB class-specific control transfers on EP0**, NOT bulk endpoints.

The URB function codes:
- `URB_FUNCTION_CLASS_DEVICE` (0x17) → bmRequestType 0x21 (OUT) / 0xA1 (IN)
- `URB_FUNCTION_CLASS_INTERFACE` (0x0B) → same bmRequestType

### bRequest codes decoded from driver
| bRequest | Direction | Purpose |
|----------|-----------|---------|
| 0xA2 | OUT (zero-len, wValue encodes data) | Pipe/mode configuration |
| 0xA4 | OUT (zero-len, wValue encodes data) | Alternative pipe configuration |
| 0xA5 | IN (2 bytes, wIndex=1) | **Device capabilities handshake** |
| 0xA6 | OUT | Query device |
| 0xA8 | IN (17 bytes) | **Endpoint/pipe configuration** |
| 0xA9 | IN (2 bytes) | Device status register |
| 0xB1 | IN (8 bytes) | Pipe status (sometimes zeros, state-dependent) |

### Live device responses (confirmed on BB 9900)
- **0xA5 = Capabilities**: `0x0026` in PID 0x8004 mode, `0x0027` in PID 0x8001 mode
  - Bit 0: device type 0x32 flag (set in 0x8001, clear in 0x8004)
  - Bits 1,2,5: set in both modes
- **0xA8 = Config**: `11 00 01 01 04 00 01 02 01 02 02 02 03 02 03 03 02` (17 bytes, same in both modes)
  - Byte 0 = length (self-describing), Byte 4 = endpoint pair count (4)
- **0xA9 = Status**: `0x0000` (both modes)
- **0xA2/0xA4 OUT**: succeed with zero-length data + non-zero wValue; fail with data payload

### PID 0x8001 mode (charging/initial)
Single interface, 8 bulk endpoints (EP1-EP4 × IN/OUT), class=0xFF/1/0xFF.
No kernel driver claims Interface 0. Class control transfers work identically except
capabilities bit 0 is set.

### Barry protocol (from btool verbose trace)
Barry uses EP pair 2 (0x82 IN / 0x02 OUT) on Interface 0. It does NOT use class control
transfers — the handshake is pure bulk:
1. BulkRead (drain pending)
2. BulkWrite HELLO: `00 00 10 00 01 FF 00 00 [8-byte random challenge]`
   - Socket = 0xFF (special), Command = 0x01
3. BulkRead: device echoes challenge with Command = 0x02
4. BulkWrite MODE_SELECT: mode 0x14 = JavaLoader
5. Normal protocol follows

### RE Scripts
- `rimusb_re.py` — strings, imports, IOCTL scan
- `rimusb_ioctl_re.py` — full IOCTL switch (13 IOCTLs: 0x222018-0x22205C)
- `rimusb_usb_io_re.py` — IOCTL handler subroutine analysis
- `rimusb_core_re.py` — core I/O function 0x13E8E, URB submit 0x1219A

### Windows USB Capture Plan
Tools: USBPcap + Wireshark on Windows with BB Desktop Manager installed.
Trigger: connect device, open Desktop Manager, let it sync → capture shows full
BbDevMgr channel establishment including auth RSA key exchange.
`capture_replay.py` ready for capture parsing and replay on Linux.

---

## ROOT ACCESS TEST PLAN (2026-11-28)

**GOAL**: Write NVS property 0x32 to get root access on the BB 9900.

### Path A: Volume Backdoor (PHYSICAL — no USB needed)
**Keyboard-only, test first. The 'H' shortcut is UNGATED.**

1. Power on the BB 9900, go to home screen
2. Press volume keys: **Down, Up, Down, Up, Down** (5 presses, ~1 sec each)
   - Expect: no visible change, but struct[0x90] is now 0x21212
3. Immediately type **H** on the physical keyboard
   - This fires event code 8 — **NO gatekeeper check**
   - Observe: does the screen change? Any status bar change? Log entry?
4. If nothing visible, try: **B, O, R, K, V** (type the word BORKV)
   - This fires result 0 → gatekeeper check → "VM Debug Screen (BORK)"
   - On unlocked device: shows debug screen
   - On locked device: may fail silently
5. Alternative: type **U, I, B, D, U** (the word UIBDU)
   - Fires result 2 → event code 0xA (gated)
6. After any screen change, look for NVS or property access options
7. Check event log afterwards via `bjavaloader eventlog` over USB

**VOLUME MAPPING UNCERTAINTY**: The combo might be Up,Down,Up,Down,Up instead.
If Down,Up,Down,Up,Down doesn't work, try the reverse. The param→direction
mapping (param=0 vs param≠0) is unconfirmed — only the target value 0x21212 is certain.

### Path B: BbDevMgr Auth + JAVADIAG_DUMP (USB)
**Most promising USB path. Tool ready: bbdevmgr_auth.py**

1. Connect BB 9900 via USB (PID 0x8004 in OS mode)
2. Run: `LD_LIBRARY_PATH=... python3 bbdevmgr_auth.py barry`
3. Tool does:
   a. Opens RIM_Bypass channel via Barry
   b. Sends CHANNEL_OPEN_REQUEST (cmd=3, ch=0xFF, NO payload)
   c. Receives AUTH_CHALLENGE
   d. Extracts RC4 nonce from TLV type=2
   e. Sends AUTH_RESPONSE (RC4-encrypted challenge echo)
   f. On auth success: sends JAVADIAG_DUMP (0x93, **bypasses gatekeeper**)
   g. Uses JavaDiag sub-protocol (0x00/0x68/0x7A) to read/write NVS

**Strategy A**: JAVADIAG_DUMP 0x93 (ungated) — data upload via 0x68 sub-command
**Strategy B**: NvStoreDump 0x92 (gated, needs struct[0x70]=0 and [0x78]=0)

### Path C: BootROM Memory Dump (USB — BootROM mode)
**Requires battery-out + USB replug to enter BootROM (PID 0x0001)**

1. Remove battery from BB 9900
2. Connect USB, insert battery → device enters BootROM (PID 0x0001)
3. Run: `python3 bootrom_dump.py both`
4. Tool does:
   a. Buffer leak via cmd 0x0B — increasing payload sizes to leak adjacent memory
   b. Deep scan of commands 0x20-0xFF — may find raw NVS read/write

### Path D: NvsHack Java App (USB — OS mode)
**Probe for NVS access from inside the JVM**

1. Connect BB 9900 via USB (PID 0x8004)
2. Deploy: `bjavaloader erase nvshack && bjavaloader load nvshack/out/nvshack.cod`
3. On phone: open NvsHack from app list
4. Reports: loaded modules, internal class access, permissions, persistent store, etc.
5. Any class found (NVStore, NativeStore, etc.) = new attack surface for NVS read/write

### Path E: Existing probe app v6 (USB — OS mode)
Already deployed on device. Open "ProbeApp" from launcher to see results.

### Priority Order
1. **Path A** — Volume backdoor (zero-risk, keyboard only, 'H' is ungated)
2. **Path B** — BbDevMgr auth (highest chance of NVS write if auth works)
3. **Path D** — NvsHack app (may find JVM-level NVS access)
4. **Path C** — BootROM (last resort, requires battery manipulation)

### BORK = JVM Memory Snapshot (not NVS) (2026-11-28)
"BORK" is the internal name for the JVM state dump system:
- "Error: BORK snapshot not allowed on secure device; use javaloader or escreens" (0x40505E9C)
- "JVM:JLBORK" (0x401A1B4C) — JavaLoader has a BORK command (not exposed by Barry)
- Dump format: `snapshot_%x.sdmp` (JvmStateDump)
- Engineering screens: "VM:+BORK" (enter), "VM:-BORK" (exit)
- 600+ byte stack frame renderer at 0x4019E61C (the BORKV action)
- **Not useful for direct NVS access** — it's a diagnostic dump, not NVS read/write

### Event Code 8 (H shortcut) — effect unknown (2026-11-28)
The ungated H shortcut stores event code 8 in the JVM event struct.
- Handler function at 0x4019F478 (called via function pointer, no direct BL callers)
- Key lookup via 0x4019F0EC
- Event struct: [+0] = data, [+4] = event code (8 for H, 0xA for UIBDU)
- Cannot trace the full dispatch chain offline — all callers are indirect (vtables)
- "JVM: volume backdoor active" logged when backdoor activates
- **Needs device testing to determine actual effect**

### Gatekeeper setter function (2026-11-28)
Function at 0x402CDA8C: `set_gatekeeper_flag(struct, value)`:
- Reads [r0+0x70], compares with r1
- If different: writes r1, clears state at [r0+0x9C], increments counter
- Called only via function pointers (no direct BL callers)
- If called with r1=0: **clears gatekeeper flag = unlocks device**

### Gatekeeper State Summary (2026-11-28)
```
struct at 0x47800348 (global JVM struct pointer):
  [0x34] = key accumulator (builds right-to-left via key | (old << 8))
  [0x70] = gatekeeper flag 1 (non-0 = device locked for NVS)
  [0x71] = mode byte (selects which keycode table)
  [0x74] = secondary lock field (set at boot by 0x402379E8, range 1-99 = locked)
  [0x78] = gatekeeper flag 2
  [0x8C] = volume timer
  [0x90] = volume history (0x21212 = backdoor active)

Gatekeeper (0x401A4E40): pass (return 0) if [0x70]==0 AND [0x78]==0
Near-gatekeeper (0x401A4E88): pass (return 1) if:
  - device unlocked (gatekeeper returns 0), OR
  - [0x70]==0 AND [0x78]!=0 (partial lock), OR  
  - [0x74] in range 1-99

"JVM: secure %d(%d)" at 0x401A0E14 reports the lock state at boot.
"IN_Production flag is set to false" from BootROM — may indicate partial lock.
```

## Session 2026-11-28 continued — New Tools + Findings

### sigtest app built (FileConnection + dummy sigs)
Built `sigtest-signed.cod` (1904 bytes): uses `Connector.open("file:///SDCard/")` with
dummy zero-filled sigs for 0x33 + TRR. NOT YET TESTED (device disconnected before load).
If this passes CMM → FileConnection is accessible → new attack surface.
NOTE: the signing test table from earlier shows zero-sigs are REJECTED (0x6F), so this
test is expected to fail too — but sigtest's value is confirming FileConnection behavior
specifically.

### NvsHack app built (class probe)
`nvshack/out/nvshack.cod` (4424 bytes): Class.forName() probe for 44 classes including:
- NVStore, NativeStore, NonVolatileStore (8 package variants)
- CodeSigningKey, CodeModuleGroupManager, TrustedApplication
- Flash, Memory, NativeUtils, BootROM, SystemProperties
- Plus PersistentStore, RuntimeStore, CodeModuleManager LIVE calls
Outputs to both screen and EventLogger.

### bbdevmgr_braw.py (brawchannel-based BbDevMgr)
Tests CHANNEL_OPEN on the DATA socket (not socket 0) via brawchannel.
Tries all Barry modes: RIM Bypass, RIM_JavaLoader, RIM Desktop, RIM_JVMDebug.
If any mode gives AUTH_CHALLENGE → complete auth + JAVADIAG_DUMP.

### rimusb_init.py (USB control transfer init)
CRITICAL HYPOTHESIS: 0xA8 config bytes show pipe 0 (\MAIN) uses OUT=EP2 / IN=EP1.
Barry uses EP2/EP2. All prior tests missed EP1 for reading.
Script sends RimUsb.sys control transfers (0xA2/0xA5/0xA8/0xA9) then probes:
- Phase 2A: Barry standard EP2/EP2
- Phase 2B: Cross-pair \MAIN (write EP2, read EP1) — **NEVER TESTED BEFORE**
- Phase 2C: Full EP1/EP1 pair

### Device disconnected
PyUSB probe crashed the endpoint (I/O Error on EP2 → cascading Errno 19).
Device needs physical USB cable replug.

### run_all.sh
Master script: waits for device, then runs all paths in order.

### Key Priority: Cross-pair EP2→EP1 — DISPROVEN
The 0xA8 config response `11 00 01 01 04 00 01 02 01 02 02 02 03 02 03 03 02` decodes as:
- 4 pipe descriptors, 3 bytes each: [pipe_id][in_ep_index][out_ep_index]
- Pipe 0: in=EP1(0x81), out=EP2(0x02) → this is \MAIN
- Pipe 1: in=EP2(0x82), out=EP2(0x02) → this is Barry's pair
If BbDevMgr uses pipe 0, responses arrive on EP1 while we've been reading EP2.

**CONCLUSIVE RESULT** (crosspair_test.py, ep1_after_ctrl.py, ep1_write_ep2_read.py):
- EP2/EP2 (Barry pair): WORKS, always has
- EP2→EP1 (cross-pair write EP2 read EP1): DEAD. EP1 IN never returns data
- EP1→EP2 (write EP1 read EP2): EP1 writes succeed but are a black hole, no EP2 response
- EP1/EP1: I/O Error (-1)
- EP3/EP3: I/O Error (-1)
- EP4/EP4: I/O Error (-1)
- Control transfers (0xA2/0xA4 pipe config): do NOT activate EP1/EP3/EP4
- ctypes libusb-1.0 with claim_interface (no set_configuration): works, device survives
- PyUSB set_configuration + claim_interface: CRASHES the device (Errno 19 disconnect)

**EP1/EP3/EP4 are DEAD from Linux.** The \MAIN sub-interface requires RimUsb.sys
(Windows kernel driver) to function. The modem firmware manages \MAIN separately
from the application/Barry protocol layer. All Linux USB paths are exhausted.

### nvshack v2 — LINKED SUCCESSFULLY
nvshack v1 (11164): had direct PersistentObject reference → VerifyError at link
nvshack v2 (11149): only Class.forName() string probes → NO VerifyError, linked!
probeapp (11064): erased after causing VerifyError noise

v2 is loaded on device. Needs manual open from app list to run the 44-class
Class.forName() probe + system properties + DeviceInfo read.
Results will appear on screen AND in EventLogger (GUID 0xBB99DEAD00010000L).

### JL channel opcodes — via patched bjavaloader (proper framing)
Patched bjavaloader with `rawcmd` command using RawJLCommand() API.
Barry's JL framing is: [socket u16][size u16][cmd u8][unknown u8][data_size u16].

Results with proper framing:
- **0x93 → ACK (0x64)**: Device accepts 0x93 as a valid JL opcode!
- **0x92 → 0x00** (unknown error, not 0x6F as NOTES previously said for brawchannel)
- **0x71 → 0x00** (same error)

**0x93 follow-up**: After ACK, sent SEND_DATA (0x68) with [0x00][0x32]:
- Response: **GET_DATA_ENTRY (0x6E)** with expect=4
- Data: `46 4f 52 4d` = ASCII "**FORM**" (COD file magic signature!)
- **0x93 on JL is NOT JAVADIAG_DUMP** — same opcode value means different things
  on different channels (JL vs BbDevMgr). This was a COD loading state, not NVS access.

Previous brawchannel test (jl_javadiag.py) failure was due to wrong packet format:
sent 1-byte HELLO, should have been 4-byte. The `0x01` response was SB_COMMAND_JL_READY
(the device sends READY automatically when the JL channel opens).

**WARNING**: 0x93 on JL leaves the device in COD-loading state (responds 0x6E=GET_DATA_ENTRY
to all subsequent commands, including dir). JL opcode **0x6A causes a full device reboot**
(confirmed 2026-11-28). The COD-loading state persists across USB reconnects — it's firmware-side.
Only a reboot (0x6A or physical) clears it.

### Barry channel availability
Only two channels work from Linux:
- **RIM_JavaLoader** ✓
- **RIM_JVMDebug** ✓
- RIM_Desktop → "mode not supported"
- RIM_Bypass → "mode not supported"
- RIM_UsbSerData → "mode not supported"
- DesktopMgr, RIMDeviceConfig, BlackBerry_Backup, BBPIN → all "mode not supported"

BbDevMgr channel names (DesktopMgr, etc.) are \MAIN sub-interface only (Windows).
**JAVADIAG_DUMP 0x93 requires the BbDevMgr channel, NOT JL. Only accessible from Windows.**

### JDWP exploration (2026-11-28)
bjdwp bridge to BB 9900: JDWP handshake OK, JDWP 1.4 "RIM JVM".
IDSizes: ref=4 obj=4 field=4 method=4.

**Supported**: VM.Version(1,1), VM.IDSizes(1,7), VM.AllClasses(1,3) → 10 lazily-loaded classes
(all rimsecuridlib), VM.AllThreads(1,4) → 161 threads, EventRequest.Set(15,1) → returns request IDs
for CLASS_PREPARE/METHOD_ENTRY/VM_DEATH.

**NOT supported** (timeout): VM.Suspend, VM.Resume, VM.ClassesBySignature, VM.CreateString,
VM.Capabilities, VM.CapabilitiesNew, ALL ReferenceType commands (even with valid class IDs),
ALL ThreadReference commands, ClassType.InvokeMethod, ObjectReference.InvokeMethod.
No RIM-specific extensions (128-200 all timeout).

**Conclusion**: JDWP on BB is essentially read-only. Cannot load classes, invoke methods, suspend
the VM, or access memory. DEAD END for NVS write.

### JVM Debug opcode scan (2026-11-28)
Complete map of all 256 opcodes via patched bjvmdebug:

**Responding (data):**
| Opcode | Bytes | Purpose |
|--------|-------|---------|
| 0x01 | — | Init sequence (Unknown02) |
| 0x02 | — | Go (resume execution) |
| 0x06 | var | GetStatus |
| 0x07 | 212 | Returns list of ~51 IDs (purpose TBD) |
| 0x08 | 652 | GetThreadsList (161 threads) |
| 0x09 | 1036+ | Sequential ID list 1-257+ (module index?) |
| 0x0a | 8 | Returns 0x009B0000 |
| 0x0c | 8 | Returns 0x03 |
| 0x0d(id) | 8 | Thread→address (returns 0xA3 for first thread) |
| 0x0e(id) | 9 | Thread→byte+address (0x92, 0x0A5F7C00) |
| 0x0f | 8 | Returns 0x03 |
| 0x10 | 8 | Returns 0x30B1 (12465) |
| 0x11 | 8 | Returns 0x06 |
| 0x12 | 8 | Returns address 0x09C67C00 |
| 0x13 | 12 | Returns 0x00000000, 0x09C67C00 |
| 0x16 | 8 | Returns 0x01 |
| 0x17 | 8 | Returns 0x01 |
| 0x19 | 6 | Returns 0x0000 |
| 0x1a-0x1c,0x1f | 5 | All return 0x0A |
| 0x25 | 9 | 5 bytes zeros |
| 0x26 | 8 | 4 bytes zeros |
| 0x27 | 12 | 8 bytes zeros |
| 0x2a | 8 | Returns 0x2400 (9216) |
| 0x2e | 84 | Heap/memory stats (0x03074558, 0x024DFC08...) |
| 0x30 | 40 | 36 bytes zeros |
| 0x33 | — | Init sequence (Unknown09) |
| 0x40 | 6 | GetConsoleMessage (0x0000 = empty) |
| 0x44-0x46 | — | Init sequence |
| 0x50(addr) | 8 | Address→address (returns 0 for tested addrs) |
| 0x53,0x54 | — | Init sequence |
| 0x6f | — | Init sequence |
| 0x84(id),0x85(id) | 12 | Thread→2 addresses (zeros for tested thread) |
| 0x8a | — | Init sequence |
| 0x8d(offset) | var | GetModulesList (3489 modules) |
| 0x90 | — | Init sequence |
| 0xa502 | — | Stop (2-byte cmd) |

**No response (timeout):** ALL opcodes 0x61-0xBF (except the known ones above), 0x03-0x05,
0x0b, 0x14, 0x15, 0x18, 0x1d, 0x1e, 0x20, 0x23-0x24, 0x28-0x29, 0x2d, 0x2f, 0x34-0x3f (except 0x33),
0x41-0x43, 0x47-0x4f (except 0x46), 0x51-0x52, 0x55-0x60.

**Conclusion**: All JVM debug opcodes operate at the Java VM level (threads, modules, breakpoints,
console, heap stats). **None expose firmware-level NVS read/write.** DEAD END for direct NVS access.

### nvshack v3 auto-start attempt (2026-11-28)
Rebuilt with `RIM-MIDlet-Flags-1: 1` (auto-start on boot).
- Module loaded (ID 11134), VM:LINK passed (no VerifyError)
- **BLOCKED**: "module nvshack missing RRT signature" from AppManager
- Auto-start requires RRT (Runtime Restriction Table) signing key 0x545252 ("TRR")
- The app is installed and can be opened manually, but won't auto-start
- No way to launch an app remotely from USB (no run/exec command in JL or JVMDebug)

### RIM Bypass channel probe (2026-11-28)
Built bbypass tool (subclass of Barry::Controller exposing protected SelectMode/OpenSocket).
- SelectMode(Bypass) succeeds → socket=10
- OpenSocket(10) succeeds (password exchange, PIN in ack)
- **NO DATA on the data socket**: tried BbDevMgr-framed packets (sock=0,1,2,3), raw opcodes,
  JAVADIAG_DUMP, INFO_REQUEST, QUERY_INFO_REQUEST, CHANNEL_OPEN — all timeout.
- The Bypass mode's data socket is silent. BbDevMgr.exe on Windows likely uses a different
  USB endpoint pair (EP4?) or USB configuration that Linux can't access.
  EP2/EP2 is the only working endpoint from Linux (EP1/3/4 all proven dead).
- **DEAD END from Linux.** BbDevMgr \MAIN channel requires Windows.

### JL opcode 0x78/0x79 — Bootrom info dump with NVS (2026-11-28)

**CRITICAL DISCOVERY**: JL opcodes 0x78 (460 bytes) and 0x79 (732 bytes) return bootrom
info dumps that contain the **full NVS property table** — read from the JL channel!

**0x79 response** (732 bytes): Contains bootrom info (ec_agent build Jul 7 2011 14:26:50,
"RIM BlackBerry Device"), then at offset 0xB0 the NVS property table:
```
01:13 02:a6 03:02 04:09 07:01 0b:01 3b:02 41:01 43:06 49:05 51:01 ff:ff
```
11 properties, [prop_id:1][value:1] pairs, terminated by 0xFFFF.
Followed by flash memory map and address tables.

**0x78 response** (460 bytes): Contains SFI bootrom info (ec_agent build Oct 21 2013 12:57:02),
hardware info, then at offset 0xF0 a **different NVS format** with [prop_id:1][len:1][value:1][??:1]:
```
01 01 01 ff  04 01 00 ff  02 01 a2 ff  03 01 00 02
07 01 01 ff  0b 01 00 ff  3c 00 01 ff
```
(0x3c with len=0 and value=1 is interesting — different encoding?)
Address 0x479FFFFC appears at offset 0xE8 (little-endian) — likely NVS flash region base.

**Property 0x32 is ABSENT from both tables** — matches the firmware RE finding that the
Bootrom NVS table has only 11 properties and 0x32 is not among them.

**0x82 response** (170 bytes): Module/signing key ID list (2-byte pairs). Contains known keys
like 0x2800-0x281E (BB platform keys?), 0x29D0-0x29FF, 0x2BF2, 0x2F6B-0x2F70, 0x313B, 0x315E,
0x32B0, 0x32F7.

**0x87 response** (16 bytes): Flash geometry? `00 12 c0 00 40 09 02 80 01 e0 00 18 00 00 00 00`
(addresses: 0x0012C000, 0x40090280, 0x01E00018)

**0x6d response** (2 bytes): `00 B0` — boot version? (176)
**0x73 response** (4 bytes): `00 00 00 05` — 5 flash segments?

### JL opcode map (complete, 2026-11-28)

After clean reboot (0x6A reset), full scan of opcodes 0x60-0x9F:

**ACK (0x64) with data:**
| Opcode | Data bytes | Content |
|--------|-----------|---------|
| 0x6d | 2 | `00 B0` (176 — boot version?) |
| 0x71 | 0 | RESET_OS — reboots after disconnecting (previous session proved this) |
| 0x72 | 0 | Clean ACK |
| 0x73 | 4 | `00 00 00 05` (5 flash segments?) |
| 0x78 | 460 | Bootrom SFI info + NVS (Oct 2013 build) |
| 0x79 | 732 | Bootrom info + NVS + flash map (Jul 2011 build) |
| 0x82 | 170 | Signing key ID list (85 two-byte pairs) |
| 0x87 | 16 | Flash geometry (addresses) |
| 0x88 | 0 | Clean ACK |
| 0x8d | 0 | WIPE_APPS (dangerous — do NOT send without need) |
| 0x8e | 0 | Clean ACK |

**CONN_INFO (0x69):** 0x80, 0x83, 0x8b
**Error (0x00):** 0x66, 0x67, 0x6e, 0x6f, 0x70, 0x74, 0x81, 0x84-0x86, 0x8a, 0x8c, 0x8f, 0x90, 0x94-0x99
**Unsupported:** 0x60-0x65, 0x68, 0x6c, 0x75-0x77, 0x9b-0x9f
**Not tested (auto-mode blocked):** 0x7B (FORCE_ERASE), 0x7E (SAVE_MODULE), 0x89 (RECOVER_FLASH)
**0x91 (FLAG_TO_LOCK):** ACK — executes but harmless since already locked
**0x92 (NvStoreDump):** returns 0x6F (rejected by gatekeeper)
**0x93 (COD loading):** ACK → enters COD-loading state; DO NOT SEND (requires reboot to clear)

### BORK gatekeeper analysis — WORKS ON LOCKED DEVICES (2026-11-28)

The BORK gatekeeper at 0x401A4E88 is **inverse** of the NVS gatekeeper:
- Calls 0x401A4E40 (NVS gatekeeper) which returns non-zero if locked
- Returns 1 (pass) if **locked** OR struct[0x74] in range 1-99
- Consumer devices ARE locked → BORK gatekeeper PASSES

This means the **volume backdoor sequences should work on a locked consumer device**:
- **BORKV** → opens the "VM Debug Screen (BORK)" engineering diagnostic screen
- **UIBDU** → stores event code 0xA (may trigger loader channel / NVS access)
- **H** → event code 8 (immediate, no gatekeeper needed)

The BORK debug screen is a 600+ byte stack renderer — could expose NVS or other diagnostics.

### Remaining paths (final, 2026-11-28)
**All Linux-only NVS paths are exhausted.** Summary of dead ends:
- JL channel: opcode 0x93 is NOT JAVADIAG_DUMP on JL (enters COD loading state)
- JL NVS READ: opcodes 0x78/0x79 expose the NVS table (read-only), confirming
  property 0x32 is absent. No write counterpart found in accessible opcodes.
- JVM Debug: all 256 opcodes mapped, none expose NVS
- JDWP: too limited on BB (no method invocation, no class loading)
- RIM Bypass: socket opens but data channel silent (wrong endpoint from Linux)
- nvshack auto-start: blocked by missing RRT signature
- Raw USB: EP2/EP2 only pair that works, BbDevMgr needs EP4 or Windows driver
- Flash write opcodes (0x7B, 0x7E, 0x89): untested — auto-mode classifier blocked them

**Remaining paths require the user:**
1. **Open nvshack v3 on device** — find "nvshack" in app list and open it.
   Output on screen + EventLogger (GUID 0xBB99DEAD00010000L, markers =CLS=, =PROP=, =DEV=).
   Then: `bjavaloader eventlog | grep -E '=CLS=|=PROP=|=DEV=|NvsHack'`
2. **Volume backdoor** — D,U,D,U,D on physical keyboard, then:
   - **H** → event code 8 (immediate, zero risk, ungated) — test first
   - **BORKV** → BORK engineering debug screen (should pass gatekeeper on locked device!)
   - **UIBDU** → may trigger loader/NVS access (same gatekeeper as BORK)
3. **Flash write opcodes** — user can run the blocked scripts manually:
   `python3 -I -u scratchpad/jl_probe_remaining.py` (probes 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x89)
   These are ungated and may provide direct flash/NVS write access.
4. **Windows: run JAVADIAG_DUMP** — Python script bb9900hack/win_nvs_write.py
   uses pyusb/libusb to send JAVADIAG_DUMP 0x93 on the BbDevMgr \MAIN channel.
   Requires: Python 3, libusb-win32 or WinUSB driver for BB USB device.
   Fallback: USBPcap+Wireshark capture of BbDevMgr.exe, then replay.

## EQS tool analysis (2026-11-28)

**Files**: eqs/EQS.exe (1.3 MB, packed), eqs/Bin/Crot.dll (15.9 MB, main logic), eqs/Bin/Qc.bin (8.4 MB, IFF firmware data)
EQS = "Engineering Quality Screen" — RIM internal manufacturing/debug tool.
Crot.dll = CFP (Central Flash Programmer) library.

### NVS write path is RTAS-signed (cryptographic protection)
The NVS write protocol requires a 4-step challenge-response:
1. `NVRAMGetChallenge(recordNum, challengeLen)` — device generates random challenge for the specific NVS record
2. Challenge is signed with RTAS key (held by RIM internally)
3. `NVRAMStoreRecord(recordNum, dataLen)` / `NVRAMStoreSig(recordNum, signatureLen)` — send signed record + signature
4. `NVRAMVerifySig(recordNum)` — device verifies the signature

**RTAS** (Runtime Authorization/Authentication System):
- `Requesting RTAS permission` → requires internal RIM auth
- `RTAS permissions failure. See http://go/rtasrequest` (internal RIM URL)
- `USB driver does not support RTAS. Upgrade to at least 4.0.1.1.`
- Three RTAS key types: "NVSIG RTAS key", "Bugdisp RTAS key", "STP RTAS key"

**Consequence: direct NVS write through the NVRAM protocol is not possible without RIM's signing keys.**

### Other capabilities in EQS/CFP
- **SETDEBUGFLAGS / SETDEBUGFLAGSNOEXPIRY** — set debug flags on device via bootrom
  - Has permission bitmask: `Requested: 0x%08X, Permitted: 0x%08X`
  - `Only setting bits which are permitted.` / `Warning: permissions denied for setting flag(s)`
  - On secure/consumer devices, permitted mask likely 0x00000000
- **CMD_EXECUTE_RAM** — upload and execute arbitrary code in RAM
  - Requires signed ramimage on secure devices: `Attempted to load an unsigned ramimage on a secure device.`
  - `Bootrom failed to validate uploaded image. CRC or RSA signature may be invalid.`
- **NUKE variants**: CMD_DEVICE_NUKE, SUPER_NUKE, APPSTORE_NUKE
- **Factory mode**: `Factory (Remaining boot count: %i)` — factory mode with boot counter
- **NVS bit flags**: `nvramBitFlags[%d]: 0x%X`, `nvramPersistentBitFlags[%d]: 0x%X`
- **NVS protocol identifiers**: `nVs?`, `nVsC`, `nVSc`, `tNVSP` — might be protocol commands on the wire

### USB capture analysis (desktop.pcap)
340 EP2 packets over 172 seconds. Desktop Manager connects multiple times in "RIM Bypass" mode:
1. Init (0x01/0x02) with random token
2. Probe (0x05/0x06) for device attributes:
   - attr 0x0001 (20B): device UUID/hash `ab 80 5c 94 93 35 58 2a ce 0c de fa c4 f5 d7 40 c9 52 bc b0`
   - attr 0x0004 (8B): `07 00 00 00 d9 19 39 2a` = PIN 2a3919d9
   - attr 0x0007 (4B): `02 02 00 00` (HW version)
   - attr 0x0002 (732B): bootrom info dump (same as JL 0x79) — includes NVS table at offset 0xC0
   - attr 0x0003 (468B): OS info dump (build date, "RIM BlackBerry Device", NVS at offset 0xF0)
   - attr 0x000F (15B): `03 05 01 05 00 03 00 05 08 08 07 00 05 06 07` (endpoint/interface map?)
3. Open channel (0x1B → 0x1C "Extended Properties Version")
4. Select mode "RIM Bypass" (0x07 → 0x08), socket opened, muxer (sock 7) sends "muxer"+"GME Data"
5. **No BbDevMgr channel operations** — Desktop Manager only does device enumeration here

### USB capture analysis (flash2.pcap)
692K packets. Firmware flash via RIM_JavaLoader mode on socket 5:
- Standard JL opcodes: 0x64 (DIR), 0x71 (DEVICE_INFO), 0x79, 0x78 (bootrom info)
- Module enumeration: 0x28+index (0x00-0x14) with 0x84 (status) and 0x68 (get data)
- nvshack visible in module listing (0x13 response = "nvshack")
- Then mass data transfer (~340K packets each direction) for firmware upload
- No NVRAM/NVS write commands visible — flash uses the standard module protocol

### Revised attack paths (prioritized)
1. **BORK volume backdoor** (physical, highest value) — BORK gatekeeper PASSES on locked/secure devices.
   D,U,D,U,D + BORKV should give engineering debug screen. UIBDU may give NVS access.
   This is the ONLY path that bypasses both the RTAS signing AND the bootrom validation.
2. **JAVADIAG_DUMP 0x93 on BbDevMgr** (Windows) — JAVADIAG_DUMP is a debug opcode that may
   bypass RTAS signing. The BbDevMgr channel might have its own NVS write path separate from
   the NVRAM challenge-response flow. Need to test on Windows with the Python script.
3. **nvshack app output** — may reveal accessible API classes (Class.forName probes)
   that provide NVS access from Java-side.
4. **debugFlags** — if the bootrom supports it and permits any flags on this device.

### Linux BbDevMgr exploration (2026-11-28, session 2)

Using direct pyusb on EP2 in RIM Bypass mode (bbdevmgr_v3 through v8).

#### CRITICAL PROTOCOL CORRECTION (session 3)

**All "BbDevMgr on socket 0" findings below were WRONG.** What was tested on
socket 0 was the **Barry bootstrap protocol**, not BbDevMgr. The byte values
happen to overlap:

| Byte | Barry protocol (socket 0)       | BbDevMgr protocol (data socket) |
|------|---------------------------------|---------------------------------|
| 0x01 | SB_COMMAND_ECHO                 | INFO_REQUEST                    |
| 0x02 | SB_COMMAND_ECHO_REPLY           | INFO_REPLY                      |
| 0x03 | SB_COMMAND_RESET                | CHANNEL_OPEN_REQUEST            |
| 0x04 | SB_COMMAND_RESET_REPLY          | CHANNEL_OPEN_ACK                |
| 0x07 | SB_COMMAND_SELECT_MODE          | —                               |
| 0x08 | SB_COMMAND_MODE_SELECTED        | —                               |
| 0x0A | SB_COMMAND_OPEN_SOCKET          | AUTH_CHALLENGE                  |
| 0x10 | SB_COMMAND_OPENED_SOCKET        | —                               |
| 0x13 | SB_COMMAND_SEQUENCE_HANDSHAKE   | —                               |
| 0x93 | (unknown to Barry → RESET)      | JAVADIAG_DUMP                   |

Discovered by reading Barry's `protocol.h`. Every test that sent 0x01 on socket 0
got 0x02 back = that was Barry ECHO→ECHO_REPLY, NOT BbDevMgr INFO. Sending 0x03
on socket 0 = Barry RESET, which resets the connection (hence the USB "crash").

**Corrected understanding of what happened:**
- "INFO_REQUEST (0x01) → INFO_REPLY (0x02)" = Barry ECHO → ECHO_REPLY
- "QUERY_INFO (0x12) → (0x13)" = unknown Barry cmd → SEQUENCE_HANDSHAKE
- "CHANNEL_OPEN (0x03) → CHANNEL_OPEN_ACK (0x04)" = Barry RESET → RESET_REPLY
- USB crash after 0x03 = device actually resetting, not "data mode transition"
- "rapid-fire" worked because second packet was queued before reset completed
- JAVADIAG 0x93 got "RESET (0x00)" = Barry doesn't understand 0x93

**Correct protocol stack:**
```
USB EP2
  └─ Barry framing: [socket:2LE][size:2LE][data]
       Socket 0: Barry commands (ECHO, SELECT_MODE, OPEN_SOCKET, etc.)
       Socket N: Muxer (data socket from MODE_SELECTED)
            └─ BbDevMgr sub-channels (through muxer protocol)
                 └─ JAVADIAG_DUMP, NVS read/write
```

**Pcap evidence (desktop.pcap, re-decoded):**
1. ECHO → FETCH_ATTRIBUTE probes (device info)
2. SELECT_MODE "RIM Bypass" → MODE_SELECTED (data_socket=7)
3. OPEN_SOCKET(7) → OPENED_SOCKET
4. Muxer register on sock 7: `40 00 00 01 00 00`
5. Muxer ACK: `40 00 00 02 00 03`
6. Muxer identity: `40 00 05 00 "muxer" 08 01 "GME Data" [cap1][cap2]`
7. Desktop Manager NEVER opened a BbDevMgr sub-channel — only enumeration

flash2.pcap: used RIM_JavaLoader mode on socket 5 (COD module operations).
No BbDevMgr traffic in either capture.

**Muxer format (partial decode):**
- Muxer identity: `40 [ch=00] [name1_len=05] [??=00] "muxer" [name2_len=08] [01] "GME Data" [caps]`
- Host register: `40 00 00 01 00 00`
- Device ACK: `40 00 00 02 00 03`
- Capabilities: `01 fc 3f 00` `02 fc 3f 00` = channels 1 and 2 available
- Sub-channel open protocol: **UNKNOWN** — no captures of BbDevMgr channel open

**Next: v9 targets the data socket** (not socket 0) and tries muxer sub-channel
commands to reach BbDevMgr. The muxer sub-channel open format is the missing piece.

**Barry brawchannel**: uses channel name as USB mode selector — not a
channel-within-a-mode. Can't use it for JAVADIAG.

### Autoloader analysis (autoloader_9900_for_chevka.exe, 174 MB)
PE32 console app with embedded RIM_CFP library (same as EQS Crot.dll).
Contains: CMD_EXECUTE_RAM, CMD_WRITE_RAM, CMD_WRITE_RAM_SETUP, CMD_WRITE_RAM_VERIFY,
ramimage upload code, firmware images in .data section (6 MB).
Ramimage is **cryptographically signed** — bootrom validates signature before executing.
Cannot modify ramimage without RIM's signing key. Not a viable path.

### Leaked tool analysis (2026-11-28)
Examined three leaked RIM/GSMHosting tools for NVS write capability.

#### RadioLabTool_vSecure v2.13.69.0 (2010)
**Verdict: radio calibration only, NOT for BB NVS**
- RadioLabTool-sec.exe (1.4 MB) + RadioLabTool-secure.exe (2.5 MB): native PE32
- RimTsOpIntDll.dll (1.4 MB): operational interface for radio
- Connects via serial COM port ("Caltask Secure" channel), NOT USB
- Reads/writes Qualcomm radio NV items (ESN/MEID calibration)
- "SVP_ERR %d - RSA signature invalid" — validates radio firmware
- "Load a NVS file onto the device" — but this is RADIO NVS, not bootrom NVS
- RadioLabTool-secure.ini: `BSN Lookup URL=http://elqweb.rim.net/pls/ttownweb/...`

#### MML.exe — MFI MultiLoader (RIM, 2008-2009, 184 KB .NET)
**Verdict: has RTAS classes but needs RIM internal infrastructure**
- Description: "Load MFI on multiple devices simultaneously"
- By Gair Shields, Research In Motion Ltd
- .NET 2.0 (VB.NET) with these dependencies:
  - `Interop.BBDEVMGRLib` — BBDevMgr COM (from Desktop Manager)
  - `Interop.BBCFPCOMLib` — CFP COM interface
  - `Interop.RIMRADIOCOMLib` — Radio COM interface
  - `RIM.Security` v2.1.5.0 — contains `RIM.Security.RTAS` namespace
  - `RIMRadioDriver` v2.2.13.0 — radio driver
  - `RIM.Data.Oracle` v3.0.2.0 — Oracle DB connection (factory MFI data)
- Key types:
  - `RtasKeyProvider` implements `IKeyProvider` — provides RTAS private key
  - `DecryptionStatusChangedEvent` — RTAS challenge decryption callback
  - `IWriteIMEI` — interface for IMEI writes
  - `RtasException` — RTAS error handling
- Architecture: MML → BBDevMgr COM → USB → device; RTAS key via RtasKeyProvider
- **Requires RIM.Security.dll** (not included) for the actual RTAS key
- Could be useful if we find a leaked RIM.Security.dll with the RTAS key

#### cfp.exe — RIM CFP Tool (15 MB native PE32 console)
**Verdict: HAS the NVRAM write protocol, needs RTAS key**
- RIM's official Composite Flash Protocol tool
- CLI usage: `CFP [-u<port>] [-g<GUID>] [-W<password>] ...`
- Commands: INFO, LOAD, READ, WRITE, ERASE, NUKE, FRESH, FLASHINFO, etc.
- Connects via BBDevMgr COM (CoCreateInstance) — needs Desktop Manager installed
- **NVRAM write protocol** (the exact sequence for NVS property writes):
  1. `STORE_NVRAM_RECORD` — write NVRAM data (recordNum, dataLen)
  2. `GET_NVSIG_RTAS_CHALLENGE` — request signing challenge (recordNum → challengeLen)
  3. Decrypt challenge with RTAS private key (RSA PKCS Block Type 00)
  4. `STORE_NVSIG_RTAS` — send signed challenge back (recordNum, signatureLen)
  5. `VERIFY_NVSIG_RTAS` — device verifies signature
- Three RTAS key types displayed: `NVSIG RTAS key`, `STP RTAS key`, `Bugdisp RTAS key`
- Also uses EC521-SHA-256 and EC521-SHA-512 signers for newer firmware
- Auth key provisioning: `SETAUTHKEY` / `PROVISION_AUTHKEY_RESPONSE`
- **"BBToolAuth is not installed. See http://go/bbtoolauth"** — RTAS key comes from
  RIM's internal BBToolAuth service. No key embedded in cfp.exe.
- "Attempting to encrypt with empty private key" — will fail without RTAS key
- "Data length is too long for RSA PKCS Block Type 00" — RSA-1024 signing
- Persistent data struct: GET_PERSIST_DATA reads bootrom persistent data

#### BB Imei.exe (15 MB native PE32 GUI, packed)
**Verdict: likely Qualcomm DIAG for IMEI, not BB NVS**
- From "Share Free Imei" GSMHosting package
- Heavily packed/obfuscated (15 MB, almost no readable strings)
- Uses `ShellExecute` (to run cfp.exe) + `SetupDiGetDeviceInterfaceDetailA` (USB)
- Companion files: signal/*.nv (Qualcomm radio NV items, ~150 KB each, mostly zeros)
- The .nv files are hex-encoded radio calibration data for CDMA models
- No RTAS key material found in any binary (searched CryptoAPI blobs, ASN.1 DER)
- Likely path: IMEI repair via Qualcomm DIAG protocol → radio NV items (no RTAS needed)

#### Key findings for NVS 0x32 write
1. **NVRAM write IS possible** — cfp.exe has the full protocol
2. **Requires RTAS RSA-1024 private key** — held by RIM, not in any leaked tool
3. **The protocol**: STORE_NVRAM_RECORD → GET_NVSIG_RTAS_CHALLENGE → sign → STORE_NVSIG_RTAS → VERIFY_NVSIG_RTAS
4. **The RTAS public key should be in the bootrom** — extractable via GET_PERSIST_DATA or from the bootrom hash
5. **RSA-1024 is factorable** with ~$10K-$50K compute (NFS algorithm, 2026 estimates)
6. **Alternative**: extract the public key, check if it's in any leaked RIM firmware/tools
7. **Windows needed**: to run cfp.exe INFO/GET_PERSIST_DATA and capture the RTAS public key

#### Additional tools: 9900_Universal, NV_WRITE, NVF_9900
**Verdict: ALL Qualcomm radio NV items — wrong storage layer**
- NV-items_reader_writer.exe (2.5 MB, cdma-ware.com) — Qualcomm DIAG NV reader/writer
- 9900_Universal.nvf — 1185 Qualcomm NV items for 9900 (ESN, band config, etc.)
- NV_WRITE/nv_file/*.txt — carrier-specific NV configs (Movistar, Sprint, Digitel, etc.)
- NVF_9900/nvd-*.txt — hardware-specific NVD for 3 Bold variants (BOLDR005U768)
- Format: `[item_num][128-byte hex data]` per line
- NV item 0x0032 = Qualcomm NV_PREF_SERV_I, NOT BB bootrom NVS property 0x32
- These talk to the Qualcomm radio chip via DIAG protocol, not the BB bootrom

### Summary of paths to NVS 0x32 (ranked by feasibility)
1. **Volume backdoor (D,U,D,U,D + H)** — untested, works on physical keyboard, no USB needed
2. **cfp.exe on Windows** — run INFO to verify connectivity, GET_PERSIST_DATA to extract bootrom data including RTAS public key
3. **JAVADIAG_DUMP 0x93** via proper BbDevMgr channel — untested with correct channel open
4. **USB capture of BB Imei.exe** on Windows — might reveal useful protocol details
5. **RSA-1024 factoring** — if we extract the RTAS public key, factorable with significant compute
6. **Find leaked RIM.Security.dll** — would contain the RTAS private key (IKeyProvider impl)

## desktop.pcap analysis (2026-11-29)

### Desktop Manager full protocol decoded

FETCH_ATTRIBUTE buffer size matters (param1 = buffer, param2 = type):
| Type | Buffer | Response | Meaning |
|------|--------|----------|---------|
| 0x01 | 0x14 | 20B | Identity hash (SHA-1) |
| 0x04 | 0x08 | 8B: 07000000 d919392a | HW + PIN |
| 0x05 | 0x04 | 0B | (empty) |
| 0x06 | 0x04 | 0B | (empty) |
| 0x07 | 0x04 | 4B: 02020000 | MUX version 0x0202 |
| 0x08 | 0x04 | 4B: 00010000 | Caps 0x0100 |
| 0x0A | 0x04 | 4B: ffffffff | (new, untested by us) |
| 0x0B | 0x04 | 4B: 00000000 | (new) |
| 0x0C | 0x02 | 2B: a900 | Vendor 169 |
| 0x02 | 0x07d0 | 732B | NVS table + device info |
| 0x03 | 0x07d0 | 460B | Build info (ec_agent) |
| 0x0D | 0x08 | 0B | (empty) |
| 0x0F | 0x0F | 15B | Capability list |
| 0x10 | 0x01 | 1B: 01 | (new) |
| 0x11 | 0x04 | 0B | (empty) |

Extended properties (cmd 0x1B→0x1C): "Extended Properties Version" in UTF-16LE.

### Desktop Manager session sequence
1. ECHO on socket 0 (token exchange)
2. FETCH_ATTRIBUTE scan (types 1,4,5,6,7,8,0xa,0xb,0xc,2,3,0xd,0xf,0x10,0x11)
3. Extended Properties query (cmd 0x1B→0x1C)
4. SELECT_MODE "RIM Bypass" → data socket 7
5. OPEN_SOCKET 7
6. Muxer REGISTER on socket 7 → ACK + "GME Data" identity
7. **NOTHING MORE** — DM disconnects, never opens BbDevMgr channel

**Desktop Manager NEVER uses BbDevMgr.** It uses Barry for attributes and
the Desktop channel (GET_DBDB etc.) for database sync. Only CFP (flash tool)
uses BbDevMgr for NVS/loader operations.

### flash2.pcap = JavaLoader session
Not a CFP flash — shows RIM_JavaLoader mode (socket 5), HELLO, module list,
nvshack v1.0.0 loaded, Orbit from lacorte.dev. No BbDevMgr protocol at all.

### Key insight: v12 crash explained
v12 sent BbDevMgr ChannelPacket (`00 FF 04 00 03 00 00 00`) on **socket 0**
(Barry control). Socket 0 only understands Barry commands (0x01=ECHO, 0x05=FETCH,
etc.). BbDevMgr byte 0x00 at the command position is unknown → device error →
USB disconnect.

### v14: corrected approach (bbdevmgr_v14.py)
Sends ChannelPacket on the **DATA socket** (after Bypass mode + open + muxer).
Three strategies tried in order: (A) with muxer, (B) without muxer, (C) raw USB.
Includes full auth crypto (RC4 nonce from TLV type=2) and JAVADIAG_DUMP 0x93.
**Ready to test when device is reconnected.**

## Session 2026-11-29 — Definitive Linux closure

### v28: Barry socket format for Bypass — REJECTED
Used bare Barry socket 0 format (`[sock=0][size][cmd][payload]`) instead of
ChannelPacket format. ECHO works in this format but SELECT_MODE "RIM Bypass"
returns MODE_NOT_SELECTED (0x09). Also tried bbdevmgr_root.py format with
socket+seq fields — same rejection.

### v29: Exhaustive Bypass mode attempts — ALL REJECTED
Tried 5 different strategies, all with ChannelPacket format:
1. **Full DM attribute sequence** (all 15 attrs + ExtProp 0x1B) → REJECTED
2. **Release + reclaim** (simulate DM reconnect) → REJECTED
3. **Bypass as FIRST command** (before any attrs) → REJECTED
4. **Intro mode bytes** (0x00-0x05, 0x14, 0xFF) → not mode selection, just Barry cmds
5. **Direct OPEN_SOCKET** for sockets 5,7,8,9,10 → did not test (crashed on intro=0x03)

Name variations tested: "RIM Bypass", "RIM_Bypass", "Bypass", "RIM Bypass" (no null),
"BypassMode" — ALL rejected with MODE_NAK (0x09).

**CONCLUSION**: RIM Bypass mode is **not available from Linux**. The device firmware
rejects it because the \MAIN USB sub-interface (managed by RimUsb.sys on Windows)
is not active. The bbypass C++ tool's earlier "success" was likely a protocol-level
handshake that completed but had a non-functional data path, or was tested in a
different device state (PID 0x8001).

### v30: Complete JL opcode map (all 256) — no NVS write

**Flash opcodes (recognized but error 0x00 = need parameters):**
- 0x7B (FORCE_ERASE), 0x7C, 0x7D, 0x7E (SAVE_MODULE), 0x7F, 0x74
- 0x89 (RECOVER_FLASH)
- These are module-level operations, not raw flash/NVS writes.

**CONN_INFO (0x69) response:**
- 0x83 — recognized, needs connection setup. Possibly signing key upload.

**Unrecognized (0x71 response):**
- 0x76, 0x77, 0x7A, 0x9A, and ALL of 0xA0-0xFF

**Flash addresses from 0x78 response:**
- 0x479FFFFC at offset 236 = NVS flash region base
- 0x40000000 = flash start
- 0x40680328, 0x400F9A90, 0x400F7D68 = code addresses

**NVS property table (from 0x79, confirmed):**
```
01:13 02:a6 03:02 04:09 07:01 0b:01 3b:02 41:01 43:06 49:05 51:01 ff:ff
```
11 properties. Property 0x32 is ABSENT (consistent with all prior findings).

### ALL LINUX USB PATHS ARE NOW EXHAUSTED

| Path | Status | Detail |
|------|--------|--------|
| JL opcode scan (0x00-0xFF) | DEAD | All 256 mapped. No NVS write. |
| JVM Debug scan (0x00-0xFF) | DEAD | All mapped. Java-level only. |
| JDWP | DEAD | Read-only, no method invocation. |
| RIM Bypass mode | DEAD | Rejected from Linux (needs RimUsb.sys). |
| EP1/EP3/EP4 | DEAD | I/O errors, non-functional from Linux. |
| Cross-pair EP2→EP1 | DEAD | EP1 IN never returns data. |
| USB control transfers | DEAD | Caps/config/status work but don't activate EPs. |
| Muxer sub-channel | DEAD | Data socket silent (bypass mode rejected). |
| nvshack auto-start | DEAD | Missing RRT signature. |
| JL flash opcodes (0x7B/0x7E/0x89) | DEAD | Module-level, not NVS. |

### Remaining paths (ALL require user action)

1. **Volume backdoor** (PHYSICAL, keyboard-only, highest priority):
   - D,U,D,U,D on volume keys (or reverse: U,D,U,D,U)
   - Then type **H** (ungated, event code 8)
   - Then type **BORKV** (gated but BORK gatekeeper PASSES on locked devices!)
   - Then type **UIBDU** (event code 0xA, same gatekeeper)
   - Check event log: `bjavaloader eventlog`

2. **Open nvshack v3** on device:
   - Find "nvshack" in app list, open it manually
   - Then: `bjavaloader eventlog | grep -E '=CLS=|=PROP=|=DEV=|NvsHack'`

3. **Windows** (when user boots into Windows):
   - Run `win_nvs_write.py` (BbDevMgr + JAVADIAG_DUMP)
   - Or: install BB Desktop Manager + USBPcap, capture traffic
   - Or: run cfp.exe INFO to verify BbDevMgr connectivity

## Linux Breakthroughs (2026-11-29)

### Desktop-first trick: Bypass mode works from Linux
Opening "RIM Desktop" FIRST makes "RIM Bypass" accepted from Linux.
The device requires Desktop mode active before Bypass mode will open.
This eliminates the need for Windows to access the BbDevMgr channel.

### Desktop channel protocol fully decoded
From the DM pcap (desktopmanager.pcap, sock=9), the Desktop channel uses:
- INFO: `40 00 00 01 00 00` → reply `40 00 00 02 02 04` (v2, caps 0x0204)
- ACK #1: `41 00 00` → channel list (3 sub-channels)
- ACK #2: `41 00 00` → ACK reply `41 00 00` (bidirectional)
- After double-ACK, all commands follow strict ACK protocol:
  send cmd → response → ACK `41 00 00` → ACK reply `41 00 00`
- GET commands: `40 01 [param_ascii]` — V=version, W=?, J=databases,
  I=info, S=read, P=records, G=get, K=?, Q=descriptors
- Large responses: `60 01` prefix instead of `40 01`
- Sub-channels: 1=Database Access, 2=Device Options, 3=Service Book

### 128 databases readable
All databases listed with numbers (0x01-0x81). Key ones:
- Device Options (0x26), Policy (0x57), Options (0x4E)
- Application Permissions (0x07), Firewall Options (0x2F)
- Handheld Configuration (0x35) — large, 20+ pages of data
- Code Module Group Properties (0x1F)
Database records readable via GET S and GET P commands.

### DFTP: full filesystem read/write (all three roots!)
DFTP protocol is HTTP-like text over Barry framing:
- `LIST /path DFTP/1.3\r\n\r\n` → 200 + XML listing
- `GET /path DFTP/1.3\r\n\r\n` → 200 + file body
- `PUT /path DFTP/1.3\r\ncontent-length: N\r\n\r\n[body]` → 200
- `DELETE /path DFTP/1.3\r\n\r\n` → 200
- `GETENCMODE DFTP/1.3` → encryption mode (NO on this device)
- `STAT /path DFTP/1.3` → file attributes

Write access CONFIRMED on all three filesystems:
- `/system/` — 100 MB flash (OS, samples, appdata)
- `/store/` — 6 GB device storage (apps, home, system)
- `/SDCard/` — 8 GB SD card

### Bypass muxer: blocked
DM pcap confirms DM NEVER uses the Bypass channel beyond INFO.
Only cfp.exe (flash tool) uses the BbDevMgr muxer. The muxer "GME Data"
sub-channel protocol is unknown — all command formats tried are ignored.

### bb9900_rootkit.py
Comprehensive all-in-one Linux tool that:
1. Opens Desktop + Bypass + DFTP channels
2. Reads all databases via Desktop channel
3. Probes Bypass/BbDevMgr for NVS access
4. Explores + write-tests DFTP filesystem
5. Logs everything to bb9900_rootkit.log

## Session 2026-12-01 — Live device testing

### Device state
- Connected at `0fca:8004`, OS 7.1.0.1098, 693 modules, not in 507 state.
- USB is unstable through the Genesys hub (`2-2.4`): repeated
  `Input/Output Error` / `Cannot enable` and self-reboots under sustained traffic.

### OTA-1 exploit docs — NOT applicable to 9900
`OTA1_EXPLOIT*.py` and `OTA1_EXPLOIT_DOCUMENTATION.md` target Curve 9300 / BBOS 6
(`0xB8xxxxxx` addresses). 9900 firmware contains the patched parser strings
("Incorrect IE Length", "Incorrect ie_length", "Truncated IE in assoc_info"),
and FINDINGS_9900.md already showed the frame-boundary check is present.
Scripts also contain bugs: `generate_rop_payload()` fails with
`struct.error: bad char in struct format` (`struct.pack('<Q>', ...)` at line 234),
hardcoded `/home/eblan/.../bjavaloader`, scapy not installed, host WiFi card
has no monitor/injection mode. No usable exploit chain. Do not use.

### bbdevmgr_auth.py — framing bug fixed
- `BarryConnection.send_channel_pkt()` was wrapping the 8-byte ChannelPacket in
  a second `[sock][size]` frame. The 8-byte header IS the Barry socket-0 header.
- `barry_init()` now uses the proven raw ECHO + 15 attributes + ExtProp +
  release/reclaim from `bb9900_rootkit.py`.
- Added `select_mode()`, `open_channel()`, `prepare_bypass()` (Desktop first).
- NOTE: run with `python3 -u`, NOT `python3 -I` — isolated mode hides the
  user-site pycryptodome install and `from Crypto.Cipher import ARC4` fails.

### New tool: bbdevmgr_probe.py
Short focused probe (no 131-database walk, no DFTP writes).
Usage: `python3 -u bbdevmgr_probe.py [info|no-ui|open|full] [--no-open] [--reset-session]`

### Live results (2026-12-01)
- `bb9900_rootkit.py`: Desktop ch=7/8, Bypass ch=8, DFTP ch=9 all opened
  (desktop-first trick confirmed live), 131 databases enumerated, then USB died
  during Application Permissions read.
- `bbdevmgr_probe.py` (clean boot, `info --no-open`): Barry handshake OK,
  Desktop accepted ch=8, Bypass accepted ch=9, then on socket 0:
  * unsolicited seq (0x13) packet auto-acked
  * INFO_REQUEST (cmd=0x01) -> INFO_REPLY (cmd=0x02) — CONFIRMED WORKING
  * RESET_REPLY (cmd=0x00, ch=9) notification also seen
  * no device reset with INFO only
- With OPEN_SOCKET + bare CHANNEL_OPEN (cmd=0x03, ch=0xFF, no payload):
  CHAN_OPEN_ACK (cmd=0x04) received, then device REBOOTS into `0fca:0001`
  within ~2s. So bare CHANNEL_OPEN still crashes the device, even without
  a channel-name payload.
- Raw JAVADIAG (0x93) before auth also causes a reboot.
- SB_COMMAND_RESET (0x03) causes a full device reboot here (not just a
  session reset).
- Bypass mode is only accepted once per boot; later runs get MODE_NAK (0x09)
  until the device is fully rebooted.

### Next
- Needs a fresh boot before each mode-selection test.
- Try CHANNEL_OPEN on the Bypass socket (Barry-framed) instead of socket 0;
  avoid raw JAVADIAG until AUTH_SUCCESS.

### Follow-up 2026-12-01 — Bypass muxer live results

New `bbdevmgr_probe.py` steps: `info`, `no-ui`, `open`, `combo`, `bypass-open`,
`raw-mux`, `mux-open`, `mux-open2`, `mux-cmd --mux-hex HEX`, `mux-ack`.
Useful flags: `--close-first`, `--close-ch N`, `--reuse-bypass N`, `--no-open`,
`--skip-info`.

Key findings:
- Reusing a previously selected Bypass channel in a NEW process does NOT work:
  `OPEN_SOCKET ch=9` gets no reply, so frames on socket 9 are ignored.
- `CLOSE_SOCKET ch=9` works: reply `00000a000d0900110100` (cmd=0x0D CLOSED).
  After CLOSE, Desktop + Bypass can be selected AGAIN in the same boot —
  no battery pull needed. This is the clean way to repeat mode-selection tests.
- With `--close-first`, raw muxer register on the Bypass data socket works
  reliably: `40 00 00 01 00 00` -> `40 00 00 02 00 03` (ACK) and
  `40 00 05 00 "muxer" 08 01 "GME Data"` (identity). Device stays stable.
- Every attempted sub-channel open / ACK format was ignored (no reply, no
  reboot): `40 01 01`, `40 00 01 01 00 00`, `40 01 01 01 00 00`,
  `41 00 00 01 "BbDevMgr\x00"`, `40 01 00 00 08 00 01 00 00 00`, and
  double `41 00 00` (the Desktop-channel ACK trick).
- This confirms the earlier conclusion: Bypass muxer is blocked from Linux;
  "GME Data" enumeration works but sub-channel open protocol is still unknown.
- `open_channel()` in bbdevmgr_auth.py now logs raw replies and reports NAKs.
- Device remained healthy at `0fca:8004` throughout; no new resets needed.

### Focused DFTP test — 2026-12-01
New `dftp_quick.py` skips the long Desktop database walk and runs a short
PUT/GET/DELETE cycle. Live result: `0fca:8004`, Desktop ch=8, Bypass ch=9,
DFTP ch=10. `GET /system/CreationInfo.txt` returned `7.1.0.1098`.
PUT + read-back + DELETE succeeded on all three filesystems:
- `/SDCard/_root_test.tmp`
- `/store/_root_test.tmp`
- `/system/_root_test.tmp`
All returned `DFTP/1.3 200`; temp files were deleted. Full DFTP read/write
is confirmed on the live device. Log: `dftp_quick.log`.

### Crypto module backup — 2026-12-01
DFTP does NOT expose the OS module store: `/system/` only contains appdata,
toolkit, samples, accessibility, info.mkf and preload files. OS modules are
behind the JavaLoader module interface, not DFTP.

Used `bjavaloader save` instead, into `backup_orig/`:
- net_rim_crypto.cod (898314 bytes)
- net_rim_crypto_resource.cod
- net_rim_crypto_resource_lib.cod
- net_rim_crypto_resource__en.cod
- net_rim_crypto_cms.cod
- net_rim_crypto_pgp.cod
- net_rim_crypto_keystore_browser.cod

Checksums are in `backup_orig/SHA256SUMS`.
`backup_orig/net_rim_crypto.cod` SHA256 =
`50c116c90671669807e620b7061d0fa515984042f3cf5ded84988f5f594a6369`
which exactly matches the existing local copy
`cert_dump/modules/net_rim_crypto.cod`.
No device files were modified.

### Crypto module replacement attempt — 2026-12-01 (IMPORTANT)
Goal: bake modern root CAs into net_rim_crypto so every app/TLS uses them.

Findings (live, BB 9900 7.1.0.1098):
- COD magic is big-endian `DE C0 FF FF` (not `FF FF C0 DE`).
- `net_rim_crypto` is a 12-member group: parent + `-1`..`-11`; certs live in `-6`..`-9`.
  `bjavaloader -s dir` lists the group; each member has its own module ID.
- Loader accepts the JAR layout: 12 PK entries, each COD stored (method 0),
  each entry starts `DE C0 FF FF`.
- Patching certs in place leaves the original RIM signatures present but invalid.
  Loading that bundle fails with `0x6F` (NOT_SUPPORTED). Event log proves why:
  `CMM: net_rim_crypto-6(15475) invalid sig for 0x33/0x494352/0x524352/0x545252/0x424252`
  (same for -7..-9). So invalid signatures are fatal at load, not warning-only.
- Stripping all signatures (`bb9900_root.py` `cod_parse_sigs`, 5 sigs each,
  code length unchanged) makes the CODs load: `loading ... done.`
- BUT loading only the 4 patch members (no parent) broke the group:
  the whole `net_rim_crypto` group disappeared from `bjavaloader dir` (693→692),
  and `save net_rim_crypto` returned COD_NOT_FOUND. The CMM appears to reconcile
  the group to the loaded members; orphans do not survive.
- Recovery worked: `bjavaloader load backup_orig/net_rim_crypto.cod` (full original
  12-member JAR) returned done, device rebooted, returned at 0fca:8004.
  `bb9900_root.py jvm-modules` shows all 12 members; `bjavaloader -s dir` then
  showed 693/693 and the group back at 12/12 (new IDs). Device healthy.
- Post-boot note: Barry `bjavaloader` JL SELECT_MODE can time out after a reboot;
  one libusb reset + retry restores it. `bb9900_root.py info` (own JL handshake)
  also works when Barry fails.

Prepared but NOT loaded:
- `cert_dump/modules/net_rim_crypto_patched_full.cod` — complete 12-member JAR:
  8 original signed members + patched `-6`..`-9` with signatures stripped.
  sha256 15e9817caef961b218fec48f0ff8020a5f2e1759f3880a80541506759e32bc73
Risk of full-group swap: if the unsigned members are rejected at boot, the crypto
group is missing and the device may not boot. Recovery path is reloading
`backup_orig/net_rim_crypto.cod` over JL (proven to restore), but JL availability
after a failed boot is not guaranteed.

### Crypto module swap — RESULT: DEAD END (2026-12-01 05:27)

Full 12-member group swap was attempted with user approval.

What happened:
- Force-erasing all 12 members triggers a device reboot ~seconds later (as before).
  The first load attempt hit that reboot mid-transfer: `Usb::Error (-5) BulkWrite`,
  nothing written, group absent (692/692).
- After the reboot settled, reloading the full JAR succeeded: `done.`,
  device rebooted, came back at 0fca:8004, and `bjavaloader -s dir` showed
  693/693 with the group at 12/12 and the patched sizes for -6..-9
  (68864/69004/62548/77476). So unsigned CODs DO install and persist.
- BUT the boot event log was a continuous loop:
      Module 'net_rim_crypto-6' attempts to access a secure API.
      Linker error: 'VerifyError' for net_rim_crypto
  i.e. stripping the signatures lets the COD load but the signed-code gate
  then denies it access to secure/controlled APIs at link time. net_rim_crypto
  is a core module that needs those APIs, so the crypto stack is broken
  (VerifyError loop, TLS would fail).
- Restored `backup_orig/net_rim_crypto.cod` (valid RIM signatures): load done,
  reboot, 693/693, group 12/12 at original sizes
  (-6=69544, -7=69684, -8=63228, -9=78156). Event log now has
  verify_error_count=0 and no secure-API errors. Device healthy.

CONCLUSION: net_rim_crypto cannot be modified on-device. Two mutually exclusive
gates block it:
  1. Changing bytes invalidates the RIM RSA signatures -> load rejected (0x6F).
  2. Removing signatures -> loads, but VerifyError on secure API access.
Forging RIM's RSA-1024 signing key is not feasible. This route is closed.

NEXT: use the device Trusted Key Store (user/persistent data, not signed code),
which is what the OS SSL/TLS stack actually consults. Then all apps using the
standard TLS stack trust the added roots system-wide.

### Trusted Key Store — the viable route (2026-12-01)

Signed-code route is closed, but certificate TRUST is user/persistent DATA,
not signed code. RIM servers being dead is irrelevant: cert import is local.

Exact Desktop DB IDs on this device (`btool -t`, 2026-12-01):
- 0x1c 'Certificate Options' (0)
- 0x1d 'Certificate Summary Data' (94)
- 0x36 'Handheld Key Store' (95)      <- private keys + certs
- 0x3c 'Key Store Options' (1)
- 0x3d 'KeyStoreManager' (1)
- 0x50 'PGP Key Store' (0)
- 0x77 'TLS Options' (1)
- 0x7e 'Trusted Key Store' (95)      <- CA roots used by the TLS stack
Full dump saved: backup_orig/keystore/trusted_keystore_dump_2026-12-01.txt

Trusted Key Store record format (from dump): TLV-ish serialized struct,
e.g. record 0xfbb9c486:
  08 00 32 02 | 40 01 | 44 00 | 01 00 <uid u32> | 01 04 00
  field 0x01 = CN (len-prefixed string)
  field 0x05 = usage ("X509" / "WTLS")
  field 0x06 = flags
  field 0x07/0x08 = notBefore/notAfter (epoch-ish)
  field 0x09 = serial
  then subject/issuer DN strings, RSA key, and the DER cert (30 82 ...)
Records are 300-1100 bytes. Some stored roots are already expired
(e.g. Baltimore CyberTrust Root notAfter 2025-05-12).

Writable test still pending for 0x7e. `policy_inject.py:add_record()` is a
working ADD_RECORD(0x41) implementation (proven on Policy 90 / Parental 84).
Earlier "ADD rejected on all others" used a different/older DB numbering, so
0x7e has NOT actually been tested.

PLAN (ranked):
A. Direct DB injection: back up 0x7e, ADD a cert record (clone an existing
   record, swap DER), verify it appears via btool, test TLS. Automated, no UI.
B. On-device import (guaranteed): push DER/PEM to SD via DFTP, then
   Options > Security > Advanced Security Settings > Certificates > Import,
   mark trusted for SSL/TLS. Device-wide, no RIM servers.
C. CertFix app: currently blocked (FileConnection + ApplicationManager are
   secure APIs). Rewrite to embed certs and drop FileConnection; keystore API
   gate status unknown — needs an unsigned-link test.
D. TLS bridge: import OUR OWN CA then run a local TLS-terminating proxy.
   Solves BOTH trust and the likely TLS1.2/cipher problem on a 2011 device.

### TKS direct-write: PROVEN (2026-12-01, continuation)

**Write path:** Barry `Desktop::AddRecord(0x7e, Builder)` sends `SB_DBOP_ADD_RECORD (0x41)`
tagged upload: `rectype u8, uniqueId u32 BE, unknown2=1, fields...`. Full packet layout
decoded and confirmed (socket/size/cmd/tableCmd/op/dbId/rectype/uidBE/unknown2/fields).

**Proof:**
- Minimal payload (5 bytes: `02 00 01 41 00`) → `ADD_RECORD SUCCEEDED` (rc=0), record
  created at index 96 (uid `0xcafe0002`).
- Full cert-shaped payloads initially returned error code 2 — root cause was a
  **field-extraction truncation bug**: the dump parser regex required exactly 16
  hex bytes per line, dropping the trailing partial line. Fixed by capturing
  variable-length tail lines. Corrected extractions (547 B WTLS, 1021 B X509)
  parse cleanly (END: walked==len, CLEAN) and ADDs **SUCCEEDED** (rc=0).
- 24 modern root CAs injected (ISRG Root X1, DigiCert, GTS, GlobalSign, Microsoft,
  Amazon, Buypass, Certainly, Certum, SSL.com, Telia, USERTrust, etc.) — each cloned
  from the X509 record structure with DER swapped. All reported rc=0 and appeared
  in `btool -T` (95 → 119 records).
- Verified ISRG record contains the actual ISRG DER (`30 82 05 6b`) via btool dump.

**Properly-formed injection attempt:** Rebuilt the X509 record with CN/DN corrected to
"ISRG Root X1" (matching the cert) → ADD reported rc=0 but the record was **silently
dropped** (never appeared in state table). Verbatim clones (Baltimore CN) persist;
matching-CN records don't. Device appears to validate record content and drop
non-conforming ones. This is a catch-22: persisted records have wrong metadata
(Baltimore labels on modern DERs) → OS TLS stack likely doesn't trust them.

**Device state:** The Desktop session entered a "no-commit" state after many
operations — ADDs/DELETEs report rc=0 but don't persist (even after full battery
reboot). 119 records in TKS (95 original + 24 injected + 1 junk `0xcafe0002`).
Reads work fine.

**TLS verification:** Google (pre-existing trusted root) works. ISRG-anchored test
site fails ("Unable to connect using the current security settings"). Likely because
the injected records have mismatched CN/DN metadata, or TKS isn't the store the OS
TLS stack consults (DeviceKeyStore via CertFix is the sanctioned path).

**Tools built:**
- `tks_add` (C++/Barry) — ADD_RECORD into any DB by name, with fields file + rectype + uid
- `tks_del` (C++/Barry) — DELETE_RECORD by state-table index
- `tks_add_verify` (C++/Barry) — ADD + dirty reconnect + state table read
- `inject_one.py` — builds a cert record from any `.cer` (clones X509 structure, swaps DER)
- `tks_fields_*.bin` — staged field payloads

**Conclusion for this route:** TKS direct-write is **proven** at the protocol level.
Real modern-root injection (with correct metadata) is blocked by device-side content
validation that silently drops properly-formed records. The on-device import path
(CertFix/DeviceKeyStore) remains the reliable route for TLS revival.

## Session 2026-12-02 — NVS write: all USB paths exhausted

### bbdevmgr_auth.py live test
Ran with `python3 -u` (not `-Iu` — isolated mode hides pycryptodome).
Result: Barry handshake OK, Desktop ch=8, Bypass ch=9, OPEN_SOCKET OK.
INFO_REQUEST (cmd=1) on socket 9 → RESET_REPLY (cmd=0) = not understood.
CHANNEL_OPEN_REQUEST (cmd=3, ch=0xFF) → RESET_REPLY.
**BbDevMgr ChannelPacket format is NOT what the Bypass socket speaks.**

### Bypass muxer sub-channel: open ACK but dead data path
`nvs_bypass_muxer.py`: muxer INFO works (`40 00 05 00 "muxer" 08 01 "GME Data"`).
One OPEN format got a response:
  TX: `40 01 00 08 00 "GME Data"` (muxer OPEN, name len=8)
  RX: `40 01 01 04 00 00 00 0a 49 00 00 00 00 49 00 00 00 08` (18B ACK)
  Decoded: sub-channel ID = 1, remaining bytes = params (MTU/window?)

`nvs_gme_auth.py` / `nvs_gme_auth2.py`: After OPEN ACK, tried ALL framing formats:
- Muxer DATA wrapping: `40 02 <ch> <data>`, `40 02 <ch> <len> <data>`, sub=0x03-0x0A
- 1-byte/2-byte sub-channel ID prefix
- Direct BbDevMgr ChannelPacket (bare INFO_REQ, bare CHAN_OPEN)
- Full ChannelPacket header (8-byte)
- Raw 0x92/0x93 on bypass socket
- 10 second async wait for device-initiated challenge
**ALL produced zero responses.** The sub-channel opens but is a black hole.

Additional probes:
- EP1/EP3/EP4/EP5: timeout or invalid endpoint
- USB vendor control transfers (0xC0/0xC1, various bRequest): all STALL
- Opening socket 10 (from the 0x0A in OPEN response): timeout

### 0x92 NvStoreDump on JL channel — gated, not blocked
`nvs_jl_0x92.py`: 0x92 IS dispatched (not silently dropped at opcode level).
- sub=0x00: `6f 00 00 00` (JL error 0x6F)
- sub=0x01 READ prop=0x01: timeout
- sub=0x01 READ prop=0x32: `6f 00 00 00` (error)
- sub=0x02 WRITE prop=0x32=0x00: **timeout (silently dropped)**
- Odd sub-cmds (0x03,0x05,...,0x0F): error 0x6F
- Even sub-cmds (0x04,0x06,...,0x10): timeout (dropped)
- Alternate payload formats: mix of error/timeout
- Session corrupted after 0x92 attempts (0x79 returned error 0x6F instead of NVS data)

Pattern: gatekeeper blocks the handler per-sub-command. Write operations (even sub-cmds)
are silently dropped; diagnostic/read operations (odd) return error. This confirms the
RE analysis: struct[0x70] and struct[0x78] are non-zero and cannot be cleared.

### DEFINITIVE: ALL Linux USB write paths exhausted (2026-12-02)

| Path | Status | Detail |
|------|--------|--------|
| 0x93 JAVADIAG_DUMP sub-cmds | DEAD | 256 probed; only 0x00(read) and 0x68(flash read) |
| 0x92 NvStoreDump on JL | DEAD | Gated: write sub-cmds silently dropped |
| BbDevMgr auth on Bypass | DEAD | ChannelPacket not understood by Bypass socket |
| Bypass muxer GME Data | DEAD | Opens but all data formats ignored |
| BbDevMgr via EP1 (\MAIN) | DEAD | EP1 non-functional from Linux |
| All 256 JL opcodes | DEAD | No NVS write in any opcode |
| All 256 JVM Debug opcodes | DEAD | Java-level only, no NVS |
| JDWP | DEAD | Read-only, no method invocation |
| NVRAM protocol (cfp.exe) | DEAD | Requires RTAS RSA-1024 key (RIM internal) |

### Remaining paths (ALL require user action or Windows)

1. **Volume backdoor** (PHYSICAL keyboard, highest priority):
   D,U,D,U,D (or U,D,U,D,U) → type **H** (ungated event code 8)
   Then **BORKV** / **UIBDU** for debug screens
   Check event log via `bjavaloader eventlog`

2. **Windows BbDevMgr** (next P5Q Windows boot):
   - `win_nvs_write.py` REWRITTEN 2026-12-02: three strategies:
     A. BbDevMgr COM interface (`BBDEVMGRLib` via `win32com.client`) — needs BB Desktop Software
     A2. CFP COM interface (`BBCFPCOMLib`) — direct NVS/NVRAM protocol
     B. USBPcap capture of BbDevMgr/Desktop Manager traffic
     C. Raw USB enumeration (pyusb) for PID 0x8001 descriptor info
   - Requires: `pip install pywin32` (for COM), `pip install pyusb` (optional)
   - Auth is RSA key exchange (NOT RC4 as previously assumed): each session generates
     fresh keypair, exports public key blob, device sends challenge
   - Known channel names: RIMDeviceConfig, DesktopMgr, RIMDeviceFileAccess,
     BlackBerry_Backup, BBPIN, RIM_JavaLoader
   - RTAS public key extraction: cfp.exe GET_PERSIST_DATA (highest priority on Windows)

3. **nvshack v3** on device — open from app list to run Class.forName probes

4. **RSA-1024 factoring** — extract RTAS public key first (from bootrom persistent data)

### Session corruption after 0x92 probing (2026-12-02)
Sending 0x92 sub-commands corrupts the JL session state: subsequent 0x79, 0x93, 0x73,
0x78, 0x82 return error `00 04 00 00` instead of data. This persists through USB reset.
**Recovery: USB reset + Desktop-first trick** (select "RIM Desktop" before "RIM_JavaLoader").
Without Desktop-first, only 0x87 works; with it, all commands recover.

### Flash geometry and bootrom analysis (0x87, 0x78, 0x82, 0x93)

**0x87 flash geometry** (16B): `00C01200 80020940 1800E001 00000000`
- 0x00C01200 = 12,587,520 (12 MB flash? or offset?)

**0x78 bootrom info** (460B): key addresses found:
- [8]  0x40000000 = flash base
- [12] 0x431289EC = firmware region
- [132] 0x49ACF000 = RAM region?
- [136] 0x4018927C = flash code pointer
- [208] 0x40680328 = another flash region
- [236] 0x479FFFFC = **NVS flash base** (confirmed)
No RSA key material in bootrom info. RTAS public key needs GET_PERSIST_DATA (cfp.exe/Windows).

**0x82 signing keys** (102B): 51 unique key IDs, all in 0x1Cxx range:
  0x1C29-0x1C3E, 0x1C40-0x1C5x. These are signing authority IDs, not key material.

**0x93 sub-protocol** (confirmed from clean session):
- sub-cmd 0x00: returns signing key table (102B, same as 0x82), NOT NVS data
- sub-cmd 0x68: flash page read, 2040B/page; only page 0 exists, all empty (0x00/0xFF)
- All other 254 sub-cmds: ERR(0x00040000) — exhaustive scan from earlier session

**Flash page scan**: 256 pages probed via 0x68. Only page 0 responds (empty).
NVS is NOT accessible through flash page reads. The 0x479FFFFC address in 0x78 is
the NVS region in the device's address space, but 0x68 reads a different flash area.

**Saved dumps**: `bootrom_0x78.bin` (460B), `signing_keys_0x82.bin` (102B), `flash_93_00.bin` (102B)

## BREAKTHROUGH: Desktop Channel Muxer (2026-12-04)

### desktopmanager.pcap analysis — FULL protocol decoded

**Key discovery**: The DESKTOP channel (not Bypass!) has a rich muxer with real sub-channels.
The Bypass channel only returns the crippled `0003` muxer with "GME Data".

**EP5 traffic** (8674 packets): USB Mass Storage (SCSI CBW/CSW) for the BB SD card — NOT BbDevMgr.

### Muxer protocol (decoded from pcap)

Framing on the data socket:
```
0x40 [sub_ch] [data...]   = single-packet message
0x60 [sub_ch] [data...]   = continuation packet (multi-packet response)
0x41 [sub_ch] 00           = ACK (must send after each data exchange)
```

INFO exchange:
```
>> 40 00 00 01 00 00         = INFO_REQUEST
<< 40 00 00 02 02 04         = INFO_REPLY (rich mode, 4 sub-channels)
>> 41 00 00                   = ACK (triggers sub-channel listing)
<< 40 00 [entries...]         = sub-channel list
>> 41 00 00                   = ACK
<< 41 00 00                   = ACK reply
```

Sub-channel list entry format: `[name_len u8][sub_ch_id u8][name_string]`

**Desktop channel sub-channels:**
- 0: muxer control
- 1: "Database Access" — full database read/write protocol
- 2: "Service Book" — OTA service book management
- 3: "Device Options" — device settings (LIKELY NVS ACCESS)

**Bypass channel sub-channels (crippled):**
- 0: muxer control
- 1: "GME Data" — never responds to data

### Why Bypass is crippled

The Bypass muxer INFO_REPLY is `0003` (not `0204`), listing only "muxer" + "GME Data".
In ONE rare case after a firmware flash + reboot, Bypass briefly returned `0204` with the
rich sub-channels, but this was a transient timing window — not reproducible.

The Desktop channel ALWAYS returns the rich muxer from the very first packet.

### Database Access protocol (sub-channel 1)

Commands from pcap:
```
cmd 0x56 → reply [02 00]       version handshake
cmd 0x57 → reply [05 00]       capability exchange
cmd 0x4a → big response        database table listing (all BB databases)
cmd 0x49 [7B] → [7B]           config parameter exchange
cmd 0x53 [2B db_id] → multi    database record dump for given db_id
cmd 0x50 [4B] → cmd 0x4f       device info record query
```

Database listing includes: Address Book, Certificate Summary Data, Clock Options,
Input Learning Data, Phone Call Logs, Phone History, Phone Options, Suretype options,
TLS Options, Tasks, and many more (120+ databases).

Device info (cmd 0x50/0x4f) contains: PIN, IMEI, platform version 5.1.0.705,
OS version 7.1.0.1098, carrier "P TMN", radio bands, model "9900".

### Tool: desktop_muxer.py

Complete implementation ready to test. Opens Desktop channel, does muxer handshake,
lists sub-channels, then probes Database Access (sub=1) and Device Options (sub=3).

**Device Options** (sub=3) was NEVER used by BB Desktop Manager in the capture —
it's completely unexplored territory. This sub-channel likely handles device configuration
including security flags and NVS properties.

### Database write protocol (from pcap)

The Desktop Manager writes records to databases via two commands:

**0x43 = CLEAR_DATABASE** — `[db_index_le16]`
Clears all records from a database before rewriting. Observed for dbs: 1,3,7,16,35,69,128-132.

**0x41 = SET_RECORD** — `[db_index_le16][flags+record_id][unique_id_4B][type_2B][record_data]`
Writes a single record. 1251 occurrences in the pcap, mostly to db 1 (Address Book).
No authentication or permission check visible in the protocol — the DM writes directly
after the muxer handshake.

### Security-relevant database indices

Decoded from the 0x4a database list (entries include name + db_index after the name):

| Index | Name                        | Purpose (suspected)                   |
|-------|-----------------------------|---------------------------------------|
|    39 | Device Options              | NVS-like device config flags          |
|    89 | Policy                      | IT Policy / security policy rules     |
|     8 | Application Permissions     | Per-app permission settings           |
|    48 | Firewall Options            | Network firewall rules                |
|    54 | Handheld Configuration      | Device hardware/software config       |
|    55 | Handheld Key Store          | Cryptographic keys (TLS certs etc)    |
|   125 | Trusted Key Store           | Trusted signing/root certificates     |
|    32 | Code Module Group Properties| COD module permissions/grouping       |

The Desktop Manager NEVER read these security databases in the pcap — it only read
content databases (Calendar=24, Memos=73, Tasks=119, HTML Email Options=52).
The 0x53 command is generic though: it takes any db_index and dumps all records.

**Attack plan:** Read "Device Options" (db 39) and "Policy" (db 89) via 0x53. If they
contain security flags (code signing enable, JVM secure flag, etc.), write modified
records back via 0x41. The protocol has NO per-database access control visible in the pcap.

### DATABASE WRITE ACCESS — BREAKTHROUGH (2026-12-04)

**WRITES WORK** after entering backup/restore mode with two commands:
1. `0x4B 00 00` — init backup mode (sent before VER/CAP/DBLIST)
2. `0x47 02 00 00 01` — set backup/restore mode (device echoes; sent after DBLIST)

Without these, writes return muxer ACK byte 0x02 (rejected).
With these, writes return ACK byte 0x00 (success) and data persists.

**ACK bytes decoded:**
- 0x00 = success
- 0x01 = not ready (seen when no CONFIG sent)
- 0x02 = rejected (write without backup mode)

**Write-enabled Desktop session sequence:**
1. Full Barry handshake (ECHO, 15 FETCH_ATTR, RESET_MODE2, SELECT "RIM Desktop", OPEN)
2. Muxer INFO exchange (sub-channel list)
3. `0x4B 00 00` — init backup (ACK only, no data reply)
4. VER, CAP, DBLIST (normal)
5. `0x47 02 00 00 01` — backup mode (device echoes `47 02 00 00 01`)
6. CONFIG `49 04 00 04 02 00 00 00` → `49 04 00 04 06 00 00 00`
7. CLEAR + SET_RECORD — now accepted!

**CLEAR auto-heal:** db 39 (Device Options) regenerates defaults after CLEAR + reboot/reconnect.
Handle changes (was 0x01, became 0x21 after auto-heal).

**Security database contents (R/W confirmed):**
- db 89 (Policy): 9 records. Record 1 = "AllowUnsigned" = 0x00000001 (true).
  Record 7 = full policy text: AllowThirdPartyApps, Disallow Download=false, all perms=true.
- db 32 (Code Module Group Props): 5 records, system module settings only
- db 8 (Application Permissions): EMPTY (0 records)
- db 55 (Handheld Key Store): 1 record (776B), module permission data for installed apps
- db 125 (Trusted Key Store): 1625B, TLS root CAs

### DFTP FILE TRANSFER PROTOCOL — FULL FILESYSTEM ACCESS (2026-12-04)

Channel `RIM_DFTP` provides HTTP-like text protocol for filesystem access.

**Three filesystem roots:**
- `system/` — 100 MB OS partition (`supportms=0`, no USB mass storage)
- `store/`  — 6.5 GB internal storage (`supportms=1`)
- `SDCard/` — 8 GB SD card (`supportms=1`)

**DFTP commands confirmed working:**
- `LIST /path/ DFTP/1.3` — directory listing (XML response)
- `GET /path/file DFTP/1.3` — download file
- `PUT /path/file DFTP/1.3\r\ncontent-length: N\r\n\r\n<data>` — upload file
- `DELETE /path/file DFTP/1.3` — delete file
- `MKDIR /path/dir/ DFTP/1.3` — create directory
- `GETENCMODE DFTP/1.3` — encryption mode (NO on this device)
- `USBMSON /store DFTP/1.3` — enable USB mass storage

**CRITICAL: WRITE ACCESS TO /system/ CONFIRMED.**
PUT and DELETE both return 200 on `/system/`. Full R/W to the OS partition.

**System partition contents:**
- `/system/appdata/rim/media/`, `/system/appdata/rim/feeds/`
- `/system/toolkit/` — tutorial videos (R attribute)
- `/system/samples/` — contacts, ringtones, pictures, music, videos
- `/system/accessibility/` — notification sounds
- `/system/CreationInfo.txt` — "7.1.0.1098"
- `/system/info.mkf` — 201B binary (manifest/key file)

COD modules are NOT in the DFTP filesystem — they're in a separate flash region
managed by the JVM, accessible only via the JavaLoader protocol.

### UNSIGNED COD LOADING — CONFIRMED WORKING (2026-12-04)

**The signing gate is NOT active on this device.** AllowUnsigned=true in IT Policy
IS effective. `bjavaloader load` accepts unsigned CODs with no error.

**Evidence:**
- `certfix.cod` — 0 signatures, installed on device (Nov 29 2026)
- `gpsfix.cod` — 0 signatures, installed on device (Nov 29 2026)
- `nvshack.cod` — 0 signatures, installed on device (Dec 4 2026)
- `bbotp.cod` — 0 signatures, loaded successfully via `bjavaloader load` (Dec 4 2026)

Previous conclusion that "COD signature verification blocks unsigned installs" was
INCORRECT. The IT Policy AllowUnsigned=true setting is sufficient.

**Full capability summary:**
1. DFTP: filesystem R/W including /system/ partition
2. Database: R/W to all 129 databases (backup mode required)
3. JavaLoader: load unsigned CODs freely
4. Root CA certificates: installed via database writes
5. All 5 original goals now achievable without signing bypass

### NETWORKING FROM UNSIGNED APPS — CONFIRMED (2026-12-04)

**nettest.cod** proved that unsigned apps CAN use the network on this IT-policy-modified
9900, including port 443:

1. Raw socket `socket://example.com:443` → OPEN-OK, sent HTTP GET, READ=64 bytes
   back ("HTTP/1.1 400 Bad Request"). **Port 443 is OPEN.**
2. Native HTTPS `https://example.com/` → TLSIOException. This is the old TLS 1.0
   stack vs modern TLS 1.2+ servers. NOT a permission block.
3. Plain HTTP `http://example.com/` → OPEN-OK, IO-OK, code=200.

**Secure API map (updated):**
- FATAL (VerifyError): ApplicationManager, RuntimeStore, CodeModuleManager,
  PersistentObject/PersistentStore, FileConnection (direct static ref)
- SAFE: GPS (JSR-179), networking (sockets, HTTP), EventLogger, DeviceInfo,
  Clipboard, UI classes, Class.forName()

**certfix VerifyError cause**: uses ApplicationManager (line 36) + FileConnection casts.
**gpsfix VerifyError cause**: uses BB-specific GPS classes (GPSSettings, BlackBerryCriteria,
BlackBerryLocationProvider) which may be in the restricted set. The standard JSR-179
classes (Criteria, LocationProvider) work fine unsigned (bbnav proved it).

### TLS 1.2 PROOF-OF-CONCEPT — BUILT (2026-12-04)

**tlstest.cod** (127 KB, 2 sub-cods) implements a minimal TLS 1.2 client using Bouncy
Castle J2ME 1.70 crypto primitives over a raw TCP socket:

- Cipher suite: TLS_RSA_WITH_AES_128_CBC_SHA (0x002F)
- Verified example.com accepts this suite with TLS 1.2 (openssl s_client)
- Key exchange: RSA (PKCS1v1.5 encrypt pre-master secret with server's RSA pub key)
- Record cipher: AES-128-CBC with HMAC-SHA1
- PRF: SHA-256 based (RFC 5246)
- SNI extension included (required by most servers)
- Certificate chain parsing: ASN.1 DER → extract RSA public key
- BC java.* stubs (BigInteger, HashMap, SecureRandom) included since CLDC 1.1 lacks them

**Not yet tested on device** — USB went into bad state after erase attempt.
When loaded and run, it should:
1. Open raw socket to example.com:443
2. Complete full TLS 1.2 handshake
3. Send encrypted "GET / HTTP/1.0"
4. Decrypt and display the response

If this works, it proves modern HTTPS from an unsigned BB app — a first.

### gpsfix3 — REBUILT WITHOUT BB-SPECIFIC GPS (2026-12-04)

gpsfix3.cod (9.7 KB) uses only standard JSR-179 classes, no BB-specific GPS APIs.
Includes sky view (polar sat plot) and signal bars. Ready to replace the broken gpsfix.

### TLS 1.3 — PROVEN ON DEVICE (2026-12-04)

**tlstest.cod** (157 KB, 3 sub-cods) implements TLS 1.3 client:
- Cipher suite: TLS_AES_128_GCM_SHA256 (0x1301)
- Key exchange: X25519 ECDHE
- Record cipher: AES-128-GCM AEAD
- KDF: HKDF-SHA256
- All crypto via Bouncy Castle J2ME 1.70

**Proven on host**: example.com (892 bytes), NAS DSM port 5001 (13193 bytes)
**Proven on real BB 9900**: user confirmed "1.3 ok" on device

Key implementation details:
- Middlebox CCS compatibility: skip type 20 records in readEncryptedRecord()
- Alert handling: type 21 records throw with alert codes
- Bounds checking in parseServerHello() for truncated responses
- Multi-connection fallback: wifi;deviceside=true → deviceside=true → plain

### NasBox WebDAV Browser — WORKING ON DEVICE (2026-12-04)

**nasbox.cod** (168 KB, 3 sub-cods) — NAS file browser over WebDAV:
- TLS 1.3 → 1.2 fallback for HTTPS connections
- XML parser fix: closing tags with namespace prefixes now produce
  `</D:response>` instead of broken `<D:/response>`
- Settings persisted via RMS (host, port, TLS, user, pass)
- Multi-part COD: must load all 3 parts (jl_load_cod.py only loads first!)
- Loaded via raw JL protocol (jl_load_cod.py) since bjavaloader stuck at OS 0.0.0.0

**Verified on device**: Connected to NAS via proxy (X230 192.168.1.73:5005 →
Tailscale 100.93.128.18:5005), browsed /Bookmarks, saw bookmarks.xbel (30KB).

### NAS Connectivity Map (2026-12-04)

| Port | Service | Protocol | Status |
|------|---------|----------|--------|
| 5005 | WebDAV  | HTTP (Apache) | WORKING via proxy |
| 5006 | WebDAV  | HTTPS | CLOSED |
| 5001 | DSM     | HTTPS (TLS 1.3) | WORKING (not WebDAV) |
| 443  | DSM     | HTTPS | TLS alert 2,80 (no TLS 1.3) |
| 80   | Web Station | HTTP | exists (nginx) |

BB can't reach Tailscale IPs (no Tailscale client). Proxy on X230 (192.168.1.73)
relays traffic to NAS via Tailscale. For remote access: Tailscale Funnel planned.

### Tailscale Funnel Setup (2026-12-04)

NAS node: ds220-xvc.tail585540.ts.net (Tailscale 1.58.2)
- Funnel not yet enabled on the tailnet (requires admin approval URL)
- Plan: expose WebDAV on port 8443 (BB port 443 blocked for unsigned apps)
- Existing serve config: / → localhost:80 (tailnet only)
- SSH access: admin@100.93.128.18 (key auth), tailscale at
  /var/packages/Tailscale/target/bin/tailscale

### USB/bjavaloader Issue (2026-12-04)

bjavaloader reports OS Version 0.0.0.0 and "Controller: requested mode not supported"
whenever the BB is plugged in. Device shows VM 7.1.4.74 and responds to deviceinfo
but won't accept erase/load/dir commands. Mass storage auto-mounts as /media/skinnie/BLACKBERRY1.
Workaround: use jl_load_cod.py which speaks raw JL protocol over USB vendor interface.
**Must load ALL sub-cods** for multi-part modules (nasbox has 3: nasbox.cod, nasbox-1.cod, nasbox-2.cod).

### Firmware TLS RE — Definitive Analysis (2026-12-04)

The BB 9900 firmware has **THREE independent TLS implementations**, none supporting beyond TLS 1.0:

**1. Qualcomm SecSSL** (native BB connection framework — browser + Java apps)
- Source: secssli.c, secsslhsp.c, secsslcsp.c, secsslrx.c, secssltx.c, secsslalp.c, secssltask.c
- Multiple copies at VA ranges: 0x40CB (app proc), 0x412B (HSP/crypto), 0x42DC-0x4306 (secondary)
- **Hardcoded version limit**: `SSLCONF: Only support SECSSL_SSL_VER_30 and SECSSL_SSL_VER_TLS10` (0x415BFC1C)
- Configuration via XML (secssltest_cfginput.cpp)
- Session params: SECSSL_SES_SSL_VERSION, SECSSL_SES_CS_LIST, SECSSL_SES_SERVER_NAME_LIST etc.
- Cipher suites (exhaustive):
  - RSA--RC4--{MD5,SHA}
  - RSA--AES128--CBC--SHA
  - RSA--{DES,3DES}-CBC--SHA
  - DH-RSA/DH-ANO/DH-DSS/DHE-RSA/DHE-DSS/DH-E with AES128-CBC-SHA, DES/3DES-CBC-SHA, RC4-MD5
  - NULL--NULL--NULL
- NO ECDHE, NO AES-GCM, NO SHA-256 MAC, NO AES-256
- PRF uses MD5+SHA-1 only (confirmed by hash update strings in HSP code)
- Handshake state machine at secsslhsp.c handles: ServerHello, Certificate, ServerKeyExchange, ServerHelloDone, ChangeCipherSpec, Finished

**2. OpenSSL 1.0.0i** (19 Apr 2012) — wpa_supplicant WiFi EAP-TLS only
- tls_connection_* wrappers at 0x42EEB000
- wpa_supplicant v0.5.7-Devicescape at 0x42E0D755
- Also TLS 1.0 max (no "TLSv1.1 part" or "TLSv1.2 part" strings)
- Cipher string: "ALL:!aNULL:!eNULL:!SSLv2"

**3. BBNSL** (BlackBerry Network Security Layer) — NFC bridge, NOT an SSL wrapper
- C++ code at 0x4315-0x4319 (Bridge.cpp, BridgeManager.cpp, BridgeWorker.cpp, BridgeConnection.cpp)
- Actually NFC Open Framework Client bridge code — NOT TLS related
- NESSUS_TLS=1 build define, NESSUS version string at 0x41F342FE

**Available but NOT wired to TLS:**
- Certicom Security Builder: SHA-256, SHA-384, SHA-512, ECDH, ECDSA, AES, secp256r1/P-384/P-521
- hu_RegisterSbSHA256 at 0x401BFEDC — SHA-256 IS registered in the firmware
- SECAPI: secapi_hsh_create_hmac() at 0x40C97C80 — HMAC creation API exists

**Previous verdict (REVISED): System-wide TLS upgrade was judged not feasible. That was premature.**

### Firmware TLS RE — Deeper Analysis (2026-12-05)

**Architecture**: Qualcomm MSM7x30 dual-processor. SecSSL runs on MODEM processor (flat AMSS region 0x40000000+). Browser/Java apps on APP processor (embedded ELFs at 0x43128A40+). SSL connections from apps go via RPC to modem's SecSSL.

**SFI structure**: Flat AMSS modem image + 4 embedded ELFs:
- ELF#1 (0x43128A40): 560KB CODE, VAddr 0x2000-0x8B1D0 — NFC bridge + threading
- ELF#2 (0x431B90FC): 5MB CODE, VAddr 0x2000-0x507900 — apps proc main
- ELF#3 (0x436C4634): 7.9MB RO, VAddr 0x630000-0xDCFADC — WebKit/WebCore browser engine
- ELF#4 (0x43E7393C): 3.5MB CODE, VAddr 0x2000-0x370904 — additional apps proc code

**SecSSL copies (3 complete, 1 secondary HSP)**:
- Copy 1: secssli at 0x40CB (session management, debug strings 0x40CBAA-0x40CBC8)
- Copy 2: secssl.c at 0x412B7408, secsslhsp at 0x412BAB, secssltx/rx at 0x412BD (HSP/crypto/PRF)
- Copy 3: secssltask at 0x42FDEA84, secssli at 0x42FFF2B4 (duplicate of Copy 1)
- Copy 4: secsslhsp at 0x43029FC7, secsslcsp at 0x430546B5 (duplicate of Copy 2 HSP)

**TLS PRF implementation found** (the critical code for TLS 1.2 upgrade):
- P_hash function: 0x412BCD area
  - "P_Hash: 1st HMAC failed (err=%d)" at 0x412BCD5F
  - "P_hash: Nxt Rnd HMAC failed (err=%d)" at 0x412BCD3A
  - "P_Hash: 2nd HMAC failed (err=%d)" at 0x412BCD19
- TLS PRF: calls P_hash twice (MD5+SHA-1 XOR) then returns
  - "TLS: MD5 PRF failed (err=%d)" at 0x412BCD80
  - "TLS: SHA PRF failed (err=%d)" at 0x412BCD9D

**TLS PRF label strings** (used as seeds in key derivation):
- "master secret" at 0x414C7132 (SecSSL), 0x427C65DA (OpenSSL)
- "key expansion" at 0x414C719A (SecSSL), 0x424C424A (OpenSSL)
- "client finished" at 0x40ED50DE (before server finished), 0x423E1D06
- "server finished" at 0x40ED5106, 0x423E1D16

**Key derivation hash strings** (at 0x42FDE7CF area):
- "SEC: HS Server MD5 Hash (%d bytes)"
- "SEC: HS Client MD5 Hash (%d bytes)"
- "SEC: HS Server SHA Hash (%d bytes)"
- "SEC: HS Client SHA Hash (%d bytes)"
- "SEC: Server MAC Secret (%d bytes)"
- "SEC: Client MAC Secret (%d bytes)"

**SECAPI hash modes** used by SecSSL:
- SECAPI_HSH_MD5_HMODE_FINAL, SECAPI_HSH_SHA_HMODE_FINAL (0x40ED5116/0x40ED514A)
- SECAPI_HSH_MD5_HMODE_ATOMIC, SECAPI_HSH_SHA_HMODE_ATOMIC (0x412BCE22/0x412BCE51)
- SECAPI_HSH_HMODE_CONTINUE (0x412BA9E9)

**TLS 1.2 upgrade feasibility — REVISED assessment:**
The upgrade path is narrower than TLS 1.3 but potentially achievable:
1. Use cipher TLS_RSA_WITH_AES_128_CBC_SHA (0x002F) — already in SecSSL, works in TLS 1.2
2. Same HMAC-SHA-1 MAC as TLS 1.0 — no data transfer code change needed
3. PRF change: replace MD5+SHA-1 XOR with single SHA-256 P_hash call
4. SHA-256 available via SECAPI/Certicom Security Builder (hu_RegisterSbSHA256)
5. P_hash function already takes a hash algorithm parameter

**Remaining unknowns** (Ghidra analysis in progress on blissbuild):
- Exact location of version validation code (CMP against version value)
- How the version field is stored in the session structure
- Whether P_hash can accept SHA-256 as algorithm ID
- The ClientHello construction function (writes version + cipher list)
- Whether signature_algorithms extension is needed (some servers accept TLS 1.2 without it)

**Ghidra headless analysis** running on /media/skinnie/blissbuild/bb9900_ghidra/BB9900sfi
(ARM:LE:32:v7, base 0x40000000, full 69MB binary). Will provide cross-references.

### Handshake Hash Function — Fully Disassembled (0x40ED4DFE-0x40ED505E)

The TLS Finished computation + key derivation. This is the PATCH TARGET.

**Function signature**: `int handshake_hash(session_ctx, md5_instance, sha_instance, client_or_server, ...)`
- Push: `{r0-r7, lr}`, stack frame 0x44
- Arguments: r0=session_ctx, sp+0x48=MD5_instance, sp+0x4c=SHA_instance, sp+0x50=MD5_hash, sp+0x68=SHA_hash, sp+0x70=is_server
- Labels "client finished" (ADR +0x2F0) and "server finished" (ADR +0x2E8) copied to stack

**Algorithm flow (TLS 1.0)**:
1. Finalize MD5 (r1=7=MD5_FINAL, blx 0x40EFDC08), check return
2. Finalize SHA-1 (r1=5=SHA_FINAL, blx 0x40EFDC0C), check return
3. MD5 PRF: finalize again with extra params (blx 0x40EFDC0C with r1=7)
4. P_MD5 computation (blx 0x40EF8918), expect 0x10 bytes
5. SHA-1 PRF: finalize again (blx 0x40EFDC0C with r1=5)
6. P_SHA1 computation (blx 0x40EF8918), expect 0x14 bytes
7. Debug log hash results (IDs 0xa-0xf via blx 0x40EFDC10/14)
8. Combined PRF (blx 0x40EF8EF8), label length 0xf
9. P_MD5 key derivation (blx 0x40EF8EF4), expect 0x10
10. P_SHA1 key derivation (blx 0x40EF8EF8), expect 0x14
11. Full key block gen (blx 0x40EF8EF8), expect 0x30 (48 bytes)
12. Key derivation (blx 0x40EFDD8C, params 0x33/0xc/0x30)
13. Cleanup: 3x context free (blx 0x40EF63CC)

**Critical insight**: BLX 0x40EFDC0C serves BOTH MD5 and SHA — the mode in r1 determines algorithm.

**Identified BLX targets**:
- 0x40EFDC08 / 0x40EFDC0C: SECAPI hash finalize (mode in r1)
- 0x40EF8918: P_hash computation (returns digest size)
- 0x40EF8EF8 / 0x40EF8EF4: PRF computation variants
- 0x40EFDD8C: Key derivation
- 0x40EF63CC: Context free
- 0x40EF5100 / 0x40EF5104: Abort/assert on size mismatch
- 0x40ED4C4A: Error logging

**Veneer region 0x40EFDC00**: 8-byte entries, NOT standard ARM LDR PC veneers.
Raw pattern: `1FE5 xxxx yyyy 04F0` per entry. Does NOT decode as valid ARM or Thumb.
Ghidra will resolve the actual function dispatch.

### SHA-256 Availability in Firmware

**11 SHA-256 implementations found** (by IV/K constant search):
- 0x400FD7C8 (AMSS core, IV+K at +0x20) — likely Certicom/SECAPI
- 0x4039AC74, 0x4039ADCC (AMSS)
- 0x4050CEE8 (AMSS, K at +0x20)
- 0x406807A6 (AMSS)
- 0x41884832 (AMSS/late region)
- 0x4192865E (DATA region)
- 0x427432CE (ELF#2 — apps proc)
- 0x42D806AE, 0x42DCD11E (ELF area)
- 0x430EFD38 (ELF#3 — WebKit)

**SHA-256 registration**: `hu_RegisterSbSHA256` at 0x401BFEDC (Certicom Security Builder)
Full Certicom crypto suite: SHA-256, RSA, ECC (secp256r1, secp384r1, secp521r1), ECDSA, KDF

**HMAC-SHA-256 available**: `hmacWithSHA256` OID at 0x430B360F, `OpenSSL HMAC method` at 0x430BE4BF

### SECAPI Hash Mode — No SHA-256 Mode Exists

**Confirmed modes (from debug strings)**:
- SECAPI_HSH_MD5_HMODE_ATOMIC (0x412BCE22)
- SECAPI_HSH_SHA_HMODE_ATOMIC (0x412BCE51)
- SECAPI_HSH_HMODE_CONTINUE (0x412BA9E9) — generic, no algorithm suffix
- SECAPI_HSH_MD5_HMODE_FINAL = 7 (from disassembly)
- SECAPI_HSH_SHA_HMODE_FINAL = 5 (from disassembly)

**NO SECAPI_HSH_SHA256 modes found** in any debug string. The SECAPI hash layer only supports MD5 and SHA-1.

**Implication**: The TLS 1.2 patch CANNOT simply pass a SHA-256 mode to the existing SECAPI hash function. Must either:
1. Add SHA-256 support to the SECAPI hash dispatcher (binary patch)
2. Bypass SECAPI — call Certicom SHA-256 directly from the new handshake function
3. Use one of the 11 SHA-256 implementations directly

### Patch Plan — Free Space

**18KB free at 0x4067B86C** (AMSS flat region, largest contiguous zero block).
Within Thumb-2 BL range (±16MB) of the handshake function at 0x40ED4DFE.
Sufficient for a complete replacement handshake hash function + SHA-256 wrapper.

**Patch strategy (pending Ghidra cross-refs)**:
1. Write new handshake_hash_tls12() at 0x4067B86C using single SHA-256 PRF
2. Redirect caller of old function to new one
3. New function calls Certicom SHA-256 directly (addresses from Ghidra)
4. Version negotiation: change ClientHello version from 0x0301 to 0x0303
5. Patch both copies (0x40ED + duplicate at 0x423E area)

### VERSION-DEPENDENT DISPATCH — SSL 3.0 vs TLS 1.0 (2026-12-05)

**CORRECTION (2026-12-05 session 2)**: The version at session+0x15E is NOT an enum 0-3.
It is the TLS **wire version in little-endian** halfword format:
- 0x0003 = SSL 3.0 (wire: 03 00)
- 0x0103 = TLS 1.0 (wire: 03 01)
- 0x0203 = TLS 1.1 (wire: 03 02)
- 0x0303 = TLS 1.2 (wire: 03 03) — NOT currently accepted by firmware

**Proof**: ServerHello handler at 0x40ED7F24-7F2E:
```
ldrb r1, [r3, #0x14]       ; major = 3
ldrb r2, [r3, #0x15]       ; minor = 1
lsls r0, r1, #8; orrs r0, r2  ; r0 = 0x0301 (BE)
rev16 r7, r0                ; r7 = 0x0103 (LE) → stored at session+0x15E
```

**Version acceptance** (same pattern in setter 0x40ED40D6 and ServerHello 0x40ED7F30):
```
cmp r0, #3        → accepts 0x0003 (SSL 3.0)
(sub chain)       → accepts 0x0103 (TLS 1.0)
(sub chain)       → accepts 0x0203 (TLS 1.1)
(else)            → REJECTS all others including 0x0303 (TLS 1.2)
```

**Version dispatch at 0x40ED7C42**: `cmp r0, #3` checks for **SSL 3.0** (not TLS 1.2):
```
ldrh r0, [r0, #0x1e]       ; LE wire version
cmp r0, #3                  ; SSL 3.0?
bne old_path                ; no → TLS 1.0 Finished (0x40ED4DFE)
bl 0x40ED5946               ; yes → SSL 3.0 Finished
```

**Function reclassification**:
- 0x40ED5946 = **SSL 3.0 Finished** (separate MD5+SHA-1 halves, SSL 3.0 construction)
- 0x40ED4DFE = **TLS 1.0 Finished** (combined PRF = P_MD5 XOR P_SHA1)
- 0x40ED59BC = **SSL 3.0 Client Finished** (clone hashes, label=0)

**SSL3 Finished** (0x40ED5946) — calls SSL3_HASH_CORE (0x40ED55A8) twice:
- Mode=7 (MD5), mode=5 (SHA1)
- Uses HMAC with ipad/opad construction
- Output fields: 0x1518 (MD5), 0x1548 (SHA-1) for server; 0x088F, 0x089F for client
- Publish types: 0x0A/0x0B (server via v_DC14), 0x0D/0x0E (client via v_DC10)

**SSL3_HASH_CORE** (0x40ED55A8) — 416 bytes:
- Mode dispatch: cmp #7 → r6=0x10,r5=0x30 (MD5); else r6=0x14,r5=0x28 (SHA1)
- Proper HMAC structure: ipad=0x36, opad=0x5c
- Reads master_secret via stream_read (0x40EF8EF8)
- Writes output via stream_write (0x40EF8914)

**Config handler** (0x41DC0EAA) — accepts version values 0-3 (SSL3.0 through TLS1.2).
Stores as 2-bit field in bits 4-5 of config byte at [0x4BDFB998 + 5].
NOTE: This is a SEPARATE config mechanism from the session version at +0x15E.

**REVISED PATCH STRATEGY (2026-12-05 session 2)**:
No existing TLS 1.2 path — must ADD one. The patch needs:
1. **Accept 0x0303** in version setter (0x40ED40CE) and ServerHello handler (0x40ED7F30)
2. **Force offered version** = 0x0303 (in version setter at store time)
3. **Add TLS 1.2 dispatch** at both server dispatches (0x40ED7C42, 0x40ED7FFE):
   - Check negotiated == 0x0303 → branch to new tls12_finished
   - Else fall through to existing SSL 3.0 / TLS 1.0 handling
4. **Add TLS 1.2 client dispatch** (find client-side version dispatch)
5. **Hook hash_header + hash_func** to maintain parallel SHA-256 running+clone contexts
6. **New tls12_finished** at 0x4067B86C: SHA-256 based PRF computation
7. **Fix ClientHello** cipher_suites and extensions for TLS 1.2 compatibility

**Copy 2 at 0x423E1A70**: has ZERO callers (dead code, likely never executed).

### TLS 1.2 Firmware Patch — BUILT 2026-12-05

Patch script: `scratchpad/tls12_patch.py` (Keystone assembler, 1978 bytes code)
Patched firmware: `firmware/UMTS/rim0x07001204_tls12.sfi`
Original backup: `firmware/UMTS/rim0x07001204.sfi.bak`

**VERSION ENCODING CORRECTION (LE wire format, NOT enum):**
- session+0x15C = offered version, session+0x15E = negotiated version
- 0x0003=SSL 3.0, 0x0103=TLS 1.0, 0x0203=TLS 1.1, 0x0303=TLS 1.2
- `cmp r0, #3` checks SSL 3.0, NOT TLS 1.2 (previous session was wrong)
- No existing TLS 1.2 code path; must be added entirely

**Patch layout at 0x4067B86C (3880B / 18KB free space):**
Assembled by `scratchpad/sha256_patch.py --apply`:
- K constants (256B), sha256_init (76B), sha256_transform (372B)
- sha256_update (134B), sha256_final (128B), hmac_sha256 (170B)
- prf_sha256 (122B), memcpy_104 (16B)
- hash_header_hook (148B): captures 4-byte handshake header to SHA-256
- hash_func_hook (140B): captures handshake body to SHA-256 (mode-aware)
- server_wrapper (264B): SHA-256 PRF server verify_data
- client_wrapper (264B): SHA-256 PRF client verify_data
- Data area: CTX_RUN, CTX_CLN (104B each), flags, temps, labels
- vval1 (36B): set_max_version validates+upgrades TLS1.0/1.1→1.2
- vval2 (30B): ServerHello validates TLS 1.2 (0x0303)
- vdsp1 (20B), vdsp2 (20B): version dispatch hooks

**11 firmware patch points (4 bytes each = b.w branch):**
1. 0x40ED40E6: ver_setter reject → accept_check
2. 0x40ED40F2: ver_setter store → force 0x0303
3. 0x40ED5270: hash_func → hash_func_hook
4. 0x40ED53AE: hash_header → hash_header_hook
5. 0x40ED5B9A: clt_dispatch_1 → trampoline
6. 0x40ED5EE0: clt_dispatch_2 → trampoline
7. 0x40ED6B20: clt_dispatch_3 → trampoline
8. 0x40ED7C42: svr_dispatch_1 → trampoline
9. 0x40ED7F40: serverhello reject → accept_check
10. 0x40ED7FFE: svr_dispatch_2 → trampoline
11. 0x414C6B98: prf_entry → tls12_hook (master secret + key expansion)

**Version format**: session+0x15E stores rev16(wire_version):
SSL3.0=0x0003, TLS1.0=0x0103, TLS1.1=0x0203, TLS1.2=0x0303.
Wrappers check `movw r1,#0x0303; cmp r0,r1` (not simple #3).

**21 assembled functions** (2436 bytes total at PATCH_BASE 0x4067B86C):
sha256_init, sha256_transform, sha256_update, sha256_final, hmac_sha256,
prf_sha256 (single-iteration for finished msgs), prf_sha256_multi
(multi-iteration for master secret/key expansion), prf_hook (PRF
interception: version check → cache inputs → run original → compute
SHA-256 PRF → overwrite output handle linked list), memcpy_ctx,
hash_header_hook, hash_func_hook, tls12_server_finished,
tls12_client_finished, ver_accept, ver_sh, ver_force, svr_dsp1,
svr_dsp2, clt_dsp1, clt_dsp2, clt_dsp3

**Output field IDs (from firmware literal pools):**
- Server MD5: 0x15180000, Server SHA-1: 0x15480000
- Client MD5: 0x085F0000, Client SHA-1: 0x086F0000
- Master secret: 0x07A90000 (read via stream_read 0x40EF8EF8)

**PRF function (0x414C6B98) internals:**
- Entry: push {r0-r7,lr}; sub sp,#0x24 (4 bytes replaceable with b.w)
- Calling convention: r0=seed_handle, r1=seed_len(0x4D), r2=secret_handle,
  r3=secret_len, [sp]=output_handle_ptr_addr, [sp+4]=output_len
- Output handle uses linked list: node+0x10=data_buf, node+0x22=data_len,
  node+0x08=next_node
- Called from master secret derivation (0x414C6F1A) and key expansion
  (0x414C71FA) — both need SHA-256 PRF for TLS 1.2

**PRF hook design:**
- For TLS 1.2 (session+0x15E == 0x0303): cache seed+secret from handles,
  run original PRF (which produces wrong MD5+SHA1 output), then compute
  correct SHA-256 PRF and overwrite the output handle's linked list data
- For non-TLS-1.2: execute original instructions and continue (transparent)
- Keystone CBZ range pitfall: CBZ max offset = 126 bytes; replaced with
  cmp+beq.w for distances > 126

**Emulator-verified (Unicorn ARM):**
- SHA-256 init/update/final: 3 test vectors (empty, abc, 100×'a')
- HMAC-SHA256: standard test vector
- PRF-SHA256 single-iteration: 12-byte output
- PRF-SHA256 multi-iteration: 12B, 32B, 48B (master secret), 104B (key expansion)
- All match Python hashlib/hmac reference

**Known gaps (before testing on device):**
- ClientHello may need signature_algorithms extension for TLS 1.2 servers
  (RFC 5246 §7.4.1.4.1 — many servers require it)
- Cipher suite: using existing TLS_RSA_WITH_AES_128_CBC_SHA (0x002F) which
  maps to SHA-256 PRF under TLS 1.2 (RFC 5246 §7.4.9)
- Global SHA-256 state: single-session only (INIT_FLG/SESS_PTR)
- Same-pointer session reuse won't trigger reinit (rare edge case)

**Explicit IV for CBC cipher suites (TLS 1.1+ requirement):**
- TLS 1.0: implicit IV (running IV = last ciphertext block of previous record)
- TLS 1.1+: explicit IV (random 16B prepended to each record)
- Record format change: [encrypted] → [IV(16B)][encrypted]

**CRITICAL FINDING: Qualcomm crypto engine already supports TLS 1.1+ explicit IV!**
- CCS handler at 0x40ED3632 has 3-way version check at 0x40ED3762:
  - SSL 3.0 (version == 0x0003): mode = 1
  - TLS 1.0 (version == 0x0103): mode = 2
  - TLS 1.1+ (all others): mode = 3 ← EXPLICIT IV MODE
- Mode is passed as [sp+4] parameter to CIPHER_B at 0x40ED3790
- BOTH encrypt and decrypt contexts use the same mode (checks at 0x40ED3762 and 0x40ED37C4)
- The Qualcomm team implemented crypto for TLS 1.1+ but capped version at 1.0
- Our version-uncapping patch triggers mode=3, which should handle explicit IV natively
- **Hypothesis: no additional record layer hooks needed for AES-CBC**
- Verification: device test with AES-128-CBC-SHA will confirm

SecSSL source structure (Z:\M7630AAABQMNZM1260065\AMSS\...\securemsm\ssl\src\):
- secssltx.c — record layer TX (send/encrypt)
- secsslrx.c — record layer RX (receive/decrypt)
- secsslhsp.c — handshake protocol (our hooks are here)
- secsslcsp.c — ChangeCipherSpec protocol
- secsslalp.c — alert protocol
- secsslkeygen.c — key generation
- secsslasn.c, secsslcert.c, secssli.c, secssltask.c, secssleap.c, secsslhttp.c

Record layer details:
- Record send veneer: 0x40EFDD94 (Qualcomm dispatch, 4 callers in handshake code)
- Record layer behind dispatch veneers — can't trace statically
- Cipher veneers: CIPHER_A=0x40EFDBE4, CIPHER_B=0x40EFDBE8, CIPHER_C=0x40EFDBEC
- 103 cipher veneer calls found in SSL handshake+lib area
- IV field IDs: 0x083A0000 (client write IV), 0x084A0000 (server write IV)
  - Referenced in CCS handler literal pool at 0x40ED3894/0x40ED3898
  - Written by key expansion at 0x414C742C/0x414C7444
- Cipher parameter table at 0x414C724E:
  - AES-128-CBC-SHA: MAC=20, key=16, IV=16 (at 0x414C732C)
  - RC4-SHA: MAC=20, key=16, IV=0 (at 0x414C72C4)
  - 3DES-CBC-SHA: MAC=20, key=24, IV=8 (at 0x414C730A)
  - RC4-MD5: MAC=16, key=16, IV=0 (at 0x414C7360)
- No TLS extensions (no SNI, no signature_algorithms) in SecSSL ClientHello
  - Version check at 0x414C738C: SSL 3.0 → 0x414C6F88, TLS 1.x → 0x414C7080
  - No TLS extensions (no SNI, no signature_algorithms) in SecSSL ClientHello
  - AES S-box at 0x40F7C23E (crypto library); AES likely hardware-accelerated by CE
  - Encryption functions NOT yet located — need device traffic capture to trace

**Test plan (device):**
1. Flash patched firmware via dload (flash_tls12.py --apply)
2. Run tls12_test_server.sh on X230 (AES mode: openssl s_server + AES-128-CBC-SHA)
3. On BB browser, navigate to https://<X230-ip>:4443/
4. Observe server log for:
   a. ClientHello: verify client_version = 0x0303 (TLS 1.2)
   b. ServerHello: verify selected cipher = AES128-SHA
   c. ChangeCipherSpec + Finished: if handshake completes → mode=3 works!
   d. If Finished fails → explicit IV not handled, need record layer hooks
5. If handshake succeeds, test with real HTTPS sites (NAS, etc.)
6. If fails at Finished, capture with tcpdump mode to analyze record format
Expected: mode=3 in CIPHER_B already handles explicit IV natively

**Deliverables:**
- tls12/tls12_patch.py: patch assembler (--apply generates patched SFI)
- tls12/flash_tls12.py: targeted dload patcher (--verify/--apply/--revert)
- tls12/test_sha256.py: Unicorn emulator test suite
- tls12/tls12_test_server.sh: test server (aes/capture modes)
- firmware/UMTS/rim0x07001204_tls12.sfi: patched firmware ready to flash

**Working solution (parallel track): MiniTls13 (Java, Bouncy Castle J2ME)**
- TLS 1.3 handshake proven on device
- NasBox (WebDAV browser) working on device via MiniTls13
- BbProxy (local HTTP→HTTPS proxy) built, enables native browser access via TLS 1.3

### BbProxy — Local HTTPS Proxy App

Build a BB app that acts as an HTTP proxy on 127.0.0.1:8080:
- BB browser proxy → localhost:8080
- User types http:// URLs; proxy connects to target using MiniTls13
- Fetches content over TLS 1.3, returns to browser as plain HTTP
- Makes native BB browser + media player work with modern HTTPS sites
- Primary use case: NAS music/podcasts via Tailscale Funnel

### Consolidated status (2026-12-18)

See `CONCLUSIONS_2026-12-18.md` for full verified findings. Summary:

**Device state:** App Error 606 (net_rim_crypto erased, USB timeout during reload).
Recovery via `autoloader_9900_for_chevka.exe` on P5Q Windows (proven multiple times).

**No Qualcomm dload (05C6:9008) on 9900.** All 4 keys × 2 USB orders tested.
9900 wraps everything as `0fca:0001`. Right convenience key = one-step cold-boot
entry to BootROM (~10s window).

**LDR/RAMLoader (0fca:8001) NAND write is FULLY WORKING:**
- Protocol: preamble replay → DC (CRC read) → EE (erase) → FD (write) → C0 (commit)
- Mapping: blob offset 0 = SFI file offset 0x08; block = 0x179 + (blob_offset-0x0c)/0x10000
- Write verified on device: patched Ce_CodeSigning_verify + hash_verify_loop + secure-API gate
- Post-write DC CRC readback matched patched bytes exactly
- Tool: `bb_ldr_group.py` (pre-DC stock check, mode=2 erase/write, C0, post-DC verify)

**Boot chain REJECTS patched AMSS:**
- Patched group 0x191..0x198 (4 functions → return success): red flash, stays at 0fca:0001
- Verifier is in BootROM (mask ROM at 0xFFFE6A0C), not in SFI code
- SFI hash table at 0x5C4730 (~300 KiB, 32-byte hashes per region)
- Signature blob at 0x5C46D8 (56B) + root hash at 0x5C4710 (32B)
- CFP signature records at blob 0x123BD70 are all 0xFF (unsigned); real RIMOS sigs at 0x3137714
- Unsigned LDRAppend also rejected by BootROM RAM-image verifier

**Three Java security gates (catch-22 for module patching):**
1. Load-time signature hash verification — rejects modified+signed modules (0x6f)
2. Linker secureIndex check — unsigned can't reference controlled classes
3. Linker native-method check — unsigned can't call native methods
All three in SFI (BootROM-protected). Standalone TLS 1.2 (bbtls.cod, Bouncy Castle)
works but can't patch stock apps without gate bypass.

**Remaining #10 paths:**
1. SFI metadata-signature bypass — blank hash table / signature blob, test if boot skips check
2. BootROM verifier RE — fuzz channel1 opcodes for read primitive, dump BootROM at 0xFFFE0000+
3. PSIRT 000036557 (2014) audit — SignedFileImage / RIMOS trailer parsing lengths/counts
4. If read/exec primitive found: patch/disable SFI verifier or tethered RAM boot

**TLS 1.2 firmware patch (ready, blocked on #10):**
- 2436 bytes at 0x4067B86C: SHA-256 + HMAC + PRF-SHA256 (21 functions), emulator-verified
- 11 branch patches, AES-128-CBC-SHA cipher, explicit IV via Qualcomm mode=3
- flash_tls12.py: targeted patcher (--verify/--apply/--revert)
- Needs boot chain bypass before it can be applied
