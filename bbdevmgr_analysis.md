# BbDevMgr Protocol Analysis — Path to NVS Write

Based on stanw47's 9930 research sessions 10, 11, 12, 23, 27, 29, 30.

## Architecture (4-layer stack)

```
Loader API (loaderNvStoreDump 0x92, etc.)
  └── ChannelPacket [socket u16 LE][total_size u16 LE][data]
       └── RIMDeviceManager named channel (OpenChannel "RIMDeviceConfig")
            └── BbDevMgr channel protocol (AUTH + DATA over RimUsb)
                 └── USB bulk endpoints (EP 0x82/0x02)
```

The loader opcodes (0x92 NvStoreDump, 0x11 DeletePersistentStore, etc.) are
serviced ONLY after the BbDevMgr channel layer is established. Without it,
the device returns only transport ACK (0x13) — confirmed on both 9930 and 9900.

## BbDevMgr Opcode Table (from BbDevMgr.exe @ 0x470840)

```
RESET_REPLY                 INFO_REQUEST / INFO_REPLY
CHANNEL_OPEN_REQUEST / CHANNEL_OPEN_ACK / CHANNEL_OPEN_NAK / CHANNEL_OPEN_READY
CHANNEL_TERM_REQUEST / CHANNEL_TERM_ACK / CHANNEL_TERM_NAK
CHANNEL_AUTH_CHALLENGE / CHANNEL_AUTH_RESPONSE / CHANNEL_AUTH_SUCCESS /
CHANNEL_AUTH_FAILURE / CHANNEL_AUTH_FAILURE2 / CHANNEL_AUTH_NO_UI
CHANNEL_QOS_REQUEST / CHANNEL_QOS_REPLY
DEVICE_FAILURE
QUERY_INFO_REQUEST / QUERY_INFO_REPLY
LARGE_MESSAGE
INFO_EXTENDED_REQUEST / INFO_EXTENDED_REPLY
```

## Channel Names (NOT USB SELECT_MODE names)

These are RIMDeviceManager-internal names passed to `OpenChannel()`:
- `DesktopMgr`
- `RIMDeviceConfig`
- `RIMDeviceFileAccess`
- `BlackBerry_Backup`
- `BBPIN`

None of these work as USB SELECT_MODE names (all return NOT_SELECTED 0x09).
They map onto the USB modes internally:
- `RIM Desktop` (socket 7/8) → carries the Desktop/HTTP channel
- `RIM_JavaLoader` (socket 5/6) → JL commands
- `RIM Bypass` (socket 8) → loader/raw channel

## Transport

BbDevMgr talks to the device via `DeviceIoControl` on the RimUsb driver with
custom IOCTLs:
```
0x222038  0x22203C  0x222044  0x222048  0x22204E  0x222054
```
The last group carries the channel name string.

On Linux, this maps to the USB bulk endpoints with Barry's ChannelPacket framing.

## Authentication

BbDevMgr uses ADVAPI32 crypto for the channel auth handshake:
- `CryptGenKey` / `CryptEncrypt` / `CryptDecrypt`
- Challenge-response between host and device
- The sequence: INFO_REQUEST → CHANNEL_OPEN_REQUEST(name) → AUTH_CHALLENGE ←
  AUTH_RESPONSE → AUTH_SUCCESS/FAILURE → CHANNEL_OPEN_READY → data

The auth keys may be:
1. Derived from the device password (consumer devices)
2. A fixed RIM service key (IT-managed devices)
3. No auth if device has no password set

## What We Know Works on the 9900

From our live testing:
- `RIM Bypass` selects (socket 8), ChannelPacket accepted
- Transport ACK (0x13) returned for every opcode sent without BbDevMgr init
- `RIM Desktop` selects (socket 7), database protocol partially works
- Full JL handshake works on `RIM_JavaLoader` (socket 5)

## Connection Sequence (from session27 vtable decode)

```
loaderConnect (0x57ABD0):
  1. create(0x581c40)              → CoCreateInstance + OpenChannel(name)
  2. vtable[0x20](arg)             → set mode/param
  3. vtable[0x00](buf, 0x800)      → open
  4. vtable[0x08]()                → query (returns byte==1)
  5. vtable[0x0c]()                → HELLO (sends 0x64, expects 0x65)
  6. vtable[0x34](opcode)          → send (e.g. 0x92)
  7. vtable[0x2c]()                → recv
```

The HELLO (0x64 → 0x65) is the JavaLoader-style handshake. After HELLO,
loader opcodes are serviced.

## Critical Insight: BootImage Handshake

The connection also has a "BootImage" handshake state machine at 0x5c1880:
- Logs "Requesting BootImage Handshake", "Connected to BootImage"
- Tunnel packet types: 0x03, 0x07
- Parser validates `u16 [obj+0x81a] == len`
- This sits BETWEEN the channel open and the HELLO

## Feasibility Assessment

### Path A: Full BbDevMgr reimplementation
- **Effort**: Multi-session, substantial
- **Blockers**: Auth crypto (CryptGenKey etc.), unknown key derivation
- **Benefit**: Full loader access (NvStoreDump, flash read/write)
- **Risk**: Device-side auth may require keys we don't have

### Path B: Bypass BbDevMgr via BootROM (our 9900 advantage)
- **Effort**: Lower — BootROM already answers multiple commands
- **Blockers**: RAMLoader rejected, need to find RAM write commands
- **Benefit**: Below the OS, no auth needed
- **Risk**: Limited command set, may not have NVS access

### Path C: Capture Windows AppLoader traffic
- **Effort**: Medium (needs Windows + Wireshark/USBPcap)
- **Blockers**: Need Windows host with BB Desktop Software
- **Benefit**: See the EXACT BbDevMgr sequence, replay from Linux
- **Risk**: Auth may be session-specific (crypto challenge)

### Path D: Desktop Channel database write
- **Effort**: Medium — btool already reads databases
- **Blockers**: Need record chaining for writes, signing keys not in DBs
- **Benefit**: Could modify Application Permissions or other config
- **Risk**: Won't reach NVS (firmware-embedded)

## Recommendation

1. **BootROM (Path B)** is highest priority — the 9900's multi-command BootROM
   is unique. Scan commands 0x20-0xFF, test 0x0B with payloads, try different
   SetMode sequences. If ANY command reads/writes flash or RAM, we have a path.

2. **Windows capture (Path C)** is the next logical step if BootROM is a dead
   end. Even a single captured session reveals the BbDevMgr init sequence.

3. **BbDevMgr reimplementation (Path A)** is the fallback — use Ghidra on
   BbDevMgr.exe to decode the auth and replay it.

4. **Desktop DB (Path D)** is worth a quick check for write capability but
   unlikely to reach signing config.
