# BbDevMgr.exe Protocol Decode — Static Analysis Results

PE32 x86, 588 KB, image base 0x400000.

## PE Layout

| Section | VA         | VSize  | Raw Off | Raw Size |
|---------|------------|--------|---------|----------|
| .text   | 0x401000   | 0x54AA9| 0x1000  | 0x55000  |
| .rdata  | 0x456000   | 0x1A42C| 0x56000 | 0x1B000  |
| .data   | 0x471000   | 0x122A4| 0x71000 | 0xF000   |
| .rsrc   | 0x484000   | 0x73A8 | 0x80000 | 0x8000   |
| .reloc  | 0x48C000   | 0x588E | 0x88000 | 0x6000   |

## Opcode Table (30 entries at VA 0x471840)

```
 0  RESET_REPLY                 15  CHANNEL_QOS_REPLY
 1  INFO_REQUEST                16  DEVICE_FAILURE
 2  INFO_REPLY                  17  CHANNEL_AUTH_RESPONSE_NO_UI
 3  CHANNEL_OPEN_REQUEST        18  QUERY_INFO_REQUEST
 4  CHANNEL_OPEN_ACK            19  QUERY_INFO_REPLY
 5  CHANNEL_OPEN_NAK            20  LARGE_MESSAGE
 6  CHANNEL_OPEN_READY          21  CHANNEL_AUTH_CHALLENGE2
 7  CHANNEL_TERM_REQUEST        22  CHANNEL_TERM_ALL
 8  CHANNEL_TERM_ACK            23  INFO_EXTENDED_REQUEST
 9  CHANNEL_TERM_NAK            24  INFO_EXTENDED_REPLY
10  CHANNEL_AUTH_CHALLENGE      25  INFO_EXTENDED_DYNAMIC_REQUEST
11  CHANNEL_AUTH_RESPONSE       26  INFO_EXTENDED_DYNAMIC_REPLY
12  CHANNEL_AUTH_SUCCESS        27  UNKNOWN CODE3
13  CHANNEL_AUTH_FAILURE        28  CHANNEL_AUTH_RESPONSE2
14  CHANNEL_QOS_REQUEST         29  CHANNEL_AUTH_FAILURE2
```

## Dispatch Mechanism

At VA 0x4173E6 (vtable 0x45D1D4 handler[8]):

```asm
movzx eax, byte ptr [ebx + 0x78]      ; opcode = single byte from object field
call  dword ptr [eax*4 + 0x4801EC]     ; dispatch[opcode](ctx, arg1, arg2)
```

- Opcode is a **single byte** (0-29)
- Dispatch table in BSS at 0x4801EC, populated at runtime
- Handler receives 3 args on the stack

## C++ Class Hierarchy (3 vtables)

### Vtable 0x45D994 (20 entries) — Base/Transport class
Constructor at 0x419F56. Handles USB device access.

Key methods:
- **[1] 0x418659 — Open**: builds device path `<prefix>\MAIN` via CreateFileW.
  Format: `[device_path string] + \MAIN` with GENERIC_READ|GENERIC_WRITE.
  Device path comes from `[this+0xDC]` (set externally).
- **[2] 0x41876F — Close**: CloseHandle + cleanup events.
- **[3] 0x419FF4 — SetChannelParams**: copies 20 bytes (5 dwords) to `[this+0xC4]`,
  sets `[this+0xBD]=1`, calls 0x4197C9 to format channel identifier.
- **[4] 0x41A01A — SetChannelId**: stores u32 at `[this+0xC0]`,
  sets `[this+0xBC]=1`, calls 0x4197C9.
- **[13] 0x41924A — GetDeviceName**: copies device name from `[this+0xDC]`
  to caller's buffer with length.

Path builder at **0x4197C9** formats channel ID string as:
```
\r\n%08X-%s-%s
```
Where:
- `%08X` = channel number from `[this+0xC0]` (formatted via "%08X")
- First `%s` = hex of 20 bytes at `[this+0xC4]` (each byte via "%02X")
- Second `%s` = `%08X` of some value
Result stored at `[this+0x78]` with length at `[this+0xB8]`.

### Vtable 0x45D944 (19 entries) — Device Enumeration class
Constructor at 0x419E08. Uses Setupapi.dll + IOCTLs.

Key methods:
- **[12] 0x41905F — Enumerate**: IOCTL 0x222038 to read device info,
  compares against "RIM Composite Device" (at 0x45D878).
  If match AND Setupapi loaded (flag at 0x481424):
    - Calls vtable `[eax+0x4C]` (handler[19]) for device tree walk
    - Second IOCTL 0x222038 read
    - Parses via 0x418D2E
  Uses Setupapi CM_* functions to traverse USB device tree.

### Vtable 0x45D1D4 (19 entries) — Channel Manager class
Constructors at 0x4177B8/0x417844.

Key methods:
- **[7] 0x4172C9 — Connect**: wait/event logic, channel handshake
- **[8] 0x4173E6 — Dispatch**: opcode dispatch (see above)
- **[12] 0x4175BC — FormatDevicePath**: copies `\DosDevices\HCD0\Emulator`
  template (at 0x45D1B0), formats device path for IOCTL calls

## USB Driver IOCTLs

BbDevMgr talks to the RimUsb.sys driver via DeviceIoControl:

| IOCTL    | Purpose | Used at |
|----------|---------|---------|
| 0x222038 | Read device info/data | 0x41909E, 0x41914E, 0x419201 |
| 0x22203C | Unknown (enumerate?) | 0x41937A |
| 0x222044 | Read (device enum data, 0x7FC buffer) | 0x418E4A |
| 0x222048 | Write (send data to device) | 0x418FFF |
| 0x22204E | Unknown | 0x41A387, 0x41A462 |
| 0x222054 | Unknown | 0x419456 |

On Linux, these map to USB bulk transfers on EP2 (0x82/0x02) with
ChannelPacket framing: `[socket u16 LE][total_size u16 LE][data]`.

## Cryptographic Auth

### Imports (from ADVAPI32.dll IAT)
```
0x456000  CryptGenKey
0x456004  CryptImportKey
0x456008  CryptDecrypt
0x45600C  CryptEncrypt
0x456010  CryptAcquireContextA
0x456014  CryptDestroyKey
0x45603C  CryptGetProvParam
0x456040  CryptGetKeyParam
0x456078  CryptGenRandom
0x45607C  CryptExportKey
```

### Crypto Implementation (0x40E7E4 — 0x40EF28)

**Key Generation** (0x40E959):
1. `CryptGenKey(hProv, algId, flags=1, &hKey)` — algId is 1 (AT_KEYEXCHANGE) or 2 (AT_SIGNATURE)
2. `CryptExportKey(hKey, 0, PUBLICKEYBLOB=7, 0, NULL, &len)` — get size
3. `LocalAlloc(0x40, len)` — allocate
4. `CryptExportKey(hKey, 0, PUBLICKEYBLOB=7, 0, buf, &len)` — export public key
5. `CryptDestroyKey(hKey)` — destroy private key after export

This is **RSA public key exchange**: each session generates a fresh keypair, exports
the public key blob, and sends it to the device.

**Encrypt wrapper** (0x40E7E4):
```c
CryptEncrypt(hKey, 0/*hHash*/, FALSE/*bFinal*/, 0/*flags*/, pbData, &dwDataLen);
```

**Decrypt wrapper** (0x40E813):
```c
CryptDecrypt(hKey, 0/*hHash*/, FALSE/*bFinal*/, 0/*flags*/, pbData, &dwDataLen);
```

Both use `bFinal=FALSE` → stream mode (no PKCS padding on individual calls).

### Auth Sequence (inferred from opcode table + crypto)
```
Host → Device:  INFO_REQUEST (1)
Device → Host:  INFO_REPLY (2) [device info]
Host → Device:  CHANNEL_OPEN_REQUEST (3) [channel name]
Device → Host:  CHANNEL_AUTH_CHALLENGE (10) [device public key + challenge]
Host → Device:  CHANNEL_AUTH_RESPONSE (11) [host public key + encrypted response]
Device → Host:  CHANNEL_AUTH_SUCCESS (12) or CHANNEL_AUTH_FAILURE (13)
Host → Device:  CHANNEL_OPEN_READY (6)
```

If device has no password: AUTH_CHALLENGE may be skipped or use a fixed key.
The opcode CHANNEL_AUTH_RESPONSE_NO_UI (17) suggests a "no password" code path
exists but still uses the crypto exchange.

### Runtime Crypto Function Loading

BbDevMgr also loads Setupapi.dll at runtime (handle at 0x481420) for USB device
tree enumeration (CM_Locate_DevNodeA, CM_Get_DevNode_Registry_PropertyA, etc.).
Flag at 0x481424 indicates Setupapi is available.

The Setupapi functions are used in the device enumeration handler (vtable 0x45D944
handler[12]) to walk the USB device tree and find the BlackBerry device.

## COM Interface (from .rsrc typelib)

BbDevMgr.exe exposes COM methods:
- `OpenChannelW` / `OpenChannelSafeW` / `OpenChannelRequestW`
- `OpenChannelRedirectPwdW`
- Parameter: `channelName` (wchar string)
- `HandlePasswordRequired` (callback)

Channel names are NOT hardcoded — they're passed by the calling application
(BB Desktop Manager). Known names from documentation:
- `DesktopMgr` — desktop management
- `RIMDeviceConfig` — device configuration (loader access)
- `RIMDeviceFileAccess` — file system access
- `BlackBerry_Backup` — backup/restore
- `BBPIN` (found at 0x5CE2C) — PIN operations

## Key Findings for Linux Replay

1. **BbDevMgr protocol is a channel layer ON TOP of the USB transport**.
   On Windows: COM → BbDevMgr.exe → RimUsb.sys IOCTLs → USB.
   On Linux: we need to send the BbDevMgr opcodes inside ChannelPacket data.

2. **Auth is RSA key exchange** — implementable in Python (cryptography library).
   Each session generates a fresh keypair. No pre-shared secret needed.

3. **The opcode is a single byte** in the packet data. The exact packet format
   (header before the opcode) is not fully decoded — the Windows driver adds
   framing that maps to ChannelPacket framing on the wire.

4. **No "skip auth" path** — if crypto can't load, the connection fails.
   CHANNEL_AUTH_RESPONSE_NO_UI (17) still does crypto, just without a UI prompt.

5. **Device enumeration uses Setupapi** (not related to the protocol itself).

## What's Still Missing

- **Exact BbDevMgr packet header format**: how many bytes before the opcode?
  Is it just `[opcode u8][data...]` or does it have a length prefix?
  The ChannelPacket already has socket+length, so the BbDevMgr data inside
  might start directly with the opcode.

- **AUTH_CHALLENGE content format**: what fields are in the challenge?
  (public key blob? nonce? device PIN hash?)

- **INFO_REQUEST/INFO_REPLY content**: what device info is exchanged?

- **Which channel enables loader access**: RIMDeviceConfig? DesktopMgr? Or
  does it bypass channels entirely via a different mechanism?

## Recommended Next Steps

1. **Windows USB capture** (Path C): capture a Desktop Manager session with
   USBPcap to see the exact byte format of BbDevMgr packets on the wire.
   This would resolve all missing pieces in one session.

2. **Try BbDevMgr opcodes on JL channel**: on the working JL channel (socket 5),
   try sending `[opcode=0x01]` (INFO_REQUEST) as the data payload. The JL
   channel might relay BbDevMgr packets after HELLO.

3. **Try BbDevMgr opcodes on Bypass with simple framing**: on socket 8,
   try `[opcode u8]` as bare data, with and without length prefix.

4. **Try NvStoreDump (0x92) on JL channel**: after JL HELLO+SetUnknown1,
   try the full two-packet JL format for opcode 0x92. The gating might be
   at the JL level, not at the BbDevMgr level.
