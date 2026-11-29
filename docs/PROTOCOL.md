# BB 9900 USB Protocol Reference

## Barry Protocol (transport layer)

All BB USB communication uses the Barry protocol on bulk endpoints
EP2 OUT (`0x02`) and EP2 IN (`0x82`).

### Handshake

1. **ECHO** (op=1): Send 8 random bytes, receive echo reply (op=2)
2. **Attributes** (op=5/6): Negotiate buffer sizes for 15 attribute types
3. **ExtProp** (op=0x1B): Enable extended properties
4. **Release/reclaim**: Release USB interface, re-find device, reclaim

### Channel management

- **SELECT_MODE** (op=7): `[op=7][ch=0xFF][flags=0][seq][mode_name\0padded_to_16]`
  - Reply op=8 (MODE_OK, assigned channel in `ch` field) or op=9 (MODE_NAK)
- **OPEN_SOCKET** (op=0x0A): `[op=0x0A][ch][flags=0][seq][buf_size:4LE]`
  - Reply op=0x10 (OPENED)
- **SEQ** (op=0x13): Flow control, must be ACK'd with matching payload
- **CLOSE** (op=0x0B): Channel close notification

### Data framing

```
[socket:2LE][total_size:2LE][data...]
```

Socket number = channel ID assigned by MODE_OK.

---

## Desktop Channel (`RIM Desktop`)

Must be opened first — other channels depend on it.

### Initialization

1. `INFO_REQUEST`: Send `40 00 00 01 00 00` on the Desktop socket
2. Receive `INFO_REPLY`: `40 00 00 02 [version] [caps]`
3. **ACK #1**: Send `41 00 00`, receive sub-channel list:
   ```
   40 00 [name_len] [ch_id] [name_ascii] [name_len] [ch_id] [name_ascii] ...
   ```
   Sub-channels: Database Access (1), Device Options (2), Service Book (3)
4. **ACK #2**: Send `41 00 00`, receive ACK `41 00 00`

After double-ACK, every command follows strict ACK protocol:
send command → receive response → send ACK `41 00 00` → receive ACK `41 00 00`

### Commands

All commands start with `40 01` (small response) or `60 01` (large response).

| Command | Byte | Description |
|---------|------|-------------|
| GET V | `40 01 56` | Version info |
| GET W | `40 01 57` | Unknown parameter |
| GET J | `40 01 4A` | Database list (all 128+ databases with numbers) |
| GET S | `40 01 53 [db]` | Database schema/summary |
| GET P | `40 01 50 [db] 00 [start_record] [flags]` | Read database records |
| GET Q | `40 01 51` | Database descriptors |
| GET I | `40 01 49` | Device info |
| GET G | `40 01 47` | Generic get |
| GET K | `40 01 4B` | Key store related |

### Key databases

| DB# | Name |
|-----|------|
| 0x07 | Application Permissions |
| 0x1F | Code Module Group Properties |
| 0x26 | Device Options |
| 0x2F | Firewall Options |
| 0x35 | Handheld Configuration |
| 0x4E | Options |
| 0x53 | Parental Controls |
| 0x57 | Policy |
| 0x6B | Service Book |

---

## Bypass Channel (`RIM Bypass`)

Opens only when Desktop mode is already active.

### BbDevMgr INFO

Send `40 00 00 01 00 00` → receive two packets:
1. `40 00 00 02 00 03` — INFO_REPLY (version 2, caps 0x0003)
2. `40 00 05 00 muxer 08 01 GME Data` — muxer with sub-channel "GME Data" (id=1)

### Muxer sub-channel

The "GME Data" sub-channel open protocol is **unknown**.
All probed command formats are silently ignored.
Desktop Manager never uses this channel beyond INFO.
AppLoader/Loader.exe tries Bypass repeatedly during flash but it's always rejected.

Only `cfp.exe` / BbDevMgr.exe (as a COM component) is known to use
the muxer for NVS and loader operations, but no capture of this exists.

---

## DFTP Channel (`RIM_DFTP`)

HTTP-like text protocol over Barry framing.

### Request format

```
VERB /path DFTP/1.3\r\n
[header: value\r\n]
\r\n
[body]
```

### Commands

| Verb | Description | Example |
|------|-------------|---------|
| LIST | Directory listing (XML) | `LIST /system/ DFTP/1.3` |
| GET | Read file | `GET /system/CreationInfo.txt DFTP/1.3` |
| PUT | Write file | `PUT /path DFTP/1.3\r\ncontent-length: N` + body |
| DELETE | Delete file | `DELETE /path DFTP/1.3` |
| STAT | File attributes | `STAT /path DFTP/1.3` |
| GETENCMODE | Encryption mode | `GETENCMODE DFTP/1.3` |
| USBMSON | USB mass storage on | `USBMSON DFTP/1.3` |

### Response format

```
DFTP/1.3 200\r\n
content-length: N\r\n
content-type: text/xml\r\n
\r\n
[body]
```

### Filesystem roots

All three roots support read and write:

```xml
<list>
  <root><name>system/</name><totalsize>104634368</totalsize></root>
  <root><name>SDCard/</name><totalsize>8046870528</totalsize></root>
  <root><name>store/</name><totalsize>6503235584</totalsize></root>
</list>
```

---

## BootLoader Channel (`RIM-BootLoader`)

Used by AppLoader/Loader.exe to upload a RAM loader binary.

### Handshake

1. Ping: `00 00 00 00 78 56 34 12` (magic `0x12345678`)
2. Mode set: `01 00 00 00 78 56 34 12`
3. After socket open, send `06 06` → receive 20-byte device descriptor

### RAM loader upload

```
[checksum:4][length:4LE=0x114][seq:4LE][type:2LE=0x0004][dest_addr:4LE][size:4LE=0x00010000][data:256B]
```

Each 256-byte chunk is ACK'd with a 20-byte response (checksum + status).
Total upload: ~1400 chunks = ~350 KB RAM loader binary.

### Device info (752-byte response)

After `cmd=0x01F0` probe, returns:
- Offset 36: "RIM BlackBerry Device" (device description)
- Offset 100: "ec_agent" (boot agent name)  
- Offset 116: Build date/time

---

## RAMLoader Channel (`RIM-RAMLoader`)

Runs the uploaded RAM loader for flash operations.

### Command format

```
[length:2LE][cmd:2LE][params/data...]
```

### Protocol phases

1. **Init**: cmd `0xB0` → reply `0xD0`
2. **Device info**: cmd `0xB4` → reply `0xD2` (192B, includes "M8G2FA" platform ID)
3. **Config read**: cmd `0xD9` → reply `0xC9` (248B)
4. **Event log**: cmd `0xB3` (140B) → reply `0xB4` (device log entries)
5. **Flash read**: cmd `0xE1`/`0xB2`/`0xD8`/`0xD3`/`0xD1`/`0xD2` → reply `0xC8` (16 KB pages)
6. **ELF enumeration**: cmd `0xF4` → `0xF7`, then `0xF5`/`0xF8` per module
7. **Flash erase**: cmd `0xEE` (44B) → reply `0xDE` (12B), one per sector
8. **Flash write**: cmd `0xFD` (16380B) → reply `0xDF` (8B), 4-5 pages per sector
9. **Reset**: cmd `0xE0` → reply `0xC3`

### Flash write sequence

For each flash sector:
1. `0xEE` erase sector → `0xDE` ACK
2. 4-5× `0xFD` write 16 KB page → `0xDF` ACK each
3. Repeat for next sector

Typical flash: ~1118 erases, ~5272 page writes ≈ 82 MB.

### ELF modules on device

Enumerated via `0xF5`/`0xF8`:
- NFC_java.elf
- OlympiaWebKit.elf
- OlympiaWebKitLDLL.ldll
- SaaS.elf

---

## Code Signing Behavior

### Unsigned modules: warning only

Loading a `.cod` with no signatures:
```
CMM: appname(NNNNN) no sig from 0x54545252
CMM: appname(NNNNN) no sig from 0x545252
CMM: appname(NNNNN) no sig from 0x33
```

Module stays linked and runs normally.

### Fatal cases

- Updating a previously-signed module with an unsigned version → deletion
- Accessing "secure" APIs (e.g., `ServiceBook.getSB()`) → `VerifyError`
- Auto-run flag without RRT signature → `missing RRT signature` (module stays but won't auto-start)

### Workaround

Always `bjavaloader erase <name>` before `bjavaloader load` for unsigned modules.

---

## BbDevMgr.exe (static analysis)

Location: `Program Files (x86)/Common Files/Research In Motion/USB Drivers/BbDevMgr.exe`

PE32 binary, 588 KB. COM server with `OpenChannelW`/`OpenChannelSafeW` methods.

### Dispatch table (VA 0x471840)

30 opcodes. Auth sequence: RSA-1024 key exchange + RC4 session encryption.
RSA exponent e=1 means the challenge plaintext IS the ciphertext.

### Channel names (from COM interface)

- RIMDeviceConfig
- RIMDeviceFileAccess
- DesktopMgr
- BlackBerry_Backup
- BBPIN

See [bbdevmgr_protocol_decode.md](bbdevmgr_protocol_decode.md) for full analysis.
