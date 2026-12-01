# Windows USB Capture — BbDevMgr Protocol

## Why this matters
The BB 9900's loader channel (RECOVER_FLASH, FORCE_ERASE, NvStoreDump) is behind
the BbDevMgr channel protocol. This protocol is NOT in the firmware — it's in the
USB/modem layer. A single captured Windows Desktop Manager session will reveal the
exact BbDevMgr init sequence, which we can then replay from Linux.

Once we have the channel, **36 of 38 loader opcodes are UNGATED** — including
RECOVER_FLASH (direct flash write) and FORCE_ERASE. Only NvStoreDump and BORK
require the gatekeeper check.

## What you need
1. **Windows PC** with USB port
2. **BlackBerry Desktop Software** installed (or at least BB USB drivers)
3. **USBPcap** — https://desowin.org/usbpcap/ (free, open-source USB sniffer)
4. **Wireshark** — already includes USBPcap filter support
5. **The BB 9900** connected via USB

## Steps

### 1. Install USBPcap
Download and install from https://desowin.org/usbpcap/
Reboot if prompted.

### 2. Start Wireshark with USBPcap
- Open Wireshark
- You should see USBPcap interfaces listed (USBPcap1, USBPcap2, etc.)
- **Find the right interface**: plug in the BB 9900, note which bus it appears on
  - The device shows as `0FCA:8004` (Research In Motion)
  - Start capture on the matching USBPcap interface

### 3. Open BB Desktop Manager
- Let it detect and connect to the 9900
- Wait until it shows the device as "Connected" in the main window
- Wait ~10 seconds more (let it finish initial sync)

### 4. Stop capture
- Stop the Wireshark capture
- Save as: `bb9900_desktop_session.pcapng`
- **Important**: save as pcapng, not pcap

### 5. Transfer the file
Copy `bb9900_desktop_session.pcapng` to this machine, into:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/`

### 6. Parse
```bash
cd /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack
python3 capture_replay.py parse bb9900_desktop_session.pcapng
```

## What we're looking for
The capture will show the full BbDevMgr handshake:
1. **INFO_REQUEST/REPLY** — device info exchange
2. **CHANNEL_OPEN_REQUEST** — with the channel name and format
3. **AUTH_CHALLENGE/RESPONSE** — if the device requires auth (may be skipped
   if no password is set)
4. **CHANNEL_OPEN_READY** — channel is live
5. **Loader HELLO (0x64→0x65)** — the loader handshake
6. **Loader opcodes** — whatever Desktop Manager sends (probably DeviceInfo, etc.)

## Alternative: Minimal capture with AppLoader
If BB Desktop Software isn't available, the firmware .exe installer includes
AppLoader which also talks through BbDevMgr:
1. Run `9900M_PBr7.1.0_rel2940_PL5.1.0.705_A7.1.0.1098_Claro___Argentina.exe`
2. Let it detect the device
3. Cancel before it starts loading (we just want the connection phase)
4. The capture will have the same BbDevMgr init sequence

## Fallback: Extract BbDevMgr.exe for Ghidra
If capture isn't practical, extract BbDevMgr.exe from the installer and
analyze it in Ghidra (x86 PE32). The channel protocol is fully in this binary:
- Opcode table at `0x470840`
- Channel state machine at `0x...` (use the RTTI class names)
- Auth crypto via ADVAPI32 (CryptGenKey/Encrypt/Decrypt)

The USB driver installer `BlackBerry-USBDrivers-5.0.0.3.exe` contains BbDevMgr.exe.
Run the installer to `C:\BBDrivers` (or extract with 7z/Universal Extractor).
