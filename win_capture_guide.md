# Windows USB Capture Guide — BB 9900 BbDevMgr

## Goal
Capture BbDevMgr.exe talking to the BB 9900, specifically the JAVADIAG_DUMP session.
This gives us the exact wire format to replay from Linux.

## Prerequisites
1. **USBPcap** — https://desowin.org/usbpcap/ (install, reboot)
2. **Wireshark** — already installed, or https://www.wireshark.org/
3. **BlackBerry Desktop Manager** or **BbDevMgr.exe** (from BB Desktop Software)
   - If not installed: the BB USB driver alone may suffice (Windows Update should install it)

## Steps

### 1. Find the USB root hub
- Open USBPcapCMD.exe (run as admin)
- It lists root hubs and devices. Find the one with "BlackBerry" or "0FCA"
- Note the root hub number (e.g., `\\.\USBPcap1`)

### 2. Start capture
```cmd
USBPcapCMD.exe -d "\\.\USBPcap1" -o bb_capture.pcap
```
Or use Wireshark: Capture > USBPcap1 (it integrates)

### 3. Trigger BbDevMgr.exe
- Connect the BB 9900 via USB
- Run `C:\Program Files (x86)\Research In Motion\BlackBerry\BbDevMgr.exe`
- Or if Desktop Manager: open it, let it connect
- The initial handshake (mode select, auth) happens automatically

### 4. Trigger JAVADIAG_DUMP (if possible)
- In Desktop Manager: Advanced > Options > Java Log
- Or: the mere connection may issue a diagnostic dump
- If neither works, just capture the initial handshake — the auth flow is what we need

### 5. Stop capture
- Ctrl+C in USBPcapCMD, or stop in Wireshark
- Save as `bb_capture.pcap`

## What to look for in Wireshark

Filter: `usb.transfer_type == 0x03` (bulk transfers)

Key patterns:
- **Mode select**: "RIM Bypass" or "RIM Desktop" string in a USB OUT packet
- **INFO_REQUEST**: byte 0x01 near the start of a packet
- **INFO_REPLY**: byte 0x02 — contains device info
- **CHANNEL_OPEN**: byte 0x03, followed by 0xFF
- **AUTH_CHALLENGE**: byte 0x0A — contains TLV with RC4 nonce
- **AUTH_RESPONSE**: byte 0x0B — the host's response
- **JAVADIAG_DUMP**: byte 0x93 somewhere in the data

## Alternative: Zadig + Python

If BbDevMgr.exe doesn't cooperate:
1. Install Zadig (https://zadig.akeo.ie/)
2. Select the BlackBerry device
3. Replace the driver with WinUSB (or libusb-win32)
4. Run `python win_nvs_write.py`

WARNING: Zadig replaces the BB USB driver. Restore it via Device Manager > Update Driver
if you need Desktop Manager later.
