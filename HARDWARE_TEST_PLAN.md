# BB 9900 Hardware Test Plan — Code Signing Bypass via USB dload

## What You Need
- Bold 9900 (any carrier/region, BBOS 7.x)
- USB micro-B cable
- Linux PC (X230 or P5Q)
- `pip install pyusb` (if not already)
- udev rule for Qualcomm EDL (see below)

## Setup

### 1. udev rule
```bash
sudo tee /etc/udev/rules.d/99-qualcomm-edl.rules << 'EOF'
# Qualcomm HS-USB QDLoader 9008 (BB 9900 dload mode)
SUBSYSTEM=="usb", ATTR{idVendor}=="05c6", ATTR{idProduct}=="9008", MODE="0666"
EOF
sudo udevadm control --reload-rules
```

### 2. pyusb
```bash
pip install pyusb
```

### 3. Verify dload_tool.py works offline
```bash
cd /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack
python3 dload_tool.py test
```

---

## Step-by-Step Test Procedure

### Step 1: Enter dload mode

Try these methods in order:

**Method A — Battery pull + key combo**
1. Remove battery
2. Plug USB cable into PC (no battery yet)
3. Hold the **trackpad** (or trackpad + volume-down) pressed
4. Insert battery while holding
5. Watch `dmesg -w` for `05c6:9008`

**Method B — Nuked OS / boot loop**
1. If the device has a corrupted OS or is stuck on the loading screen
2. It may already be in dload mode
3. Check `lsusb | grep 05c6`

**Method C — BlackBerry Desktop Manager (Windows/Wine)**
1. Connect device normally
2. Use Desktop Manager → "Reload Software" → interrupt mid-flash
3. Device enters dload mode

**Method D — Software trigger (requires running OS)**
1. Install a debug .cod or use JL Commander to force a wipe
2. On next boot, corrupted state → dload entry

**What to look for:**
```bash
# Terminal 1: watch USB
dmesg -w | grep -i 'qualcomm\|05c6\|9008\|blackberry'

# Terminal 2: check enumeration
lsusb | grep 05c6
# Should show: Bus xxx Device xxx: ID 05c6:9008 Qualcomm, Inc.
```

If you see `05c6:9008` → dload mode is active. Proceed.

If you see `0fca:xxxx` (RIM/BlackBerry) → device booted normally, not in dload.

---

### Step 2: Test connectivity

```bash
sudo python3 dload_tool.py info
```

Expected output:
```
Connected to 05c6:9008
Sending NOP...
NOP: ACK (device responsive)
Requesting parameters...
PARAM response: 08...
```

If NOP gets ACK → HDLC protocol is working. If timeout → check USB, try different port.

---

### Step 3: UNLOCK

```bash
sudo python3 dload_tool.py unlock
```

Expected: `UNLOCK: success (device is now unlocked)`

**If it fails:**
- Error 0x0E = wrong password (device will watchdog-reset, try again from Step 1)
- Timeout = device may have reset already
- Error 0x04 = packet too short (bug in tool)

**IMPORTANT**: wrong password = device resets. Only one attempt per boot into dload.

---

### Step 4: Verify current code signing state

```bash
sudo python3 dload_tool.py verify_codesign
```

Expected: `Ce_CodeSigning_verify status: ORIGINAL (code signing enforced)`

This reads 8 bytes at VA 0x401ADCB4 via NAND_READ. If this works, we know:
- UNLOCK succeeded
- NAND_READ works with DDR addresses
- The firmware matches what we analyzed

If NAND_READ fails with error 0x0B (invalid address), the partition table
doesn't cover this VA. Try reading a known OSBL address first:
```bash
sudo python3 dload_tool.py nand_read 0x40000014 0x20
```
(should return ARM exception vectors: 18 F0 9F E5 ...)

---

### Step 5: Dump code signing function (optional backup)

```bash
sudo python3 dload_tool.py nand_read 0x401ADCB4 0x600 codesign_backup.bin
```

This saves 1536 bytes of the original function for reference/restore.

---

### Step 6: Apply the patch

```bash
sudo python3 dload_tool.py patch_codesign
```

Expected output:
```
Reading Ce_CodeSigning_verify entry...
Patching at VA 0x401adcb4...
  Original: ff4f2de95ddf4de2 (PUSH + SUB SP)
  Patched:  0100a0e31eff2fe1 (MOV R0,#1; BX LR)
NAND_WRITE: success (8 bytes at 0x401adcb4)
PATCH VERIFIED: Ce_CodeSigning_verify now always returns 1
```

---

### Step 7: Reset and boot

```bash
sudo python3 dload_tool.py reset
```

Watch `dmesg -w`:
- Device should disconnect from USB
- After 30-60 seconds, re-enumerate as `0fca:xxxx` (normal BB USB)
- BB logo → loading bar → home screen

**If device doesn't boot:**
- It's stuck in a boot loop or error screen
- Re-enter dload mode and restore the backup:
  ```bash
  sudo python3 dload_tool.py unlock
  sudo python3 dload_tool.py nand_write 0x401ADCB4 ff4f2de95ddf4de2
  sudo python3 dload_tool.py reset
  ```
- Or re-flash entirely via Desktop Manager .exe

---

### Step 8: Test code signing bypass

Once the device boots with the patch, test with a .cod that uses signature-gated APIs:

**Quick test — load a .cod with signature-level APIs:**
1. Build a test .cod that imports `net.rim.device.api.system.ApplicationManager`
   (secure index 4) or `net.rim.device.api.crypto.*` (secure index 1-2)
2. Load via `javaloader -u load test.cod`
3. If it loads without "Module 'test' has verification error" → **bypass works**

**What to check:**
- `javaloader -u eventlog` — look for signature verification errors
- `javaloader -u dir` — does the new module appear?
- Run the app — does the privileged API call succeed?

---

## Recovery Plan

### If patch breaks boot
1. Re-enter dload mode (Method A or B)
2. Unlock + restore original bytes:
   ```bash
   sudo python3 dload_tool.py unlock
   sudo python3 dload_tool.py nand_write 0x401ADCB4 ff4f2de95ddf4de2
   sudo python3 dload_tool.py reset
   ```

### If dload itself doesn't work
- Reflash completely using the `.exe` installer on Windows:
  `9900M_PBr7.1.0_rel2940_PL5.1.0.705_A7.1.0.1098_Claro___Argentina.exe`
- Or via BB Desktop Manager "Reload Software"

### Nuclear option
- Full wipe via Desktop Manager restores factory firmware
- The .sfi is the complete image; the exe can re-flash it

---

## Notes

### Known unknowns
- **Dload key combo**: exact combo for 9900 is undocumented. Online sources
  suggest holding the power button while connecting USB (no battery), or
  holding the escape key. Try multiple combos.
- **NAND_WRITE state[3]==2**: the write command checks a state byte. If
  NAND_WRITE fails after unlock, try sending PARTITION_INFO (cmd 0x10) first,
  or the RIM custom command (0x3A), which may set the required state.
- **NAND address mapping**: we believe DDR VA addresses work for NAND_READ.
  For NAND_WRITE, the address may need to be a physical NAND offset instead.
  If NAND_WRITE rejects the VA, try using the file offset (0x1ADCC8) or
  the offset minus the SFI header (0x1ADCB4).

### The emulator (tested 2026-11-20)
The BB 9900 simulator (under bbsim/) runs Java-only BBOS under Wine. It does
NOT emulate the Qualcomm hardware, NAND flash, or USB dload mode. It cannot
test the dload attack chain.

**The simulator also does NOT enforce code signing.** Tested: bbnav calls
signature-gated APIs (GPS, filesystem) and runs unsigned in the sim without
any issues. Patching the sim's Jvm.dll Ce_CodeSigning_verify (at 0x515C0,
same logic as the ARM version) has no observable effect because signing was
never enforced. The simulator is useful for testing .cod app behavior and UI,
but cannot validate the code signing bypass — that requires real hardware.
