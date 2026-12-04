#!/usr/bin/env python3 -Iu
"""
BB 9900 USB init via class control transfers — mimics RimUsb.sys.

RimUsb.sys on Windows uses USB class-specific control transfers on EP0
to set up sub-interfaces (\MAIN, \SERIAL, etc.) before BbDevMgr can talk.
This script reproduces that initialization on Linux, then attempts
BbDevMgr channel protocol on EP2.

Control transfer bRequest codes (from RimUsb.sys RE):
  0xA2 OUT zero-len (wValue encodes data)  — pipe/mode config
  0xA4 OUT zero-len (wValue encodes data)  — alternative pipe config
  0xA5 IN  2 bytes (wIndex=1)              — capabilities handshake
  0xA8 IN  17 bytes                        — endpoint/pipe configuration
  0xA9 IN  2 bytes                         — status register

Confirmed responses on BB 9900:
  0xA5 = 0x0026 (PID 0x8004), 0x0027 (PID 0x0001)
  0xA8 = 11 00 01 01 04 00 01 02 01 02 02 02 03 02 03 03 02
  0xA9 = 0x0000
"""

import struct, sys, time
import usb.core, usb.util

EP_OUT = 0x02
EP_IN  = 0x82

def find_device():
    for pid in [0x8004, 0x8001]:
        d = usb.core.find(idVendor=0x0FCA, idProduct=pid)
        if d:
            print('Found device PID=0x%04X' % pid, flush=True)
            return d, pid
    print('No BB device found')
    sys.exit(1)

def ctrl_in(d, bRequest, wValue=0, wIndex=0, length=2):
    """USB class control transfer IN (device-to-host)."""
    bmReq = 0xA1  # Class, Device, IN
    try:
        r = d.ctrl_transfer(bmReq, bRequest, wValue, wIndex, length, timeout=3000)
        data = bytes(r)
        print('  CTRL_IN 0x%02X wVal=%d wIdx=%d → %s (%dB)' %
              (bRequest, wValue, wIndex, data.hex(), len(data)), flush=True)
        return data
    except usb.core.USBError as e:
        print('  CTRL_IN 0x%02X FAILED: %s' % (bRequest, e), flush=True)
        return None

def ctrl_out(d, bRequest, wValue=0, wIndex=0, data=b''):
    """USB class control transfer OUT (host-to-device)."""
    bmReq = 0x21  # Class, Device, OUT
    try:
        d.ctrl_transfer(bmReq, bRequest, wValue, wIndex, data, timeout=3000)
        print('  CTRL_OUT 0x%02X wVal=%d wIdx=%d data=%s → OK' %
              (bRequest, wValue, wIndex, data.hex() if data else '(none)'), flush=True)
        return True
    except usb.core.USBError as e:
        print('  CTRL_OUT 0x%02X FAILED: %s' % (bRequest, e), flush=True)
        return False


d, pid = find_device()

# Detach kernel drivers
cfg = d.get_active_configuration()
for intf in cfg:
    try:
        if d.is_kernel_driver_active(intf.bInterfaceNumber):
            d.detach_kernel_driver(intf.bInterfaceNumber)
            print('Detached driver from iface %d' % intf.bInterfaceNumber, flush=True)
    except: pass

try: d.set_configuration()
except: pass
usb.util.claim_interface(d, 0)
print('Claimed interface 0\n', flush=True)

# Phase 1: RimUsb.sys initialization sequence
print('=== PHASE 1: USB Class Control Transfers ===', flush=True)

# 1. Read capabilities
caps = ctrl_in(d, 0xA5, wIndex=1, length=2)
if caps:
    cap_val = struct.unpack('<H', caps)[0]
    print('  Capabilities: 0x%04X' % cap_val, flush=True)
    print('    Bit 0 (dev type 0x32): %s' % bool(cap_val & 1), flush=True)
    print('    Bit 1: %s' % bool(cap_val & 2), flush=True)
    print('    Bit 2: %s' % bool(cap_val & 4), flush=True)
    print('    Bit 5: %s' % bool(cap_val & 32), flush=True)

# 2. Read endpoint config
cfg_data = ctrl_in(d, 0xA8, length=17)
if cfg_data and len(cfg_data) >= 5:
    n_pairs = cfg_data[4]
    print('  EP pairs: %d' % n_pairs, flush=True)

# 3. Read status
status = ctrl_in(d, 0xA9, length=2)
if status:
    print('  Status: 0x%04X' % struct.unpack('<H', status)[0], flush=True)

# 4. Configuration writes — try different wValue settings
# RimUsb.sys sends these to configure the \MAIN pipe
print('\n--- Pipe configuration ---', flush=True)
for wval in [1, 2, 3, 4, 0x100, 0x200]:
    ctrl_out(d, 0xA2, wValue=wval)

# 5. Alternative configuration
for wval in [1, 2, 3, 4]:
    ctrl_out(d, 0xA4, wValue=wval)

# 6. Read status again (may have changed)
status2 = ctrl_in(d, 0xA9, length=2)

# 7. Read B1 (pipe status)
print('\n--- Pipe status ---', flush=True)
for wval in [0, 1, 2, 3, 4]:
    ctrl_in(d, 0xB1, wValue=wval, length=8)

# Phase 2: Bulk protocol probes
# INSIGHT from 0xA8 config: pipe descriptors show:
#   Pipe 0 (\MAIN): OUT=EP2(0x02), IN=EP1(0x81) — CROSS-PAIR!
#   Pipe 1 (Barry):  OUT=EP2(0x02), IN=EP2(0x82) — same pair
# So \MAIN reads from EP1, writes to EP2. Barry reads from EP2, writes to EP2.
# All prior tests used EP2/EP2 (Barry). The \MAIN path needs EP2-out/EP1-in!

print('\n=== PHASE 2A: Barry standard (EP2/EP2) ===', flush=True)
for _ in range(5):
    try: d.read(0x82, 4096, timeout=200)
    except: break

intro = struct.pack('<HH', 0, 5) + b'\x00'
try:
    d.write(0x02, intro, timeout=3000)
    r = bytes(d.read(0x82, 0x10000, timeout=2000))
    print('EP2/EP2 Intro: %s (%dB)' % (r.hex(), len(r)), flush=True)
except usb.core.USBError as e:
    print('EP2/EP2 Intro failed: %s' % e, flush=True)

print('\n=== PHASE 2B: Cross-pair \\MAIN (write EP2, read EP1) ===', flush=True)
for _ in range(5):
    try: d.read(0x81, 4096, timeout=200)
    except: break

# Try Barry Intro on write-EP2 / read-EP1
try:
    d.write(0x02, intro, timeout=3000)
    r = bytes(d.read(0x81, 0x10000, timeout=2000))
    print('EP2-out/EP1-in Intro: %s (%dB)' % (r.hex(), len(r)), flush=True)
except usb.core.USBError as e:
    print('EP2-out/EP1-in Intro failed: %s' % e, flush=True)

# Try raw BbDevMgr INFO (bare opcode) on the cross-pair
try:
    d.write(0x02, bytes([0x01]), timeout=3000)
    r = bytes(d.read(0x81, 4096, timeout=2000))
    print('EP2-out/EP1-in raw INFO: %s (%dB)' % (r.hex(), len(r)), flush=True)
except usb.core.USBError as e:
    print('EP2-out/EP1-in raw INFO failed: %s' % e, flush=True)

# Try BbDevMgr full header on cross-pair
print('\n--- BbDevMgr CHANNEL_OPEN on \\MAIN (EP2→EP1) ---', flush=True)
for _ in range(5):
    try: d.read(0x81, 4096, timeout=200)
    except: break
ch_info = struct.pack('<BBHBBBB', 0, 0, 8, 0x01, 0, 0, 0)
try:
    d.write(0x02, ch_info, timeout=3000)
    r = bytes(d.read(0x81, 4096, timeout=3000))
    print('BbDevMgr INFO on \\MAIN: %s (%dB)' % (r.hex(), len(r)), flush=True)
except usb.core.USBError as e:
    print('BbDevMgr INFO on \\MAIN failed: %s' % e, flush=True)

ch_open = struct.pack('<BBHBBBB', 0, 0, 8, 0x03, 0xFF, 0, 1)
try:
    d.write(0x02, ch_open, timeout=3000)
    for i in range(5):
        try:
            r = bytes(d.read(0x81, 4096, timeout=3000))
            print('CHANNEL_OPEN resp %d: %s (%dB)' % (i, r.hex(), len(r)), flush=True)
            if len(r) >= 5 and r[3] in (0x0A, 0x15, 0x06):
                print('*** GOT AUTH CHALLENGE OR OPEN_READY! ***', flush=True)
        except usb.core.USBTimeoutError:
            break
        except usb.core.USBError as e:
            print('Read %d error: %s' % (i, e), flush=True)
            break
except usb.core.USBError as e:
    print('CHANNEL_OPEN write failed: %s' % e, flush=True)

# Phase 2C: Also try EP1-out/EP1-in (full pair 0)
print('\n=== PHASE 2C: Full EP1 pair ===', flush=True)
for _ in range(5):
    try: d.read(0x81, 4096, timeout=200)
    except: break
try:
    d.write(0x01, intro, timeout=3000)
    r = bytes(d.read(0x81, 0x10000, timeout=2000))
    print('EP1/EP1 Intro: %s (%dB)' % (r.hex(), len(r)), flush=True)
except usb.core.USBError as e:
    print('EP1/EP1 failed: %s' % e, flush=True)

try: usb.util.release_interface(d, 0)
except: pass
print('\nDone.', flush=True)
