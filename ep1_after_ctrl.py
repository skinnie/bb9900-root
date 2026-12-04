#!/usr/bin/env python3 -Iu
"""
Test EP1 after sending RimUsb.sys control transfers.
Hypothesis: EP1 (\MAIN pipe) is inactive until configured via control transfers.

Uses ctypes libusb-1.0 only (no PyUSB, no set_configuration).
"""

import ctypes, ctypes.util, struct, sys, time

EP2_OUT = 0x02
EP1_IN  = 0x81
EP2_IN  = 0x82

LIBUSB_ERROR_TIMEOUT = -7

lib = ctypes.CDLL(ctypes.util.find_library('usb-1.0'))

class libusb_device_handle(ctypes.Structure):
    pass

handle_p = ctypes.POINTER(libusb_device_handle)

lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
lib.libusb_init.restype = ctypes.c_int
lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
lib.libusb_open_device_with_vid_pid.restype = handle_p
lib.libusb_set_auto_detach_kernel_driver.argtypes = [handle_p, ctypes.c_int]
lib.libusb_set_auto_detach_kernel_driver.restype = ctypes.c_int
lib.libusb_claim_interface.argtypes = [handle_p, ctypes.c_int]
lib.libusb_claim_interface.restype = ctypes.c_int
lib.libusb_release_interface.argtypes = [handle_p, ctypes.c_int]
lib.libusb_release_interface.restype = ctypes.c_int
lib.libusb_bulk_transfer.argtypes = [
    handle_p, ctypes.c_ubyte, ctypes.c_char_p, ctypes.c_int,
    ctypes.POINTER(ctypes.c_int), ctypes.c_uint
]
lib.libusb_bulk_transfer.restype = ctypes.c_int
lib.libusb_control_transfer.argtypes = [
    handle_p, ctypes.c_uint8, ctypes.c_uint8,
    ctypes.c_uint16, ctypes.c_uint16, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint
]
lib.libusb_control_transfer.restype = ctypes.c_int
lib.libusb_clear_halt.argtypes = [handle_p, ctypes.c_ubyte]
lib.libusb_clear_halt.restype = ctypes.c_int
lib.libusb_close.argtypes = [handle_p]
lib.libusb_close.restype = None
lib.libusb_exit.argtypes = [ctypes.c_void_p]
lib.libusb_exit.restype = None
lib.libusb_strerror.argtypes = [ctypes.c_int]
lib.libusb_strerror.restype = ctypes.c_char_p


def ctrl_in(h, bRequest, wValue=0, wIndex=0, length=64):
    buf = ctypes.create_string_buffer(length)
    r = lib.libusb_control_transfer(h, 0xA1, bRequest, wValue, wIndex, buf, length, 3000)
    if r >= 0:
        data = bytes(buf[:r])
        print('  CTRL_IN  0x%02X wV=%d wI=%d → %s (%dB)' % (bRequest, wValue, wIndex, data.hex(), r), flush=True)
        return data
    else:
        print('  CTRL_IN  0x%02X FAIL: %d' % (bRequest, r), flush=True)
        return None

def ctrl_out(h, bRequest, wValue=0, wIndex=0, data=None):
    buf = ctypes.create_string_buffer(data) if data else None
    dlen = len(data) if data else 0
    r = lib.libusb_control_transfer(h, 0x21, bRequest, wValue, wIndex, buf, dlen, 3000)
    if r >= 0:
        print('  CTRL_OUT 0x%02X wV=%d → OK' % (bRequest, wValue), flush=True)
    else:
        print('  CTRL_OUT 0x%02X wV=%d → FAIL(%d)' % (bRequest, wValue, r), flush=True)

def bulk_write(h, ep, data, timeout=3000):
    buf = ctypes.create_string_buffer(bytes(data))
    transferred = ctypes.c_int(0)
    r = lib.libusb_bulk_transfer(h, ep, buf, len(data), ctypes.byref(transferred), timeout)
    if r == 0:
        print('  WRITE EP 0x%02X: %d bytes → %s' % (ep, transferred.value, data.hex()[:60]), flush=True)
        return True
    else:
        err = lib.libusb_strerror(r).decode() if lib.libusb_strerror(r) else str(r)
        print('  WRITE EP 0x%02X: FAIL %d (%s)' % (ep, r, err), flush=True)
        return False

def bulk_read(h, ep, size=4096, timeout=3000):
    buf = ctypes.create_string_buffer(size)
    transferred = ctypes.c_int(0)
    r = lib.libusb_bulk_transfer(h, ep, buf, size, ctypes.byref(transferred), timeout)
    if r == 0:
        data = bytes(buf[:transferred.value])
        print('  READ  EP 0x%02X: %d bytes → %s' % (ep, len(data), data.hex()[:80]), flush=True)
        return data
    elif r == LIBUSB_ERROR_TIMEOUT:
        print('  READ  EP 0x%02X: TIMEOUT' % ep, flush=True)
        return None
    else:
        err = lib.libusb_strerror(r).decode() if lib.libusb_strerror(r) else str(r)
        print('  READ  EP 0x%02X: FAIL %d (%s)' % (ep, r, err), flush=True)
        return None


def bbdevmgr_pkt(cmd, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total, cmd, channel_id, flags, seq) + payload


print('=== EP1 after control transfer init ===\n', flush=True)

ctx = ctypes.c_void_p()
lib.libusb_init(ctypes.byref(ctx))
h = lib.libusb_open_device_with_vid_pid(ctx, 0x0FCA, 0x8004)
if not h:
    print('No device')
    sys.exit(1)
print('Device opened', flush=True)

lib.libusb_set_auto_detach_kernel_driver(h, 1)
r = lib.libusb_claim_interface(h, 0)
print('Claim: %d\n' % r, flush=True)

# Phase 1: RimUsb.sys control transfers to configure the pipes
print('--- RimUsb.sys pipe configuration ---', flush=True)
caps = ctrl_in(h, 0xA5, wIndex=1, length=2)
ep_cfg = ctrl_in(h, 0xA8, length=32)
ctrl_in(h, 0xA9, length=2)

# Configure ALL pipes (wValue 1-4 = pipe 0-3)
for wval in [1, 2, 3, 4]:
    ctrl_out(h, 0xA2, wValue=wval)

for wval in [1, 2, 3, 4]:
    ctrl_out(h, 0xA4, wValue=wval)

# Check status after configuration
ctrl_in(h, 0xA9, length=2)
print('\nPipe status after config:', flush=True)
for wval in [0, 1, 2, 3, 4]:
    ctrl_in(h, 0xB1, wValue=wval, length=8)

# Clear halt on all endpoints
print('\nClearing halt...', flush=True)
for ep in [0x01, EP1_IN, EP2_OUT, EP2_IN, 0x03, 0x83, 0x04, 0x84]:
    r = lib.libusb_clear_halt(h, ep)
    if r == 0:
        print('  clear_halt(0x%02X) OK' % ep, flush=True)

# Drain
for ep in [EP1_IN, EP2_IN]:
    for _ in range(3):
        d = bulk_read(h, ep, timeout=200)
        if d is None:
            break

# Phase 2: Test EP1 after pipe activation
print('\n=== Test A: EP1 read after ctrl init ===', flush=True)
d = bulk_read(h, EP1_IN, timeout=2000)
if d:
    print('  EP1 has UNSOLICITED data!', flush=True)

print('\n=== Test B: Write EP1, Read EP1 (pure EP1 pair) ===', flush=True)
intro = bytes([0x00, 0x00, 0x10, 0x00, 0x01, 0xFF, 0x00, 0x00,
               0xA8, 0x18, 0xDA, 0x8D, 0x6C, 0x02, 0x00, 0x00])
if bulk_write(h, 0x01, intro):
    d = bulk_read(h, EP1_IN, timeout=2000)

print('\n=== Test C: Write EP2, Read EP1 (cross-pair after ctrl) ===', flush=True)
if bulk_write(h, EP2_OUT, intro):
    d = bulk_read(h, EP1_IN, timeout=2000)
    if d:
        print('  CROSS-PAIR WORKS after ctrl init!', flush=True)
    else:
        d = bulk_read(h, EP2_IN, timeout=2000)
        if d:
            print('  EP2 responded instead (cross-pair still dead)', flush=True)

print('\n=== Test D: BbDevMgr INFO on EP1 write / EP1 read ===', flush=True)
info_pkt = bbdevmgr_pkt(0x01, channel_id=0, seq=0)
if bulk_write(h, 0x01, info_pkt):
    d = bulk_read(h, EP1_IN, timeout=2000)

print('\n=== Test E: BbDevMgr CHANNEL_OPEN on EP1 ===', flush=True)
open_pkt = bbdevmgr_pkt(0x03, channel_id=0xFF, seq=1)
if bulk_write(h, 0x01, open_pkt):
    for _ in range(3):
        d = bulk_read(h, EP1_IN, timeout=2000)
        if d is None:
            break
        if len(d) >= 5 and d[4] in (0x0A, 0x15, 0x06):
            print('  AUTH/READY on EP1!', flush=True)

# Phase 3: Try EP3 after ctrl init (might be activated now)
print('\n=== Test F: EP3 after ctrl init ===', flush=True)
if bulk_write(h, 0x03, intro):
    d = bulk_read(h, 0x83, timeout=2000)

print('\n=== Test G: EP4 after ctrl init ===', flush=True)
if bulk_write(h, 0x04, intro):
    d = bulk_read(h, 0x84, timeout=2000)

lib.libusb_release_interface(h, 0)
lib.libusb_close(h)
lib.libusb_exit(ctx)
print('\nDone.', flush=True)
