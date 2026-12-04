#!/usr/bin/env python3 -Iu
"""
Cross-pair EP2→EP1 test using ctypes libusb-1.0.
Writes BbDevMgr packets to EP2 (0x02) and reads from EP1 (0x81).

Barry always uses EP2/EP2. But the device's 0xA8 config shows pipe 0
(\MAIN) uses OUT=EP2(0x02) / IN=EP1(0x81). If BbDevMgr responses arrive
on EP1, Barry would never see them.

This script avoids PyUSB entirely. It does NOT call set_configuration
(which crashes this device). It only claims the interface and does
bulk I/O.
"""

import ctypes, ctypes.util, struct, sys, time

EP2_OUT = 0x02
EP1_IN  = 0x81
EP2_IN  = 0x82

LIBUSB_REQUEST_SET_CONFIGURATION = 9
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
    handle_p, ctypes.c_ubyte,
    ctypes.c_char_p, ctypes.c_int,
    ctypes.POINTER(ctypes.c_int), ctypes.c_uint
]
lib.libusb_bulk_transfer.restype = ctypes.c_int

lib.libusb_control_transfer.argtypes = [
    handle_p, ctypes.c_uint8, ctypes.c_uint8,
    ctypes.c_uint16, ctypes.c_uint16,
    ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint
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


def bulk_write(h, ep, data, timeout=3000):
    buf = ctypes.create_string_buffer(bytes(data))
    transferred = ctypes.c_int(0)
    r = lib.libusb_bulk_transfer(h, ep, buf, len(data), ctypes.byref(transferred), timeout)
    if r == 0:
        print('  WRITE EP 0x%02X: %d bytes OK → %s' % (ep, transferred.value, data.hex()[:60]), flush=True)
        return transferred.value
    else:
        err = lib.libusb_strerror(r).decode() if lib.libusb_strerror(r) else str(r)
        print('  WRITE EP 0x%02X: FAIL %d (%s)' % (ep, r, err), flush=True)
        return r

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
        return r


def bbdevmgr_pkt(cmd, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total, cmd, channel_id, flags, seq) + payload


# Barry's intro packets (from probe.cc)
INTRO_0 = bytes([0x00, 0x00, 0x10, 0x00, 0x01, 0xFF, 0x00, 0x00,
                 0xA8, 0x18, 0xDA, 0x8D, 0x6C, 0x02, 0x00, 0x00])
INTRO_1 = bytes([0x00, 0x00, 0x08, 0x00, 0x05, 0xFF, 0x00, 0x00])


print('=== Cross-pair EP2→EP1 test ===\n', flush=True)

ctx = ctypes.c_void_p()
r = lib.libusb_init(ctypes.byref(ctx))
if r != 0:
    print('libusb_init failed: %d' % r)
    sys.exit(1)

h = lib.libusb_open_device_with_vid_pid(ctx, 0x0FCA, 0x8004)
if not h:
    print('No device at 0fca:8004')
    sys.exit(1)
print('Device opened', flush=True)

lib.libusb_set_auto_detach_kernel_driver(h, 1)

r = lib.libusb_claim_interface(h, 0)
print('Claim interface 0: %d' % r, flush=True)
if r != 0:
    err = lib.libusb_strerror(r).decode() if lib.libusb_strerror(r) else str(r)
    print('  Error: %s' % err)
    sys.exit(1)

# Clear halt on the endpoints we'll use
print('\nClearing halt on endpoints...', flush=True)
for ep in [EP2_OUT, EP1_IN, EP2_IN]:
    r = lib.libusb_clear_halt(h, ep)
    print('  clear_halt(0x%02X) = %d' % (ep, r), flush=True)

# Drain any pending data from EP1 and EP2
print('\nDraining...', flush=True)
for ep in [EP1_IN, EP2_IN]:
    for i in range(3):
        d = bulk_read(h, ep, timeout=200)
        if d is None or isinstance(d, int):
            break

# ===== Test 1: Barry intro on EP2/EP2 (baseline) =====
print('\n=== Test 1: Barry intro EP2 write / EP2 read ===', flush=True)
bulk_write(h, EP2_OUT, INTRO_0)
r = bulk_read(h, EP2_IN, timeout=2000)
if r and not isinstance(r, int):
    print('  EP2/EP2: ALIVE! Response: %s' % r.hex(), flush=True)
else:
    print('  EP2/EP2: no response', flush=True)

# ===== Test 2: Barry intro on EP2/EP1 (cross-pair) =====
print('\n=== Test 2: Barry intro EP2 write / EP1 read ===', flush=True)
bulk_write(h, EP2_OUT, INTRO_0)
r = bulk_read(h, EP1_IN, timeout=2000)
if r and not isinstance(r, int):
    print('  EP2/EP1: ALIVE! Response: %s' % r.hex(), flush=True)
else:
    print('  EP2/EP1: no response', flush=True)

# ===== Test 3: BbDevMgr INFO on EP2 write / EP1 read =====
print('\n=== Test 3: BbDevMgr INFO EP2→EP1 ===', flush=True)
info_pkt = bbdevmgr_pkt(0x01, channel_id=0, seq=0)
bulk_write(h, EP2_OUT, info_pkt)
for ep in [EP1_IN, EP2_IN]:
    r = bulk_read(h, ep, timeout=2000)
    if r and not isinstance(r, int):
        print('  EP 0x%02X responded! %s' % (ep, r.hex()), flush=True)

# ===== Test 4: BbDevMgr CHANNEL_OPEN on EP2 write / EP1 read =====
print('\n=== Test 4: BbDevMgr CHANNEL_OPEN EP2→EP1 ===', flush=True)
open_pkt = bbdevmgr_pkt(0x03, channel_id=0xFF, seq=1)
bulk_write(h, EP2_OUT, open_pkt)
for ep in [EP1_IN, EP2_IN]:
    r = bulk_read(h, ep, timeout=3000)
    if r and not isinstance(r, int):
        print('  EP 0x%02X responded! %s' % (ep, r.hex()), flush=True)
        if len(r) >= 8:
            _, _, total, cmd, ch_id, fl, sq = struct.unpack_from('<BBHBBBB', r)
            names = {0x02: 'INFO_REPLY', 0x04: 'OPEN_ACK', 0x05: 'OPEN_NAK',
                     0x06: 'OPEN_READY', 0x0A: 'AUTH_CHAL', 0x15: 'AUTH_CHAL2'}
            print('    CMD=0x%02X (%s) ch=%d' % (cmd, names.get(cmd, '?'), ch_id), flush=True)

# ===== Test 5: Pure EP1 pair =====
print('\n=== Test 5: EP1/EP1 write+read ===', flush=True)
bulk_write(h, 0x01, INTRO_0)
r = bulk_read(h, EP1_IN, timeout=2000)
if r and not isinstance(r, int):
    print('  EP1/EP1: ALIVE! Response: %s' % r.hex(), flush=True)
else:
    print('  EP1/EP1: no response', flush=True)

# ===== Test 6: Check EP3 and EP4 =====
print('\n=== Test 6: EP3 and EP4 ===', flush=True)
for ep_w, ep_r in [(0x03, 0x83), (0x04, 0x84)]:
    bulk_write(h, ep_w, INTRO_0)
    r = bulk_read(h, ep_r, timeout=1000)
    if r and not isinstance(r, int):
        print('  EP%d/EP%d: ALIVE! %s' % (ep_w, ep_w, r.hex()), flush=True)
    else:
        print('  EP%d/EP%d: no response' % (ep_w, ep_w), flush=True)

# Cleanup
lib.libusb_release_interface(h, 0)
lib.libusb_close(h)
lib.libusb_exit(ctx)
print('\nDone. Device should still be alive.', flush=True)
