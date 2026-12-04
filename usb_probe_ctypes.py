#!/usr/bin/env python3 -Iu
"""Probe BB 9900 USB endpoints using ctypes libusb1 directly.
Bypasses PyUSB to match Barry's exact libusb calling sequence."""
import ctypes, ctypes.util, struct, sys, time

# Load libusb-1.0
lib = ctypes.CDLL(ctypes.util.find_library('usb-1.0'))

# Types
class libusb_device_handle(ctypes.Structure): pass
handle_p = ctypes.POINTER(libusb_device_handle)

# libusb functions
lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
lib.libusb_init.restype = ctypes.c_int
lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
lib.libusb_open_device_with_vid_pid.restype = ctypes.POINTER(libusb_device_handle)
lib.libusb_set_auto_detach_kernel_driver.argtypes = [ctypes.POINTER(libusb_device_handle), ctypes.c_int]
lib.libusb_set_auto_detach_kernel_driver.restype = ctypes.c_int
lib.libusb_claim_interface.argtypes = [ctypes.POINTER(libusb_device_handle), ctypes.c_int]
lib.libusb_claim_interface.restype = ctypes.c_int
lib.libusb_set_configuration.argtypes = [ctypes.POINTER(libusb_device_handle), ctypes.c_int]
lib.libusb_set_configuration.restype = ctypes.c_int
lib.libusb_clear_halt.argtypes = [ctypes.POINTER(libusb_device_handle), ctypes.c_ubyte]
lib.libusb_clear_halt.restype = ctypes.c_int
lib.libusb_bulk_transfer.argtypes = [
    ctypes.POINTER(libusb_device_handle), ctypes.c_ubyte,
    ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_uint
]
lib.libusb_bulk_transfer.restype = ctypes.c_int
lib.libusb_release_interface.argtypes = [ctypes.POINTER(libusb_device_handle), ctypes.c_int]
lib.libusb_release_interface.restype = ctypes.c_int
lib.libusb_close.argtypes = [ctypes.POINTER(libusb_device_handle)]
lib.libusb_close.restype = None
lib.libusb_exit.argtypes = [ctypes.c_void_p]
lib.libusb_exit.restype = None
lib.libusb_set_interface_alt_setting.argtypes = [ctypes.POINTER(libusb_device_handle), ctypes.c_int, ctypes.c_int]
lib.libusb_set_interface_alt_setting.restype = ctypes.c_int

LIBUSB_ERROR_TIMEOUT = -7

def bulk_write(h, ep, data, timeout=3000):
    buf = ctypes.create_string_buffer(bytes(data))
    transferred = ctypes.c_int(0)
    r = lib.libusb_bulk_transfer(h, ep, buf, len(data), ctypes.byref(transferred), timeout)
    return r, transferred.value

def bulk_read(h, ep, size=4096, timeout=3000):
    buf = ctypes.create_string_buffer(size)
    transferred = ctypes.c_int(0)
    r = lib.libusb_bulk_transfer(h, ep, buf, size, ctypes.byref(transferred), timeout)
    return r, bytes(buf[:transferred.value])

def bulk_drain(h, ep, timeout=100):
    for _ in range(10):
        r, _ = bulk_read(h, ep, 4096, timeout)
        if r != 0: break

# Init
ctx = ctypes.c_void_p()
rc = lib.libusb_init(ctypes.byref(ctx))
print('libusb_init: %d' % rc, flush=True)

h = lib.libusb_open_device_with_vid_pid(ctx, 0x0FCA, 0x8004)
if not h:
    print('No device at 0fca:8004'); sys.exit(1)
print('Device opened', flush=True)

# Auto-detach kernel drivers (like Barry might do)
rc = lib.libusb_set_auto_detach_kernel_driver(h, 1)
print('set_auto_detach: %d' % rc, flush=True)

# Set configuration
rc = lib.libusb_set_configuration(h, 1)
print('set_configuration(1): %d' % rc, flush=True)

# Claim interface 0
rc = lib.libusb_claim_interface(h, 0)
print('claim_interface(0): %d' % rc, flush=True)

intro = struct.pack('<HH', 0, 5) + b'\x00'

# Try all 4 endpoint pairs, starting from pair 1 (like Barry)
for idx in [1, 2, 3, 0]:
    ep_out = idx + 1  # 0x01, 0x02, 0x03, 0x04
    ep_in = 0x80 | (idx + 1)  # 0x81, 0x82, 0x83, 0x84

    # Wait - endpoints are 1-based already
    ep_out = idx if idx > 0 else 4
    ep_in = 0x80 | ep_out
    # Nope, let me just be explicit
    pairs = [(0x01, 0x81), (0x02, 0x82), (0x03, 0x83), (0x04, 0x84)]
    ep_out, ep_in = pairs[idx]

    print('\nPair %d: OUT=0x%02X IN=0x%02X' % (idx, ep_out, ep_in), flush=True)

    # BulkDrain
    bulk_drain(h, ep_in)

    # Try intro
    wr, wn = bulk_write(h, ep_out, intro)
    print('  Write: rc=%d sent=%d' % (wr, wn), flush=True)
    if wr != 0:
        print('  Write failed, skip', flush=True)
        continue

    rr, rdata = bulk_read(h, ep_in, 4096, 1000)
    print('  Read: rc=%d len=%d data=%s' % (rr, len(rdata), rdata.hex() if rdata else ''), flush=True)

    if rr == 0 and len(rdata) > 0:
        print('  *** PAIR %d WORKS! ***' % idx, flush=True)
        break

    # ClearHalt + retry
    print('  ClearHalt...', flush=True)
    lib.libusb_clear_halt(h, ep_in)
    lib.libusb_clear_halt(h, ep_out)
    bulk_drain(h, ep_in)

    wr, wn = bulk_write(h, ep_out, intro)
    print('  Write2: rc=%d sent=%d' % (wr, wn), flush=True)
    if wr != 0:
        continue

    rr, rdata = bulk_read(h, ep_in, 4096, 1000)
    print('  Read2: rc=%d len=%d data=%s' % (rr, len(rdata), rdata.hex() if rdata else ''), flush=True)

    if rr == 0 and len(rdata) > 0:
        print('  *** PAIR %d WORKS after ClearHalt! ***' % idx, flush=True)
        break

# SetAltInterface fallback
if rr != 0 or not rdata:
    print('\nAll failed, trying set_interface_alt_setting...', flush=True)
    lib.libusb_set_interface_alt_setting(h, 0, 0)
    for idx in [1, 2, 3, 0]:
        pairs = [(0x01, 0x81), (0x02, 0x82), (0x03, 0x83), (0x04, 0x84)]
        ep_out, ep_in = pairs[idx]
        bulk_drain(h, ep_in)
        wr, wn = bulk_write(h, ep_out, intro)
        if wr != 0: continue
        rr, rdata = bulk_read(h, ep_in, 4096, 1000)
        print('  Pair %d after alt: rc=%d len=%d data=%s' % (idx, rr, len(rdata), rdata.hex() if rdata else ''), flush=True)
        if rr == 0 and rdata:
            print('  *** PAIR %d WORKS! ***' % idx, flush=True)
            break

lib.libusb_release_interface(h, 0)
lib.libusb_close(h)
lib.libusb_exit(ctx)
print('\nDone', flush=True)
