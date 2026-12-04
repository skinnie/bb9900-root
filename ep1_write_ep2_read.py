#!/usr/bin/env python3 -Iu
"""Write to EP1, read from EP2. EP1 write succeeds but read always times out.
Maybe EP1 is a write-only endpoint and responses arrive on EP2."""

import ctypes, ctypes.util, struct, sys, time

LIBUSB_ERROR_TIMEOUT = -7

lib = ctypes.CDLL(ctypes.util.find_library('usb-1.0'))

class H(ctypes.Structure): pass
Hp = ctypes.POINTER(H)

lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
lib.libusb_init.restype = ctypes.c_int
lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
lib.libusb_open_device_with_vid_pid.restype = Hp
lib.libusb_set_auto_detach_kernel_driver.argtypes = [Hp, ctypes.c_int]
lib.libusb_set_auto_detach_kernel_driver.restype = ctypes.c_int
lib.libusb_claim_interface.argtypes = [Hp, ctypes.c_int]
lib.libusb_claim_interface.restype = ctypes.c_int
lib.libusb_release_interface.argtypes = [Hp, ctypes.c_int]
lib.libusb_release_interface.restype = ctypes.c_int
lib.libusb_bulk_transfer.argtypes = [Hp, ctypes.c_ubyte, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_uint]
lib.libusb_bulk_transfer.restype = ctypes.c_int
lib.libusb_clear_halt.argtypes = [Hp, ctypes.c_ubyte]
lib.libusb_clear_halt.restype = ctypes.c_int
lib.libusb_close.argtypes = [Hp]
lib.libusb_close.restype = None
lib.libusb_exit.argtypes = [ctypes.c_void_p]
lib.libusb_exit.restype = None
lib.libusb_strerror.argtypes = [ctypes.c_int]
lib.libusb_strerror.restype = ctypes.c_char_p

def bw(h, ep, data, to=3000):
    buf = ctypes.create_string_buffer(bytes(data))
    xf = ctypes.c_int(0)
    r = lib.libusb_bulk_transfer(h, ep, buf, len(data), ctypes.byref(xf), to)
    ok = r == 0
    if ok:
        print('  W 0x%02X %dB %s' % (ep, xf.value, data.hex()[:60]), flush=True)
    else:
        print('  W 0x%02X FAIL %d' % (ep, r), flush=True)
    return ok

def br(h, ep, to=3000):
    buf = ctypes.create_string_buffer(4096)
    xf = ctypes.c_int(0)
    r = lib.libusb_bulk_transfer(h, ep, buf, 4096, ctypes.byref(xf), to)
    if r == 0:
        d = bytes(buf[:xf.value])
        print('  R 0x%02X %dB %s' % (ep, len(d), d.hex()[:80]), flush=True)
        return d
    elif r == LIBUSB_ERROR_TIMEOUT:
        print('  R 0x%02X TIMEOUT' % ep, flush=True)
        return None
    else:
        print('  R 0x%02X FAIL %d' % (ep, r), flush=True)
        return None


INTRO = bytes([0x00, 0x00, 0x10, 0x00, 0x01, 0xFF, 0x00, 0x00,
               0xA8, 0x18, 0xDA, 0x8D, 0x6C, 0x02, 0x00, 0x00])

def bbp(cmd, ch=0xFF, seq=0):
    return struct.pack('<BBHBBBB', 0, 0, 8, cmd, ch, 0, seq)


ctx = ctypes.c_void_p()
lib.libusb_init(ctypes.byref(ctx))
h = lib.libusb_open_device_with_vid_pid(ctx, 0x0FCA, 0x8004)
if not h:
    print('No device'); sys.exit(1)
print('Device opened', flush=True)
lib.libusb_set_auto_detach_kernel_driver(h, 1)
lib.libusb_claim_interface(h, 0)

for ep in [0x01, 0x81, 0x02, 0x82]:
    lib.libusb_clear_halt(h, ep)

# Drain EP2
for _ in range(5):
    if br(h, 0x82, 200) is None: break

# === Baseline: EP2 write / EP2 read (should work) ===
print('\n=== Baseline: W EP2 / R EP2 ===', flush=True)
bw(h, 0x02, INTRO)
br(h, 0x82, 2000)

# Drain EP2
for _ in range(5):
    if br(h, 0x82, 200) is None: break

# === KEY TEST: W EP1 / R EP2 ===
print('\n=== Test 1: Barry intro W EP1 / R EP2 ===', flush=True)
bw(h, 0x01, INTRO)
d = br(h, 0x82, 3000)
if d:
    print('  EP1→EP2 WORKS!', flush=True)

# Drain
for _ in range(5):
    if br(h, 0x82, 200) is None: break

# === BbDevMgr INFO on EP1, read EP2 ===
print('\n=== Test 2: BbDevMgr INFO W EP1 / R EP2 ===', flush=True)
bw(h, 0x01, bbp(0x01, ch=0, seq=0))
d = br(h, 0x82, 3000)
if d:
    print('  BbDevMgr INFO via EP1 → response on EP2!', flush=True)
    if len(d) >= 5:
        print('  cmd=0x%02X' % d[4], flush=True)

# Drain
for _ in range(5):
    if br(h, 0x82, 200) is None: break

# === BbDevMgr CHANNEL_OPEN on EP1, read EP2 ===
print('\n=== Test 3: CHANNEL_OPEN W EP1 / R EP2 ===', flush=True)
bw(h, 0x01, bbp(0x03, ch=0xFF, seq=1))
for i in range(5):
    d = br(h, 0x82, 3000)
    if d is None: break
    if len(d) >= 8:
        _, _, total, cmd, ch_id, fl, sq = struct.unpack_from('<BBHBBBB', d)
        names = {0x02:'INFO_REPLY', 0x04:'OPEN_ACK', 0x05:'OPEN_NAK',
                 0x06:'OPEN_READY', 0x0A:'AUTH_CHAL', 0x15:'AUTH_CHAL2'}
        print('  CMD=0x%02X (%s) ch=%d' % (cmd, names.get(cmd,'?'), ch_id), flush=True)

# Drain
for _ in range(5):
    if br(h, 0x82, 200) is None: break

# === Also try BbDevMgr without Barry framing (raw 8-byte header) on EP1 ===
print('\n=== Test 4: BbDevMgr raw (no Barry) on EP1, read EP2 ===', flush=True)
raw_info = struct.pack('<BBHBBBB', 0, 0, 8, 0x01, 0, 0, 0)
bw(h, 0x01, raw_info)
d = br(h, 0x82, 3000)
if d:
    print('  Raw BbDevMgr on EP1 → EP2 response!', flush=True)

# === Try pure BbDevMgr opcodes (no framing at all) ===
print('\n=== Test 5: Bare opcode bytes on EP1 ===', flush=True)
bw(h, 0x01, bytes([0x01]))  # bare INFO
d = br(h, 0x82, 2000)
if d:
    print('  Bare opcode on EP1 → EP2!', flush=True)

bw(h, 0x01, bytes([0x03, 0xFF]))  # bare CHANNEL_OPEN
d = br(h, 0x82, 2000)
if d:
    print('  Bare CHANNEL_OPEN on EP1 → EP2!', flush=True)

lib.libusb_release_interface(h, 0)
lib.libusb_close(h)
lib.libusb_exit(ctx)
print('\nDone.', flush=True)
