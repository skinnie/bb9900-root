#!/usr/bin/env python3 -Iu
"""Try bare BbDevMgr CHANNEL_OPEN on RIM Bypass socket.

BbDevMgr.exe sends CHANNEL_OPEN (cmd=3) with channel_id=0xFF, flags=0, NO name payload.
Previous crash was caused by sending a name string.

The RIM Bypass channel works (we got INFO_REPLY and QUERY_INFO_REPLY).
"""

import ctypes, ctypes.util, struct, sys, time, os

# Load libusb-1.0
libusb = ctypes.cdll.LoadLibrary(ctypes.util.find_library('usb-1.0'))

# Constants
VID = 0x0FCA
PID = 0x8001
EP_OUT = 0x02
EP_IN = 0x82
IFACE = 0
TIMEOUT = 5000

class libusb_device_handle(ctypes.c_void_p):
    pass

# Init
ctx = ctypes.c_void_p()
libusb.libusb_init(ctypes.byref(ctx))

# Open device
handle = ctypes.c_void_p()
handle = libusb.libusb_open_device_with_vid_pid(ctx, VID, PID)
if not handle:
    print("Cannot open device"); sys.exit(1)
print("Device opened")

# Claim interface (no set_configuration — that crashes)
libusb.libusb_claim_interface(handle, IFACE)
print("Interface claimed")

def bulk_write(data, timeout=TIMEOUT):
    buf = (ctypes.c_uint8 * len(data))(*data)
    transferred = ctypes.c_int(0)
    ret = libusb.libusb_bulk_transfer(handle, EP_OUT, buf, len(data),
                                       ctypes.byref(transferred), timeout)
    return ret, transferred.value

def bulk_read(size=4096, timeout=TIMEOUT):
    buf = (ctypes.c_uint8 * size)()
    transferred = ctypes.c_int(0)
    ret = libusb.libusb_bulk_transfer(handle, EP_IN, buf, size,
                                       ctypes.byref(transferred), timeout)
    if ret == 0 and transferred.value > 0:
        return bytes(buf[:transferred.value])
    return None

def hexdump(data, prefix=""):
    for i in range(0, len(data), 16):
        hex_str = ' '.join('%02x' % b for b in data[i:i+16])
        ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print('%s%04x: %-48s %s' % (prefix, i, hex_str, ascii_str))

# The BB USB protocol wraps everything in socket+size headers
# For RIM Bypass: socket=9, then BbDevMgr sub-protocol

# First, let's just try reading what comes back after connecting
print("\n=== Read initial data ===")
for _ in range(3):
    data = bulk_read(timeout=2000)
    if data:
        print("Received %d bytes:" % len(data))
        hexdump(data)
    else:
        print("No data")
        break

# Send a Barry-style select for RIM Bypass
# Actually, we need to use the Barry protocol to select the channel first.
# Let's try the low-level approach: send on EP2 and read from EP2.

# The USB protocol starts with a socket select. Barry does this in Open().
# For raw USB, the first packet from the device is a "modes available" list.

# Let's try sending INFO_REQUEST (0x01) on socket 0
print("\n=== Send BbDevMgr INFO_REQUEST on socket 0 ===")
# BbDevMgr packet: [socket:2LE][size:2LE][cmd:1][data...]
# Socket 0, size=1, cmd=0x01 (INFO_REQUEST)
pkt = struct.pack('<HHB', 0, 1, 0x01)
ret, sent = bulk_write(pkt)
print("Write: ret=%d sent=%d" % (ret, sent))

for _ in range(3):
    data = bulk_read(timeout=3000)
    if data:
        print("Received %d bytes:" % len(data))
        hexdump(data)
    else:
        print("No data")
        break

# Now try bare CHANNEL_OPEN (cmd=3, ch=0xFF, no name payload)
print("\n=== Send BbDevMgr CHANNEL_OPEN (cmd=3, ch=0xFF, bare) ===")
# BbDevMgr format: [socket:2LE][size:2LE][cmd:1][channel_id:1]
# Socket 0, size=2, cmd=0x03, channel_id=0xFF
pkt = struct.pack('<HHBB', 0, 2, 0x03, 0xFF)
ret, sent = bulk_write(pkt)
print("Write: ret=%d sent=%d" % (ret, sent))

for _ in range(5):
    data = bulk_read(timeout=3000)
    if data:
        print("Received %d bytes:" % len(data))
        hexdump(data)
    else:
        print("No data")
        break

# Cleanup
libusb.libusb_release_interface(handle, IFACE)
libusb.libusb_close(handle)
libusb.libusb_exit(ctx)
print("\nDone.")
