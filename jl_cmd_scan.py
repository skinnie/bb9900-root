#!/usr/bin/env python3 -u
"""Scan for undocumented JL (JavaLoader) commands.

Barry knows these JL opcodes:
  0x63 UNKNOWN3, 0x64 HELLO/ACK, 0x65 HELLO_ACK, 0x67 SET_COD_SIZE,
  0x68 SEND_DATA, 0x69 ERASE, 0x6a WIPE_APPS, 0x6b WIPE_FS,
  0x6d GET_DIRECTORY, 0x6e GET_DATA_ENTRY, 0x6f NOT_SUPPORTED,
  0x70 SET_UNKNOWN1, 0x71 DEVICE_INFO, 0x73 GET_LOG, 0x74 GET_LOG_ENTRY,
  0x78 OS_METRICS, 0x79 BOOTROM_METRICS, 0x7b FORCE_ERASE,
  0x7c SET_TIME, 0x7d GET_SUBDIR_ENTRY, 0x7e SAVE_MODULE,
  0x7f GET_SUBDIR, 0x80 SET_COD_FILENAME, 0x87 GET_SCREENSHOT,
  0x88 CLEAR_LOG, 0x8d GOODBYE, 0x8e LOG_STRACES, 0x91 RESET_FACTORY

  Also from prior: 0x92 = NvStoreDump (returned 0x6f NOT_SUPPORTED)

We want to find commands that:
- Return something other than 0x6f (NOT_SUPPORTED)
- Especially in the 0x90-0xFF range (high commands)
- Or any command that might reach NVS/flash

Strategy: open JL mode, do HELLO+SetUnknown1, then try each unknown opcode
with a bare command (no data), skipping dangerous ones (WIPE, ERASE, RESET).
"""
import struct, sys, time
sys.path.insert(0, '/home/skinnie/.local/lib/python3.12/site-packages')

# We'll use raw USB + Barry JL framing
import usb.core, usb.util

EP_IN = 0x82; EP_OUT = 0x02

KNOWN = {0x63, 0x64, 0x65, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6d, 0x6e,
          0x6f, 0x70, 0x71, 0x73, 0x74, 0x78, 0x79, 0x7b, 0x7c, 0x7d,
          0x7e, 0x7f, 0x80, 0x87, 0x88, 0x8d, 0x8e, 0x91, 0x92}

# Dangerous: skip wipe/erase/reset/factory
SKIP = {0x69, 0x6a, 0x6b, 0x7b, 0x8d, 0x91}

NAMES = {
    0x63: 'UNKNOWN3', 0x64: 'HELLO/ACK', 0x65: 'HELLO_ACK',
    0x67: 'SET_COD_SIZE', 0x68: 'SEND_DATA', 0x69: 'ERASE',
    0x6a: 'WIPE_APPS', 0x6b: 'WIPE_FS', 0x6d: 'GET_DIRECTORY',
    0x6e: 'GET_DATA_ENTRY', 0x6f: 'NOT_SUPPORTED',
    0x70: 'SET_UNKNOWN1', 0x71: 'DEVICE_INFO',
    0x73: 'GET_LOG', 0x74: 'GET_LOG_ENTRY',
    0x78: 'OS_METRICS', 0x79: 'BOOTROM_METRICS',
    0x7b: 'FORCE_ERASE', 0x7c: 'SET_TIME',
    0x7d: 'GET_SUBDIR_ENTRY', 0x7e: 'SAVE_MODULE',
    0x7f: 'GET_SUBDIR', 0x80: 'SET_COD_FILENAME',
    0x87: 'GET_SCREENSHOT', 0x88: 'CLEAR_LOG',
    0x8d: 'GOODBYE', 0x8e: 'LOG_STRACES',
    0x91: 'RESET_FACTORY', 0x92: 'NvStoreDump'
}

# JL packet format on socket 6:
# [socket u16 LE][total_size u16 LE][sequence u8=0][dummy u16=0][cmd u8][data...]
# Then there's a wrapper packet with socket header

def jl_pkt(cmd, data=b''):
    """Build a JL command packet for socket 6."""
    # JL header: socket(2) + size(2) + sequence(1) + dummy(2) + cmd(1) + data
    jl_data = struct.pack('B', 0) + struct.pack('>H', 0) + struct.pack('B', cmd) + data
    return struct.pack('<HH', 6, 4 + len(jl_data)) + jl_data

def find_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device')
        sys.exit(1)
    try: d.set_configuration()
    except: pass
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(d, 0)
    return d

def tx(d, data):
    d.write(EP_OUT, data, timeout=3000)

def rx(d, timeout=3000):
    try:
        return bytes(d.read(EP_IN, 0x10000, timeout=timeout))
    except:
        return None

# We can't easily do the full Barry JL handshake from raw USB because
# Barry's protocol has complex framing. Let's use bjavaloader instead
# to get into JL mode, then disconnect and try raw commands.
#
# Actually, let's use Barry's C++ directly via our jvmprobe tool.
# Or we can use bjavaloader deviceinfo just to verify it works,
# then use our tool.

# Actually, the simplest approach: use the JL socket directly.
# Barry's controller opens the JL socket during Mode::Open().
# The socket number is mode-dependent:
#   Mode 7 = JL socket
# After HELLO+SetUnknown1, we can send any JL command.

# But doing this raw is complex. Let me instead use bjavaloader's
# --info to establish the session, then try commands.

# Let me just document what we need to do and use our existing C++ tool.
print("JL command scan needs to be done via C++ (extend jvmprobe)")
print("Here's the plan: add a --jl-scan flag that iterates 0x60-0xFF")
print("skipping known dangerous ones, and reports which ones return != 0x6F")
print()
print("Undocumented commands to try (0x60-0xFF minus known):")
for cmd in range(0x60, 0x100):
    if cmd in KNOWN or cmd in SKIP:
        continue
    print("  0x%02X" % cmd)
