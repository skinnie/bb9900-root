#!/usr/bin/env python3 -u
"""BbDevMgr CHANNEL_OPEN with correct 8-byte header format.

Previous crashes were caused by using Barry's socket format [sock:2][size:2][opcode]
instead of BbDevMgr's own format: [00][00][total_len:2LE][cmd][channel_id][flags][seq].

From bbdevmgr_auth_decoded.md:
- CHANNEL_OPEN_REQUEST: cmd=0x03, channel_id=0xFF, flags=0, NO payload
- The device should respond with CHANNEL_OPEN_ACK (0x04) then AUTH_CHALLENGE (0x0A)

We need to be in Bypass mode on socket 0 first (Barry handshake).
"""
import usb.core, usb.util, struct, sys, time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

EP_IN = 0x82; EP_OUT = 0x02

OPCODE_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQ', 0x02: 'INFO_REPLY',
    0x03: 'CH_OPEN_REQ', 0x04: 'CH_OPEN_ACK', 0x05: 'CH_OPEN_NAK',
    0x06: 'CH_OPEN_READY', 0x07: 'CH_TERM_REQ', 0x08: 'CH_TERM_ACK',
    0x0A: 'AUTH_CHALLENGE', 0x0B: 'AUTH_RESPONSE', 0x0C: 'AUTH_SUCCESS',
    0x0D: 'AUTH_FAILURE', 0x11: 'AUTH_RESP_NO_UI',
    0x12: 'QUERY_INFO_REQ', 0x13: 'QUERY_INFO_REPLY',
    0x15: 'AUTH_CHALLENGE2', 0x1C: 'AUTH_RESPONSE2',
}

def find_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 8004'); sys.exit(1)
    for i in range(3):
        try:
            if d.is_kernel_driver_active(i): d.detach_kernel_driver(i)
        except: pass
    try: d.set_configuration()
    except: pass
    usb.util.claim_interface(d, 0)
    return d

def tx(d, data, label=''):
    d.write(EP_OUT, data, timeout=5000)
    print('TX[%s] %s (%d)' % (label, data.hex(), len(data)), flush=True)

def rx(d, label='', timeout=5000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        print('RX[%s] %s (%d)' % (label, r.hex(), len(r)), flush=True)
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e), flush=True)
        return None

def drain(d, label, timeout=1000, n=10):
    res = []
    for i in range(n):
        r = rx(d, '%s-%d' % (label, i), timeout)
        if r is None: break
        res.append(r)
    return res

def barry_pkt(sock, data):
    """Barry socket packet: [sock:u16LE][size:u16LE][data]"""
    return struct.pack('<HH', sock, 4 + len(data)) + data

def bbdevmgr_pkt(cmd, channel_id=0xFF, flags=0, seq=0, payload=b''):
    """BbDevMgr packet: [00][00][total_len:u16LE][cmd][ch_id][flags][seq][payload]"""
    total = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total, cmd, channel_id, flags, seq) + payload

def parse_tlv_varint(data, offset):
    """Parse protobuf-style varint from data at offset."""
    result = 0
    shift = 0
    while offset < len(data):
        b = data[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, offset

def parse_tlv_pairs(data):
    """Parse TLV pairs from challenge data (protobuf-style varints)."""
    pairs = []
    offset = 0
    while offset < len(data):
        length, offset = parse_tlv_varint(data, offset)
        type_id, offset = parse_tlv_varint(data, offset)
        value = data[offset:offset+length]
        offset += length
        pairs.append((type_id, value))
        print('  TLV: type=%d len=%d value=%s' % (type_id, length, value.hex()), flush=True)
    return pairs

d = find_device()
print('=== Device found ===\n', flush=True)

# Phase 1: Barry handshake to get into Bypass mode
print('=== Barry Init ===', flush=True)
tx(d, barry_pkt(0, b'\x00'), 'intro')
rx(d, 'intro')
for attr in [0x04, 0x08, 0x0A, 0x0C, 0x10, 0x14, 0x20]:
    tx(d, barry_pkt(0, bytes([0x05, attr])), 'a%02X' % attr)
    rx(d, 'a%02X' % attr, 2000)

# Phase 2: Try BbDevMgr channel protocol formats
# The key question: does BbDevMgr use the BbHostComm DLL's own framing,
# or does it layer on top of Barry's socket framing?
#
# Approach A: BbDevMgr 8-byte header INSIDE a Barry socket packet
# Approach B: BbDevMgr 8-byte header directly on USB (no Barry framing)
# Approach C: Barry socket format with BbDevMgr opcodes

seq = 0

# First verify we're alive with Barry INFO_REQUEST
print('\n=== Verify: Barry INFO_REQUEST ===', flush=True)
tx(d, barry_pkt(0, bytes([0x01])), 'barry_info')
drain(d, 'barry_info', 3000)

# Approach A: BbDevMgr header inside Barry socket
print('\n=== Approach A: BbDevMgr header inside Barry socket ===', flush=True)
inner = bbdevmgr_pkt(0x03, channel_id=0xFF, flags=0, seq=seq)
tx(d, barry_pkt(0, inner), 'A_open')
resp_a = drain(d, 'A', 5000)
seq += 1

# Check if device is still alive
print('\n--- Alive check after A ---', flush=True)
tx(d, barry_pkt(0, bytes([0x01])), 'alive_a')
alive_a = rx(d, 'alive_a', 3000)

if alive_a is None:
    print('Device died after approach A. Waiting for re-enum...', flush=True)
    time.sleep(5)
    try:
        lsusb = __import__('subprocess').check_output(['lsusb', '-d', '0fca:'], text=True)
        print('USB: %s' % lsusb.strip(), flush=True)
    except: pass
    sys.exit(1)

# Approach B: BbDevMgr header directly on USB
print('\n=== Approach B: BbDevMgr header directly on USB ===', flush=True)
pkt_b = bbdevmgr_pkt(0x03, channel_id=0xFF, flags=0, seq=seq)
tx(d, pkt_b, 'B_open')
resp_b = drain(d, 'B', 5000)
seq += 1

print('\n--- Alive check after B ---', flush=True)
tx(d, barry_pkt(0, bytes([0x01])), 'alive_b')
alive_b = rx(d, 'alive_b', 3000)

if alive_b is None:
    print('Device died after approach B.', flush=True)
    sys.exit(1)

# Approach C: Barry socket with just opcode 0x03 (bare, no payload)
# This is what crashed before. Skip it — we know it crashes.
print('\n=== Approach C: SKIPPED (known crash) ===', flush=True)

# Approach D: BbDevMgr header with channel_id=0 instead of 0xFF
print('\n=== Approach D: BbDevMgr header ch_id=0 inside Barry ===', flush=True)
inner_d = bbdevmgr_pkt(0x03, channel_id=0, flags=0, seq=seq)
tx(d, barry_pkt(0, inner_d), 'D_open')
resp_d = drain(d, 'D', 5000)
seq += 1

print('\n--- Alive check after D ---', flush=True)
tx(d, barry_pkt(0, bytes([0x01])), 'alive_d')
alive_d = rx(d, 'alive_d', 3000)

# Approach E: Select "RIM Bypass" mode explicitly first, then BbDevMgr header
if alive_d:
    print('\n=== Approach E: Select RIM Bypass, then BbDevMgr header ===', flush=True)
    name = b'RIM Bypass\x00'
    padded = name + b'\x00' * (16 - len(name))
    tx(d, barry_pkt(0, bytes([0x07]) + padded + b'\x01'), 'sel_bypass')
    drain(d, 'sel_bypass', 3000)

    # Open socket 0 on Bypass
    tx(d, barry_pkt(0, bytes([0x0F, 0x01, 0x00, 0x00, 0x00])), 'open_s0')
    drain(d, 'open_s0', 3000)

    # Now BbDevMgr header
    inner_e = bbdevmgr_pkt(0x03, channel_id=0xFF, flags=0, seq=seq)
    tx(d, barry_pkt(0, inner_e), 'E_open')
    resp_e = drain(d, 'E', 5000)

    print('\n--- Alive check after E ---', flush=True)
    tx(d, barry_pkt(0, bytes([0x01])), 'alive_e')
    alive_e = rx(d, 'alive_e', 3000)

try: usb.util.release_interface(d, 0)
except: pass
print('\nDONE', flush=True)
