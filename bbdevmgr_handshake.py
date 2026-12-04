#!/usr/bin/env python3 -u
"""BbDevMgr full handshake on socket 0.

PROVEN: INFO_REQUEST (0x01) on socket 0 → INFO_REPLY (0x02).
PROVEN: QUERY_INFO_REQUEST (0x12) → QUERY_INFO_REPLY (0x13).

Now try the full handshake:
  INFO_REQUEST → INFO_REPLY
  QUERY_INFO_REQUEST → QUERY_INFO_REPLY
  CHANNEL_OPEN_REQUEST (0x03) → CHANNEL_OPEN_ACK (0x04) or NAK (0x05)
  [AUTH if needed]
  CHANNEL_OPEN_READY (0x06)

Then on the opened channel: loader HELLO (0x64) etc.
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02

OPCODE_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQUEST', 0x02: 'INFO_REPLY',
    0x03: 'CHANNEL_OPEN_REQUEST', 0x04: 'CHANNEL_OPEN_ACK',
    0x05: 'CHANNEL_OPEN_NAK', 0x06: 'CHANNEL_OPEN_READY',
    0x07: 'CHANNEL_TERM_REQUEST', 0x08: 'CHANNEL_TERM_ACK',
    0x09: 'CHANNEL_TERM_NAK', 0x0A: 'CHANNEL_AUTH_CHALLENGE',
    0x0B: 'CHANNEL_AUTH_RESPONSE', 0x0C: 'CHANNEL_AUTH_SUCCESS',
    0x0D: 'CHANNEL_AUTH_FAILURE', 0x0E: 'CHANNEL_QOS_REQUEST',
    0x0F: 'CHANNEL_QOS_REPLY', 0x10: 'DEVICE_FAILURE',
    0x11: 'CHANNEL_AUTH_RESPONSE_NO_UI', 0x12: 'QUERY_INFO_REQUEST',
    0x13: 'QUERY_INFO_REPLY', 0x14: 'LARGE_MESSAGE',
    0x15: 'CHANNEL_AUTH_CHALLENGE2', 0x16: 'CHANNEL_TERM_ALL',
    0x17: 'INFO_EXTENDED_REQUEST', 0x18: 'INFO_EXTENDED_REPLY',
    0x19: 'INFO_EXTENDED_DYNAMIC_REQUEST', 0x1A: 'INFO_EXTENDED_DYNAMIC_REPLY',
    0x1C: 'CHANNEL_AUTH_RESPONSE2', 0x1D: 'CHANNEL_AUTH_FAILURE2',
}

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def find_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 8004')
        sys.exit(1)
    try: d.set_configuration()
    except: pass
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(d, 0)
    return d

def tx(d, data, label=''):
    d.write(EP_OUT, data, timeout=2000)
    payload = data[4:] if len(data) > 4 else data
    op = payload[0] if payload else -1
    name = OPCODE_NAMES.get(op, '0x%02X' % op)
    print('TX[%s] %s = %s (%d)' % (label, name, data.hex(), len(data)), flush=True)

def rx(d, label='', timeout=3000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        size = struct.unpack_from('<H', r, 2)[0] if len(r) >= 4 else -1
        op = r[4] if len(r) >= 5 else -1
        name = OPCODE_NAMES.get(op, '0x%02X' % op)
        print('RX[%s] sock=%d %s data=%s (%d)' %
              (label, sock, name, r.hex(), len(r)), flush=True)
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e), flush=True)
        return None

def drain(d, label, timeout=2000, n=5):
    res = []
    for i in range(n):
        r = rx(d, '%s-%d' % (label, i), timeout)
        if r is None: break
        res.append(r)
    return res

d = find_device()
print('=== Device found ===', flush=True)

# Step 1: INFO_REQUEST
print('\n--- Step 1: INFO_REQUEST ---', flush=True)
tx(d, pkt(0, bytes([0x01])), 'info')
replies = drain(d, 'info', 3000)
if not replies or replies[0][4] != 0x02:
    print('FAIL: No INFO_REPLY', flush=True)
    sys.exit(1)
info_reply = replies[0]
print('INFO_REPLY payload: %s' % info_reply[5:].hex(), flush=True)

# Step 2: QUERY_INFO_REQUEST
print('\n--- Step 2: QUERY_INFO_REQUEST ---', flush=True)
tx(d, pkt(0, bytes([0x12])), 'qinfo')
replies = drain(d, 'qinfo', 3000)
if replies and replies[0][4] == 0x13:
    qinfo = replies[0]
    print('QUERY_INFO_REPLY payload: %s' % qinfo[5:].hex(), flush=True)

# Step 3: INFO_EXTENDED_REQUEST
print('\n--- Step 3: INFO_EXTENDED_REQUEST ---', flush=True)
tx(d, pkt(0, bytes([0x17])), 'info_ext')
replies = drain(d, 'info_ext', 3000)
if replies:
    for r in replies:
        print('  Reply: opcode=0x%02X payload=%s' % (r[4], r[5:].hex()), flush=True)

# Step 4: INFO_EXTENDED_DYNAMIC_REQUEST
print('\n--- Step 4: INFO_EXTENDED_DYNAMIC_REQUEST ---', flush=True)
tx(d, pkt(0, bytes([0x19])), 'info_dyn')
replies = drain(d, 'info_dyn', 3000)
if replies:
    for r in replies:
        print('  Reply: opcode=0x%02X payload=%s' % (r[4], r[5:].hex()), flush=True)

# Step 5: CHANNEL_OPEN_REQUEST
# Format hypothesis: [0x03][channel_id u16][name_len u16][name\0][params...]
# From the GUIDs:
#   Entry 0: {EE7F6B66-AC97-41CF-bd88372ddb786db6} -> channel 0x66
#   Entry 1: {4B66DD3F-2E6E-4F7C-b38ce32608820825} -> channel 0x6C
#   Entry 2: {D41C1E5B-0566-4BB1-be721a5407349ca6} -> channel 0x6E
# Try different channel open formats

print('\n--- Step 5: CHANNEL_OPEN_REQUEST ---', flush=True)

# 5a: Minimal — just opcode
print('\n  5a: Minimal [0x03]', flush=True)
tx(d, pkt(0, bytes([0x03])), 'co_min')
replies = drain(d, 'co_min', 3000)
for r in replies:
    print('  -> opcode=0x%02X payload=%s' % (r[4], r[5:].hex()), flush=True)

# 5b: With channel ID
print('\n  5b: [0x03][ch_id=1 u16]', flush=True)
tx(d, pkt(0, bytes([0x03]) + struct.pack('<H', 1)), 'co_id1')
replies = drain(d, 'co_id1', 3000)
for r in replies:
    print('  -> opcode=0x%02X payload=%s' % (r[4], r[5:].hex()), flush=True)

# 5c: With channel name (like BbDevMgr.exe's COM method "OpenChannel")
for ch_name in [b'DesktopMgr', b'RIMDeviceConfig', b'DeviceManager', b'Loader',
                b'RIM_JavaLoader', b'default']:
    print('\n  5c: [0x03][ch_id=1][name="%s"]' % ch_name.decode(), flush=True)
    payload = bytes([0x03]) + struct.pack('<H', 1) + struct.pack('<H', len(ch_name) + 1) + ch_name + b'\x00'
    tx(d, pkt(0, payload), 'co:%s' % ch_name.decode())
    replies = drain(d, 'co', 3000)
    for r in replies:
        print('  -> opcode=0x%02X payload=%s' % (r[4], r[5:].hex()), flush=True)

# 5d: Try GUID-based open
print('\n  5d: [0x03][GUID Entry0]', flush=True)
guid0 = bytes.fromhex('667f6bee97ac41cfbd88372ddb786db6')  # {EE7F6B66-AC97-41CF-...}
# Actually the GUID in LE: D1=0xEE7F6B66, D2=0xAC97, D3=0x41CF, D4=bd88372ddb786db6
guid0_le = struct.pack('<IHH', 0xEE7F6B66, 0xAC97, 0x41CF) + bytes.fromhex('bd88372ddb786db6')
payload = bytes([0x03]) + struct.pack('<H', 1) + guid0_le
tx(d, pkt(0, payload), 'co_guid0')
replies = drain(d, 'co_guid0', 3000)
for r in replies:
    print('  -> opcode=0x%02X payload=%s' % (r[4], r[5:].hex()), flush=True)

try: usb.util.release_interface(d, 0)
except: pass
print('\nDONE', flush=True)
