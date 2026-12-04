#!/usr/bin/env python3 -u
"""Test BbDevMgr protocol on socket 0.

Hypothesis from BbDevMgr.exe disassembly:
- BbDevMgr sends packets using Barry socket framing on SOCKET 0
- Opcodes: 0x01=INFO_REQUEST, 0x02=INFO_REPLY, 0x03=CHANNEL_OPEN_REQUEST, etc.
- These opcodes DON'T overlap with Barry control (0x00, 0x05, 0x07, 0x09, 0x0D, 0x0F)
- We never tested these on socket 0 before!

Test plan:
1. Connect + Barry init (intro + attributes)
2. Send BbDevMgr INFO_REQUEST (0x01) on socket 0 — BEFORE SelectMode
3. Send BbDevMgr CHANNEL_OPEN_REQUEST (0x03) on socket 0
4. If we get replies, try the full handshake
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def find_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 8004')
        sys.exit(1)
    try:
        d.set_configuration()
    except: pass
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(d, 0)
    return d

def tx(d, data, label=''):
    d.write(EP_OUT, data, timeout=2000)
    print('TX[%s] %s (%d)' % (label, data.hex(), len(data)), flush=True)

def rx(d, label='', timeout=3000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        size = struct.unpack_from('<H', r, 2)[0] if len(r) >= 4 else -1
        opcode = r[4] if len(r) >= 5 else -1
        print('RX[%s] sock=%d size=%d op=0x%02X data=%s (%d)' %
              (label, sock, size, opcode, r.hex(), len(r)), flush=True)
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e), flush=True)
        return None

def drain(d, label, timeout=1500, n=5):
    res = []
    for i in range(n):
        r = rx(d, '%s-%d' % (label, i), timeout)
        if r is None: break
        res.append(r)
    return res

def barry_init(d):
    """Standard Barry OS session init."""
    tx(d, pkt(0, b'\x00'), 'intro')
    rx(d, 'intro')
    for attr in [0x04, 0x08, 0x0A, 0x0C, 0x10, 0x14, 0x20]:
        tx(d, pkt(0, bytes([0x05, attr])), 'a%02X' % attr)
        rx(d, 'a%02X' % attr, 2000)

d = find_device()
print('=== Device found, claiming interface 0 ===', flush=True)

# Phase 1: Try BbDevMgr opcodes BEFORE any Barry init (raw device)
print('\n========== PHASE 1: Raw device (no Barry init) ==========', flush=True)

# 1a. INFO_REQUEST on socket 0
print('\n--- INFO_REQUEST (0x01) on socket 0 ---', flush=True)
tx(d, pkt(0, bytes([0x01])), 'info_req')
drain(d, 'info_req', 3000)

# 1b. INFO_REQUEST with some payload (maybe it needs version info)
print('\n--- INFO_REQUEST + version payload ---', flush=True)
tx(d, pkt(0, bytes([0x01, 0x00, 0x01, 0x00])), 'info_req_v')
drain(d, 'info_req_v', 3000)

# 1c. Try QUERY_INFO_REQUEST (0x12 = 18)
print('\n--- QUERY_INFO_REQUEST (0x12) on socket 0 ---', flush=True)
tx(d, pkt(0, bytes([0x12])), 'query_info')
drain(d, 'query_info', 3000)

# Phase 2: After Barry init
print('\n========== PHASE 2: After Barry init ==========', flush=True)
barry_init(d)

# 2a. INFO_REQUEST on socket 0 (after Barry attributes)
print('\n--- INFO_REQUEST (0x01) on socket 0 after Barry init ---', flush=True)
tx(d, pkt(0, bytes([0x01])), 'info_req2')
drain(d, 'info_req2', 3000)

# 2b. Full BbDevMgr INFO_REQUEST with 8-byte header
# The BbDevMgr protocol might have: [opcode u8][version u8][flags u16][data_size u16][pad u16]
print('\n--- INFO_REQUEST with 8-byte header ---', flush=True)
hdr = bytes([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
tx(d, pkt(0, hdr), 'info_req_hdr')
drain(d, 'info_req_hdr', 3000)

# 2c. INFO_EXTENDED_REQUEST (opcode 23 = 0x17)
print('\n--- INFO_EXTENDED_REQUEST (0x17) ---', flush=True)
tx(d, pkt(0, bytes([0x17])), 'info_ext')
drain(d, 'info_ext', 3000)

# Phase 3: Try on socket 8 (Bypass) after SelectMode
print('\n========== PHASE 3: After SelectMode Bypass ==========', flush=True)
name_bytes = b'RIM Bypass\x00'
padded = name_bytes + b'\x00' * (16 - len(name_bytes))
select_pkt = bytes([0x07, 0xFF]) + struct.pack('<H', 0) + padded
tx(d, pkt(0, select_pkt), 'select_bypass')
drain(d, 'select', 3000)

# Open socket 8
tx(d, pkt(0, bytes([0x0F, 0x01, 0x08, 0x00, 0x00])), 'open_s8')
drain(d, 'open_s8', 3000)

# 3a. INFO_REQUEST on socket 8
print('\n--- INFO_REQUEST (0x01) on socket 8 ---', flush=True)
tx(d, pkt(8, bytes([0x01])), 'info_s8')
drain(d, 'info_s8', 3000)

# 3b. Try ALL BbDevMgr opcodes 0-6 on socket 8
print('\n--- Opcodes 0-6 on socket 8 ---', flush=True)
for op in range(7):
    tx(d, pkt(8, bytes([op])), 'op%d_s8' % op)
    r = rx(d, 'op%d_s8' % op, 2000)
    if r and len(r) >= 5:
        s = struct.unpack_from('<H', r, 0)[0]
        print('  opcode %d -> socket %d, resp_op 0x%02X' % (op, s, r[4]), flush=True)

# Phase 4: Try the BbDevMgr opcodes DIRECTLY on the USB (no socket framing)
print('\n========== PHASE 4: Raw BbDevMgr (no socket framing) ==========', flush=True)
# Maybe the \MAIN pipe doesn't use Barry socket framing at all
# and the socket header we saw in the validator is something else

# Reset device first
try: usb.util.release_interface(d, 0)
except: pass
d.reset()
time.sleep(4)
d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
if d:
    try: d.set_configuration()
    except: pass
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(d, 0)

    # 4a. Raw INFO_REQUEST (just opcode byte)
    print('\n--- Raw 0x01 (no framing) ---', flush=True)
    tx(d, bytes([0x01]), 'raw_01')
    drain(d, 'raw_01', 3000)

    # 4b. INFO_REQUEST with u16 length prefix
    print('\n--- 0x01 with u16 length ---', flush=True)
    tx(d, struct.pack('<H', 1) + bytes([0x01]), 'len16_01')
    drain(d, 'len16_01', 3000)

    # 4c. INFO_REQUEST with u32 length prefix
    print('\n--- 0x01 with u32 length ---', flush=True)
    tx(d, struct.pack('<I', 1) + bytes([0x01]), 'len32_01')
    drain(d, 'len32_01', 3000)

    try: usb.util.release_interface(d, 0)
    except: pass

print('\nDONE', flush=True)
