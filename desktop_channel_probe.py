#!/usr/bin/env python3 -u
"""Probe BbDevMgr channel protocol on RIM Desktop mode (not Bypass).

The Windows Desktop Manager uses RIMDESKTOPCHANNEL, NOT RIM Bypass.
Our previous CHANNEL_OPEN attempts crashed because they were on Bypass.
Let's try the same protocol on a Desktop socket instead.

Barry's desktop mode: select "RIM Desktop", open socket 7.
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02

OPCODE_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQUEST', 0x02: 'INFO_REPLY',
    0x03: 'CH_OPEN_REQ', 0x04: 'CH_OPEN_ACK', 0x05: 'CH_OPEN_NAK',
    0x06: 'CH_OPEN_READY', 0x0A: 'AUTH_CHALLENGE', 0x0B: 'AUTH_RESPONSE',
    0x0C: 'AUTH_SUCCESS', 0x0D: 'AUTH_FAILURE',
    0x11: 'AUTH_RESP_NO_UI', 0x12: 'QUERY_INFO_REQ', 0x13: 'QUERY_INFO_REPLY',
    0x15: 'AUTH_CHALLENGE2', 0x1C: 'AUTH_RESPONSE2',
}

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def find_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 8004')
        sys.exit(1)
    for i in range(3):
        try:
            if d.is_kernel_driver_active(i): d.detach_kernel_driver(i)
        except: pass
    try: d.set_configuration()
    except: pass
    usb.util.claim_interface(d, 0)
    return d

def tx(d, data, label=''):
    d.write(EP_OUT, data, timeout=3000)
    op = data[4] if len(data) > 4 else -1
    name = OPCODE_NAMES.get(op, '0x%02X' % op)
    print('TX[%s] %s = %s (%d)' % (label, name, data.hex(), len(data)), flush=True)

def rx(d, label='', timeout=3000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        op = r[4] if len(r) >= 5 else -1
        name = OPCODE_NAMES.get(op, '0x%02X' % op)
        print('RX[%s] sock=%d %s = %s (%d)' %
              (label, sock, name, r.hex(), len(r)), flush=True)
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e), flush=True)
        return None

def drain(d, label, timeout=1000, n=5):
    res = []
    for i in range(n):
        r = rx(d, '%s-%d' % (label, i), timeout)
        if r is None: break
        res.append(r)
    return res

def barry_init(d):
    """Barry handshake: Intro + 7 FETCH_ATTRIBUTE calls."""
    tx(d, pkt(0, b'\x00'), 'intro')
    rx(d, 'intro')
    for attr in [0x04, 0x08, 0x0A, 0x0C, 0x10, 0x14, 0x20]:
        tx(d, pkt(0, bytes([0x05, attr])), 'a%02X' % attr)
        rx(d, 'a%02X' % attr, 2000)

def select_mode(d, name):
    """Select USB mode (RIM Desktop, RIM_JavaLoader, etc.)."""
    name_bytes = name.encode() + b'\x00'
    padded = name_bytes + b'\x00' * (16 - len(name_bytes))
    tx(d, pkt(0, bytes([0x07]) + padded + b'\x01'), 'sel:%s' % name)
    drain(d, 'sel', 3000)

def open_socket(d, sock):
    """Open a socket on the selected mode."""
    tx(d, pkt(0, bytes([0x0F, 0x01, sock, 0x00, 0x00])), 'open:%d' % sock)
    drain(d, 'open', 3000)

d = find_device()
print('=== Device found ===\n', flush=True)

barry_init(d)

# Select RIM Desktop mode
print('\n=== Select RIM Desktop ===', flush=True)
select_mode(d, 'RIM Desktop')
open_socket(d, 7)

# Now try BbDevMgr protocol on the Desktop socket
print('\n=== BbDevMgr on Desktop socket 7 ===', flush=True)

# INFO_REQUEST
print('\n--- INFO_REQUEST on sock 7 ---', flush=True)
tx(d, pkt(7, bytes([0x01])), 'dt_info')
drain(d, 'dt_info', 3000)

# QUERY_INFO_REQUEST
print('\n--- QUERY_INFO_REQUEST on sock 7 ---', flush=True)
tx(d, pkt(7, bytes([0x12])), 'dt_qinfo')
drain(d, 'dt_qinfo', 3000)

# Try CHANNEL_OPEN with "DesktopMgr" on Desktop socket
print('\n--- CHANNEL_OPEN "DesktopMgr" on sock 7 ---', flush=True)
name = b'DesktopMgr\x00'
tx(d, pkt(7, bytes([0x03]) + struct.pack('<H', 1) + name), 'dt_open_A')
for i in range(10):
    r = rx(d, 'dt_open_%d' % i, 5000)
    if r is None:
        break
    op = r[4] if len(r) >= 5 else -1
    if op == 0x0A:
        print('\n*** AUTH_CHALLENGE on Desktop! ***', flush=True)
        print('Challenge data: %s' % r[5:].hex(), flush=True)
        break
    elif op == 0x06:
        print('\n*** CHANNEL_OPEN_READY (no auth!) ***', flush=True)
        break
    elif op == 0x0D:
        print('\n*** AUTH_FAILURE ***', flush=True)
        break
    elif op == 0x05:
        print('\n*** CHANNEL_OPEN_NAK ***', flush=True)
        break

# Also try on sock 0 (the BbDevMgr sub-protocol socket within Desktop mode)
print('\n=== BbDevMgr on sock 0 within Desktop ===', flush=True)
tx(d, pkt(0, bytes([0x01])), 'dt0_info')
drain(d, 'dt0_info', 3000)

tx(d, pkt(0, bytes([0x12])), 'dt0_qinfo')
drain(d, 'dt0_qinfo', 3000)

# CHANNEL_OPEN on sock 0 within Desktop
print('\n--- CHANNEL_OPEN on sock 0 within Desktop ---', flush=True)
tx(d, pkt(0, bytes([0x03])), 'dt0_open')
for i in range(10):
    r = rx(d, 'dt0_open_%d' % i, 5000)
    if r is None:
        break
    op = r[4] if len(r) >= 5 else -1
    if op in (0x0A, 0x15):
        print('\n*** AUTH_CHALLENGE! ***', flush=True)
        print('Challenge data: %s' % r[5:].hex(), flush=True)
        break
    elif op == 0x06:
        print('\n*** OPEN_READY ***', flush=True)
        break

try: usb.util.release_interface(d, 0)
except: pass
print('\nDONE', flush=True)
