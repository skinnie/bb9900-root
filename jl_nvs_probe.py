#!/usr/bin/env python3 -u
"""Probe NVS read on the JavaLoader channel.
Uses the exact same init+select format that works for Bypass."""
import usb.core, usb.util, struct, sys, time

dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
if not dev: sys.exit('No device')
try: dev.set_configuration()
except: pass
try: dev.detach_kernel_driver(0)
except: pass
usb.util.claim_interface(dev, 0)
print('Claimed', flush=True)

EP_IN = 0x82; EP_OUT = 0x02

def tx(p, l=''):
    try:
        dev.write(EP_OUT, p, timeout=2000)
        if l: print('TX[%s] %s' % (l, p[:60].hex()), flush=True)
        return True
    except Exception as e:
        print('TX[%s] ERROR: %s' % (l, e), flush=True)
        return False

def rx(l='', t=3000):
    try:
        r = bytes(dev.read(EP_IN, 0x10000, timeout=t))
        print('RX[%s] %s (%d)' % (l, r[:80].hex(), len(r)), flush=True)
        return r
    except:
        print('RX[%s] timeout' % l, flush=True)
        return None

# ---- Init: exact same hardcoded packets that work for Bypass ----
tx(b'\x00\x00\x10\x00\x01\xff\x00\x00\xa8\x18\xda\x8d\x6c\x02\x00\x00')
rx('intro')
for h in ['00000e0005000000000414000100', '00000e0005000001000408000400',
          '00000e0005000002000408000200', '00000e0005000003000404000500',
          '00000e0005000004000404000600', '00000e0005000005000404000700',
          '00000e0005000006000404000800']:
    tx(bytes.fromhex(h))
for _ in range(10):
    r = rx('a', 2000)
    if r is None: break

# ---- Select JavaLoader (same format as Bypass select that works) ----
print('\n--- SELECT JavaLoader ---', flush=True)
tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM_JavaLoader\x00\x00', 'sel')
r = rx('sel', 5000)
if not r or r[4] != 0x08:
    print('SELECT FAILED: %s' % (r.hex() if r else 'None'), flush=True)
    sys.exit(1)
S = struct.unpack_from('<H', r, 5)[0]
print('JL socket = %d' % S, flush=True)

# ---- Open socket (Barry format: cmd=0x0A, target=S, seq) ----
print('\n--- OPEN socket %d ---' % S, flush=True)
# Try the format from bb9900_root.py sock_pkt(S, 0x0A)
# [outer=0 u16][size=8 u16][cmd=0x0A u8][target=S u16][seq u8]
tx(struct.pack('<HHBHB', 0, 8, 0x0A, S, 1), 'open')
for i in range(5):
    r = rx('open%d' % i, 3000)
    if r is None: break
    if len(r) >= 5:
        print('  cmd=0x%02X' % r[4], flush=True)
        if r[4] == 0x0B:  # OPENED
            print('OPENED!', flush=True)
            break
        if r[4] == 0x13:  # sequence handshake
            continue
        if r[4] == 0x0A:  # password challenge
            print('PASSWORD CHALLENGE!', flush=True)
            break

# OnOpen drain
print('\n--- Drain ---', flush=True)
time.sleep(0.5)
for i in range(5):
    r = rx('drain%d' % i, 2000)
    if r is None: break

# HELLO (JL format: [sock u16][size u16][cmd u8][0x00][0x0000])
print('\n--- JL HELLO ---', flush=True)
tx(struct.pack('<HHBBH', S, 8, 0x64, 0, 0), 'hello')
got_ack = False
for i in range(5):
    r = rx('h%d' % i, 3000)
    if r is None: break
    if r and len(r) >= 5 and r[4] == 0x65:
        print('HELLO_ACK!', flush=True)
        got_ack = True
        break

if not got_ack:
    print('No HELLO_ACK, aborting', flush=True)
    sys.exit(1)

# SetUnknown1
print('\n--- SetUnknown1 ---', flush=True)
tx(struct.pack('<HHBBH', S, 12, 0x70, 0, 0) + b'\x00\x00\x01\x00', 'su1')
rx('su1r', 2000)
tx(struct.pack('<HHBBH', S, 8, 0x00, 0, 0), 'su1d')
for _ in range(3):
    r = rx('su1d', 2000)
    if r is None: break

# NVS read (0x92) as ChannelPacket
print('\n--- NVS (0x92) as ChannelPacket ---', flush=True)
tx(struct.pack('<HH', S, 5) + bytes([0x92]), 'nvs_cp')
for i in range(5):
    r = rx('nvs_cp%d' % i, 5000)
    if r is None: break
    if r and len(r) > 4:
        print('  cmd=0x%02X data=%s' % (r[4], r[4:min(40, len(r))].hex()), flush=True)

# NVS read as JL-format packet
print('\n--- NVS (0x92) as JL packet ---', flush=True)
tx(struct.pack('<HHBBH', S, 8, 0x92, 0, 0), 'nvs_jl')
for i in range(5):
    r = rx('nvs_jl%d' % i, 5000)
    if r is None: break
    if r and len(r) > 4:
        print('  cmd=0x%02X data=%s' % (r[4], r[4:min(40, len(r))].hex()), flush=True)

# Scan 0x80-0x9F as JL packets
print('\n--- Scan 0x80-0x9F ---', flush=True)
for opc in range(0x80, 0xA0):
    if opc == 0x92: continue
    time.sleep(0.15)
    if not tx(struct.pack('<HHBBH', S, 8, opc, 0, 0), '0x%02X' % opc):
        print('TX failed', flush=True)
        break
    r = rx('0x%02X' % opc, 2000)
    if r and len(r) > 4:
        print('  0x%02X -> cmd=0x%02X data=%s' % (opc, r[4], r[4:min(20, len(r))].hex()), flush=True)

try:
    usb.util.release_interface(dev, 0)
except:
    pass
print('\nDONE', flush=True)
