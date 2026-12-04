#!/usr/bin/env python3 -u
"""Bypass channel with CORRECT open packet format.
Previous tests used wrong format — socket 9 was never properly opened."""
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

# ---- Init ----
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

# ---- Select Bypass ----
print('\n--- SELECT RIM Bypass ---', flush=True)
tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM Bypass\x00\x00\x00\x00\x00\x00', 'sel')
r = rx('sel', 5000)
if not r or r[4] != 0x08:
    print('SELECT FAILED', flush=True)
    sys.exit(1)
S = struct.unpack_from('<H', r, 5)[0]
print('Bypass socket = %d' % S, flush=True)

# ---- Open socket with CORRECT Barry format ----
# [outer=0 u16][size=8 u16][cmd=0x0A u8][target=S u16][seq=1 u8]
print('\n--- OPEN socket %d (correct format!) ---' % S, flush=True)
tx(struct.pack('<HHBHB', 0, 8, 0x0A, S, 1), 'open')
opened = False
for i in range(5):
    r = rx('open%d' % i, 3000)
    if r is None: break
    if len(r) >= 5:
        cmd = r[4]
        print('  cmd=0x%02X' % cmd, flush=True)
        if cmd == 0x0B:  # OPENED
            print('>>> SOCKET OPENED! <<<', flush=True)
            opened = True
            break
        if cmd == 0x13:  # sequence handshake
            continue
        if cmd == 0x0A:  # password challenge
            print('>>> PASSWORD CHALLENGE <<<', flush=True)
            print('  data: %s' % r.hex(), flush=True)
            break
        if cmd == 0x10:  # some other response
            continue

if not opened:
    print('Socket not confirmed open, trying anyway...', flush=True)

# ---- Try BootImage handshake: HELLO (0x64) on the Bypass socket ----
print('\n--- HELLO (0x64) on sock %d ---' % S, flush=True)
# JL format: [sock u16][size u16][cmd u8][0x00][0x0000]
tx(struct.pack('<HHBBH', S, 8, 0x64, 0, 0), 'hello')
for i in range(5):
    r = rx('h%d' % i, 3000)
    if r is None: break
    if r and len(r) >= 5:
        sock = r[0] | (r[1] << 8)
        print('  sock=%d cmd=0x%02X' % (sock, r[4]), flush=True)
        if r[4] == 0x65:
            print('>>> HELLO_ACK on Bypass! <<<', flush=True)
            break

# ---- Try HELLO as ChannelPacket too ----
print('\n--- HELLO as ChannelPacket on sock %d ---' % S, flush=True)
tx(struct.pack('<HH', S, 5) + bytes([0x64]), 'hello_cp')
for i in range(3):
    r = rx('hcp%d' % i, 3000)
    if r is None: break
    if r and len(r) >= 5:
        print('  sock=%d cmd=0x%02X' % (r[0]|(r[1]<<8), r[4]), flush=True)
        if r[4] == 0x65:
            print('>>> HELLO_ACK! <<<', flush=True)
            break

# ---- Try NVS (0x92) on the Bypass socket ----
print('\n--- NVS (0x92) on sock %d ---' % S, flush=True)
tx(struct.pack('<HH', S, 5) + bytes([0x92]), 'nvs')
for i in range(5):
    r = rx('nvs%d' % i, 5000)
    if r is None: break
    if r and len(r) > 4:
        print('  sock=%d cmd=0x%02X data=%s' % (r[0]|(r[1]<<8), r[4], r[4:min(40, len(r))].hex()), flush=True)

# ---- Also try NVS as JL-format packet ----
print('\n--- NVS as JL packet on sock %d ---' % S, flush=True)
tx(struct.pack('<HHBBH', S, 8, 0x92, 0, 0), 'nvs_jl')
for i in range(5):
    r = rx('nvs_jl%d' % i, 5000)
    if r is None: break
    if r and len(r) > 4:
        print('  sock=%d cmd=0x%02X data=%s' % (r[0]|(r[1]<<8), r[4], r[4:min(40, len(r))].hex()), flush=True)

# ---- Scan loader opcodes on Bypass socket ----
print('\n--- Loader opcode scan on sock %d ---' % S, flush=True)
for opc in [0x64, 0x70, 0x7E, 0x81, 0x85, 0x86, 0x89, 0x8A, 0x8B, 0x8F, 0x92]:
    time.sleep(0.2)
    if not tx(struct.pack('<HHBBH', S, 8, opc, 0, 0), '0x%02X' % opc):
        print('TX failed', flush=True)
        break
    r = rx('0x%02X' % opc, 3000)
    if r and len(r) > 4:
        print('  0x%02X -> sock=%d cmd=0x%02X data=%s' %
              (opc, r[0]|(r[1]<<8), r[4], r[4:min(30, len(r))].hex()), flush=True)
    else:
        print('  0x%02X -> timeout' % opc, flush=True)

try:
    usb.util.release_interface(dev, 0)
except:
    pass
print('\nDONE', flush=True)
