#!/usr/bin/env python3 -u
"""Deep BootROM exploration — 0x0B with payloads, GetVar with all IDs, mode probing."""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02

print('Polling for BootROM... pull battery, wait 3s, reinsert', flush=True)
t0 = time.time()
last = ''
while time.time() - t0 < 180:
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d:
        print('BOOTROM! (%.1fs)' % (time.time()-t0), flush=True)
        break
    d2 = usb.core.find(idVendor=0x0FCA)
    s = '0x%04X'%d2.idProduct if d2 else 'none'
    if s != last:
        print('[%.0fs] %s' % (time.time()-t0, s), flush=True)
        last = s
    time.sleep(0.1)
else:
    print('Timeout', flush=True); sys.exit(1)

try:
    if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
except: pass
usb.util.claim_interface(d, 0)

pid = [0]
def cfp(cmd, mode, data=b''):
    sz = len(data) + 8
    pkt = struct.pack('<HH', 0, sz) + bytes([cmd, mode]) + struct.pack('<H', pid[0]) + data
    pid[0] += 1; return pkt
def tx(p, label=''):
    d.write(EP_OUT, p, timeout=2000)
    print('TX[%s] %s' % (label, p.hex()), flush=True)
def rx(label='', timeout=2000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        print('RX[%s] %s (%d)' % (label, r.hex(), len(r)), flush=True); return r
    except Exception as e:
        print('RX[%s] %s' % (label, e), flush=True); return None
def drain(label, timeout=1000, n=5):
    res = []
    for i in range(n):
        r = rx('%s-%d'%(label,i), timeout)
        if r is None: break
        res.append(r)
    return res
def alive_check():
    """Quick ping to verify endpoint still works."""
    try:
        tx(cfp(0x01, 0xFF), 'ping-check')
        r = rx('ping-check', 1500)
        return r is not None
    except:
        return False

# Init
print('\n=== SetMode + Password ===', flush=True)
tx(cfp(0x07, 0xFF, b'RIM-BootLoader\x00\x00\x01'), 'SM')
drain('SM', 3000)
tx(cfp(0x0A, 0x01), 'GP')
drain('GP')

# 1. Deep explore command 0x0B with different modes
print('\n=== Cmd 0x0B with different modes ===', flush=True)
for mode in [0x00, 0x01, 0x02, 0xFF]:
    tx(cfp(0x0B, mode), '0B-m%02X' % mode)
    r = rx('0B-m%02X' % mode, 1500)
    if r and len(r) >= 5:
        print('  mode=0x%02X -> resp 0x%02X (%d bytes) data=%s' % (mode, r[4], len(r), r[8:].hex() if len(r)>8 else ''), flush=True)

# 2. Cmd 0x0B with payloads
print('\n=== Cmd 0x0B with payloads ===', flush=True)
payloads = [
    b'\x00',
    b'\x01',
    b'\x00\x00\x00\x00',
    b'\x01\x00\x00\x00',
    b'\x32\x00\x00\x00',  # property 0x32
    b'\x00' * 8,
    b'\x00' * 16,
]
for i, pl in enumerate(payloads):
    tx(cfp(0x0B, 0x01, pl), '0B-p%d' % i)
    r = rx('0B-p%d' % i, 1500)
    if r and len(r) > 8:
        print('  payload=%s -> %d bytes resp_data=%s' % (pl.hex(), len(r), r[8:].hex()), flush=True)

# 3. GetVar with all variable IDs 0-31
print('\n=== GetVar 0-31 ===', flush=True)
for v in range(32):
    try:
        tx(cfp(0x05, 0x01, struct.pack('<I', v)), 'v%d' % v)
        r = rx('v%d' % v, 1500)
        if r and len(r) > 12:
            print('  Var %d: %d bytes data=%s' % (v, len(r), r[8:].hex()), flush=True)
        elif r and len(r) > 8:
            print('  Var %d: %d bytes data=%s' % (v, len(r), r[8:].hex()), flush=True)
    except Exception as e:
        print('  v%d err: %s' % (v, e), flush=True)
        if not alive_check():
            print('Endpoint dead, stopping', flush=True)
            break

# 4. GetVar with string names (some devices use named vars)
print('\n=== GetVar with names ===', flush=True)
names = [b'version\x00', b'hwid\x00', b'pin\x00', b'secure\x00', b'flash\x00']
for name in names:
    try:
        tx(cfp(0x05, 0x01, name), 'vn:%s' % name[:-1].decode())
        r = rx('vn', 1500)
        if r and len(r) > 12:
            print('  %s: data=%s' % (name[:-1].decode(), r[8:].hex()), flush=True)
    except:
        break

# 5. Try different mode strings for SetMode
print('\n=== SetMode sweep ===', flush=True)
mode_names = [
    b'RIM-RAMLoader\x00\x00\x00',
    b'RIM UPL\x00\x00\x00\x00\x00\x00\x00\x00\x00',
    b'RIM REINIT\x00\x00\x00\x00\x00\x00',
    b'RIM-BootNUKE\x00\x00\x00\x00',
    b'DesktopMgr\x00\x00\x00\x00\x00\x00',
    b'RIMDeviceConfig\x00',
]
for mname in mode_names:
    try:
        name16 = (mname + b'\x00' * 16)[:16]
        tx(cfp(0x07, 0x01, name16 + b'\x01'), 'sm:%s' % mname.split(b'\x00')[0].decode())
        replies = drain('sm', 3000, 3)
        for r in replies:
            if len(r) >= 5:
                if r[4] == 0x08:
                    print('  %s -> ACCEPTED (0x08)!' % mname.split(b'\x00')[0].decode(), flush=True)
                elif r[4] == 0x09:
                    extra = r[25] if len(r) > 25 else -1
                    print('  %s -> rejected (0x09, extra=0x%02X)' % (mname.split(b'\x00')[0].decode(), extra), flush=True)
    except Exception as e:
        print('  err: %s' % e, flush=True)
        if not alive_check():
            print('Endpoint dead', flush=True)
            break

# 6. Scan ALL high commands 0x20-0xFF (skip known + crashers)
print('\n=== Full cmd scan 0x20-0xFF ===', flush=True)
skip_cmds = {0x01, 0x03, 0x05, 0x07, 0x0A, 0x0B, 0x0C, 0x0D, 0x0F, 0x13}
responsive = []
if alive_check():
    for c in range(0x20, 0x100):
        if c in skip_cmds:
            continue
        try:
            tx(cfp(c, 0x01), 'c%02X' % c)
            r = rx('c%02X' % c, 800)
            if r and len(r) >= 5:
                responsive.append((c, r[4], len(r)))
        except Exception as e:
            print('  c0x%02X err: %s' % (c, e), flush=True)
            if not alive_check():
                print('Endpoint dead at 0x%02X' % c, flush=True)
                break
    if responsive:
        print('Responsive commands:', flush=True)
        for cmd, resp, blen in responsive:
            print('  0x%02X -> resp 0x%02X (%d bytes)' % (cmd, resp, blen), flush=True)
    else:
        print('No responsive commands in 0x20-0xFF', flush=True)

try: usb.util.release_interface(d, 0)
except: pass
print('\nDONE', flush=True)
