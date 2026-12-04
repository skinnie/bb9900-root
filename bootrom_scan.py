#!/usr/bin/env python3
"""BootROM command scan — enumerate which CFP command codes get responses."""
import usb.core, usb.util, time, struct, sys

EP_IN = 0x82
EP_OUT = 0x02

print("Waiting for BootROM (0fca:0001)...")
print("Pull battery, wait 3s, reinsert (USB stays connected)")

was_present = usb.core.find(idVendor=0x0FCA) is not None
if was_present:
    print("Device present — waiting for disconnect...")
    while usb.core.find(idVendor=0x0FCA) is not None:
        time.sleep(0.2)
    print("Disconnected! Reinsert battery now...")

t0 = time.time()
while time.time() - t0 < 120:
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d:
        print('BOOTROM! (%.1fs)' % (time.time()-t0))
        break
    time.sleep(0.15)
else:
    print('Timeout')
    sys.exit(1)

try:
    if d.is_kernel_driver_active(0):
        d.detach_kernel_driver(0)
except: pass
usb.util.claim_interface(d, 0)

pkt_id = [0]

def cfp(cmd, mode, data=b''):
    size = len(data) + 8
    pkt = struct.pack('<HH', 0, size) + bytes([cmd, mode]) + struct.pack('<H', pkt_id[0]) + data
    pkt_id[0] += 1
    return pkt

def tx(data, label=''):
    d.write(EP_OUT, data, timeout=2000)
    print('TX[%s] %s' % (label, data.hex()))

def rx(label='', timeout=2000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        print('RX[%s] %s (%d)' % (label, r.hex(), len(r)))
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e))
        return None

def drain(label='', timeout=1000, max_pkts=5):
    results = []
    for i in range(max_pkts):
        r = rx('%s-%d' % (label, i), timeout=timeout)
        if r is None:
            break
        results.append(r)
    return results

# Init: SetMode + handshake (read-only, same as bootrom_cfp.py)
print('\n=== Init ===')
tx(cfp(0x07, 0xFF, b'RIM-BootLoader\x00\x00\x01'), 'SetMode')
drain('SetMode', timeout=3000)
tx(cfp(0x0A, 0x01), 'GetPwdInfo')
drain('GetPwdInfo')

# Scan all command codes 0x00-0x1F
print('\n=== Command scan 0x00-0x1F ===')
skip = {0x01, 0x03, 0x05, 0x07, 0x0A, 0x0F}  # known or risky
for cmd in range(0x20):
    if cmd in skip:
        continue
    try:
        tx(cfp(cmd, 0x01), 'c%02X' % cmd)
        r = rx('c%02X' % cmd, timeout=1500)
        if r and len(r) >= 5:
            resp_cmd = r[4]
            print('  -> resp 0x%02X (%d bytes)' % (resp_cmd, len(r)))
    except Exception as e:
        print('  c%02X err: %s' % (cmd, e))
        try:
            d.clear_halt(EP_OUT)
            d.clear_halt(EP_IN)
        except: pass

# GetVariable with payloads
print('\n=== GetVariable with IDs ===')
for var_id in range(8):
    payload = struct.pack('<I', var_id)
    tx(cfp(0x05, 0x01, payload), 'v%d' % var_id)
    r = rx('v%d' % var_id, timeout=1500)
    if r and len(r) > 12:
        print('  >>> Var %d: %d bytes' % (var_id, len(r)))

# Try mode 2 (RAMLoader)
print('\n=== SetMode RAMLoader ===')
tx(cfp(0x07, 0xFF, b'RIM-RAMLoader\x00\x00\x00\x01'), 'SetMode2')
replies = drain('SetMode2', timeout=3000)
for r in replies:
    if len(r) >= 5:
        if r[4] == 0x08:
            print('  >>> RAMLoader ACCEPTED!')
        elif r[4] == 0x09:
            print('  -> RAMLoader rejected')

usb.util.release_interface(d, 0)
print('\nDONE')
