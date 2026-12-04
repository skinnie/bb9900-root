#!/usr/bin/env python3
"""BootROM NVS exploration — try various payload formats for opcode 0x92."""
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

def txrx(data, label='', timeout=2000, drain=3):
    tx(data, label)
    results = []
    for i in range(drain):
        r = rx(label + '-r%d' % i, timeout=timeout)
        if r is None:
            break
        results.append(r)
    return results

# Init
tx(bytes.fromhex('0000100001ff0000a818da8d6c020000'), 'intro')
rx('intro')
for i, pkt_hex in enumerate([
    '00000e0005000000000414000100',
    '00000e0005000001000408000400',
    '00000e0005000002000408000200',
    '00000e0005000003000404000500',
    '00000e0005000004000404000600',
    '00000e0005000005000404000700',
    '00000e0005000006000404000800',
]):
    tx(bytes.fromhex(pkt_hex), 'f%d' % i)
    rx('f%d' % i)

print()
print('=== NvStoreDump (0x92) variations ===')

# 1. Bare opcode (baseline)
print('\n--- Bare 0x92 ---')
txrx(struct.pack('<HH', 0, 5) + bytes([0x92]), 'bare-92')

# 2. With 4-byte zero payload (maybe expects offset/property)
print('\n--- 0x92 + 4 zero bytes ---')
txrx(struct.pack('<HH', 0, 9) + bytes([0x92, 0x00, 0x00, 0x00, 0x00]), '92+4z')

# 3. With property 0x32 as parameter
print('\n--- 0x92 + prop 0x32 (LE) ---')
txrx(struct.pack('<HH', 0, 9) + bytes([0x92]) + struct.pack('<I', 0x32), '92+p32')

# 4. With 2-byte size prefix (loader format may be [opcode][size u16][data])
print('\n--- 0x92 + size=0 ---')
txrx(struct.pack('<HH', 0, 7) + bytes([0x92, 0x00, 0x00]), '92+sz0')

# 5. Try the stanw47 format: [4-byte header][opcode][params]
# From loader_protocol_recon: wire = [socket u16][TOTAL size u16][data]
# "loaderNvStoreDump" in Loader.exe — check if it sends extra bytes
print('\n--- 0x92 with 8-byte payload (all zero) ---')
txrx(struct.pack('<HH', 0, 13) + bytes([0x92]) + bytes(8), '92+8z')

# 6. Try opcode with flag byte after it
print('\n--- 0x92 0x01 (flag=read) ---')
txrx(struct.pack('<HH', 0, 6) + bytes([0x92, 0x01]), '92+f1')

# 7. Try opcode 0x92 with 0x00 flag
print('\n--- 0x92 0x00 ---')
txrx(struct.pack('<HH', 0, 6) + bytes([0x92, 0x00]), '92+f0')

# 8. DebugMode (0x70) with parameter 1 (enable)
print('\n--- DebugMode 0x70 + param=1 ---')
txrx(struct.pack('<HH', 0, 6) + bytes([0x70, 0x01]), '70+1')

# 9. DebugMode with more params
print('\n--- DebugMode 0x70 + 4 bytes (01000000) ---')
txrx(struct.pack('<HH', 0, 9) + bytes([0x70, 0x01, 0x00, 0x00, 0x00]), '70+4b')

# 10. Try reading more data after the initial response
print('\n--- Extra reads after bare 0x92 ---')
tx(struct.pack('<HH', 0, 5) + bytes([0x92]), 'final-92')
for i in range(5):
    r = rx('drain%d' % i, timeout=3000)
    if r is None:
        break
    if len(r) > 12:
        print('  >>> Larger response: %d bytes' % len(r))

usb.util.release_interface(d, 0)
print('\nDONE')
