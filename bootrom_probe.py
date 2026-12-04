#!/usr/bin/env python3
"""BootROM probe for BB 9900 — read-only discovery of available modes and opcodes."""
import usb.core, usb.util, time, struct, sys

EP_IN = 0x82
EP_OUT = 0x02

print("Waiting for BootROM (0fca:0001)...")
print("Step 1: Pull battery (USB stays connected)")
print("Step 2: Wait 3 seconds")
print("Step 3: Reinsert battery")

# Phase 1: wait for device to disappear (battery pulled)
was_present = usb.core.find(idVendor=0x0FCA) is not None
if was_present:
    print("Device present — waiting for disconnect (pull battery)...")
    while usb.core.find(idVendor=0x0FCA) is not None:
        time.sleep(0.2)
    print("Device disconnected! Now reinsert battery...")

# Phase 2: wait for BootROM to appear
print("Polling for BootROM...")
t0 = time.time()
while time.time() - t0 < 120:
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d:
        print('BOOTROM! bus=%d dev=%d (%.1fs)' % (d.bus, d.address, time.time()-t0))
        break
    d2 = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if d2:
        print('OS booted (8004) — missed BootROM window after %.1fs' % (time.time()-t0))
        sys.exit(1)
    time.sleep(0.15)
else:
    print('Timeout waiting for device')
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

# Barry intro ping
tx(bytes.fromhex('0000100001ff0000a818da8d6c020000'), 'intro')
rx('intro')

# Fetch attributes (replay exact bytes from OS init)
fetch_pkts = [
    '00000e0005000000000414000100',
    '00000e0005000001000408000400',
    '00000e0005000002000408000200',
    '00000e0005000003000404000500',
    '00000e0005000004000404000600',
    '00000e0005000005000404000700',
    '00000e0005000006000404000800',
]
for i, pkt_hex in enumerate(fetch_pkts):
    tx(bytes.fromhex(pkt_hex), 'fetch%d' % i)
    r = rx('fetch%d' % i)

print()
print('=== SELECT_MODE sweep ===')
# Replay exact known-good select packets from OS session (little-endian)
select_pkts = {
    'RIM Bypass':      '0000180007ff000752494d20427970617373000000000000',
    'RIM_JavaLoader':  '0000180007ff000752494d5f4a6176614c6f616465720000',
    'RIM Desktop':     '0000180007ff000752494d20446573006b746f7000000000',
    'RIM_JVMDebug':    '0000180007ff000752494d5f4a564d44656275670000000000',
}
# Actually construct them properly with LE sizes matching the OS session format
modes = ['RIM Bypass', 'RIM_JavaLoader', 'RIM Desktop', 'RIM_JVMDebug']
for mode in modes:
    name_bytes = mode.encode('ascii')
    name16 = (name_bytes + b'\x00' * 16)[:16]
    # From OS session: 0000 1800 07 FF 00 07 + name16
    # That's LE: socket=0x0000, size=0x0018(=24), cmd=0x07, 0xFF, 0x00, hint, name
    pkt = b'\x00\x00\x18\x00\x07\xff\x00' + bytes([len(mode)]) + name16
    tx(pkt, 'sel:' + mode)
    r = rx('sel-resp', timeout=3000)
    if r and len(r) >= 5:
        cmd = r[4]
        if cmd == 0x08:
            sock = r[5] if len(r) > 5 else -1
            print('  >>> SELECTED on socket %d' % sock)
        elif cmd == 0x09:
            print('  -> NOT_SELECTED')
        else:
            print('  -> cmd 0x%02X' % cmd)
    print()

print('=== ChannelPacket opcodes (read-only probes) ===')
for opcode in [0x92, 0x70, 0x89]:
    # LE format: [socket u16 LE][size u16 LE][opcode]
    pkt = struct.pack('<HH', 0, 5) + bytes([opcode])
    try:
        tx(pkt, 'op:0x%02X' % opcode)
        r = rx('op-resp', timeout=3000)
        if r and len(r) > 12:
            print('  >>> Response beyond transport ACK!')
    except Exception as e:
        print('  Error: %s' % e)
    print()

usb.util.release_interface(d, 0)
print('DONE')
