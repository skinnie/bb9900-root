#!/usr/bin/env python3 -u
"""JVM Debug memory reader — fixed response handling.

The raw dump showed memory read (0x50) WORKS. The jvm_cmd wrapper was broken.
Here we use the raw dump approach: read ALL packets and extract data.

Also: test 0x51 as a potential write by reading before/after.
Also: explore the trust_application_manager module (id=676).
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None

def find_dev():
    global dev
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev: sys.exit('No device')
    try: dev.set_configuration()
    except: pass
    try: dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

def tx(p):
    dev.write(EP_OUT, p, timeout=2000)

def rx_all(timeout=3000):
    packets = []
    while True:
        try:
            r = bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
            packets.append(r)
            timeout = 1000
        except:
            break
    return packets

def jvm_raw(sock, cmd_byte, params=b''):
    """Send JVM command, return all response packets (raw)."""
    inner = struct.pack('>HB', 1 + len(params), cmd_byte) + params
    pkt = struct.pack('<HH', sock, 4 + len(inner)) + inner
    tx(pkt)
    return rx_all(3000)

def extract_data(packets, sock):
    """Extract data payload from response packets on our socket."""
    data_parts = []
    for p in packets:
        if len(p) < 4: continue
        ps = p[0] | (p[1] << 8)
        sz = p[2] | (p[3] << 8)
        if ps == sock and len(p) > 4:
            inner = p[4:]
            if len(inner) >= 3:
                inner_sz = (inner[0] << 8) | inner[1]
                cmd = inner[2]
                if cmd == 0x06 and inner_sz == 0:
                    continue
                data_parts.append(inner[3:] if inner_sz > 1 else inner)
            else:
                data_parts.append(inner)
    return b''.join(data_parts) if data_parts else None

def jvm_cmd(sock, cmd_byte, params=b''):
    """Send JVM command and extract the data payload."""
    pkts = jvm_raw(sock, cmd_byte, params)
    # Categorize packets
    for p in pkts:
        if len(p) < 4: continue
        ps = p[0] | (p[1] << 8)
        if ps == sock and len(p) > 6:
            inner = p[4:]
            # Check if this is the size header (6 bytes: inner_size=0x0600, then body_size BE)
            if len(inner) >= 4 and (inner[0] << 8 | inner[1]) == len(inner) - 2:
                # This is a data packet, extract payload after cmd echo
                if len(inner) > 2:
                    return inner[3:] if len(inner) > 3 else b''
    # Fallback: concatenate all data from our socket
    return extract_data(pkts, sock)

find_dev()
print('Claimed', flush=True)
tx(b'\x00\x00\x10\x00\x01\xff\x00\x00\xa8\x18\xda\x8d\x6c\x02\x00\x00')
rx_all(2000)
for h in ['00000e0005000000000414000100', '00000e0005000001000408000400',
          '00000e0005000002000408000200', '00000e0005000003000404000500',
          '00000e0005000004000404000600', '00000e0005000005000404000700',
          '00000e0005000006000404000800']:
    tx(bytes.fromhex(h))
rx_all(3000)

# Select JVMDebug
tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM_JVMDebug\x00\x00\x00\x00')
pkts = rx_all(3000)
S = None
for p in pkts:
    if len(p) >= 7 and p[4] == 0x08:
        S = struct.unpack_from('<H', p, 5)[0]
        break
if S is None: sys.exit('SELECT FAILED')

tx(struct.pack('<HHBHB', 0, 8, 0x0A, S, 1))
rx_all(3000)
time.sleep(0.5)
rx_all(2000)

# Init
jvm_raw(S, 0x53)
time.sleep(0.3)
rx_all(1000)

print('JVMDebug socket=%d\n' % S, flush=True)

# ==================================================================
# 1. Memory read with RAW response parsing
# ==================================================================
print('=== Memory Read (0x50) with raw parsing ===', flush=True)
test_addrs = [0x0, 0x100, 0x1000, 0x10000, 0x100000, 0x200000, 0x400000, 0x800000,
              0x01000000, 0x02000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000]

for addr in test_addrs:
    pkts = jvm_raw(S, 0x50, struct.pack('>I', addr))
    # Print ALL response packets for first few
    data_found = False
    for p in pkts:
        if len(p) < 4: continue
        ps = p[0] | (p[1] << 8)
        if ps == S and len(p) > 6:
            inner = p[4:]
            print('  addr=0x%08X → pkt(%d): %s' % (addr, len(inner), inner.hex()), flush=True)
            data_found = True
    if not data_found:
        print('  addr=0x%08X → no data' % addr, flush=True)

# ==================================================================
# 2. Memory read with 0x51 (40-byte read?)
# ==================================================================
print('\n=== Command 0x51 (40-byte read?) ===', flush=True)
for addr in [0x0, 0x100, 0x1000, 0x100000]:
    pkts = jvm_raw(S, 0x51, struct.pack('>I', addr))
    for p in pkts:
        if len(p) < 4: continue
        ps = p[0] | (p[1] << 8)
        if ps == S and len(p) > 6:
            inner = p[4:]
            print('  0x51(0x%08X) → pkt(%d): %s' % (addr, len(inner), inner[:60].hex()), flush=True)

# ==================================================================
# 3. Get module info for trust_application_manager (id=676)
# ==================================================================
print('\n=== Module info: trust_application_manager (id=676) ===', flush=True)
# 0x0E returns 5 bytes including something at byte 0
pkts = jvm_raw(S, 0x0E, struct.pack('>I', 676))
for p in pkts:
    ps = p[0] | (p[1] << 8)
    if ps == S and len(p) > 6:
        print('  0x0E(676): %s' % p[4:].hex(), flush=True)

# 0x0D returns 4 bytes
pkts = jvm_raw(S, 0x0D, struct.pack('>I', 676))
for p in pkts:
    ps = p[0] | (p[1] << 8)
    if ps == S and len(p) > 6:
        print('  0x0D(676): %s' % p[4:].hex(), flush=True)

# 0x84 (Unknown15) with module id
pkts = jvm_raw(S, 0x84, struct.pack('>I', 676))
for p in pkts:
    ps = p[0] | (p[1] << 8)
    if ps == S and len(p) > 6:
        print('  0x84(676): %s' % p[4:].hex(), flush=True)

# 0x85 (Unknown14) with module id
pkts = jvm_raw(S, 0x85, struct.pack('>I', 676))
for p in pkts:
    ps = p[0] | (p[1] << 8)
    if ps == S and len(p) > 6:
        print('  0x85(676): %s' % p[4:].hex(), flush=True)

# ==================================================================
# 4. Try a wider memory scan at interesting regions
# ==================================================================
print('\n=== Memory survey at FLASH region (0x20000000+) ===', flush=True)
# MSM8655 memory map: flash starts around 0x20000000
for offset in range(0, 0x1000, 0x100):
    addr = 0x20000000 + offset
    pkts = jvm_raw(S, 0x50, struct.pack('>I', addr))
    for p in pkts:
        ps = p[0] | (p[1] << 8)
        if ps == S and len(p) > 6:
            inner = p[4:]
            # Check if non-zero
            payload = inner[3:] if len(inner) > 3 else b''
            if payload and any(b != 0 for b in payload):
                print('  0x%08X: %s' % (addr, payload.hex()), flush=True)
                break
    else:
        continue

# Also try RAM region
print('\n=== Memory survey at RAM region (0x00000000+) ===', flush=True)
for offset in range(0, 0x1000, 0x100):
    addr = offset
    pkts = jvm_raw(S, 0x50, struct.pack('>I', addr))
    for p in pkts:
        ps = p[0] | (p[1] << 8)
        if ps == S and len(p) > 6:
            inner = p[4:]
            payload = inner[3:] if len(inner) > 3 else b''
            if payload and any(b != 0 for b in payload):
                print('  0x%08X: %s' % (addr, payload.hex()), flush=True)
                break

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, 0x0B, S, 0))
rx_all(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
