#!/usr/bin/env python3 -u
"""JVM Debug: use actual object/thread IDs for memory reads.

0x50 likely takes an OBJECT ID, not a physical address.
GetThreadsList returns thread IDs — try those.
Also explore: 0x0C, 0x0D, 0x0E, 0x84, 0x85 with module IDs for the
trust_application_manager (id=676) and crypto (id=846).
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

def tx(p): dev.write(EP_OUT, p, timeout=2000)
def rx_all(timeout=3000):
    packets = []
    while True:
        try:
            r = bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
            packets.append(r)
            timeout = 1000
        except: break
    return packets

def jvm_raw(sock, cmd_byte, params=b''):
    inner = struct.pack('>HB', 1 + len(params), cmd_byte) + params
    pkt = struct.pack('<HH', sock, 4 + len(inner)) + inner
    tx(pkt)
    return rx_all(3000)

def get_data(pkts, sock):
    """Extract data from response packets on our socket, skip size headers."""
    for p in pkts:
        if len(p) < 6: continue
        ps = p[0] | (p[1] << 8)
        if ps != sock: continue
        inner = p[4:]
        if len(inner) < 3: continue
        inner_sz = (inner[0] << 8) | inner[1]
        # Size header: inner_sz small and matches a known response size pattern
        if inner_sz >= 2 and inner_sz + 2 == len(inner):
            return inner[3:]  # skip inner_size(2) + cmd_echo(1)
        # Could be a size announcement (0x0600 with body_size)
    # Fallback: return largest data packet
    best = b''
    for p in pkts:
        if len(p) < 6: continue
        ps = p[0] | (p[1] << 8)
        if ps == sock:
            inner = p[4:]
            if len(inner) > 4 and len(inner) > len(best):
                best = inner[3:] if len(inner) >= 3 else inner
    return best if best else None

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

tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM_JVMDebug\x00\x00\x00\x00')
pkts = rx_all(3000)
S = None
for p in pkts:
    if len(p) >= 7 and p[4] == 0x08:
        S = struct.unpack_from('<H', p, 5)[0]
        break
if S is None: sys.exit('SELECT FAILED')
tx(struct.pack('<HHBHB', 0, 8, 0x0A, S, 1))
rx_all(3000); time.sleep(0.5); rx_all(2000)
jvm_raw(S, 0x53); time.sleep(0.3); rx_all(1000)
print('JVMDebug socket=%d\n' % S, flush=True)

# ==================================================================
# 1. Get thread list and use thread IDs for 0x50
# ==================================================================
print('=== GetThreadsList (0x08) ===', flush=True)
pkts = jvm_raw(S, 0x08)
thread_ids = []
for p in pkts:
    if len(p) < 6: continue
    ps = p[0] | (p[1] << 8)
    if ps == S and len(p) > 10:
        inner = p[4:]
        # Skip size header packets (they have inner_sz matching known sizes)
        if len(inner) == 4:
            continue
        # Data packet: skip inner_size(2) + cmd_echo(1)
        if len(inner) >= 7:
            data = inner[3:]
            if len(data) >= 4:
                nbr = struct.unpack_from('>I', data, 0)[0]
                pos = 4
                for i in range(min(nbr, 200)):
                    if pos + 4 > len(data): break
                    tid = struct.unpack_from('>I', data, pos)[0]
                    thread_ids.append(tid)
                    pos += 4
print('  Thread count: %d' % len(thread_ids), flush=True)
if thread_ids:
    print('  First 10 thread IDs: %s' % ', '.join('0x%08X' % t for t in thread_ids[:10]), flush=True)
    print('  Last 10 thread IDs: %s' % ', '.join('0x%08X' % t for t in thread_ids[-10:]), flush=True)

# Try 0x50 with thread IDs
print('\n=== 0x50 with thread IDs ===', flush=True)
for tid in thread_ids[:20]:
    pkts = jvm_raw(S, 0x50, struct.pack('>I', tid))
    for p in pkts:
        if len(p) < 6: continue
        ps = p[0] | (p[1] << 8)
        if ps == S:
            inner = p[4:]
            if len(inner) >= 3:
                payload = inner[3:] if len(inner) > 3 else b''
                if payload and any(b != 0 for b in payload):
                    print('  tid=0x%08X → NON-ZERO: %s' % (tid, payload.hex()), flush=True)
                    break
    else:
        continue
    break  # stop after first hit

# ==================================================================
# 2. Module detail commands with key modules
# ==================================================================
print('\n=== Module detail probes ===', flush=True)
key_modules = [
    (1, 'net_rim_app_manager'),
    (676, 'trust_app_mgr'),
    (846, 'net_rim_crypto'),
]

for mid, mname in key_modules:
    print('\n  --- Module %d (%s) ---' % (mid, mname), flush=True)
    for cmd, cname in [(0x0C, '0x0C'), (0x0D, '0x0D'), (0x0E, '0x0E'),
                        (0x50, '0x50'), (0x84, '0x84'), (0x85, '0x85')]:
        pkts = jvm_raw(S, cmd, struct.pack('>I', mid))
        for p in pkts:
            if len(p) < 6: continue
            ps = p[0] | (p[1] << 8)
            if ps == S:
                inner = p[4:]
                if len(inner) >= 3:
                    payload = inner[3:] if len(inner) > 3 else inner
                    print('    %s → %s' % (cname, payload.hex()), flush=True)

# ==================================================================
# 3. Try SetBreakpoint (0x21) format exploration
# ==================================================================
print('\n=== SetBreakpoint (0x21) probes ===', flush=True)
# Try different parameter formats
for params_hex, desc in [
    ('0000000000000000', 'module=0,offset=0'),
    ('000002a400000000', 'module=676,offset=0'),
    ('000002a400000001', 'module=676,offset=1'),
]:
    p = bytes.fromhex(params_hex)
    pkts = jvm_raw(S, 0x21, p)
    for pkt in pkts:
        if len(pkt) < 6: continue
        ps = pkt[0] | (pkt[1] << 8)
        if ps == S:
            inner = pkt[4:]
            print('  SetBP(%s): %s' % (desc, inner.hex()), flush=True)

# ==================================================================
# 4. Try 0x33 (Unknown09) with different params — might set debug mode
# ==================================================================
print('\n=== Debug mode probes ===', flush=True)
for param in [0x09, 0x00, 0x01, 0x02, 0xFF]:
    pkts = jvm_raw(S, 0x33, struct.pack('>I', param))
    for p in pkts:
        if len(p) < 6: continue
        ps = p[0] | (p[1] << 8)
        if ps == S:
            inner = p[4:]
            if len(inner) >= 3:
                print('  0x33(0x%02X): %s' % (param, inner.hex()), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, 0x0B, S, 0))
rx_all(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
