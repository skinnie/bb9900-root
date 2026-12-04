#!/usr/bin/env python3 -u
"""JVM Debug with CORRECT two-part response parsing.

Response format (from raw dump analysis):
  1. sock=0: SEQUENCE handshake (skip)
  2. sock=S, pkt_size=6: Size header → body_size = last 2 bytes (BE)
  3. sock=S, pkt_size>6: Data packet → payload = bytes after sock+size header

The data payload has NO inner_size or cmd_echo — it IS the response data.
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

def rx(t=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=t))
    except: return None

def rx_all(timeout=3000):
    packets = []
    while True:
        try:
            r = bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
            packets.append(r)
            timeout = 1000
        except: break
    return packets

def jvm_cmd(sock, cmd_byte, params=b''):
    """Send JVM command and return the response data payload."""
    inner = struct.pack('>HB', 1 + len(params), cmd_byte) + params
    pkt = struct.pack('<HH', sock, 4 + len(inner)) + inner
    tx(pkt)

    # Collect all response packets
    pkts = rx_all(3000)

    # Categorize: skip sock=0 (sequences), find size header and data on our sock
    body_size = None
    data_payload = None

    for p in pkts:
        if len(p) < 4: continue
        ps = p[0] | (p[1] << 8)
        pkt_sz = p[2] | (p[3] << 8)

        if ps != sock: continue  # skip sequences and other sockets

        if pkt_sz == 6 and len(p) == 6:
            # Size header: last 2 bytes = body_size (BE)
            body_size = (p[4] << 8) | p[5]
        elif len(p) > 6:
            # Data packet: payload is everything after the 4-byte header
            data_payload = p[4:]

    return data_payload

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

# Init (0x53) — sends 4 responses, drain them all
jvm_cmd(S, 0x53)
time.sleep(0.5)
rx_all(2000)

print('JVMDebug socket=%d\n' % S, flush=True)

# ==================================================================
# 1. Verify: GetConsoleMessage should return readable text
# ==================================================================
print('=== Console Message (0x40) ===', flush=True)
data = jvm_cmd(S, 0x40)
if data:
    print('  raw (%d): %s' % (len(data), data[:60].hex()), flush=True)
    # First 2 bytes = string length (BE), rest = ASCII text
    if len(data) >= 2:
        slen = (data[0] << 8) | data[1]
        text = data[2:2+slen].decode('ascii', errors='replace')
        print('  text: %s' % text.rstrip(), flush=True)
else:
    print('  (no data)', flush=True)

# ==================================================================
# 2. GetThreadsList — extract thread addresses
# ==================================================================
print('\n=== Thread List (0x08) ===', flush=True)
data = jvm_cmd(S, 0x08)
thread_ids = []
if data and len(data) >= 4:
    nbr = struct.unpack_from('>I', data, 0)[0]
    pos = 4
    for i in range(nbr):
        if pos + 4 > len(data): break
        tid = struct.unpack_from('>I', data, pos)[0]
        thread_ids.append(tid)
        pos += 4
    print('  %d threads' % len(thread_ids), flush=True)
    print('  First 5: %s' % ', '.join('0x%08X' % t for t in thread_ids[:5]), flush=True)

# ==================================================================
# 3. Memory read (0x50) with thread IDs as object references
# ==================================================================
print('\n=== Memory Read (0x50) with thread IDs ===', flush=True)
found_nonzero = False
for tid in thread_ids[:30]:
    data = jvm_cmd(S, 0x50, struct.pack('>I', tid))
    if data and any(b != 0 for b in data):
        print('  0x50(0x%08X) → %d bytes: %s' % (tid, len(data), data.hex()), flush=True)
        found_nonzero = True
if not found_nonzero:
    print('  All zeros for first 30 threads', flush=True)

# ==================================================================
# 4. Command 0x51 with thread IDs
# ==================================================================
print('\n=== 0x51 with thread IDs ===', flush=True)
found_nonzero = False
for tid in thread_ids[:10]:
    data = jvm_cmd(S, 0x51, struct.pack('>I', tid))
    if data and any(b != 0 for b in data):
        print('  0x51(0x%08X) → %d bytes: %s' % (tid, len(data), data[:40].hex()), flush=True)
        found_nonzero = True
if not found_nonzero:
    print('  All zeros', flush=True)

# ==================================================================
# 5. Module detail commands with correct parsing
# ==================================================================
print('\n=== Module details ===', flush=True)
key_modules = [(1, 'app_mgr'), (676, 'trust_app'), (846, 'crypto')]
for mid, mname in key_modules:
    print('\n  %s (id=%d):' % (mname, mid), flush=True)
    for cmd, cname in [(0x0C, '0C'), (0x0D, '0D'), (0x0E, '0E'),
                        (0x84, '84'), (0x85, '85')]:
        data = jvm_cmd(S, cmd, struct.pack('>I', mid))
        if data:
            print('    0x%s → %d bytes: %s' % (cname, len(data), data.hex()), flush=True)
        else:
            print('    0x%s → (none)' % cname, flush=True)

# ==================================================================
# 6. SetBreakpoint (0x21) with correct response parsing
# ==================================================================
print('\n=== SetBreakpoint (0x21) ===', flush=True)
# Format from Barry: SetBreakpoint(addr u32 BE)
# Try with module IDs
for target, desc in [(0, 'addr=0'), (676, 'addr=676'), (1, 'addr=1')]:
    data = jvm_cmd(S, 0x21, struct.pack('>I', target))
    if data:
        print('  BP(%s) → %d bytes: %s' % (desc, len(data), data.hex()), flush=True)
    else:
        print('  BP(%s) → (none)' % desc, flush=True)

# Clean up: RmBreakpoint
for target in [0, 676, 1]:
    jvm_cmd(S, 0x22, struct.pack('>I', target))

# ==================================================================
# 7. GetStatus (0x06) — check VM state
# ==================================================================
print('\n=== GetStatus (0x06) ===', flush=True)
data = jvm_cmd(S, 0x06)
if data:
    print('  Status → %d bytes: %s' % (len(data), data.hex()), flush=True)

# ==================================================================
# 8. First few modules page from GetModulesList for verification
# ==================================================================
print('\n=== Module list page 0 (first 10) ===', flush=True)
data = jvm_cmd(S, 0x8D, struct.pack('>I', 0))
if data and len(data) >= 4:
    nbr = struct.unpack_from('>I', data, 0)[0]
    print('  Page has %d modules' % nbr, flush=True)
    pos = 4
    for i in range(min(nbr, 10)):
        if pos + 10 > len(data): break
        mod_id = struct.unpack_from('>I', data, pos)[0]
        mod_uid = struct.unpack_from('>I', data, pos+4)[0]
        name_len = struct.unpack_from('>H', data, pos+8)[0]
        pos += 10
        if pos + name_len > len(data): break
        name = data[pos:pos+name_len].decode('ascii', errors='replace')
        pos += name_len
        print('  id=%d uid=0x%08X %s' % (mod_id, mod_uid, name), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, 0x0B, S, 0))
rx_all(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
