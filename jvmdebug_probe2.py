#!/usr/bin/env python3 -u
"""JVM Debug probe with correct protocol handling.

The JVM Debug channel works like Desktop:
  TX command → RX sequence handshake (0x13) → RX actual data

Must consume the sequence before reading the response.
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None
SEQUENCE = 0x13
OPEN_SOCKET = 0x0A; OPENED_SOCKET = 0x10; CLOSE_SOCKET = 0x0B

def find_dev():
    global dev
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev: sys.exit('No device')
    try: dev.set_configuration()
    except: pass
    try: dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

def tx(p, l=''):
    dev.write(EP_OUT, p, timeout=2000)
    if l: print('TX[%s] %s' % (l, p[:60].hex()), flush=True)

def rx(t=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=t))
    except: return None

def jvm_send(sock, cmd_byte, params=b'', label=''):
    """Send JVM Debug command and return the response (after consuming sequence)."""
    inner = struct.pack('>HB', 1 + len(params), cmd_byte) + params
    pkt = struct.pack('<HH', sock, 4 + len(inner)) + inner
    tx(pkt, label)

    # Consume sequence handshake(s) and find actual data response
    for _ in range(10):
        r = rx(5000)
        if r is None: return None
        if len(r) < 5: continue
        ps = r[0] | (r[1] << 8)
        cmd = r[4]
        if ps == 0 and cmd == SEQUENCE:
            continue  # skip sequence handshake
        if ps == sock:
            return r  # actual JVM Debug response
    return None

def jvm_drain(sock, timeout=2000):
    """Read all pending responses, return list of data packets."""
    results = []
    while True:
        r = rx(timeout)
        if r is None: break
        if len(r) >= 5:
            ps = r[0] | (r[1] << 8)
            cmd = r[4]
            if ps == 0 and cmd == SEQUENCE: continue
            if ps == sock: results.append(r)
    return results

def init_jvmdebug():
    find_dev()
    print('Claimed', flush=True)
    tx(b'\x00\x00\x10\x00\x01\xff\x00\x00\xa8\x18\xda\x8d\x6c\x02\x00\x00')
    rx()
    for h in ['00000e0005000000000414000100', '00000e0005000001000408000400',
              '00000e0005000002000408000200', '00000e0005000003000404000500',
              '00000e0005000004000404000600', '00000e0005000005000404000700',
              '00000e0005000006000404000800']:
        tx(bytes.fromhex(h))
    for _ in range(10):
        if rx(2000) is None: break

    tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM_JVMDebug\x00\x00\x00\x00')
    r = rx(5000)
    if not r or r[4] != 0x08: sys.exit('SELECT FAILED')
    S = struct.unpack_from('<H', r, 5)[0]
    print('JVMDebug socket = %d' % S, flush=True)

    tx(struct.pack('<HHBHB', 0, 8, OPEN_SOCKET, S, 1))
    for _ in range(10):
        r = rx(5000)
        if r and len(r) >= 5 and r[4] == OPENED_SOCKET: break
    time.sleep(0.3)

    # Drain OnOpen (mode sequence)
    while rx(1000): pass

    # Init: Unknown01 (0x53) — expect 4 responses
    r = jvm_send(S, 0x53, label='init_53')
    if r:
        print('Init response: %s' % r.hex(), flush=True)
    # Drain remaining init responses
    extras = jvm_drain(S, 2000)
    for e in extras:
        print('Init extra: %s' % e.hex(), flush=True)

    return S

S = init_jvmdebug()
print('JVMDebug ready, socket=%d\n' % S, flush=True)

# ==================================================================
# 1. GetStatus (0x06) — simple test
# ==================================================================
print('=== GetStatus (0x06) ===', flush=True)
r = jvm_send(S, 0x06, label='status')
if r:
    print('  Response (%d bytes): %s' % (len(r), r.hex()), flush=True)
    # Parse: [socket][size][inner_size BE][cmd=0x06][status u32 BE]
    if len(r) >= 11:
        status = struct.unpack_from('>I', r, 7)[0]
        print('  Status: 0x%08X' % status, flush=True)
jvm_drain(S, 1000)

# ==================================================================
# 2. GetThreadsList (0x08) — another test
# ==================================================================
print('\n=== GetThreadsList (0x08) ===', flush=True)
r = jvm_send(S, 0x08, label='threads')
if r:
    print('  Response (%d bytes): %s' % (len(r), r[:60].hex()), flush=True)
    if len(r) >= 11:
        nbr = struct.unpack_from('>I', r, 7)[0]
        print('  Thread count: %d' % nbr, flush=True)
jvm_drain(S, 1000)

# ==================================================================
# 3. Memory Read (0x50) with param — what does it return?
# ==================================================================
print('\n=== Memory Read (0x50) ===', flush=True)
for addr in [0, 1, 2, 0x100, 0x1000, 0x10000]:
    r = jvm_send(S, 0x50, struct.pack('>I', addr), label='mem_%X' % addr)
    if r:
        # Parse response
        data = r[4:]  # after socket+size header
        if len(data) >= 3:
            inner_sz = struct.unpack_from('>H', data, 0)[0]
            cmd_echo = data[2]
            payload = data[3:]
            print('  addr=0x%06X → cmd=0x%02X payload=%s' % (addr, cmd_echo, payload[:40].hex()), flush=True)
    jvm_drain(S, 500)

# ==================================================================
# 4. GetModulesList (0x8D) — find CMM
# ==================================================================
print('\n=== GetModulesList (0x8D) ===', flush=True)
offset = 0
all_modules = []
for scan in range(100):
    r = jvm_send(S, 0x8D, struct.pack('>I', offset), label='mods_%d' % offset)
    if not r or len(r) < 11:
        break
    jvm_drain(S, 500)

    data = r[7:]  # skip socket(2)+size(2)+inner_size(2)+cmd(1)
    if len(data) < 4: break
    nbr = struct.unpack_from('>I', data, 0)[0]
    pos = 4
    for i in range(nbr):
        if pos + 10 > len(data): break
        mod_id = struct.unpack_from('>I', data, pos)[0]
        mod_uid = struct.unpack_from('>I', data, pos+4)[0]
        name_len = struct.unpack_from('>H', data, pos+8)[0]
        pos += 10
        if pos + name_len > len(data): break
        name = data[pos:pos+name_len].decode('ascii', errors='replace')
        pos += name_len
        all_modules.append((mod_id, mod_uid, name))

    if pos + 4 <= len(data):
        next_off = struct.unpack_from('>I', data, pos)[0]
        if next_off == 0 or next_off == offset: break
        offset = next_off
    else:
        break

print('  Total modules: %d' % len(all_modules), flush=True)
# Find security-related modules
for mid, muid, mname in all_modules:
    low = mname.lower()
    if any(x in low for x in ['cmm', 'cod', 'sign', 'perm', 'secur', 'crypt', 'module', 'policy']):
        print('  id=0x%08X uid=0x%08X name="%s"' % (mid, muid, mname), flush=True)

# ==================================================================
# 5. Try commands that might be memory write
# ==================================================================
print('\n=== Write command probes ===', flush=True)
# Try 0x51 with [address][data]
test_addr = struct.pack('>I', 0)  # address 0
r = jvm_send(S, 0x51, test_addr + b'\x00\x00\x00\x00', label='write_51')
if r:
    data = r[4:]
    if len(data) >= 3:
        inner_sz = struct.unpack_from('>H', data, 0)[0]
        cmd_echo = data[2]
        payload = data[3:]
        print('  0x51 → cmd=0x%02X size=%d payload=%s' % (cmd_echo, inner_sz, payload[:20].hex()), flush=True)
jvm_drain(S, 500)

# Try 0x0C
r = jvm_send(S, 0x0C, struct.pack('>I', 0), label='cmd_0c')
if r:
    data = r[4:]
    if len(data) >= 3:
        inner_sz = struct.unpack_from('>H', data, 0)[0]
        cmd_echo = data[2]
        payload = data[3:]
        print('  0x0C → cmd=0x%02X size=%d payload=%s' % (cmd_echo, inner_sz, payload[:20].hex()), flush=True)
jvm_drain(S, 500)

# Try 0x34
r = jvm_send(S, 0x34, struct.pack('>I', 0), label='cmd_34')
if r:
    data = r[4:]
    if len(data) >= 3:
        inner_sz = struct.unpack_from('>H', data, 0)[0]
        cmd_echo = data[2]
        payload = data[3:]
        print('  0x34 → cmd=0x%02X size=%d payload=%s' % (cmd_echo, inner_sz, payload[:20].hex()), flush=True)
jvm_drain(S, 500)

# Try 0x0D (Unknown13)
r = jvm_send(S, 0x0D, struct.pack('>I', 0), label='cmd_0d')
if r:
    data = r[4:]
    if len(data) >= 3:
        inner_sz = struct.unpack_from('>H', data, 0)[0]
        cmd_echo = data[2]
        payload = data[3:]
        print('  0x0D → cmd=0x%02X size=%d payload=%s' % (cmd_echo, inner_sz, payload[:20].hex()), flush=True)
jvm_drain(S, 500)

# Try 0x0E (Unknown11)
r = jvm_send(S, 0x0E, struct.pack('>I', 0), label='cmd_0e')
if r:
    data = r[4:]
    if len(data) >= 3:
        inner_sz = struct.unpack_from('>H', data, 0)[0]
        cmd_echo = data[2]
        payload = data[3:]
        print('  0x0E → cmd=0x%02X size=%d payload=%s' % (cmd_echo, inner_sz, payload[:20].hex()), flush=True)
jvm_drain(S, 500)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
