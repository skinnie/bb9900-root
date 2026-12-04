#!/usr/bin/env python3 -u
"""Full Linux probe: JVM Debug memory read + RIM Desktop database access.
Run with a fresh cable connection (no prior mode selects)."""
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
    print('Claimed', flush=True)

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

def rx_sock(want_sock, l='', t=3000, n=10):
    """Read until we get a packet on the wanted socket."""
    for _ in range(n):
        r = rx(l, t)
        if r is None: return None
        s = r[0] | (r[1] << 8)
        if s == want_sock: return r
    return None

def init():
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

def select_mode(name):
    nm = name.encode().ljust(16, b'\x00')
    tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + nm, 'sel:%s' % name)
    r = rx('sel', 5000)
    if not r or r[4] != 0x08:
        print('SELECT %s FAILED' % name, flush=True)
        return None
    s = struct.unpack_from('<H', r, 5)[0]
    print('%s socket = %d' % (name, s), flush=True)
    return s

def open_socket(s):
    tx(struct.pack('<HHBHB', 0, 8, 0x0A, s, 1), 'open:%d' % s)
    for i in range(5):
        r = rx('open%d' % i, 3000)
        if r is None: break
        if len(r) >= 5:
            if r[4] == 0x0B: return True
            if r[4] == 0x0A:
                print('PASSWORD CHALLENGE: %s' % r.hex(), flush=True)
                return 'password'
    return False

# JVM Debug packet: [sock u16 LE][total u16 LE][inner_size u16 BE][cmd u8][params]
def jvm_pkt(sock, cmd, params=b''):
    inner = 1 + len(params)
    total = 4 + 2 + inner
    return struct.pack('<HH', sock, total) + struct.pack('>H', inner) + bytes([cmd]) + params

# ==============================================================
print('=' * 60, flush=True)
print('PART 1: JVM Debug — memory read via cmd 0x50', flush=True)
print('=' * 60, flush=True)
# ==============================================================

find_dev()
init()
S = select_mode('RIM_JVMDebug')
if S is None: sys.exit(1)
result = open_socket(S)
if result == 'password':
    print('Desktop needs password — skipping JVMDebug password handling', flush=True)

# JVM Debug init (0x53)
print('\n--- JVM init (0x53) ---', flush=True)
tx(jvm_pkt(S, 0x53), 'jvm_init')
r = rx_sock(S, 'init', 3000)

# GetStatus (0x01 -> response 0x06 with status)
print('\n--- GetStatus ---', flush=True)
tx(jvm_pkt(S, 0x01), 'status')
r = rx_sock(S, 'status', 3000)
if r:
    print('  status response: %s' % r.hex(), flush=True)

# GetModulesList to get some valid addresses
print('\n--- GetModulesList (first page) ---', flush=True)
tx(jvm_pkt(S, 0x8D, struct.pack('>I', 0)), 'mods')
r = rx_sock(S, 'mods', 3000)
if r:
    print('  modules response: %d bytes' % len(r), flush=True)
    # Parse first few module entries to get addresses
    if len(r) > 10:
        # JVM packet header is sock(2)+size(2)+inner_size(2)+cmd(1) = 7, then module list header
        data = r[7:]  # skip jvm header
        print('  first 40 bytes of module data: %s' % data[:40].hex(), flush=True)

# Try cmd 0x50 (Unknown12) with various addresses
# This command takes a BE u32 address and returns data
print('\n--- Memory probe via 0x50 ---', flush=True)
# Try address 0 and some known firmware addresses from session18
test_addrs = [
    0x00000000,  # null
    0x40000000,  # firmware base (typical ARM)
    0x4015DC00,  # JVM startup (session18)
    0x40205FC0,  # config read API (session18)
    0x00000032,  # property ID as address (unlikely but test)
]
for addr in test_addrs:
    tx(jvm_pkt(S, 0x50, struct.pack('>I', addr)), 'mem:%08X' % addr)
    r = rx_sock(S, 'mem', 3000)
    if r and len(r) > 7:
        print('  0x%08X -> %s' % (addr, r[7:min(30, len(r))].hex()), flush=True)
    else:
        print('  0x%08X -> no data' % addr, flush=True)

# Try cmd 0x0E (Unknown11) with thread ID 0
print('\n--- Thread info via 0x0E ---', flush=True)
tx(jvm_pkt(S, 0x0E, struct.pack('>I', 0)), 'thr0')
r = rx_sock(S, 'thr', 3000)
if r and len(r) > 7:
    print('  thread 0 info: %s' % r[7:].hex(), flush=True)

# Full JVM debug opcode scan (0x00-0xFF) — just the ones not in Barry
print('\n--- JVM opcode scan (safe range) ---', flush=True)
# Known safe: 0x01, 0x06, 0x08, 0x0D, 0x0E, 0x21, 0x22, 0x33, 0x40, 0x44, 0x45, 0x46,
#             0x50, 0x53, 0x54, 0x84, 0x85, 0x8A, 0x8D, 0x90
# Avoid: 0x02 (Go - resumes JVM), 0xA5 (Stop)
# Try some unknowns that might be memory read/write
for cmd in [0x03, 0x04, 0x05, 0x07, 0x09, 0x0A, 0x0B, 0x0C, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A,
            0x20, 0x23, 0x24, 0x25, 0x30, 0x31, 0x32, 0x34, 0x35,
            0x41, 0x42, 0x43, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
            0x51, 0x52, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A,
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
            0x80, 0x81, 0x82, 0x83, 0x86, 0x87, 0x88, 0x89, 0x8B, 0x8C, 0x8E, 0x8F,
            0x91, 0x92, 0x93, 0x94, 0x95]:
    time.sleep(0.1)
    if not tx(jvm_pkt(S, cmd), '0x%02X' % cmd):
        print('TX failed — device gone', flush=True)
        break
    r = rx_sock(S, '0x%02X' % cmd, 2000)
    if r and len(r) > 7:
        resp_cmd = r[6]
        print('  0x%02X -> resp=0x%02X data=%s (%d bytes)' % (cmd, resp_cmd, r[7:min(30, len(r))].hex(), len(r)-7), flush=True)
    elif r:
        print('  0x%02X -> %s' % (cmd, r.hex()), flush=True)

try: usb.util.release_interface(dev, 0)
except: pass

# ==============================================================
print('\n' + '=' * 60, flush=True)
print('PART 2: RIM Desktop — database list + config access', flush=True)
print('=' * 60, flush=True)
# ==============================================================

# Need fresh connection
print('USB reset for Desktop mode...', flush=True)
try: dev.reset()
except: pass
time.sleep(6)
find_dev()
init()

S = select_mode('RIM Desktop')
if S is None:
    print('Desktop select failed, done', flush=True)
    sys.exit(0)

result = open_socket(S)
print('Open result: %s' % result, flush=True)

if result == 'password':
    print('\nDesktop needs password. Trying without...', flush=True)
    # The device might be set to no password
    # Try sending an empty password response
    # Barry's password handling in socket.cc sends hash of empty string

# Try database operations on the Desktop socket
# GET_DBDB (0x4A) — list all databases
print('\n--- GET_DBDB (database list) ---', flush=True)
# DB command format: [sock u16][size u16][cmd=0x40 u8][db_op u8][data]
db_pkt = struct.pack('<HH', S, 7) + bytes([0x40, 0x4A, 0x00])
tx(db_pkt, 'dbdb')
for i in range(5):
    r = rx('dbdb%d' % i, 5000)
    if r is None: break
    if r and len(r) > 6:
        print('  DB response: cmd=0x%02X op=0x%02X data=%s (%d)' %
              (r[4], r[5] if len(r) > 5 else 0, r[4:min(60, len(r))].hex(), len(r)), flush=True)

# Try just reading with the simpler sock_pkt format
print('\n--- GET_DBDB (sock_pkt format) ---', flush=True)
# sock_pkt: [outer=0][size=8+extra][cmd][target=S][seq][extra]
dbcmd = struct.pack('<HHBHB', 0, 10, 0x40, S, 2) + bytes([0x4A, 0x00])
tx(dbcmd, 'dbdb2')
for i in range(5):
    r = rx('dbdb2_%d' % i, 5000)
    if r is None: break
    if r and len(r) > 4:
        print('  response: %s (%d)' % (r[:80].hex(), len(r)), flush=True)

try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
