#!/usr/bin/env python3 -u
"""Probe JVM Debug for memory write and other undocumented commands.

Known commands from Barry:
  0x01 Unknown02 (simple)      0x02 Go (simple)
  0x06 GetStatus (simple)      0x08 GetThreads (simple)
  0x0D Unknown13(id)           0x0E Unknown11(id)
  0x21 SetBreakpoint           0x22 RmBreakpoint
  0x33 Unknown09(0x09)         0x40 GetConsole (simple)
  0x44 Unknown06(0)            0x45 Unknown07(0)
  0x46 Unknown10(0x01)         0x50 Unknown12(id) = MEMORY READ
  0x53 Unknown01 (init)        0x54 Unknown08(0)
  0x6F Unknown03 (simple)      0x84 Unknown15(id)
  0x85 Unknown14(id)           0x8A Unknown04 (simple)
  0x8D GetModules(offset)      0x90 Unknown05 (simple)

Candidates for memory write: 0x51, 0x0F, 0x0C, 0x34, 0x52, 0x55

Also probe:
  - SetBreakpoint (0x21) format and capability
  - ClassDefinition / RedefineClass type commands for hot-patching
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

def tx(p, l=''):
    dev.write(EP_OUT, p, timeout=2000)
    if l: print('TX[%s] %s' % (l, p[:60].hex()), flush=True)

def rx(t=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=t))
    except: return None

# JVM Debug uses a different packet format than Desktop:
# [socket u16 LE][size u16 LE][inner_size u16 BE][cmd u8][params...]
# inner_size includes cmd byte

def jvm_simple_cmd(sock, cmd_byte, label=''):
    """Send simple JVM Debug command (no params)."""
    inner = struct.pack('>HB', 1, cmd_byte)
    pkt = struct.pack('<HH', sock, 4 + len(inner)) + inner
    tx(pkt, label)
    return rx(5000)

def jvm_cmd_u32(sock, cmd_byte, param, label=''):
    """Send JVM Debug command with one u32 BE parameter."""
    inner = struct.pack('>HBI', 5, cmd_byte, param)
    pkt = struct.pack('<HH', sock, 4 + len(inner)) + inner
    tx(pkt, label)
    return rx(5000)

def jvm_cmd_data(sock, cmd_byte, data, label=''):
    """Send JVM Debug command with arbitrary data."""
    inner = struct.pack('>HB', 1 + len(data), cmd_byte) + data
    pkt = struct.pack('<HH', sock, 4 + len(inner)) + inner
    tx(pkt, label)
    return rx(5000)

def drain(timeout=2000):
    """Read all pending responses."""
    responses = []
    while True:
        r = rx(timeout)
        if r is None: break
        responses.append(r)
    return responses

OPEN_SOCKET = 0x0A; OPENED_SOCKET = 0x10; SEQUENCE = 0x13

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

    # Select JVMDebug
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
    while rx(1000): pass

    # Init sequence (Unknown01 = 0x53)
    r = jvm_simple_cmd(S, 0x53, 'init_53')
    drain()

    return S

S = init_jvmdebug()
print('JVMDebug ready, socket=%d\n' % S, flush=True)

# ==================================================================
# 1. Test memory read (0x50) to confirm it works
# ==================================================================
print('=== Memory Read (0x50) test ===', flush=True)
# Read address 0x00000000
r = jvm_cmd_u32(S, 0x50, 0x00000000, 'memread_0')
if r:
    print('  Response (%d bytes): %s' % (len(r), r[:80].hex()), flush=True)
drain()

# Read another address (module list first entry address)
# Try reading from a known module address
r = jvm_cmd_u32(S, 0x50, 0x00000100, 'memread_100')
if r:
    print('  Response (%d bytes): %s' % (len(r), r[:80].hex()), flush=True)
drain()

# ==================================================================
# 2. Probe for memory write (0x51 = likely candidate)
# ==================================================================
print('\n=== Probing for memory write commands ===', flush=True)

# Try 0x51 with address + data
# Format guess: [addr u32 BE][data...]
test_addr = 0x00100000  # safe scratch area?
test_data = struct.pack('>I', test_addr) + b'\xAA\xBB\xCC\xDD'
r = jvm_cmd_data(S, 0x51, test_data, 'write_51')
if r:
    print('  0x51: (%d bytes) %s' % (len(r), r[:60].hex()), flush=True)
else:
    print('  0x51: no response', flush=True)
drain()

# Try 0x0F
r = jvm_cmd_data(S, 0x0F, test_data, 'write_0f')
if r:
    print('  0x0F: (%d bytes) %s' % (len(r), r[:60].hex()), flush=True)
else:
    print('  0x0F: no response', flush=True)
drain()

# Try 0x0C (returned data in earlier session)
r = jvm_cmd_u32(S, 0x0C, 0x00000000, 'read_0c')
if r:
    print('  0x0C: (%d bytes) %s' % (len(r), r[:60].hex()), flush=True)
else:
    print('  0x0C: no response', flush=True)
drain()

# Try 0x34 (returned data in earlier session)
r = jvm_cmd_u32(S, 0x34, 0x00000000, 'read_34')
if r:
    print('  0x34: (%d bytes) %s' % (len(r), r[:60].hex()), flush=True)
else:
    print('  0x34: no response', flush=True)
drain()

# ==================================================================
# 3. Probe all command bytes 0x00-0xFF for undocumented commands
# ==================================================================
print('\n=== Full command scan (0x00-0xFF) ===', flush=True)
known_cmds = {0x01, 0x02, 0x06, 0x08, 0x0D, 0x0E, 0x21, 0x22, 0x33,
              0x40, 0x44, 0x45, 0x46, 0x50, 0x53, 0x54, 0x6F, 0x84,
              0x85, 0x8A, 0x8D, 0x90}
# Skip known commands and dangerous ones (0x02=Go, 0x03=Stop might disrupt)
skip = known_cmds | {0x03}  # keep 0x02 (Go) in skip to not disrupt

for cmd_byte in range(0x00, 0x100):
    if cmd_byte in skip:
        continue
    # Send as simple command (no params)
    r = jvm_simple_cmd(S, cmd_byte)
    if r:
        # Check if it's a meaningful response (not just an error)
        inner_data = r[4:] if len(r) > 4 else b''
        # Filter out "no response" or generic errors
        if len(r) > 6:
            print('  cmd=0x%02X → %d bytes: %s' % (cmd_byte, len(r), r[:40].hex()), flush=True)
    # Drain any extra responses
    drain(500)

# ==================================================================
# 4. SetBreakpoint (0x21) format probe
# ==================================================================
print('\n=== SetBreakpoint (0x21) format ===', flush=True)
# Standard JDWP SetBreakpoint: [eventKind][suspendPolicy][modifiers...]
# BB format unknown — try various parameter formats

# Try with just an address
r = jvm_cmd_u32(S, 0x21, 0x00000000, 'bp_addr')
if r:
    print('  SetBP(addr=0): %d bytes: %s' % (len(r), r[:40].hex()), flush=True)
drain()

# Try with address + count
r = jvm_cmd_data(S, 0x21, struct.pack('>II', 0x00000000, 0x00000001), 'bp_addr_cnt')
if r:
    print('  SetBP(addr=0,cnt=1): %d bytes: %s' % (len(r), r[:40].hex()), flush=True)
drain()

# ==================================================================
# 5. Get module list to find CMM module address
# ==================================================================
print('\n=== Finding CMM module ===', flush=True)
# GetModulesList (0x8D) with offset=0
offset = 0
cmm_found = False
for scan_round in range(50):
    r = jvm_cmd_u32(S, 0x8D, offset, 'mods_%d' % offset)
    if not r or len(r) < 10:
        break
    drain(500)

    # Parse module list response
    # Response: [socket][size][inner_size][cmd_echo][nbr u32 BE][entries...][next_offset u32 BE]
    data = r[7:]  # skip socket(2)+size(2)+inner_size(2)+cmd(1)
    if len(data) < 4:
        break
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

        if 'CMM' in name.upper() or 'Module' in name:
            print('  FOUND: id=0x%08X uid=0x%08X name="%s"' % (mod_id, mod_uid, name), flush=True)
            cmm_found = True

    if pos + 4 <= len(data):
        next_off = struct.unpack_from('>I', data, pos)[0]
        if next_off == 0 or next_off == offset:
            break
        offset = next_off
    else:
        break

if not cmm_found:
    print('  CMM module not found in scan (searched %d modules)' % (offset), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, 0x0B, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
