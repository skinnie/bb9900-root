#!/usr/bin/env python3 -u
"""IT Policy injection test + BbDevMgr command scan.

PART 1: Try adding a minimal IT Policy record to db#91.
  The Options format is: 44 00 [idx u16 LE] [uid u32 LE] [01] [TLV fields...]
  Policy probably uses the same format or similar.

PART 2: Scan BbDevMgr commands on RIM Bypass socket 0.
  Known: 0x01=INFO, 0x03=CHANNEL_OPEN, 0x12=QUERY
  Try all 0x00-0xFF for undiscovered commands that might reach NVS.
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None

OPEN_SOCKET = 0x0A; CLOSE_SOCKET = 0x0B; OPENED_SOCKET = 0x10
SEQUENCE = 0x13; DB_DATA = 0x40; DB_DONE = 0x41; DB_FRAG = 0x60
TABLE_CMD = 0x01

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

def sync_send(sock, data):
    pkt = struct.pack('<HH', sock, 4 + len(data)) + data
    tx(pkt)
    for _ in range(5):
        r = rx(5000)
        if r and len(r) >= 5 and r[4] == SEQUENCE: return True
        if r and len(r) >= 5 and r[4] == CLOSE_SOCKET: return False
    return False

def db_packet(sock):
    all_frags = []
    while True:
        for _ in range(10):
            r = rx(5000)
            if r is None: return None, None
            if len(r) < 5: continue
            ps = r[0] | (r[1] << 8)
            cmd = r[4]
            if ps == 0:
                if cmd == CLOSE_SOCKET: return 'CLOSED', r
                continue
            if ps == sock:
                if cmd == DB_DATA:
                    if all_frags:
                        all_frags.append(r)
                        combined = b''
                        for f in all_frags: combined += f[6:]
                        return DB_DATA, all_frags[0][:6] + combined
                    return DB_DATA, r
                elif cmd == DB_FRAG: all_frags.append(r); break
                elif cmd == DB_DONE: return DB_DONE, r
                else: return cmd, r
            break
        else:
            return None, None

def next_record(sock):
    if not sync_send(sock, bytes([DB_DONE, 0x00, 0x00])): return None, None
    return db_packet(sock)

def get_state_table(sock, db_id):
    data = bytes([DB_DATA, TABLE_CMD, 0x53]) + struct.pack('<H', db_id)
    if not sync_send(sock, data): return []
    all_state = b''
    cmd, r = db_packet(sock)
    while cmd is not None and cmd != DB_DONE and cmd != 'CLOSED':
        if r and cmd in (DB_DATA, DB_FRAG): all_state += r[6:]
        cmd, r = next_record(sock)
    if not all_state or all_state[0] != 0x53: return []
    entries = []
    offset = 6
    while offset + 12 <= len(all_state):
        rectype = all_state[offset]
        index = all_state[offset+1] | (all_state[offset+2] << 8)
        uid = struct.unpack_from('<I', all_state, offset+3)[0]
        flags = all_state[offset+7]
        entries.append((index, uid, rectype, flags))
        offset += 12
    return entries

def add_record(sock, db_id, record_data, label=''):
    data = bytes([DB_DATA, TABLE_CMD, 0x41]) + struct.pack('<H', db_id) + record_data
    if not sync_send(sock, data, ): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def delete_record(sock, db_id, index):
    data = bytes([DB_DATA, TABLE_CMD, 0x52]) + struct.pack('<HH', db_id, index)
    if not sync_send(sock, data): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def init_desktop():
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
    tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM Desktop\x00\x00\x00\x00\x00')
    r = rx(5000)
    if not r or r[4] != 0x08: sys.exit('SELECT FAILED')
    S = struct.unpack_from('<H', r, 5)[0]
    tx(struct.pack('<HHBHB', 0, 8, OPEN_SOCKET, S, 1))
    for _ in range(10):
        r = rx(5000)
        if r and len(r) >= 5 and r[4] == OPENED_SOCKET: break
    time.sleep(0.3)
    while rx(1000): pass
    sync_send(S, bytes([DB_DATA, 0x00, 0x00, 0x01, 0x00, 0x00]))
    db_packet(S); next_record(S); next_record(S)
    sync_send(S, bytes([DB_DATA, TABLE_CMD, 0x4C]))
    db_packet(S); next_record(S)
    return S

# ==================================================================
# PART 1: IT Policy Injection
# ==================================================================
S = init_desktop()
print('Desktop ready, socket=%d\n' % S, flush=True)

# Verify Policy db is empty
entries = get_state_table(S, 91)
print('Policy db#91: %d entries (should be 0)' % len(entries), flush=True)

# Try adding a minimal policy record
# Format based on Options: 44 00 [idx u16 LE] [uid u32 LE] [01] [fields...]
# Use uid=0x00000001 (default/generic)
# Add a single field: field 1 = u32 value 1 (a generic "enabled" field)
policy_record = bytes([
    0x44, 0x01,         # op echo, record type
    0x01, 0x00,         # index (1)
    0x01, 0x00, 0x00, 0x00,  # uid
    0x01,               # flags?
    0x04, 0x00, 0x01,   # tag=u32, field_id=1
    0x01, 0x00, 0x00, 0x00,  # value=1
])
print('\nTrying ADD policy record (%d bytes)...' % len(policy_record), flush=True)
result = add_record(S, 91, policy_record)
if result:
    print('  Result: cmd=0x%02X data=%s' % (result[0], result[1].hex() if result[1] else 'none'), flush=True)
else:
    print('  Result: None', flush=True)

# Check if it was added
entries = get_state_table(S, 91)
print('  After add: %d entries' % len(entries), flush=True)

# Clean up: delete if it was added
for idx, uid, rt, fl in entries:
    print('  Cleaning up: idx=%d uid=0x%08X' % (idx, uid), flush=True)
    delete_record(S, 91, idx)

entries = get_state_table(S, 91)
print('  After cleanup: %d entries' % len(entries), flush=True)

# Try another format: Parental Controls record (we know the existing format)
# Existing: 44 0023 00 01000000 01 04 0001 00000000
# Try add with same format
print('\nTrying modified Parental Controls...', flush=True)
pc_record = bytes([
    0x44, 0x00,
    0x24, 0x00,  # idx 36 (after existing 35)
    0x02, 0x00, 0x00, 0x00,  # uid=2
    0x01,
    0x04, 0x00, 0x01,  # field 1 = u32
    0x01, 0x00, 0x00, 0x00,  # value = 1 (enable?)
])
result = add_record(S, 87, pc_record)
if result:
    print('  Result: cmd=0x%02X data=%s' % (result[0], result[1].hex() if result[1] else 'none'), flush=True)
entries87 = get_state_table(S, 87)
print('  Parental Controls now: %d entries' % len(entries87), flush=True)
# Clean up
for idx, uid, rt, fl in entries87:
    if uid != 0x00000001:  # don't delete the original
        delete_record(S, 87, idx)

# Close Desktop
print('\nClosing Desktop...', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)

# ==================================================================
# PART 2: BbDevMgr Command Scan on RIM Bypass
# ==================================================================
print('\n\n=== PART 2: BbDevMgr Command Scan ===', flush=True)
# Reconnect USB
time.sleep(1)
try: usb.util.release_interface(dev, 0)
except: pass
time.sleep(1)
find_dev()
print('Reclaimed USB', flush=True)

# Init + Select RIM Bypass
tx(b'\x00\x00\x10\x00\x01\xff\x00\x00\xa8\x18\xda\x8d\x6c\x02\x00\x00')
rx_all(2000)
for h in ['00000e0005000000000414000100', '00000e0005000001000408000400',
          '00000e0005000002000408000200', '00000e0005000003000404000500',
          '00000e0005000004000404000600', '00000e0005000005000404000700',
          '00000e0005000006000404000800']:
    tx(bytes.fromhex(h))
rx_all(3000)

# Select RIM Bypass (note: space, not underscore)
tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM Bypass\x00\x00\x00\x00\x00\x00')
pkts = rx_all(3000)
BS = None
for p in pkts:
    if len(p) >= 7 and p[4] == 0x08:
        BS = struct.unpack_from('<H', p, 5)[0]
        break
if BS is None:
    print('RIM Bypass SELECT FAILED', flush=True)
    sys.exit(1)
print('RIM Bypass socket=%d' % BS, flush=True)

# Open socket (sock 0 for BbDevMgr)
tx(struct.pack('<HHBHB', 0, 8, OPEN_SOCKET, BS, 1))
pkts = rx_all(3000)
for p in pkts:
    if len(p) >= 5 and p[4] == OPENED_SOCKET:
        break
time.sleep(0.5)
rx_all(2000)

# BbDevMgr command scan on socket 0
# We know:
#   0x01 = INFO_REQUEST → INFO_REPLY (0x02)
#   0x03 = CHANNEL_OPEN → CRASHES (avoid!)
#   0x12 = QUERY_INFO → QUERY_INFO_REPLY (0x13)
# Skip 0x03 (crash) and anything that looks like replies (0x02, 0x04, 0x13)
skip_cmds = {0x02, 0x03, 0x04, 0x13, 0x00}

print('\nScanning BbDevMgr commands (sock=0)...', flush=True)
for cmd in range(0x01, 0x100):
    if cmd in skip_cmds:
        continue
    # Send command on socket 0 with minimal payload
    pkt_data = bytes([cmd])
    pkt = struct.pack('<HH', 0, 4 + len(pkt_data)) + pkt_data
    tx(pkt)
    pkts = rx_all(2000)

    # Check for responses
    for p in pkts:
        if len(p) < 5: continue
        ps = p[0] | (p[1] << 8)
        if ps == 0 and p[4] != SEQUENCE:
            # Got a non-sequence response!
            print('  cmd=0x%02X → reply: %s' % (cmd, p.hex()), flush=True)
            break

    # Check device is still connected
    if cmd % 32 == 31:
        try:
            dev.read(EP_IN, 1, timeout=100)
        except usb.core.USBTimeoutError:
            pass  # expected
        except usb.core.USBError as e:
            if 'No such device' in str(e):
                print('DEVICE DISCONNECTED at cmd=0x%02X!' % cmd, flush=True)
                sys.exit(1)

# Also try sending NVS-style commands directly
# NVS read property 0x32 format from JL: [0x92][0x00][0x32][0x00][0x00][0x00][0x00]
print('\n\nTrying NVS read on sock 0...', flush=True)
nvs_read = bytes([0x92, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00])
pkt = struct.pack('<HH', 0, 4 + len(nvs_read)) + nvs_read
tx(pkt)
pkts = rx_all(3000)
for p in pkts:
    if len(p) >= 5:
        ps = p[0] | (p[1] << 8)
        if ps == 0 and p[4] != SEQUENCE:
            print('  NVS reply: %s' % p.hex(), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, BS, 0))
rx_all(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
