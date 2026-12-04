#!/usr/bin/env python3 -u
"""1. Clean up junk Policy record
2. Test DELETE_RECORD_BY_INDEX on Policy
3. Probe JVM Debug memory write capability
4. Test ADD_RECORD on more databases

JVM Debug protocol:
  Packet: [socket u16 LE][size u16 LE][inner_size u16 BE][cmd u8][params]
  Commands: 0x50 = ReadMemory(?), 0x0C = ?, 0x34 = ?
  Write Memory might be: 0x51 or 0x0D

Also try ADD_RECORD to:
  - Code Module Group Properties (db#34)
  - Firewall Options (db#50)
  - Options (db#82)
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None
TABLE_CMD = 0x01

OPEN_SOCKET = 0x0A; CLOSE_SOCKET = 0x0B; OPENED_SOCKET = 0x10
SEQUENCE = 0x13
DB_DATA = 0x40; DB_DONE = 0x41; DB_FRAG = 0x60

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
    if l: print('TX[%s] %s' % (l, p[:80].hex()), flush=True)

def rx(t=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=t))
    except: return None

def sync_send(sock, data, label=''):
    pkt = struct.pack('<HH', sock, 4 + len(data)) + data
    tx(pkt, label)
    for _ in range(5):
        r = rx(5000)
        if r and len(r) >= 5 and r[4] == SEQUENCE: return True
        if r and len(r) >= 5 and r[4] == CLOSE_SOCKET:
            print('  !!! SOCKET CLOSED !!!', flush=True)
            return False
    return False

def receive_data(sock, timeout=5000):
    for _ in range(10):
        r = rx(timeout)
        if r is None: return None, None
        if len(r) < 5: continue
        ps = r[0] | (r[1] << 8)
        cmd = r[4]
        if ps == 0:
            if cmd == CLOSE_SOCKET: return 'CLOSED', r
            continue
        if ps == sock: return cmd, r
    return None, None

def db_packet(sock):
    all_frags = []
    while True:
        cmd, r = receive_data(sock)
        if cmd == DB_DATA:
            if all_frags:
                all_frags.append(r)
                combined = b''
                for f in all_frags: combined += f[6:]
                return DB_DATA, all_frags[0][:6] + combined
            return DB_DATA, r
        elif cmd == DB_FRAG:
            all_frags.append(r)
        elif cmd == DB_DONE: return DB_DONE, r
        else: return cmd, r

def next_record(sock):
    if not sync_send(sock, bytes([DB_DONE, 0x00, 0x00])): return None, None
    return db_packet(sock)

def get_state_table(sock, db_id):
    data = bytes([DB_DATA, TABLE_CMD, 0x53]) + struct.pack('<H', db_id)
    if not sync_send(sock, data, 'rst_%d' % db_id): return []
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

def get_record(sock, db_id, index):
    data = bytes([DB_DATA, TABLE_CMD, 0x46]) + struct.pack('<HH', db_id, index)
    if not sync_send(sock, data): return None
    cmd, r = db_packet(sock)
    if cmd == DB_DATA:
        next_record(sock)
        return r[6:]
    return None

def add_record(sock, db_id, record_data, label=''):
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x41]) + struct.pack('<H', db_id) + record_data
    if not sync_send(sock, pkt_data, label): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def delete_record(sock, db_id, index, label=''):
    """DELETE_RECORD_BY_INDEX (0x52): [tableCmd][0x52][dbId u16 LE][index u16 LE]"""
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x52]) + struct.pack('<HH', db_id, index)
    if not sync_send(sock, pkt_data, label): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def clear_database(sock, db_id, label=''):
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x43]) + struct.pack('<H', db_id)
    if not sync_send(sock, pkt_data, label): return None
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

S = init_desktop()
print('Ready, socket=%d\n' % S, flush=True)

# ==================================================================
# 1. Clean up junk Policy record
# ==================================================================
print('=== CLEANUP: Policy database ===', flush=True)
entries_policy = get_state_table(S, 91)
print('  Policy entries: %d' % len(entries_policy), flush=True)
for idx, uid, rt, fl in entries_policy:
    print('  entry idx=%d uid=0x%08X' % (idx, uid), flush=True)
    rec = get_record(S, 91, idx)
    if rec:
        print('    data: %s' % rec.hex(), flush=True)

if entries_policy:
    idx = entries_policy[0][0]
    # Try DELETE first
    print('\n  Trying DELETE_RECORD (0x52) on Policy idx=%d...' % idx, flush=True)
    result = delete_record(S, 91, idx, 'del_policy')
    print('  DELETE result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)

    entries_after = get_state_table(S, 91)
    print('  Entries after delete: %d' % len(entries_after), flush=True)

    if len(entries_after) == len(entries_policy):
        # Delete didn't work, try CLEAR
        print('  DELETE didn\'t work, trying CLEAR_DATABASE (0x43)...', flush=True)
        result = clear_database(S, 91, 'clear_policy')
        print('  CLEAR result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)
        entries_after2 = get_state_table(S, 91)
        print('  Entries after clear: %d' % len(entries_after2), flush=True)

# ==================================================================
# 2. Test ADD_RECORD on more databases to map writable ones
# ==================================================================
print('\n=== ADD_RECORD tests (response code 00=success, other=fail) ===', flush=True)
test_dbs = [
    (34, "Code Module Group Properties"),
    (50, "Firewall Options"),
    (82, "Options"),
    (35, "Configuration Channel"),
    (87, "Parental Controls"),
    (41, "Device Options"),
    (55, "Handheld Agent"),
    (64, "KeyStoreManager"),
]

for db_id, name in test_dbs:
    # Use minimal test data
    test_data = bytes.fromhex('01000000000000FF')
    result = add_record(S, db_id, test_data, 'add_%d' % db_id)
    if result:
        code = result[1][0] if result[1] else 0xFF
        print('  db#%-3d %-35s → response=%02X (%s)' % (db_id, name, code, 'OK!' if code == 0 else 'rejected'), flush=True)
        if code == 0:
            # Check count
            entries = get_state_table(S, db_id)
            print('    entries: %d' % len(entries), flush=True)
    else:
        print('  db#%-3d %-35s → no response' % (db_id, name), flush=True)

# ==================================================================
# 3. Now check: does the junk Policy record survive a re-read?
# ==================================================================
print('\n=== Final Policy check ===', flush=True)
entries_final = get_state_table(S, 91)
print('  Policy entries: %d' % len(entries_final), flush=True)
for idx, uid, rt, fl in entries_final:
    rec = get_record(S, 91, idx)
    if rec:
        print('  [%d] uid=0x%08X: %s' % (idx, uid, rec.hex()), flush=True)

# Close Desktop
print('\n=== CLOSE DESKTOP ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass

print('\nALL DONE', flush=True)
