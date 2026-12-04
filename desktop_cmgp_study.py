#!/usr/bin/env python3 -u
"""Study Code Module Group Properties (db#34) format.

1. Clean up junk records added by write probe
2. Analyze system module entries to understand the record format
3. Try JVM Debug for memory read/write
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
        if r and len(r) >= 5 and r[4] == CLOSE_SOCKET: return False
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

def get_record(sock, db_id, index):
    data = bytes([DB_DATA, TABLE_CMD, 0x46]) + struct.pack('<HH', db_id, index)
    if not sync_send(sock, data): return None
    cmd, r = db_packet(sock)
    if cmd == DB_DATA:
        next_record(sock)
        return r[6:]
    return None

def delete_record(sock, db_id, index, label=''):
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x52]) + struct.pack('<HH', db_id, index)
    if not sync_send(sock, pkt_data, label): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def extract_strings(data):
    strs = []; cur = b''
    for b in data:
        if 0x20 <= b < 0x7F: cur += bytes([b])
        else:
            if len(cur) >= 3: strs.append(cur.decode('ascii'))
            cur = b''
    if cur and len(cur) >= 3: strs.append(cur.decode('ascii'))
    return strs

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
# 1. Clean up junk records from db#34 (was 85 → 86)
# ==================================================================
print('=== CLEANUP: db#34 Code Module Group Properties ===', flush=True)
entries_34 = get_state_table(S, 34)
print('  %d entries (should be 85 if clean)' % len(entries_34), flush=True)

if len(entries_34) > 85:
    # Find and delete the junk entries (the ones we added with test data)
    for idx, uid, rt, fl in entries_34:
        if uid == 0x000000FF or uid == 0x0:  # our test data had uid bytes from 000000FF
            print('  Deleting junk entry idx=%d uid=0x%08X' % (idx, uid), flush=True)
            result = delete_record(S, 34, idx, 'del_junk_34')
            if result:
                print('  Delete result: cmd=0x%02X data=%s' % (result[0], result[1].hex() if result[1] else 'none'), flush=True)
    entries_34 = get_state_table(S, 34)
    print('  After cleanup: %d entries' % len(entries_34), flush=True)

# Also clean db#82 and db#87
for db_id, name, expected in [(82, "Options", 17), (87, "Parental Controls", 1)]:
    entries = get_state_table(S, db_id)
    if len(entries) > expected:
        print('\n  db#%d "%s": %d entries (expected %d), cleaning...' % (db_id, name, len(entries), expected), flush=True)
        # Delete the last entries (our junk ones)
        for idx, uid, rt, fl in entries[expected:]:
            delete_record(S, db_id, idx, 'del_junk_%d' % db_id)
        entries_after = get_state_table(S, db_id)
        print('  After cleanup: %d' % len(entries_after), flush=True)

# ==================================================================
# 2. Read and analyze Code Module Group Properties records
# ==================================================================
print('\n=== db#34 Code Module Group Properties: ALL entries ===', flush=True)
entries_34 = get_state_table(S, 34)
print('  %d entries' % len(entries_34), flush=True)

for idx, uid, rt, fl in entries_34:
    rec = get_record(S, 34, idx)
    if rec:
        strs = extract_strings(rec)
        # Print key info
        name_str = ', '.join(strs[:5]) if strs else '(no strings)'
        if len(rec) <= 200:
            print('  [%3d] uid=0x%08X (%3d bytes) %s' % (idx, uid, len(rec), name_str), flush=True)
            # For first few, print full hex
            if idx <= entries_34[5][0]:  # first 6 entries
                print('        hex: %s' % rec.hex(), flush=True)
        else:
            print('  [%3d] uid=0x%08X (%3d bytes) %s' % (idx, uid, len(rec), name_str), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
