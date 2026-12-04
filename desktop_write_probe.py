#!/usr/bin/env python3 -u
"""Probe which databases are actually writable.

Tests:
1. Write to Configuration Channel (db#35) — app settings, should be writable
2. Write to Application Permissions (db#6) — different record (not default)
3. Try ADD_RECORD (0x41) to Application Permissions
4. Try SET_RECORD_FLAGS (0x54) on Application Permissions
5. Try DELETE_RECORD_BY_INDEX (0x52) + ADD_RECORD (0x41) combo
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
    print('  !!! No sequence response !!!', flush=True)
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
    elif cmd == DB_DONE:
        print('  get_record: DB_DONE', flush=True)
    return None

def set_record(sock, db_id, index, record_data, label=''):
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x55]) + struct.pack('<HH', db_id, index) + record_data
    if not sync_send(sock, pkt_data, label): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def add_record(sock, db_id, record_data, label=''):
    """ADD_RECORD (0x41): [tableCmd][0x41][dbId u16 LE][data]"""
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x41]) + struct.pack('<H', db_id) + record_data
    if not sync_send(sock, pkt_data, label): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def set_record_flags(sock, db_id, index, flags, label=''):
    """SET_RECORD_FLAGS (0x54): [tableCmd][0x54][dbId u16 LE][index u16 LE][flags u8]"""
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x54]) + struct.pack('<HHB', db_id, index, flags)
    if not sync_send(sock, pkt_data, label): return None
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    if cmd == DB_DATA: next_record(sock)
    return cmd, resp

def clear_database(sock, db_id, label=''):
    """CLEAR_DATABASE (0x43): [tableCmd][0x43][dbId u16 LE]"""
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
# Test 1: Write to Configuration Channel (db#35, entry 1)
# ==================================================================
print('=== TEST 1: Write to db#35 "Configuration Channel" (non-security) ===', flush=True)
entries = get_state_table(S, 35)
if entries:
    idx, uid, rt, fl = entries[0]
    orig = get_record(S, 35, idx)
    if orig:
        print('  Original (%d bytes): %s' % (len(orig), orig.hex()), flush=True)
        # Modify the value field — change 0x00 → 0x01 in the integer value
        # Record: 44 01 0100 17414a0a 00 01 00 7f 02 04000200000000 04000304 00004023 0005 name...
        # The "04 0002 00000000" is the value. Try changing to 01000000.
        modified = bytearray(orig)
        # Find "04000200000000" — the config value
        h = orig.hex()
        pos = h.find('04000200000000')
        if pos >= 0:
            byte_off = pos // 2 + 3  # skip tag+field_id
            original_val = modified[byte_off:byte_off+4]
            modified[byte_off] = 0x01  # change 0x00000000 → 0x01000000
            print('  Modifying config value: %s → %s' % (original_val.hex(), modified[byte_off:byte_off+4].hex()), flush=True)

        entries2 = get_state_table(S, 35)
        result = set_record(S, 35, idx, bytes(modified[1:]), 'write_config')
        print('  SET_RECORD result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)

        entries3 = get_state_table(S, 35)
        verify = get_record(S, 35, idx)
        if verify:
            if verify == bytes(modified):
                print('  >>> CONFIG WRITE WORKS! <<<', flush=True)
                # Restore original
                entries4 = get_state_table(S, 35)
                set_record(S, 35, idx, orig[1:], 'restore_config')
                print('  (restored original)', flush=True)
            elif verify == orig:
                print('  >>> CONFIG WRITE ALSO REJECTED <<<', flush=True)
            else:
                print('  >>> DIFFERENT: %s <<<' % verify.hex(), flush=True)

# ==================================================================
# Test 2: ADD_RECORD to Application Permissions
# ==================================================================
print('\n=== TEST 2: ADD_RECORD (0x41) to db#6 ===', flush=True)
# Try adding a new permission record with our own data
# Use a fake SHA-1 hash and full permissions
fake_perm = bytes.fromhex(
    '01'       # rectype
    '0000'     # index (ignored for add?)
    'DEADBEEF' # uid
    '00'       # flags
    '0200ff'   # unknown
    '0900'     # tag
    '1400'     # hash length = 20
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' # fake SHA-1
    '0000'
    '020007'   # more tags
    '0100'
    '040001' '60f8f335'
    '040002' '00000000'
    '040003' 'ffffff3f'  # all permissions!
    '080004' '0000800e66d8b335'
    '080005' '0000000000000000'
    '080006' '0000c073ffffff3f'
)
result = add_record(S, 6, fake_perm, 'add_perm')
print('  ADD_RECORD result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)

# Check if record count changed
entries_after = get_state_table(S, 6)
print('  Entries after add: %d (was 20)' % len(entries_after), flush=True)

# ==================================================================
# Test 3: SET_RECORD_FLAGS on Application Permissions
# ==================================================================
print('\n=== TEST 3: SET_RECORD_FLAGS (0x54) on db#6, idx=1 ===', flush=True)
result = set_record_flags(S, 6, 1, 0x01, 'set_flags')
print('  SET_RECORD_FLAGS result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)

# ==================================================================
# Test 4: Try writing to Policy database (db#91, currently empty)
# ==================================================================
print('\n=== TEST 4: ADD_RECORD to db#91 "Policy" (empty) ===', flush=True)
# Try adding a minimal IT policy record
fake_policy = bytes.fromhex('0100000000000000')
result = add_record(S, 91, fake_policy, 'add_policy')
print('  ADD_RECORD result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)

entries_policy = get_state_table(S, 91)
print('  Policy entries: %d' % len(entries_policy), flush=True)

# ==================================================================
# Test 5: Try writing to Parental Controls (db#87, 1 record)
# ==================================================================
print('\n=== TEST 5: Write to db#87 "Parental Controls" ===', flush=True)
entries_pc = get_state_table(S, 87)
if entries_pc:
    idx, uid, rt, fl = entries_pc[0]
    orig_pc = get_record(S, 87, idx)
    if orig_pc:
        print('  Original (%d bytes): %s' % (len(orig_pc), orig_pc.hex()), flush=True)
        modified_pc = bytearray(orig_pc)
        # Try changing last byte
        if len(modified_pc) > 2:
            modified_pc[-1] ^= 0x01
        entries_pc2 = get_state_table(S, 87)
        result = set_record(S, 87, idx, bytes(modified_pc[1:]), 'write_pc')
        print('  SET_RECORD result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)
        entries_pc3 = get_state_table(S, 87)
        verify_pc = get_record(S, 87, idx)
        if verify_pc:
            if verify_pc == bytes(modified_pc):
                print('  >>> PARENTAL CONTROLS WRITE WORKS! <<<', flush=True)
                # Restore
                entries_pc4 = get_state_table(S, 87)
                set_record(S, 87, idx, orig_pc[1:], 'restore_pc')
            elif verify_pc == orig_pc:
                print('  >>> PARENTAL CONTROLS WRITE REJECTED <<<', flush=True)
            else:
                print('  >>> DIFFERENT: %s <<<' % verify_pc.hex(), flush=True)

# ==================================================================
# Test 6: Try writing to Firewall Options (db#50, 1 record)
# ==================================================================
print('\n=== TEST 6: Write to db#50 "Firewall Options" ===', flush=True)
entries_fw = get_state_table(S, 50)
if entries_fw:
    idx, uid, rt, fl = entries_fw[0]
    orig_fw = get_record(S, 50, idx)
    if orig_fw:
        print('  Original (%d bytes): %s' % (len(orig_fw), orig_fw.hex()), flush=True)
        modified_fw = bytearray(orig_fw)
        if len(modified_fw) > 2:
            modified_fw[-1] ^= 0x01
        entries_fw2 = get_state_table(S, 50)
        result = set_record(S, 50, idx, bytes(modified_fw[1:]), 'write_fw')
        print('  SET_RECORD result: cmd=0x%02X data=%s' % (result[0] if result else 0, result[1].hex() if result and result[1] else 'none'), flush=True)
        entries_fw3 = get_state_table(S, 50)
        verify_fw = get_record(S, 50, idx)
        if verify_fw:
            if verify_fw == bytes(modified_fw):
                print('  >>> FIREWALL WRITE WORKS! <<<', flush=True)
                entries_fw4 = get_state_table(S, 50)
                set_record(S, 50, idx, orig_fw[1:], 'restore_fw')
            elif verify_fw == orig_fw:
                print('  >>> FIREWALL WRITE REJECTED <<<', flush=True)
            else:
                print('  >>> DIFFERENT: %s <<<' % verify_fw.hex(), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
