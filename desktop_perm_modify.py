#!/usr/bin/env python3 -u
"""Modify Application Permissions default entry to grant all permissions.

The default entry (uid=0x00000001, zero SHA-1 hash) controls what unsigned
code can do. Field 040003 = permission bitmask (00000000 = deny all).
Changing it to ffffff3f = same as signed system modules.

Also field 080006 (8-byte): 0000000000000000 → 0000c073ffffff3f

Plan:
1. Read default entry
2. Modify the permission fields
3. Write it back
4. Re-read to verify
5. Load testapp (unsigned, uses protected APIs) to test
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
    if not sync_send(sock, data, 'get_%d_%d' % (db_id, index)): return None
    cmd, r = db_packet(sock)
    if cmd == DB_DATA:
        next_record(sock)
        return r[6:]
    elif cmd == DB_DONE:
        print('  get_record: DB_DONE (empty)', flush=True)
    return None

def set_record(sock, db_id, index, record_data, label=''):
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x55]) + struct.pack('<HH', db_id, index) + record_data
    if not sync_send(sock, pkt_data, label): return False
    cmd, r = db_packet(sock)
    resp = r[6:] if r and len(r) > 6 else b''
    print('  Write response: cmd=0x%02X data=%s' % (cmd if cmd else 0, resp.hex() if resp else 'none'), flush=True)
    if cmd == DB_DATA:
        next_record(sock)
    return cmd == DB_DONE or cmd == DB_DATA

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
# Step 1: Read the default permissions entry
# ==================================================================
print('=== Step 1: Read default permissions (db#6) ===', flush=True)
entries_6 = get_state_table(S, 6)
print('  %d entries in state table' % len(entries_6), flush=True)

# Find default entry (uid=0x00000001)
default_idx = None
for idx, uid, rt, fl in entries_6:
    if uid == 0x00000001:
        default_idx = idx
        break

if default_idx is None:
    print('ERROR: No default entry found!', flush=True)
    sys.exit(1)

original = get_record(S, 6, default_idx)
if not original:
    print('ERROR: Could not read default entry!', flush=True)
    sys.exit(1)

print('  Default entry (idx=%d, %d bytes):' % (default_idx, len(original)), flush=True)
print('  %s' % original.hex(), flush=True)

# ==================================================================
# Step 2: Also read ALL module entries — we need to understand all permission records
# ==================================================================
print('\n=== Step 2: Read ALL permission entries for analysis ===', flush=True)
all_perms = []
for idx, uid, rt, fl in entries_6:
    rec = get_record(S, 6, idx)
    if rec:
        all_perms.append((idx, uid, rec))
        # Extract the permission fields
        h = rec.hex()
        # Find field 040003 (permission bitmask)
        pos = h.find('040003')
        if pos >= 0:
            perm_val = h[pos+6:pos+14]
        else:
            perm_val = '???'
        # Find the SHA-1 hash (20 bytes after '1400')
        pos2 = h.find('1400')
        if pos2 >= 0:
            sha1 = h[pos2+4:pos2+44]
        else:
            sha1 = '???'
        print('  idx=%d uid=0x%08X perms=%s sha1=%s' % (idx, uid, perm_val, sha1[:20]+'...'), flush=True)

# ==================================================================
# Step 3: Modify the default entry
# ==================================================================
print('\n=== Step 3: Modify default entry permissions ===', flush=True)
modified = bytearray(original)
h = original.hex()

# Find and replace field 040003: 00000000 → ffffff3f
# In hex: "040003 00000000" → "040003 ffffff3f"
pos_040003 = h.find('04000300000000')
if pos_040003 >= 0:
    byte_offset = pos_040003 // 2
    print('  Found field 040003 at byte offset %d (00000000)' % byte_offset, flush=True)
    # Replace 4 bytes: offset+3 to offset+7 (the value after 040003)
    val_offset = byte_offset + 3
    modified[val_offset:val_offset+4] = bytes.fromhex('ffffff3f')
    print('  Changed 040003: 00000000 → ffffff3f', flush=True)
else:
    print('  WARNING: field 040003 with value 00000000 not found!', flush=True)
    print('  Hex dump: %s' % h, flush=True)

# Find and replace field 080006: 0000000000000000 → 0000c073ffffff3f
pos_080006 = h.find('0800060000000000000000')
if pos_080006 >= 0:
    byte_offset = pos_080006 // 2
    print('  Found field 080006 at byte offset %d (0000000000000000)' % byte_offset, flush=True)
    val_offset = byte_offset + 3
    modified[val_offset:val_offset+8] = bytes.fromhex('0000c073ffffff3f')
    print('  Changed 080006: 0000000000000000 → 0000c073ffffff3f', flush=True)
else:
    print('  WARNING: field 080006 not found with zero value', flush=True)

# Also look at field 080004: 0000c00f60f8f335 → might need changing too
# In module entry: 0000800e66d8b335
# Keep this one unchanged for now — it might be a timestamp or something else

print('\n  Original: %s' % original.hex(), flush=True)
print('  Modified: %s' % bytes(modified).hex(), flush=True)

# Show differences
for i in range(len(original)):
    if modified[i] != original[i]:
        print('  diff @%d: 0x%02X → 0x%02X' % (i, original[i], modified[i]), flush=True)

# ==================================================================
# Step 4: Write the modified entry
# ==================================================================
print('\n=== Step 4: Write modified entry ===', flush=True)
# Need to reload state table before writing
entries_6b = get_state_table(S, 6)
write_body = bytes(modified[1:])  # skip operation echo byte
success = set_record(S, 6, default_idx, write_body, 'write_perm_mod')
print('  Write result: %s' % ('OK' if success else 'FAILED'), flush=True)

# ==================================================================
# Step 5: Verify the write
# ==================================================================
print('\n=== Step 5: Verify written data ===', flush=True)
entries_6c = get_state_table(S, 6)
verify = get_record(S, 6, default_idx)
if verify:
    print('  Read back (%d bytes): %s' % (len(verify), verify.hex()), flush=True)
    if verify == bytes(modified):
        print('  >>> PERMISSIONS MODIFIED SUCCESSFULLY! <<<', flush=True)
    elif verify == original:
        print('  >>> UNCHANGED — write was rejected silently <<<', flush=True)
    else:
        print('  >>> DIFFERENT from both original and modified! <<<', flush=True)
        for i in range(min(len(verify), len(original))):
            if verify[i] != original[i]:
                print('  diff vs original @%d: 0x%02X → 0x%02X' % (i, original[i], verify[i]), flush=True)
else:
    print('  Read-back failed!', flush=True)

# ==================================================================
# Step 6: Provide restoration data
# ==================================================================
print('\n=== BACKUP DATA (for restoration) ===', flush=True)
print('  db_id=6, index=%d' % default_idx, flush=True)
print('  original_hex=%s' % original.hex(), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
