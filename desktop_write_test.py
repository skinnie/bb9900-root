#!/usr/bin/env python3 -u
"""Test writing to BB9900 Desktop databases.

1. Read db#35 "Configuration Channel" (5 records)
2. Read Application Permissions record 35 (default, zero-hash)
3. Try SET_RECORD_BY_INDEX to modify a Permission bitmask
4. Re-read to verify

SET_RECORD_BY_INDEX (0x55):
  Barry packet: [size=11+N][DB_DATA][tableCmd][0x55][dbId u16 LE][index u16 LE][data...]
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

def set_record(sock, db_id, index, record_data, label=''):
    """SET_RECORD_BY_INDEX: [DB_DATA][tableCmd][0x55][dbId u16 LE][index u16 LE][data]"""
    pkt_data = bytes([DB_DATA, TABLE_CMD, 0x55]) + struct.pack('<HH', db_id, index) + record_data
    if not sync_send(sock, pkt_data, label):
        return False
    cmd, r = db_packet(sock)
    print('  Write response: cmd=0x%02X data=%s' % (cmd if cmd else 0, r[6:].hex() if r and len(r) > 6 else 'none'), flush=True)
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
# 1. Read "Configuration Channel" (db#35)
# ==================================================================
print('=== db#35 "Configuration Channel" ===', flush=True)
entries = get_state_table(S, 35)
print('  %d entries' % len(entries), flush=True)
for idx, uid, rt, fl in entries:
    payload = get_record(S, 35, idx)
    if payload:
        strs = []
        cur = b''
        for b in payload:
            if 0x20 <= b < 0x7F: cur += bytes([b])
            else:
                if len(cur) >= 3: strs.append(cur.decode('ascii'))
                cur = b''
        if cur and len(cur) >= 3: strs.append(cur.decode('ascii'))
        print('  [%d] (%d bytes) strings: %s' % (idx, len(payload), ', '.join(strs[:15])), flush=True)
        if len(payload) <= 150:
            print('      hex: %s' % payload.hex(), flush=True)

# ==================================================================
# 2. Read Application Permissions default entry (idx=35, zero-hash)
# ==================================================================
print('\n=== Application Permissions: DEFAULT entry (idx=35) ===', flush=True)
default_perm = get_record(S, 6, 35)
if default_perm:
    print('  Original (%d bytes): %s' % (len(default_perm), default_perm.hex()), flush=True)

# ==================================================================
# 3. Read one "normal" permissions entry for comparison
# ==================================================================
print('\n=== Application Permissions: entry idx=36 (module-specific) ===', flush=True)
module_perm = get_record(S, 6, 36)
if module_perm:
    print('  Module   (%d bytes): %s' % (len(module_perm), module_perm.hex()), flush=True)

# ==================================================================
# 4. Try SET_RECORD_BY_INDEX write test
#    First, write the SAME data back (no change) to see if write works
# ==================================================================
print('\n=== WRITE TEST: re-write default perm unchanged ===', flush=True)
if default_perm:
    # The record data to write is the payload AFTER the operation echo byte
    # In the read response: [op_echo=0x44][rectype][index_u16][uid_u32][data...]
    # The write data format matches the read response body
    success = set_record(S, 6, 35, default_perm[1:], 'write_test')  # skip operation echo
    print('  Write result: %s' % ('SUCCESS' if success else 'FAILED'), flush=True)

    # Re-read to verify
    print('\n  Re-reading after write...', flush=True)
    verify = get_record(S, 6, 35)
    if verify:
        print('  After   (%d bytes): %s' % (len(verify), verify.hex()), flush=True)
        if verify == default_perm:
            print('  >>> MATCH — write round-trip works! <<<', flush=True)
        else:
            print('  >>> CHANGED! <<<', flush=True)
            # Compare byte by byte
            for i in range(min(len(verify), len(default_perm))):
                if verify[i] != default_perm[i]:
                    print('  diff at offset %d: 0x%02X → 0x%02X' % (i, default_perm[i], verify[i]), flush=True)

# ==================================================================
# 5. Also read "RMS Databases" (db#97, 20 records) — might have app config
# ==================================================================
print('\n=== db#97 "RMS Databases" (first 5) ===', flush=True)
entries = get_state_table(S, 97)
print('  %d entries' % len(entries), flush=True)
for idx, uid, rt, fl in entries[:5]:
    payload = get_record(S, 97, idx)
    if payload:
        strs = []
        cur = b''
        for b in payload:
            if 0x20 <= b < 0x7F: cur += bytes([b])
            else:
                if len(cur) >= 3: strs.append(cur.decode('ascii'))
                cur = b''
        if cur and len(cur) >= 3: strs.append(cur.decode('ascii'))
        print('  [%d] strings: %s' % (idx, ', '.join(strs[:10])), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
