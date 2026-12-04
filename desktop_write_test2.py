#!/usr/bin/env python3 -u
"""Write test v2: always load state table before reading records.

The BB9900 appears to require GET_RECORD_STATE_TABLE before GET_RECORD_BY_INDEX
for each database — switching databases without reloading the state table fails.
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
# 1. Load state table for Application Permissions (db#6)
# ==================================================================
print('=== Load state table for db#6 ===', flush=True)
entries_6 = get_state_table(S, 6)
print('  %d entries' % len(entries_6), flush=True)

# Read the default entry (first one, uid=0x00000001)
default_idx = None
for idx, uid, rt, fl in entries_6:
    if uid == 0x00000001:
        default_idx = idx
        break
if default_idx is None and entries_6:
    default_idx = entries_6[0][0]

if default_idx is not None:
    print('\n=== Read default permissions (idx=%d) ===' % default_idx, flush=True)
    default_perm = get_record(S, 6, default_idx)
    if default_perm:
        print('  Original (%d bytes): %s' % (len(default_perm), default_perm.hex()), flush=True)
    else:
        print('  Read returned None!', flush=True)

    # Also read a module-specific entry for comparison
    if len(entries_6) > 1:
        mod_idx = entries_6[1][0]
        print('\n=== Read module permissions (idx=%d) ===' % mod_idx, flush=True)
        mod_perm = get_record(S, 6, mod_idx)
        if mod_perm:
            print('  Module   (%d bytes): %s' % (len(mod_perm), mod_perm.hex()), flush=True)

    # ==================================================================
    # 2. Write test: write back UNCHANGED data to test write capability
    # ==================================================================
    if default_perm:
        print('\n=== WRITE TEST: re-write default perm UNCHANGED ===', flush=True)
        # Read payload is: [op_echo=0x44][rectype=0x01][index u16][uid u32][record_body...]
        # For SET_RECORD_BY_INDEX, Barry sends the same body after the operation byte
        write_body = default_perm[1:]  # skip op echo
        print('  Writing %d bytes...' % len(write_body), flush=True)
        success = set_record(S, 6, default_idx, write_body, 'write_perm')
        print('  Result: %s' % ('OK' if success else 'FAILED'), flush=True)

        # Re-read to verify
        # Need to reload state table first
        entries_6b = get_state_table(S, 6)
        verify = get_record(S, 6, default_idx)
        if verify:
            print('  After   (%d bytes): %s' % (len(verify), verify.hex()), flush=True)
            if verify == default_perm:
                print('  >>> ROUND-TRIP MATCH — writes work! <<<', flush=True)
            else:
                print('  >>> DATA CHANGED <<<', flush=True)
                for i in range(min(len(verify), len(default_perm))):
                    if verify[i] != default_perm[i]:
                        print('  diff @%d: 0x%02X → 0x%02X' % (i, default_perm[i], verify[i]), flush=True)
        else:
            print('  Verify read failed', flush=True)
else:
    print('No default permissions entry found!', flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
