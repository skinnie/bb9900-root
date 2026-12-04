#!/usr/bin/env python3 -u
"""Read db#82 "Options" with correct state table parsing.

RecordStateTableField (12 bytes):
  rectype(1) + index(2 LE) + uniqueId(4 LE) + flags(1) + unknown2(4)

Barry's Parse: starts at offset 12 from full packet = offset 6 from all_state
(all_state[0]=operation, all_state[1:6]=unknown header, all_state[6:]=entries)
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
    tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM Desktop\x00\x00\x00\x00\x00', 'sel')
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

def get_state_table(sock, db_id):
    """Get state table, return list of (index, uid, rectype, flags)."""
    data = bytes([DB_DATA, TABLE_CMD, 0x53]) + struct.pack('<H', db_id)
    if not sync_send(sock, data, 'rst_%d' % db_id):
        return []
    all_state = b''
    cmd, r = db_packet(sock)
    while cmd is not None and cmd != DB_DONE and cmd != 'CLOSED':
        if r and cmd in (DB_DATA, DB_FRAG): all_state += r[6:]
        cmd, r = next_record(sock)

    if not all_state or all_state[0] != 0x53:
        return []

    # Skip operation(1) + 5 unknown bytes = offset 6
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
    """Get one record by index. Returns raw payload after operation byte."""
    data = bytes([DB_DATA, TABLE_CMD, 0x46]) + struct.pack('<HH', db_id, index)
    if not sync_send(sock, data):
        return None
    cmd, r = db_packet(sock)
    if cmd == DB_DATA:
        next_record(sock)  # drain DB_DONE
        return r[6:]  # after sock+size+cmd+tableCmd
    return None

def extract_strings(data):
    strs = []; cur = b''
    for b in data:
        if 0x20 <= b < 0x7F: cur += bytes([b])
        else:
            if len(cur) >= 3: strs.append(cur.decode('ascii'))
            cur = b''
    if cur and len(cur) >= 3: strs.append(cur.decode('ascii'))
    return strs

# ==================================================================
# Read all databases that might hold security/signing config
# ==================================================================
databases = [
    (82, "Options"),
    (6,  "Application Permissions"),
    (34, "Code Module Group Properties"),
    (91, "Policy"),
    (41, "Device Options"),
    (50, "Firewall Options"),
    (87, "Parental Controls"),
    (62, "Input System Properties"),
    (119, "TLS Options"),
    (63, "Key Store Options"),
    (64, "KeyStoreManager"),
]

for db_id, db_name in databases:
    print('\n' + '='*60, flush=True)
    print('db#%d "%s"' % (db_id, db_name), flush=True)
    print('='*60, flush=True)

    entries = get_state_table(S, db_id)
    print('State table: %d entries' % len(entries), flush=True)
    for idx, uid, rt, fl in entries:
        print('  idx=%-5d uid=0x%08X rectype=0x%02X flags=0x%02X' % (idx, uid, rt, fl), flush=True)

    for idx, uid, rt, fl in entries[:30]:
        payload = get_record(S, db_id, idx)
        if payload:
            strs = extract_strings(payload)
            if len(payload) <= 150:
                print('  rec[%d] (%d bytes): %s' % (idx, len(payload), payload.hex()), flush=True)
            else:
                print('  rec[%d] (%d bytes): %s...' % (idx, len(payload), payload[:150].hex()), flush=True)
            if strs:
                print('    strings: %s' % ', '.join(strs[:15]), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
