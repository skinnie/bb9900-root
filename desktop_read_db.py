#!/usr/bin/env python3 -u
"""Read records from specific BB9900 databases via Desktop channel.

Protocol (from Barry source):
  SyncSend: TX data → RX 0x13 sequence
  Packet:   SyncSend → loop(RX until DB_DATA/DB_DONE)
  NextRecord: Packet({DB_DONE,0,0}) → next record from device

DB operations (SB_DBOP_*):
  0x42 = GET_RECORD_BY_INDEX: [tableCmd][0x42][dbId u16 LE][flags 0x01][index u16 LE]
  0x44 = GET_RECORDS: [tableCmd][0x44][dbId u16 LE]
  0x46 = OLD_GET_RECORDS: [tableCmd][0x46][dbId u16 LE]
  0x55 = SET_RECORD_BY_INDEX: [tableCmd][0x55][dbId u16 LE][flags][index u16 LE][data...]
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None
TABLE_CMD = 0x01  # from probe3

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
    try:
        return bytes(dev.read(EP_IN, 0x10000, timeout=t))
    except:
        return None

def sync_send(sock, data, label=''):
    pkt = struct.pack('<HH', sock, 4 + len(data)) + data
    tx(pkt, label)
    for _ in range(5):
        r = rx(5000)
        if r and len(r) >= 5 and r[4] == SEQUENCE:
            return True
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
        if ps == sock:
            return cmd, r
    return None, None

def db_packet(sock):
    """Read one complete data record, handling fragmentation."""
    all_frags = []
    while True:
        cmd, r = receive_data(sock)
        if cmd == DB_DATA:
            if all_frags:
                all_frags.append(r)
                combined = b''
                for f in all_frags:
                    combined += f[6:]
                return DB_DATA, all_frags[0][:6] + combined
            return DB_DATA, r
        elif cmd == DB_FRAG:
            all_frags.append(r)
        elif cmd == DB_DONE:
            return DB_DONE, r
        else:
            return cmd, r

def next_record(sock):
    data = bytes([DB_DONE, 0x00, 0x00])
    if not sync_send(sock, data):
        return None, None
    return db_packet(sock)

def read_all_records(sock, db_id, db_name, max_recs=200):
    """Read all records from a database using OLD_GET_RECORDS (0x42)."""
    print('\n=== db#%d "%s" ===' % (db_id, db_name), flush=True)

    # OLD_GET_RECORDS: [tableCmd][0x42][dbId u16 LE]
    data = bytes([DB_DATA, TABLE_CMD, 0x42]) + struct.pack('<H', db_id)
    if not sync_send(sock, data, 'get_%d' % db_id):
        return []

    cmd, r = db_packet(sock)
    records = []
    if r and cmd == DB_DATA:
        records.append(r)

    round_n = 0
    while cmd is not None and cmd != DB_DONE and cmd != 'CLOSED':
        round_n += 1
        if round_n > max_recs:
            break
        cmd, r = next_record(sock)
        if r and cmd == DB_DATA:
            records.append(r)

    print('  Got %d records' % len(records), flush=True)
    for i, rec in enumerate(records):
        # Data after sock+size+cmd+tableCmd = offset 6
        payload = rec[6:]
        # First byte should be the operation echo
        if payload:
            op = payload[0]
            rec_data = payload[1:]
            # Print first 200 bytes of each record
            if len(rec_data) <= 200:
                print('  [%d] op=0x%02X (%d bytes): %s' % (i, op, len(rec_data), rec_data.hex()), flush=True)
            else:
                print('  [%d] op=0x%02X (%d bytes): %s...' % (i, op, len(rec_data), rec_data[:200].hex()), flush=True)
            # Try to find ASCII strings in the data
            ascii_parts = []
            cur = b''
            for b in rec_data:
                if 0x20 <= b < 0x7F:
                    cur += bytes([b])
                else:
                    if len(cur) >= 4:
                        ascii_parts.append(cur.decode('ascii'))
                    cur = b''
            if cur and len(cur) >= 4:
                ascii_parts.append(cur.decode('ascii'))
            if ascii_parts:
                print('       strings: %s' % ', '.join(ascii_parts[:20]), flush=True)

    return records

def read_record_by_index(sock, db_id, index):
    """Read a single record by index using GET_RECORD_BY_INDEX (0x46)."""
    # [tableCmd][0x46][dbId u16 LE][index u16 LE]  (size=11 total)
    data = bytes([DB_DATA, TABLE_CMD, 0x46]) + struct.pack('<HH', db_id, index)
    if not sync_send(sock, data, 'rec_%d_%d' % (db_id, index)):
        return None
    cmd, r = db_packet(sock)
    # Drain with NextRecord
    if cmd == DB_DATA:
        cmd2, _ = next_record(sock)
    return r

# ---- Init ----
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

# Select + Open
tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM Desktop\x00\x00\x00\x00\x00', 'sel')
r = rx(5000)
if not r or r[4] != 0x08:
    sys.exit('SELECT FAILED')
S = struct.unpack_from('<H', r, 5)[0]
print('Desktop socket = %d' % S, flush=True)

tx(struct.pack('<HHBHB', 0, 8, OPEN_SOCKET, S, 1), 'open')
opened = False
for _ in range(10):
    r = rx(5000)
    if r and len(r) >= 5:
        if r[4] == OPENED_SOCKET:
            opened = True; break
        if r[4] == SEQUENCE: continue
if not opened:
    sys.exit('Open failed')
print('OPENED', flush=True)
time.sleep(0.3)
while rx(1000): pass

# Skip command table (we know tableCmd=0x01)
# Send LoadCommandTable to satisfy the device's protocol state
cmd_data = bytes([DB_DATA, 0x00, 0x00, 0x01, 0x00, 0x00])
sync_send(S, cmd_data, 'cmdtbl')
db_packet(S)  # first small response
next_record(S)  # command table data
next_record(S)  # DB_DONE

# Skip DBDB (we already have the list)
dbdb_data = bytes([DB_DATA, TABLE_CMD, 0x4C])
sync_send(S, dbdb_data, 'dbdb')
db_packet(S)  # DBDB data
next_record(S)  # DB_DONE

print('\n' + '='*60, flush=True)
print('READING KEY DATABASES', flush=True)
print('='*60, flush=True)

# Read the most interesting databases
targets = [
    (6,  "Application Permissions", 20),
    (34, "Code Module Group Properties", 10),  # 85 records, read first 10
    (82, "Options", 17),
    (91, "Policy", 0),
    (41, "Device Options", 0),
    (56, "Handheld Configuration", 0),
    (57, "Handheld Key Store", 5),  # 311 records, just first 5
    (62, "Input System Properties", 1),
]

for db_id, name, expected in targets:
    if expected == 0:
        print('\n  db#%d "%s" — 0 records, skipping' % (db_id, name), flush=True)
        continue
    read_all_records(S, db_id, name, max_recs=min(expected + 5, 50))

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0), 'close')
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
