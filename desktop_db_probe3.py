#!/usr/bin/env python3 -u
"""Desktop DB probe v3 — NextRecord protocol.

KEY DISCOVERY: Barry's NextRecord() SENDS a DB_DONE packet to request
the next record. The protocol is request-response, not streaming:

  Host: [command]           → Device: [seq] [DB_DATA]
  Host: [DB_DONE=next]      → Device: [seq] [DB_DATA or DB_DONE]
  ...until DB_DONE from device

Also: SyncSend expects a sequence (0x13) after every TX before the data.

CORRECT transport constants (from protocol.h):
  0x0A = OPEN_SOCKET       0x0B = CLOSE_SOCKET
  0x10 = OPENED_SOCKET     0x0E = PASSWORD_CHALLENGE
  0x13 = SEQUENCE_HANDSHAKE
  0x40 = DB_DATA  0x41 = DB_DONE  0x60 = DB_FRAGMENTED
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None

OPEN_SOCKET = 0x0A; CLOSE_SOCKET = 0x0B; OPENED_SOCKET = 0x10
PASSWORD_CHALLENGE = 0x0E; SEQUENCE = 0x13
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
    print('Claimed', flush=True)

def tx(p, l=''):
    try:
        dev.write(EP_OUT, p, timeout=2000)
        if l: print('TX[%s] %s' % (l, p[:80].hex()), flush=True)
        return True
    except Exception as e:
        print('TX[%s] ERROR: %s' % (l, e), flush=True)
        return False

def rx(l='', t=5000):
    try:
        r = bytes(dev.read(EP_IN, 0x10000, timeout=t))
        if l: print('RX[%s] %s (%d)' % (l, r[:120].hex(), len(r)), flush=True)
        return r
    except:
        if l: print('RX[%s] timeout' % l, flush=True)
        return None

def sync_send(sock, data, label=''):
    """Send a DB packet and consume the sequence handshake response."""
    pkt = struct.pack('<HH', sock, 4 + len(data)) + data
    if not tx(pkt, label):
        return False
    # Read until we get the sequence handshake (0x13) on socket 0
    for _ in range(5):
        r = rx('', 5000)
        if r is None:
            print('  sync_send: no sequence response!', flush=True)
            return False
        if len(r) >= 5 and r[4] == SEQUENCE:
            return True
        # Could be other packets — check if it's on our socket (unexpected)
        pkt_sock = r[0] | (r[1] << 8)
        cmd = r[4] if len(r) > 4 else 0
        print('  sync_send: unexpected sock=%d cmd=0x%02X: %s' % (pkt_sock, cmd, r[:40].hex()), flush=True)
    return False

def receive_data(sock, label='', timeout=5000):
    """Read one data packet (DB_DATA/DB_DONE/DB_FRAG) on our socket.
    Returns (cmd, raw_packet) or (None, None) on timeout."""
    for _ in range(10):
        r = rx('', timeout)
        if r is None:
            print('  rx[%s]: timeout' % label, flush=True)
            return None, None
        if len(r) < 5:
            continue
        pkt_sock = r[0] | (r[1] << 8)
        cmd = r[4]
        if pkt_sock == 0:
            if cmd == CLOSE_SOCKET:
                print('  rx[%s]: DEVICE CLOSED SOCKET' % label, flush=True)
                return 'CLOSED', r
            if cmd == SEQUENCE:
                continue
            if cmd == OPENED_SOCKET:
                continue
            print('  rx[%s]: transport cmd=0x%02X' % (label, cmd), flush=True)
            continue
        if pkt_sock == sock:
            print('  rx[%s]: sock=%d cmd=0x%02X size=%d' % (label, sock, cmd, len(r)), flush=True)
            return cmd, r
    return None, None

def db_packet(sock, label=''):
    """Full Packet() equivalent: sync_send was already done.
    Read one DB_DATA/DB_DONE response, handling fragments."""
    cmd, r = receive_data(sock, label)
    if cmd == DB_DATA or cmd == DB_DONE:
        return cmd, r
    if cmd == DB_FRAG:
        # Accumulate fragments
        frags = [r]
        while True:
            cmd2, r2 = receive_data(sock, label + '_frag')
            if cmd2 == DB_DATA:
                frags.append(r2)
                # Reassemble
                combined = b''
                for f in frags:
                    combined += f[6:]  # skip sock+size+cmd+tableCmd
                return DB_DATA, frags[0][:6] + combined  # fake single packet
            elif cmd2 == DB_FRAG:
                frags.append(r2)
            else:
                return cmd2, r2
    return cmd, r

def next_record(sock, label=''):
    """Barry's NextRecord: send DB_DONE to request next record."""
    # NextRecord packet: [sock][size=7][cmd=0x41][tableCmd=0x00][operation=0x00]
    data = bytes([DB_DONE, 0x00, 0x00])
    if not sync_send(sock, data, 'next_%s' % label):
        return None, None
    return db_packet(sock, 'next_%s' % label)

# ---- Init ----
find_dev()
tx(b'\x00\x00\x10\x00\x01\xff\x00\x00\xa8\x18\xda\x8d\x6c\x02\x00\x00')
rx('intro')
for h in ['00000e0005000000000414000100', '00000e0005000001000408000400',
          '00000e0005000002000408000200', '00000e0005000003000404000500',
          '00000e0005000004000404000600', '00000e0005000005000404000700',
          '00000e0005000006000404000800']:
    tx(bytes.fromhex(h))
for _ in range(10):
    r = rx('a', 2000)
    if r is None: break

# ---- Select RIM Desktop ----
print('\n=== SELECT RIM Desktop ===', flush=True)
tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM Desktop\x00\x00\x00\x00\x00', 'sel')
r = rx('sel', 5000)
if not r or r[4] != 0x08:
    print('SELECT FAILED', flush=True)
    sys.exit(1)
S = struct.unpack_from('<H', r, 5)[0]
print('Desktop socket = %d' % S, flush=True)

# ---- Open socket ----
print('\n=== OPEN socket %d ===' % S, flush=True)
tx(struct.pack('<HHBHB', 0, 8, OPEN_SOCKET, S, 1), 'open')
opened = False
for i in range(10):
    r = rx('open%d' % i, 5000)
    if r is None: break
    if len(r) >= 5:
        cmd = r[4]
        if cmd == OPENED_SOCKET:
            print('>>> OPENED (0x10) <<<', flush=True)
            opened = True
            break
        elif cmd == SEQUENCE:
            continue
        elif cmd == PASSWORD_CHALLENGE:
            print('PASSWORD_CHALLENGE — no password set, should not happen', flush=True)
            break
        elif cmd == CLOSE_SOCKET:
            print('Socket CLOSED by device', flush=True)
            break

if not opened:
    print('Socket not opened!', flush=True)
    sys.exit(1)

# Drain any stray sequence packet
time.sleep(0.3)
for _ in range(3):
    r = rx('', 1000)
    if r is None: break

# ---- Step 1: LoadCommandTable ----
# Barry sends: {0x40, 0x00, 0x00, 0x01, 0x00, 0x00}
# This is: DB_DATA, tableCmd=0, then 4 bytes of "load command table" request
print('\n=== LOAD COMMAND TABLE ===', flush=True)
cmd_data = bytes([DB_DATA, 0x00, 0x00, 0x01, 0x00, 0x00])
if not sync_send(S, cmd_data, 'cmdtbl'):
    print('sync_send failed for command table!', flush=True)
    sys.exit(1)

# Read first DB_DATA response
cmd, r = db_packet(S, 'ct0')
print('First response: cmd=0x%02X data=%s' % (cmd if cmd else 0, r.hex() if r else 'none'), flush=True)

# Now loop with NextRecord until DB_DONE
table_cmd = None
records = []
if r: records.append(r)
round = 0
while cmd is not None and cmd != DB_DONE and cmd != 'CLOSED':
    round += 1
    if round > 20:
        print('Too many records, stopping', flush=True)
        break
    cmd, r = next_record(S, 'ct%d' % round)
    if r: records.append(r)
    if cmd == DB_DATA:
        size = struct.unpack_from('<H', r, 2)[0] if len(r) >= 4 else 0
        print('  Record %d: size=%d data=%s' % (round, size, r[4:min(80, len(r))].hex()), flush=True)
        if size > 10:
            # Parse command table from offset 6
            data = r[6:]
            print('  Parsing command table (%d bytes): %s' % (len(data), data[:200].hex()), flush=True)
            offset = 0
            while offset < len(data):
                if offset + 2 > len(data): break
                entry_size = data[offset]
                if entry_size < 3 or offset + entry_size > len(data):
                    # Try as u16 size
                    if offset + 3 > len(data): break
                    entry_size16 = data[offset] | (data[offset+1] << 8)
                    if entry_size16 >= 3 and offset + entry_size16 <= len(data):
                        code = data[offset + 2]
                        name = data[offset + 3:offset + entry_size16].rstrip(b'\x00').decode('ascii', errors='replace')
                        print('    [u16] code=0x%02X name="%s"' % (code, name), flush=True)
                        if 'database' in name.lower() or 'access' in name.lower():
                            table_cmd = code
                        offset += entry_size16
                        continue
                    break
                code = data[offset + 1]
                name = data[offset + 2:offset + entry_size].rstrip(b'\x00').decode('ascii', errors='replace')
                print('    [u8] code=0x%02X name="%s"' % (code, name), flush=True)
                if 'database' in name.lower() or 'access' in name.lower():
                    table_cmd = code
                offset += entry_size
    elif cmd == DB_DONE:
        print('  DB_DONE received', flush=True)

if table_cmd is not None:
    print('\n>>> tableCmd = 0x%02X <<<' % table_cmd, flush=True)
else:
    print('\nNo "Database Access" found. Trying tableCmd from response...', flush=True)
    # The response data was 00020204. Let me try interpreting it.
    # Maybe 02 is the tableCmd for Database Access
    for r in records:
        if len(r) > 6 and r[4] == DB_DATA:
            raw = r[6:]
            print('  Response data: %s' % raw.hex(), flush=True)
            # Try each byte as potential tableCmd
            for i, b in enumerate(raw):
                if b > 0 and b < 0x20:
                    print('  Potential tableCmd at offset %d: 0x%02X' % (i, b), flush=True)
    # Default: try 0x02 (from the response data)
    if table_cmd is None:
        table_cmd = 0x02
        print('  Using tableCmd=0x02 (guessed from response)', flush=True)

# ---- Step 2: GetDBDB ----
print('\n=== GET_DBDB (OLD, tableCmd=0x%02X) ===' % table_cmd, flush=True)
dbdb_data = bytes([DB_DATA, table_cmd, 0x4C])  # OLD_GET_DBDB
if not sync_send(S, dbdb_data, 'dbdb'):
    print('sync_send failed for GET_DBDB!', flush=True)
    sys.exit(1)

cmd, r = db_packet(S, 'dbdb0')
print('First DBDB response: cmd=0x%02X size=%d' %
      (cmd if cmd else 0, len(r) if r else 0), flush=True)
if r:
    print('  data: %s' % r[:120].hex(), flush=True)

db_records = []
if r and cmd == DB_DATA: db_records.append(r)

round = 0
while cmd is not None and cmd != DB_DONE and cmd != 'CLOSED':
    round += 1
    if round > 200:
        break
    cmd, r = next_record(S, 'db%d' % round)
    if r and cmd == DB_DATA:
        db_records.append(r)
        if round <= 5 or round % 20 == 0:
            print('  DB record %d: %d bytes' % (round, len(r)), flush=True)
    elif cmd == DB_DONE:
        print('  DB_DONE after %d records' % round, flush=True)

# Parse database list
if db_records:
    # Combine all data after sock+size+cmd+tableCmd (offset 6)
    all_data = b''
    for rec in db_records:
        all_data += rec[6:]

    print('\n=== DATABASES (%d bytes from %d packets) ===' % (len(all_data), len(db_records)), flush=True)
    print('First 200 bytes: %s' % all_data[:200].hex(), flush=True)

    # The first byte after offset 6 is the operation echo (0x4C)
    # Then the actual database entries follow
    # In Barry: pack->u.db.u.response.operation = offset 6 (after tableCmd)
    # So offset 6 in packet = operation byte
    # Actually offset 5 = tableCmd, offset 6 = operation
    # Wait, I already stripped those with [6:]. Let me re-check.

    # In the raw packet: bytes 0-1=sock, 2-3=size, 4=cmd(0x40), 5=tableCmd, 6=operation, 7+=data
    # I sliced at [6:], so all_data starts with the operation byte

    if all_data and all_data[0] == 0x4C:
        # OLD_GET_DBDB response
        # Layout: operation(1) + DBR_OldDBDBRecord{count(2) + OldDBDBField[]}
        # OldDBDBField: dbNumber(2) + unknown1(1) + dbSize(4) + dbRecordCount(2) + unknown2(2) + nameSize(2) + name
        count = all_data[1] | (all_data[2] << 8)
        print('Database count: %d' % count, flush=True)
        offset = 3  # skip operation(1) + count(2)
        parsed = 0
        interesting = []
        for idx in range(count):
            if offset + 13 > len(all_data):
                print('  (truncated at entry %d)' % idx, flush=True)
                break
            db_num = all_data[offset] | (all_data[offset+1] << 8)
            unknown1 = all_data[offset+2]
            db_size = struct.unpack_from('<I', all_data, offset+3)[0]
            rec_count = all_data[offset+7] | (all_data[offset+8] << 8)
            unknown2 = all_data[offset+9] | (all_data[offset+10] << 8)
            name_size = all_data[offset+11] | (all_data[offset+12] << 8)
            if name_size == 0 or name_size > 200 or offset + 13 + name_size > len(all_data):
                print('  Parse error at entry %d offset %d: name_size=%d' % (idx, offset, name_size), flush=True)
                print('  raw: %s' % all_data[offset:offset+20].hex(), flush=True)
                break
            name = all_data[offset+13:offset+13+name_size].rstrip(b'\x00').decode('ascii', errors='replace')
            print('  [%3d] db#%-3d recs=%-5d size=%-7d "%s"' % (idx, db_num, rec_count, db_size, name), flush=True)
            # Flag interesting databases for NVS/config work
            nl = name.lower()
            if any(k in nl for k in ['config', 'property', 'propert', 'nvs', 'policy', 'it policy',
                                      'security', 'option', 'setting', 'system', 'applic']):
                interesting.append((db_num, name, rec_count))
            offset += 13 + name_size
            parsed += 1
        print('\nParsed %d / %d databases' % (parsed, count), flush=True)
        if interesting:
            print('\nINTERESTING databases for NVS/config:')
            for num, name, recs in interesting:
                print('  db#%-3d recs=%-5d "%s"' % (num, recs, name))
    elif all_data:
        print('Operation byte: 0x%02X (expected 0x4C)' % all_data[0], flush=True)
else:
    print('\nNo database records received', flush=True)

    # Try GET_DBDB (new format) as fallback
    print('\n=== Trying GET_DBDB (NEW, 0x4A) ===', flush=True)
    dbdb2_data = bytes([DB_DATA, table_cmd, 0x4A])
    if sync_send(S, dbdb2_data, 'dbdb2'):
        cmd, r = db_packet(S, 'dbdb2_0')
        print('New DBDB response: cmd=0x%02X data=%s' %
              (cmd if cmd else 0, r[:80].hex() if r else 'none'), flush=True)

# ---- Close socket cleanly ----
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0), 'close')
rx('close', 2000)

try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
