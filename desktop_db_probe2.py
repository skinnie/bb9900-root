#!/usr/bin/env python3 -u
"""Desktop DB probe v2 — fixed command constants + brute-force tableCmd.

CORRECT transport constants (from protocol.h):
  0x0A = OPEN_SOCKET
  0x0B = CLOSE_SOCKET
  0x10 = OPENED_SOCKET
  0x0E = PASSWORD_CHALLENGE
  0x0F = PASSWORD
  0x11 = PASSWORD_FAILED
  0x13 = SEQUENCE_HANDSHAKE

Strategy:
  1. Open Desktop socket, confirm 0x10 (OPENED)
  2. Send LoadCommandTable raw packet, read ALL responses with longer timeout
  3. If command table fails, brute-force tableCmd 0-10 with GET_DBDB
  4. Parse database list
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None

# CORRECT constants
OPEN_SOCKET = 0x0A
CLOSE_SOCKET = 0x0B
CLOSED_SOCKET = 0x0C
REMOTE_CLOSE = 0x0D
PASSWORD_CHALLENGE = 0x0E
PASSWORD = 0x0F
OPENED_SOCKET = 0x10
PASSWORD_FAILED = 0x11
SEQUENCE = 0x13

DB_DATA = 0x40
DB_DONE = 0x41
DB_FRAG = 0x60

DBOP_OLD_GET_DBDB = 0x4C
DBOP_GET_DBDB = 0x4A
DBOP_GET_RECORDS = 0x4F
DBOP_GET_RECORD_BY_INDEX = 0x46
DBOP_SET_RECORD_BY_INDEX = 0x55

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

def rx(l='', t=3000):
    try:
        r = bytes(dev.read(EP_IN, 0x10000, timeout=t))
        print('RX[%s] %s (%d)' % (l, r[:120].hex(), len(r)), flush=True)
        return r
    except:
        print('RX[%s] timeout' % l, flush=True)
        return None

def rx_data(sock, l='', t=5000, n=20):
    """Read until we get a data packet (0x40/0x41/0x60) on our socket,
    skipping transport-level packets. Returns list of data packets."""
    data_pkts = []
    for i in range(n):
        r = rx('%s_%d' % (l, i), t)
        if r is None: break
        if len(r) < 5: continue
        pkt_sock = r[0] | (r[1] << 8)
        cmd = r[4]
        if pkt_sock == 0:
            # transport-level
            if cmd == CLOSE_SOCKET:
                print('  !!! DEVICE CLOSED SOCKET !!!', flush=True)
                return data_pkts
            if cmd == SEQUENCE:
                continue
            if cmd == OPENED_SOCKET:
                continue
            print('  transport cmd=0x%02X' % cmd, flush=True)
            continue
        if pkt_sock == sock:
            if cmd == DB_DONE:
                print('  DB_DONE', flush=True)
                data_pkts.append(r)
                return data_pkts
            elif cmd in (DB_DATA, DB_FRAG):
                data_pkts.append(r)
            else:
                print('  unknown cmd=0x%02X on sock %d' % (cmd, sock), flush=True)
                data_pkts.append(r)
    return data_pkts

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
            print('PASSWORD_CHALLENGE: %s' % r.hex(), flush=True)
            # Device has a password — for now try empty password
            # Barry: SHA1(seed_LE + SHA1(""))
            if len(r) >= 12:
                seed = struct.unpack_from('<I', r, 7)[0]
                remaining = r[11]
                print('  seed=0x%08X remaining=%d' % (seed, remaining), flush=True)
                import hashlib
                pw_hash = hashlib.sha1(b'').digest()
                seed_bytes = struct.pack('<I', seed)
                combined = hashlib.sha1(seed_bytes + pw_hash).digest()
                pw_pkt = struct.pack('<HHBHB', 0, 8+4+20, PASSWORD, S, 2) + \
                         bytes([remaining, 0]) + struct.pack('<H', 0x14) + combined
                tx(pw_pkt, 'pw')
                for j in range(5):
                    r2 = rx('pw%d' % j, 5000)
                    if r2 is None: break
                    if len(r2) >= 5:
                        if r2[4] == OPENED_SOCKET:
                            print('>>> OPENED after password <<<', flush=True)
                            opened = True
                            break
                        elif r2[4] == PASSWORD_FAILED:
                            print('Password FAILED', flush=True)
                            break
                        elif r2[4] == SEQUENCE:
                            continue
            break
        elif cmd == CLOSE_SOCKET:
            print('Socket CLOSED by device', flush=True)
            break
        else:
            print('  unexpected cmd=0x%02X: %s' % (cmd, r.hex()), flush=True)

if not opened:
    print('Socket not opened!', flush=True)
    sys.exit(1)

# Drain
time.sleep(0.3)
for _ in range(3):
    r = rx('drain', 1000)
    if r is None: break

# ---- Step 1: LoadCommandTable ----
# Barry's exact packet: socket=S, size=10, then {0x40, 0x00, 0x00, 0x01, 0x00, 0x00}
print('\n=== LOAD COMMAND TABLE ===', flush=True)
cmd_table_raw = struct.pack('<HH', S, 10) + bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00])
tx(cmd_table_raw, 'cmdtbl')

pkts = rx_data(S, 'ct', 5000, 20)
table_cmd = None
for p in pkts:
    if len(p) > 10 and p[4] == DB_DATA:
        # Parse command table from offset 6
        data = p[6:]
        print('  Parsing command table (%d bytes): %s' % (len(data), data[:100].hex()), flush=True)
        offset = 0
        while offset < len(data):
            if offset + 2 > len(data): break
            entry_size = data[offset]
            if entry_size < 2 or offset + entry_size > len(data):
                break
            code = data[offset + 1]
            name = data[offset + 2:offset + entry_size].rstrip(b'\x00').decode('ascii', errors='replace')
            print('    code=0x%02X name="%s"' % (code, name), flush=True)
            if 'database' in name.lower() or 'access' in name.lower():
                table_cmd = code
                print('    >>> tableCmd = 0x%02X <<<' % table_cmd, flush=True)
            offset += entry_size

# If we got a small response, dump it for analysis
if not pkts:
    print('No command table responses!', flush=True)
elif table_cmd is None:
    print('Command table parse failed, raw data from all packets:', flush=True)
    for i, p in enumerate(pkts):
        print('  pkt %d: %s' % (i, p.hex()), flush=True)

# ---- Step 2: Try GET_DBDB with various tableCmd values ----
def try_dbdb(sock, tbl_cmd, dbop, label):
    pkt = struct.pack('<HH', sock, 7) + bytes([DB_DATA, tbl_cmd, dbop])
    tx(pkt, label)
    return rx_data(sock, label, 5000, 30)

if table_cmd is not None:
    print('\n=== GET_DBDB with tableCmd=0x%02X ===' % table_cmd, flush=True)
    pkts = try_dbdb(S, table_cmd, DBOP_OLD_GET_DBDB, 'dbdb')
    if not pkts or all(p[4] != DB_DATA or len(p) <= 10 for p in pkts if len(p) > 4):
        pkts = try_dbdb(S, table_cmd, DBOP_GET_DBDB, 'dbdb_new')
else:
    # Brute-force tableCmd values 0-10
    print('\n=== BRUTE-FORCE tableCmd (0x00-0x0A) ===', flush=True)
    for tc in range(11):
        print('\n--- tableCmd=0x%02X, OLD_GET_DBDB ---' % tc, flush=True)
        pkts = try_dbdb(S, tc, DBOP_OLD_GET_DBDB, 'tc%d_old' % tc)
        got_data = False
        for p in pkts:
            if len(p) > 10 and p[4] in (DB_DATA, DB_FRAG):
                got_data = True
                break
            if len(p) > 4 and p[4] == CLOSE_SOCKET:
                print('  Socket closed! Stopping.', flush=True)
                got_data = None
                break
        if got_data is None:
            break
        if got_data:
            table_cmd = tc
            print('>>> GOT DATA with tableCmd=0x%02X <<<' % tc, flush=True)
            break

        print('--- tableCmd=0x%02X, GET_DBDB ---' % tc, flush=True)
        pkts = try_dbdb(S, tc, DBOP_GET_DBDB, 'tc%d_new' % tc)
        for p in pkts:
            if len(p) > 10 and p[4] in (DB_DATA, DB_FRAG):
                got_data = True
                break
            if len(p) > 4 and p[4] == CLOSE_SOCKET:
                got_data = None
                break
        if got_data is None:
            break
        if got_data:
            table_cmd = tc
            break
        time.sleep(0.2)

# ---- Parse database list from collected packets ----
db_data = b''
for p in pkts:
    if len(p) > 6 and p[4] in (DB_DATA, DB_FRAG):
        sock = p[0] | (p[1] << 8)
        if sock == S:
            db_data += p[6:]  # skip sock+size+cmd+tableCmd

if db_data and len(db_data) > 10:
    print('\n=== DATABASES ===', flush=True)
    print('Raw data (%d bytes): %s...' % (len(db_data), db_data[:200].hex()), flush=True)

    # Try OldDBDBField parsing
    # First try with count header
    if len(db_data) >= 2:
        count = db_data[0] | (db_data[1] << 8)
        print('Possible count: %d' % count, flush=True)
        offset = 2
        parsed = 0
        for idx in range(min(count, 200)):
            # OldDBDBField: dbNumber(2) + unknown1(1) + dbSize(4) + dbRecordCount(2) + unknown2(2) + nameSize(2) + name
            if offset + 13 > len(db_data):
                break
            db_num = db_data[offset] | (db_data[offset+1] << 8)
            unknown1 = db_data[offset+2]
            db_size = struct.unpack_from('<I', db_data, offset+3)[0]
            rec_count = db_data[offset+7] | (db_data[offset+8] << 8)
            unknown2 = db_data[offset+9] | (db_data[offset+10] << 8)
            name_size = db_data[offset+11] | (db_data[offset+12] << 8)
            if name_size > 200 or offset + 13 + name_size > len(db_data):
                break
            name = db_data[offset+13:offset+13+name_size].rstrip(b'\x00').decode('ascii', errors='replace')
            print('  [%3d] db#%-3d recs=%-4d "%s"' % (idx, db_num, rec_count, name), flush=True)
            offset += 13 + name_size
            parsed += 1
        if parsed == 0:
            print('OldDBDB parse failed, trying without count header...', flush=True)
elif db_data:
    print('\nSmall DB response (%d bytes): %s' % (len(db_data), db_data.hex()), flush=True)
else:
    print('\nNo database data received', flush=True)

try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
