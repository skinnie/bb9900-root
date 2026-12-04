#!/usr/bin/env python3 -u
"""Desktop channel probe: command table + database list.
Follows Barry's exact packet format from m_desktop.cc and protostructs.h.

Wire format (ChannelPacket on the Desktop socket):
  [socket u16 LE][size u16 LE][command u8][DBAccess.tableCmd u8][DBCommand.operation u8][...]

Steps:
  1. Init + select "RIM Desktop"
  2. Open socket (accept 0x10 as OK — the Desktop channel uses it)
  3. LoadCommandTable: raw {size=10, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00}
  4. Parse command table response to find the "Database Access" tableCmd
  5. GetDBDB: {size=7, 0x40, tableCmd, 0x4C}  (SB_DBOP_OLD_GET_DBDB)
  6. Parse database list
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None
SB_COMMAND_DB_DATA = 0x40
SB_COMMAND_DB_DONE = 0x41
SB_COMMAND_DB_FRAGMENTED = 0x60
SB_DBOP_OLD_GET_DBDB = 0x4C
SB_DBOP_GET_DBDB = 0x4A
SB_DBOP_GET_RECORDS = 0x4F
SB_DBOP_GET_RECORD_BY_INDEX = 0x46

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

def rx_all(l='', t=3000, n=10):
    """Read all available packets, return list."""
    pkts = []
    for i in range(n):
        r = rx('%s_%d' % (l, i), t)
        if r is None: break
        pkts.append(r)
    return pkts

def rx_sock(want_sock, l='', t=3000, n=10):
    """Read until we get a packet on the wanted socket."""
    for _ in range(n):
        r = rx(l, t)
        if r is None: return None
        s = r[0] | (r[1] << 8)
        if s == want_sock: return r
    return None

def ch_pkt(sock, data):
    """ChannelPacket: [sock u16 LE][size u16 LE][data]"""
    size = 4 + len(data)
    return struct.pack('<HH', sock, size) + data

def db_pkt(sock, table_cmd, operation, extra=b''):
    """Desktop DB packet: [sock][size][cmd=0x40][tableCmd][operation][extra]"""
    data = bytes([SB_COMMAND_DB_DATA, table_cmd, operation]) + extra
    return ch_pkt(sock, data)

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
tx(struct.pack('<HHBHB', 0, 8, 0x0A, S, 1), 'open')
opened = False
password_seed = None
for i in range(8):
    r = rx('open%d' % i, 3000)
    if r is None: break
    if len(r) >= 5:
        cmd = r[4]
        sock = r[0] | (r[1] << 8)
        if cmd == 0x0B:
            print('OPENED (0x0B)', flush=True)
            opened = True
            break
        elif cmd == 0x13:
            continue
        elif cmd == 0x10:
            print('Got 0x10 response (Desktop auth?): %s' % r.hex(), flush=True)
            opened = True
            break
        elif cmd == 0x0A:
            print('PASSWORD CHALLENGE: %s' % r.hex(), flush=True)
            if len(r) >= 11:
                password_seed = struct.unpack_from('<I', r, 7)[0]
                print('  seed = 0x%08X, remaining tries = %d' % (password_seed, r[11] if len(r) > 11 else -1), flush=True)
            opened = True
            break

if not opened:
    print('Socket not opened, trying anyway...', flush=True)

# Drain any remaining transport packets
time.sleep(0.3)
for _ in range(3):
    r = rx('drain', 1000)
    if r is None: break

# ---- Handle password if needed ----
if password_seed is not None:
    import hashlib
    print('\n=== PASSWORD HANDLING ===', flush=True)
    # Barry sends SHA1(seed_bytes + password_hash) where password_hash = SHA1(password)
    # For empty password: password_hash = SHA1("")
    pw_hash = hashlib.sha1(b'').digest()
    seed_bytes = struct.pack('<I', password_seed)
    combined = hashlib.sha1(seed_bytes + pw_hash).digest()
    # Send password response: sock_pkt(0, 0x0A, target, seq, combined)
    # Actually, Barry sends it as a socket-0 packet with the password hash
    # Format: [outer=0][size][cmd=0x0A][socket][seq][password_hash_20_bytes]
    pw_pkt = struct.pack('<HHBHB', 0, 8 + len(combined), 0x0A, S, 2) + combined
    tx(pw_pkt, 'pw')
    for i in range(5):
        r = rx('pw%d' % i, 3000)
        if r is None: break
        if len(r) >= 5 and r[4] == 0x0B:
            print('Password accepted, OPENED!', flush=True)
            break
        print('  pw response: %s' % r.hex(), flush=True)

# ---- Step 1: LoadCommandTable ----
# Barry's exact raw packet: { 6, 0, 0x0a, 0, 0x40, 0, 0, 1, 0, 0 }
# But socket=6 is a placeholder. We need to use our actual socket S.
# Format: [sock u16 LE][size=10 u16 LE][cmd=0x40][tableCmd=0x00][0x00][0x01][0x00][0x00]
print('\n=== LOAD COMMAND TABLE ===', flush=True)
cmd_table_pkt = struct.pack('<HH', S, 10) + bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00])
tx(cmd_table_pkt, 'cmdtbl')

# Read responses until DB_DONE
table_cmd = 0x00  # default
cmd_table_data = b''
for i in range(20):
    r = rx('ct%d' % i, 5000)
    if r is None: break
    sock = r[0] | (r[1] << 8)
    if sock != S:
        continue  # skip transport-level packets
    if len(r) > 4:
        pkt_cmd = r[4]
        if pkt_cmd == SB_COMMAND_DB_DONE:
            print('Command table: DB_DONE', flush=True)
            break
        elif pkt_cmd == SB_COMMAND_DB_DATA:
            # Parse command table entries
            # After header: [cmd=0x40][tableCmd][data...]
            data = r[6:]  # skip sock(2)+size(2)+command(1)+tableCmd(1)
            cmd_table_data += data
            print('  Command table data (%d bytes): %s' % (len(data), data[:80].hex()), flush=True)
            # Parse individual entries: each is [size u16 LE][cmd_code u8][name...]
            # CommandTableField: { uint16_t size; uint8_t code; char name[1]; }
            offset = 0
            while offset + 3 <= len(data):
                entry_size = data[offset] | (data[offset+1] << 8)
                if entry_size < 3 or offset + entry_size > len(data):
                    break
                code = data[offset + 2]
                name = data[offset + 3:offset + entry_size]
                # strip null
                name_str = name.rstrip(b'\x00').decode('ascii', errors='replace')
                print('    cmd 0x%02X = "%s"' % (code, name_str), flush=True)
                if 'database' in name_str.lower() or 'access' in name_str.lower():
                    table_cmd = code
                    print('    >>> Using tableCmd = 0x%02X for Database Access <<<' % table_cmd, flush=True)
                offset += entry_size
        elif pkt_cmd == SB_COMMAND_DB_FRAGMENTED:
            data = r[6:]
            cmd_table_data += data
            print('  Command table FRAG (%d bytes): %s' % (len(data), data[:80].hex()), flush=True)

if table_cmd == 0x00:
    print('WARNING: No "Database Access" found in command table, using 0x00', flush=True)

# ---- Step 2: GetDBDB (old format) ----
print('\n=== GET DATABASE LIST (OLD_GET_DBDB 0x4C) ===', flush=True)
# Barry: [sock][size=7][cmd=0x40][tableCmd][op=0x4C]
dbdb_pkt = struct.pack('<HH', S, 7) + bytes([SB_COMMAND_DB_DATA, table_cmd, SB_DBOP_OLD_GET_DBDB])
tx(dbdb_pkt, 'dbdb')

db_list_data = b''
for i in range(30):
    r = rx('db%d' % i, 5000)
    if r is None: break
    sock = r[0] | (r[1] << 8)
    if sock != S:
        continue
    if len(r) > 4:
        pkt_cmd = r[4]
        if pkt_cmd == SB_COMMAND_DB_DONE:
            print('Database list: DB_DONE', flush=True)
            break
        elif pkt_cmd == SB_COMMAND_DB_DATA:
            data = r[6:]  # after command(1)+tableCmd(1)
            db_list_data += data
            print('  DB data (%d bytes)' % len(data), flush=True)
        elif pkt_cmd == SB_COMMAND_DB_FRAGMENTED:
            data = r[6:]
            db_list_data += data
            print('  DB frag (%d bytes)' % len(data), flush=True)

# Parse database list (OldDBDBField format)
# OldDBDBField: { uint16_t dbNumber; uint8_t unknown1; uint32_t dbSize;
#                 uint16_t dbRecordCount; uint16_t nameSize; uint8_t name[1]; }
if db_list_data:
    print('\n=== DATABASES ===', flush=True)
    # First 2 bytes = count (from DBR_OldDBDBRecord)
    if len(db_list_data) >= 2:
        count = db_list_data[0] | (db_list_data[1] << 8)
        print('Database count: %d' % count, flush=True)
        offset = 2
        for idx in range(min(count, 200)):
            if offset + 11 > len(db_list_data):
                print('  (truncated at entry %d, offset %d/%d)' % (idx, offset, len(db_list_data)), flush=True)
                break
            db_num = db_list_data[offset] | (db_list_data[offset+1] << 8)
            unknown1 = db_list_data[offset+2]
            db_size = struct.unpack_from('<I', db_list_data, offset+3)[0]
            rec_count = db_list_data[offset+7] | (db_list_data[offset+8] << 8)
            name_size = db_list_data[offset+9] | (db_list_data[offset+10] << 8)
            if offset + 11 + name_size > len(db_list_data):
                print('  (name truncated at entry %d)' % idx, flush=True)
                break
            name = db_list_data[offset+11:offset+11+name_size].rstrip(b'\x00').decode('ascii', errors='replace')
            print('  [%3d] #%-3d recs=%-4d size=%-6d "%s"' % (idx, db_num, rec_count, db_size, name), flush=True)
            offset += 11 + name_size
else:
    print('No database list data received', flush=True)

# ---- Also try new GET_DBDB (0x4A) in case old doesn't work ----
print('\n=== GET DATABASE LIST (GET_DBDB 0x4A) ===', flush=True)
dbdb2_pkt = struct.pack('<HH', S, 7) + bytes([SB_COMMAND_DB_DATA, table_cmd, SB_DBOP_GET_DBDB])
tx(dbdb2_pkt, 'dbdb2')

db2_data = b''
for i in range(30):
    r = rx('db2_%d' % i, 5000)
    if r is None: break
    sock = r[0] | (r[1] << 8)
    if sock != S:
        continue
    if len(r) > 4:
        pkt_cmd = r[4]
        if pkt_cmd == SB_COMMAND_DB_DONE:
            print('Database list v2: DB_DONE', flush=True)
            break
        elif pkt_cmd == SB_COMMAND_DB_DATA:
            data = r[6:]
            db2_data += data
            print('  DB2 data (%d bytes): %s' % (len(data), data[:100].hex()), flush=True)
        elif pkt_cmd == SB_COMMAND_DB_FRAGMENTED:
            data = r[6:]
            db2_data += data
            print('  DB2 frag (%d bytes)' % len(data), flush=True)

if db2_data:
    print('\n=== DATABASES (v2) ===', flush=True)
    # DBDBField: { uint16_t dbNumber; uint8_t unknown1-3[3]; uint32_t dbSize;
    #              uint16_t dbRecordCount; uint16_t nameSize; uint8_t name[1]; }
    # DBR_DBDBRecord: { uint16_t count; uint8_t unknown[3]; DBDBField field[1]; }
    if len(db2_data) >= 5:
        count = db2_data[0] | (db2_data[1] << 8)
        print('Database count: %d' % count, flush=True)
        offset = 5  # skip count(2) + unknown(3)
        for idx in range(min(count, 200)):
            if offset + 13 > len(db2_data):
                break
            db_num = db2_data[offset] | (db2_data[offset+1] << 8)
            # 3 unknown bytes
            db_size = struct.unpack_from('<I', db2_data, offset+5)[0]
            rec_count = db2_data[offset+9] | (db2_data[offset+10] << 8)
            name_size = db2_data[offset+11] | (db2_data[offset+12] << 8)
            if offset + 13 + name_size > len(db2_data):
                break
            name = db2_data[offset+13:offset+13+name_size].rstrip(b'\x00').decode('ascii', errors='replace')
            print('  [%3d] #%-3d recs=%-4d size=%-6d "%s"' % (idx, db_num, rec_count, db_size, name), flush=True)
            offset += 13 + name_size

try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
