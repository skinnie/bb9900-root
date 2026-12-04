#!/usr/bin/env python3 -u
"""Deep probe: state table, record-by-index, Device Options command.

Targets:
  1. db#82 "Options" via GET_RECORD_STATE_TABLE (0x53) + GET_RECORD_BY_INDEX (0x46)
  2. Device Options (tableCmd=0x02) — unknown protocol, probe opcodes
  3. Try SET_RECORD_BY_INDEX (0x55) on Application Permissions (write test)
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
    data = bytes([DB_DONE, 0x00, 0x00])
    if not sync_send(sock, data): return None, None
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
    tx(struct.pack('<HHBHB', 0, 8, OPEN_SOCKET, S, 1), 'open')
    for _ in range(10):
        r = rx(5000)
        if r and len(r) >= 5:
            if r[4] == OPENED_SOCKET: break
            if r[4] == SEQUENCE: continue
    time.sleep(0.3)
    while rx(1000): pass
    # Command table
    sync_send(S, bytes([DB_DATA, 0x00, 0x00, 0x01, 0x00, 0x00]))
    db_packet(S); next_record(S); next_record(S)
    # DBDB
    sync_send(S, bytes([DB_DATA, TABLE_CMD, 0x4C]))
    db_packet(S); next_record(S)
    return S

S = init_desktop()
print('Ready, socket=%d\n' % S, flush=True)

# ==================================================================
# 1. GET_RECORD_STATE_TABLE for db#82 "Options" (17 records)
# ==================================================================
print('=== GET_RECORD_STATE_TABLE db#82 "Options" ===', flush=True)
# [tableCmd][0x53][dbId u16 LE]
data = bytes([DB_DATA, TABLE_CMD, 0x53]) + struct.pack('<H', 82)
if sync_send(S, data, 'rst_82'):
    all_state = b''
    cmd, r = db_packet(S)
    while cmd is not None and cmd != DB_DONE and cmd != 'CLOSED':
        if r and cmd in (DB_DATA, DB_FRAG):
            all_state += r[6:]
        cmd, r = next_record(S)

    if all_state:
        print('State table (%d bytes): %s' % (len(all_state), all_state[:200].hex()), flush=True)
        # Parse: operation echo (0x53), then array of RecordStateTable entries
        # RecordStateTable: { uint16_t index; uint8_t flags; uint8_t unknown; uint32_t uniqueId; }
        if all_state[0] == 0x53:
            offset = 1
            entries = []
            while offset + 8 <= len(all_state):
                idx = all_state[offset] | (all_state[offset+1] << 8)
                flags = all_state[offset+2]
                unknown = all_state[offset+3]
                uid = struct.unpack_from('<I', all_state, offset+4)[0]
                entries.append((idx, flags, uid))
                print('  idx=%d flags=0x%02X uid=0x%08X' % (idx, flags, uid), flush=True)
                offset += 8

            # Now read each record by index
            print('\n--- Reading records by index ---', flush=True)
            for idx, flags, uid in entries[:20]:
                # GET_RECORD_BY_INDEX: [tableCmd][0x46][dbId u16 LE][index u16 LE]
                data = bytes([DB_DATA, TABLE_CMD, 0x46]) + struct.pack('<HH', 82, idx)
                if not sync_send(S, data, 'rec_%d' % idx):
                    break
                cmd, r = db_packet(S)
                # Drain
                if cmd == DB_DATA:
                    next_record(S)
                    payload = r[6:]
                    if payload:
                        print('  [%d] (%d bytes): %s' % (idx, len(payload), payload[:120].hex()), flush=True)
                        # Extract strings
                        strs = []
                        cur = b''
                        for b in payload:
                            if 0x20 <= b < 0x7F: cur += bytes([b])
                            else:
                                if len(cur) >= 3: strs.append(cur.decode('ascii'))
                                cur = b''
                        if cur and len(cur) >= 3: strs.append(cur.decode('ascii'))
                        if strs:
                            print('       strings: %s' % ', '.join(strs[:15]), flush=True)
    else:
        print('No state table data', flush=True)

# ==================================================================
# 2. Device Options (tableCmd=0x02) — probe operations
# ==================================================================
print('\n=== DEVICE OPTIONS (tableCmd=0x02) ===', flush=True)
# Try various operations with tableCmd=0x02
for op in [0x42, 0x44, 0x46, 0x4A, 0x4C, 0x4E, 0x4F, 0x53, 0x40, 0x41]:
    data = bytes([DB_DATA, 0x02, op])
    if not sync_send(S, data, 'devopt_0x%02X' % op):
        print('  Socket closed! Reconnect needed.', flush=True)
        break
    cmd, r = db_packet(S)
    if r:
        payload = r[6:] if len(r) > 6 else b''
        print('  op=0x%02X → cmd=0x%02X (%d bytes): %s' % (op, cmd if cmd else 0, len(payload), payload[:100].hex()), flush=True)
        strs = []
        cur = b''
        for b in payload:
            if 0x20 <= b < 0x7F: cur += bytes([b])
            else:
                if len(cur) >= 3: strs.append(cur.decode('ascii'))
                cur = b''
        if cur and len(cur) >= 3: strs.append(cur.decode('ascii'))
        if strs: print('       strings: %s' % ', '.join(strs[:10]), flush=True)
    else:
        print('  op=0x%02X → no response' % op, flush=True)
    # Drain
    if cmd == DB_DATA:
        next_record(S)

# ==================================================================
# 3. Also read "Handheld Agent" (db#55, 733 records) first few
# ==================================================================
print('\n=== db#55 "Handheld Agent" (first 5 via state table) ===', flush=True)
data = bytes([DB_DATA, TABLE_CMD, 0x53]) + struct.pack('<H', 55)
if sync_send(S, data, 'rst_55'):
    all_state = b''
    cmd, r = db_packet(S)
    while cmd is not None and cmd != DB_DONE and cmd != 'CLOSED':
        if r and cmd in (DB_DATA, DB_FRAG): all_state += r[6:]
        cmd, r = next_record(S)

    if all_state and all_state[0] == 0x53:
        offset = 1
        entries = []
        while offset + 8 <= len(all_state):
            idx = all_state[offset] | (all_state[offset+1] << 8)
            flags = all_state[offset+2]
            uid = struct.unpack_from('<I', all_state, offset+4)[0]
            entries.append((idx, flags, uid))
            offset += 8
        print('  %d entries in state table' % len(entries), flush=True)

        for idx, flags, uid in entries[:3]:
            data = bytes([DB_DATA, TABLE_CMD, 0x46]) + struct.pack('<HH', 55, idx)
            if not sync_send(S, data, 'ha_%d' % idx): break
            cmd, r = db_packet(S)
            if cmd == DB_DATA:
                next_record(S)
                payload = r[6:]
                strs = []
                cur = b''
                for b in payload:
                    if 0x20 <= b < 0x7F: cur += bytes([b])
                    else:
                        if len(cur) >= 3: strs.append(cur.decode('ascii'))
                        cur = b''
                if cur and len(cur) >= 3: strs.append(cur.decode('ascii'))
                print('  [%d] (%d bytes) strings: %s' % (idx, len(payload), ', '.join(strs[:10])), flush=True)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, CLOSE_SOCKET, S, 0))
rx(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
