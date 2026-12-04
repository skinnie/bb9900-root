#!/usr/bin/env python3 -Iu
"""Desktop channel database write via AddRecord protocol.

Opens Desktop mode (with ExtProp trick), loads the command table,
then adds a record to the Trusted Key Store (DB 0x7d).

Protocol from Barry source (m_desktop.cc, packet.cc, protostructs.h):
  AddRecord wire format:
    barry_frame(desktop_sock, [
      0x40,              # SB_COMMAND_DB_DATA
      tableCmd,          # from command table ("Database Access")
      0x41,              # SB_DBOP_ADD_RECORD
      dbId_lo, dbId_hi,  # database ID (LE u16)
      rectype,           # record type byte
      uid_b0..uid_b3,    # unique ID (LE u32)
      0x01,              # unknown2 = 1
      data...            # raw record data
    ])

  Response: SB_COMMAND_DB_DONE (0x41) with return_code at offset 3
            of the DBAccess payload.

No flash writes. No erases. Database records only.
"""
import usb.core, usb.util, struct, sys, time, os, hashlib
from datetime import datetime, timezone

EP_OUT = 0x02; EP_IN = 0x82

seq = [0]
def next_seq():
    s = seq[0]; seq[0] = (s + 1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    return struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, next_seq()) + pl

def barry_frame(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

class BB:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev: sys.exit('No BB device (0x8004)')
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except: pass
        try: self.dev.set_configuration()
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try: return bytes(self.dev.read(EP_IN, 0x10000, timeout=t))
        except usb.core.USBTimeoutError: return None
        except usb.core.USBError: return None

    def auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            return True
        return False

    def drain(self, t=1000):
        while True:
            r = self.rx(t)
            if r is None: break
            self.auto_seq(r)
            t = 300

    def recv_desktop(self, desk_ch, timeout=5000, max_reads=50):
        """Receive all packets on the desktop channel, handling seq handshakes."""
        pkts = []
        for _ in range(max_reads):
            r = self.rx(timeout)
            if r is None: break
            if self.auto_seq(r): continue
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == desk_ch and len(r) > 4:
                pkts.append(r[4:])
            elif sock == 0 and len(r) >= 8:
                # Control plane message on socket 0
                cmd = r[4]
                if cmd == 0x0B:  # CLOSE_SOCKET
                    print("  !! Device closed socket", flush=True)
                    break
            timeout = 2000
        return pkts


def negotiate_and_open_desktop(bb):
    """Full negotiation with ExtProp trick, returns desktop channel number."""
    print("Negotiating...", flush=True)
    seq[0] = 0
    bb.tx(build_cp(1, 0xFF, pl=os.urandom(8)))
    for _ in range(5):
        r = bb.rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02: break

    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        bb.tx(build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = bb.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break

    # ExtProp trick
    bb.tx(build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
    for _ in range(3): bb.rx(2000)

    # Re-claim both interfaces
    usb.util.release_interface(bb.dev, 0)
    time.sleep(0.3)
    bb.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    for iface in range(2):
        try:
            if bb.dev.is_kernel_driver_active(iface): bb.dev.detach_kernel_driver(iface)
        except: pass
    usb.util.claim_interface(bb.dev, 0)
    try: usb.util.claim_interface(bb.dev, 1)
    except: pass

    # Re-negotiate after re-claim
    seq[0] = 0
    bb.tx(build_cp(1, 0xFF, pl=os.urandom(8)))
    for _ in range(5):
        r = bb.rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02: break

    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        bb.tx(build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = bb.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break

    # Open Desktop mode
    padded = ('RIM Desktop' + '\x00' * 5).encode('ascii')
    bb.tx(build_cp(7, 0xFF, pl=padded))
    desk_ch = None
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 8:
                desk_ch = r[5]
                break
            elif r[4] == 9:
                sys.exit("Desktop mode REJECTED")
    if desk_ch is None:
        sys.exit("Desktop mode timeout")

    # Open socket on the desktop channel
    bb.tx(build_cp(0x0A, desk_ch, pl=struct.pack('<I', 0x00031000)))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[4] == 0x10: break
    bb.drain(1000)

    print("  Desktop ch=%d" % desk_ch, flush=True)
    return desk_ch


def send_next_record(bb, desk_ch):
    """Send DB_DONE as continuation request (Barry's NextRecord).
    Wire: barry_frame(ch, [0x41, 0x00, 0x00])  — 3-byte DB_DONE packet."""
    cont = struct.pack('BBB', 0x41, 0x00, 0x00)
    bb.tx(barry_frame(desk_ch, cont))


def load_command_table(bb, desk_ch):
    """Load the command table (multi-packet with continuation) and return tableCmd."""
    # Barry sends: { 6, 0, 0x0a, 0, 0x40, 0, 0, 1, 0, 0 }
    # Inner data: [0x40][0x00][0x01][0x00][0x00]
    ct_req = struct.pack('BBBBB', 0x40, 0x00, 0x01, 0x00, 0x00)
    bb.tx(barry_frame(desk_ch, ct_req))

    all_data = b''
    table_entries = []
    done = False

    for iteration in range(20):
        r = bb.rx(5000)
        if r is None:
            if iteration == 0:
                print("  CT: no response at all", flush=True)
            break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1

        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0] if payload else 0
            print("  CT pkt[%d]: cmd=0x%02x size=%d data=%s" % (
                iteration, cmd, len(payload), payload[:30].hex()), flush=True)

            if cmd == 0x41:  # SB_COMMAND_DB_DONE
                done = True
                break
            elif cmd in (0x40, 0x60):  # DB_DATA or DB_FRAGMENTED
                raw = payload[2:]  # skip cmd + tableCmd
                if len(raw) > 4:
                    all_data += raw
                # Send continuation to get next packet
                send_next_record(bb, desk_ch)
        elif sock == 0 and len(r) >= 8 and r[4] == 0x0B:
            print("  !! Socket closed during command table load", flush=True)
            break

    # Parse CommandTableField entries
    # Format: [size u8][code u8][name[size]]
    pos = 0
    while pos < len(all_data):
        if pos + 2 > len(all_data): break
        name_size = all_data[pos]
        code = all_data[pos + 1]
        if name_size == 0:
            pos += 2
            continue
        if pos + 2 + name_size > len(all_data): break
        name = all_data[pos+2:pos+2+name_size].decode('ascii', errors='replace')
        table_entries.append((code, name))
        pos += 2 + name_size

    print("\n  Command table entries:", flush=True)
    db_cmd = 0
    for code, name in table_entries:
        print("    0x%02x '%s'" % (code, name), flush=True)
        if name == "Database Access":
            db_cmd = code

    if db_cmd == 0 and table_entries:
        db_cmd = table_entries[0][0]
        print("  WARNING: 'Database Access' not found, using first entry 0x%02x" % db_cmd, flush=True)
    elif db_cmd == 0:
        print("  WARNING: No entries parsed from %d bytes" % len(all_data), flush=True)
        if all_data:
            print("    raw: %s" % all_data[:40].hex(), flush=True)
        # Last resort: try 0x02 (most common value from initial handshake)
        db_cmd = 0x02
        print("  FALLBACK: using 0x02 as tableCmd (guessed from handshake)", flush=True)

    print("  tableCmd for DB Access = 0x%02x" % db_cmd, flush=True)
    return db_cmd


def get_dbdb(bb, desk_ch, table_cmd):
    """Get Database Database (list of all databases)."""
    req = struct.pack('BBB', 0x40, table_cmd, 0x4a)
    bb.tx(barry_frame(desk_ch, req))

    raw_chunks = []
    first = True
    for _ in range(100):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            if cmd == 0x41:
                break
            elif cmd in (0x40, 0x60):
                data = payload[3:]  # skip cmd + tableCmd + operation
                if first:
                    full_resp = payload[2:]  # everything after cmd+tableCmd
                    print("  DBDB full resp (%d bytes): %s" % (len(full_resp), full_resp[:60].hex()), flush=True)
                    # Find "Address Book" in full response
                    needle = b'Address Book'
                    idx = full_resp.find(needle)
                    if idx >= 0:
                        print("  'Address Book' at resp offset %d" % idx, flush=True)
                        print("  Bytes 0-%d: %s" % (idx+13, full_resp[:idx+13].hex()), flush=True)
                    # Response: [op u8][count u16 LE][unknown 3 bytes][DBDBField entries...]
                    # DBR_DBDBRecord header = 2(count) + 3(unknown) = 5 bytes after operation
                    if len(full_resp) > 6:
                        raw_chunks.append(full_resp[6:])
                        count = struct.unpack_from('<H', full_resp, 1)[0]
                        print("  DBDB count=%d, entries start at resp[6]" % count, flush=True)
                    first = False
                else:
                    raw_chunks.append(payload[2:])  # skip cmd+tableCmd only (no op in continuations)
                send_next_record(bb, desk_ch)
        elif sock == 0 and len(r) >= 8 and r[4] == 0x0B:
            break

    raw = b''.join(raw_chunks)
    if raw:
        print("  DBDB data: %d bytes" % len(raw), flush=True)
        for off in range(0, min(len(raw), 120), 32):
            chunk = raw[off:off+32]
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print("    %04x: %-64s |%s|" % (off, chunk.hex(), asc), flush=True)
    return raw


def db_request(bb, desk_ch, table_cmd, operation, db_id, extra=b''):
    """Send a DB operation and collect all response records with continuations.

    Returns a list of assembled response payloads (one per logical record).
    Each payload is the raw DBResponse: [operation u8][unknown u16][unknown2 u16][data...]
    The 5-byte header is included so the caller can inspect it.

    For single-response operations (like RST), returns one entry.
    For multi-record operations (like GET_RECORDS), returns one per record.
    """
    req = struct.pack('<BBB H', 0x40, table_cmd, operation, db_id) + extra
    bb.tx(barry_frame(desk_ch, req))

    responses = []
    current_frag = b''

    for _ in range(500):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            if cmd == 0x41:  # DB_DONE
                if current_frag:
                    responses.append(current_frag)
                    current_frag = b''
                break
            elif cmd == 0x60:  # DB_FRAGMENTED — part of a larger response
                current_frag += payload[2:]  # skip cmd+tableCmd
                send_next_record(bb, desk_ch)
            elif cmd == 0x40:  # DB_DATA — complete response
                if current_frag:
                    # Previous fragments form a complete response
                    current_frag += payload[2:]
                    responses.append(current_frag)
                    current_frag = b''
                else:
                    responses.append(payload[2:])
                send_next_record(bb, desk_ch)
        elif sock == 0 and len(r) >= 8 and r[4] == 0x0B:
            break

    return responses


def get_record_state_table(bb, desk_ch, table_cmd, db_id):
    """Get Record State Table for a database."""
    responses = db_request(bb, desk_ch, table_cmd, 0x53, db_id)

    # Assemble all RST data: each response has a 6-byte header:
    #   [op u8][unknown u8][count u16 LE][unknown2 u16 LE]
    # then 12-byte RecordStateTableField entries
    all_entries = b''
    for resp in responses:
        if len(resp) > 6:
            count = struct.unpack_from('<H', resp, 2)[0] if len(resp) >= 4 else 0
            print("  RST fragment: %d bytes, header=%s count=%d" % (
                len(resp), resp[:6].hex(), count), flush=True)
            all_entries += resp[6:]
        elif resp:
            print("  RST short fragment: %s" % resp.hex(), flush=True)

    # RecordStateTableField from protostructs.h (12 bytes):
    #   rectype u8, index u16 BE, uniqueId u32 BE, flags u8, unknown2[4]
    # (index/uid are big-endian per Barry's btohs/btohl conversions)
    if all_entries:
        print("  RST entries data: %d bytes (%d entries) for DB 0x%02x" % (
            len(all_entries), len(all_entries) // 12, db_id), flush=True)
        for off in range(0, min(len(all_entries), 72), 12):
            chunk = all_entries[off:off+12]
            if len(chunk) == 12:
                rtype = chunk[0]
                idx = struct.unpack_from('>H', chunk, 1)[0]
                uid = struct.unpack_from('>I', chunk, 3)[0]
                flags = chunk[7]
                print("    entry: idx=%d type=%d uid=0x%08x flags=0x%02x  raw=%s" % (
                    idx, rtype, uid, flags, chunk.hex()), flush=True)

    records = []
    pos = 0
    while pos + 12 <= len(all_entries):
        rtype = all_entries[pos]
        idx = struct.unpack_from('>H', all_entries, pos + 1)[0]
        uid = struct.unpack_from('>I', all_entries, pos + 3)[0]
        flags = all_entries[pos + 7]
        records.append({'index': idx, 'type': rtype, 'uid': uid, 'dirty': flags & 1})
        pos += 12

    return records, all_entries


def get_record_by_index(bb, desk_ch, table_cmd, db_id, index):
    """Read a single record by index. Returns (rectype, uid, record_data, raw_response)."""
    # Index is big-endian in the request (Barry uses htobs)
    responses = db_request(bb, desk_ch, table_cmd, 0x46, db_id, struct.pack('>H', index))

    if not responses:
        return 0, 0, b'', b''

    # Dump raw first response for analysis
    raw = responses[0] if responses else b''
    print("  Raw response[0]: %d bytes" % len(raw), flush=True)
    for off in range(0, min(len(raw), 48), 16):
        chunk = raw[off:off+16]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print("    %04x: %-32s |%s|" % (off, chunk.hex(), asc), flush=True)

    # Response after cmd+tableCmd has: [operation u8][...header...][tagged record]
    # The header size might differ per operation. Let's find the tagged record
    # by looking for the known pattern: rectype matches RST entry type,
    # or by looking for ASCII cert label text.

    # Assemble all fragments
    all_data = b''
    for resp in responses:
        all_data += resp

    # Find the DBR_OldTaggedRecord by searching for known patterns
    # The response operation for GET_RECORD_BY_INDEX is 0x44 (from protocol.h:
    # SB_DBOP_GET_RECORD_BY_INDEX = 0x46 "replies with 0x44")
    # So first byte should be 0x44

    if all_data and all_data[0] == 0x44:
        # Response: [0x44][dbId u16 BE][tagged record...]
        # or: [0x44][unknown...][tagged record...]
        # Let's try offset 1, 3, 5 to find the tagged record
        for skip in [3, 5, 7, 1]:
            if skip + 8 <= len(all_data):
                test_rectype = all_data[skip]
                test_idx = struct.unpack_from('>H', all_data, skip + 1)[0]
                # Check if index matches what we requested
                if test_idx == index:
                    rectype = test_rectype
                    uid = struct.unpack_from('>I', all_data, skip + 3)[0]
                    unk2 = all_data[skip + 7]
                    record_data = all_data[skip + 8:]
                    print("  Found tagged record at offset %d: type=%d idx=%d uid=0x%08x" % (
                        skip, rectype, test_idx, uid), flush=True)
                    return rectype, uid, record_data, all_data

    # Fallback: try different header sizes
    for hdr_size in [6, 5, 3, 1]:
        if hdr_size + 8 <= len(all_data):
            data = all_data[hdr_size:]
            rectype = data[0]
            rec_idx = struct.unpack_from('>H', data, 1)[0]
            uid = struct.unpack_from('>I', data, 3)[0]
            unk2 = data[7]
            record_data = data[8:]
            print("  Fallback hdr=%d: type=%d idx=%d uid=0x%08x datalen=%d" % (
                hdr_size, rectype, rec_idx, uid, len(record_data)), flush=True)
            if rec_idx == index:
                return rectype, uid, record_data, all_data

    # Last resort: return everything
    print("  Could not parse record header, returning raw", flush=True)
    return 0, 0, all_data, all_data


def add_record(bb, desk_ch, table_cmd, db_id, rectype, unique_id, data):
    """Add a record to a database using SB_DBOP_ADD_RECORD (0x41).

    Wire format:
      [0x40][tableCmd][0x41][dbId u16 LE][rectype u8][uniqueId u32 LE][0x01][data...]

    Returns (success, return_code, raw_response).
    """
    hdr = struct.pack('<BBB H B I B',
        0x40,           # SB_COMMAND_DB_DATA
        table_cmd,      # tableCmd
        0x41,           # SB_DBOP_ADD_RECORD
        db_id,          # databaseId (LE)
        rectype,        # record type
        unique_id,      # uniqueId (LE)
        0x01,           # unknown2 = 1
    )
    pkt = hdr + data
    print("  TX AddRecord: db=0x%02x type=%d uid=0x%08x data=%dB" % (
        db_id, rectype, unique_id, len(data)), flush=True)
    print("    hdr: %s" % hdr.hex(), flush=True)
    bb.tx(barry_frame(desk_ch, pkt))

    # Read response
    for _ in range(30):
        r = bb.rx(5000)
        if r is None:
            print("  AddRecord: timeout", flush=True)
            return False, -1, b''
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            print("  RX: cmd=0x%02x payload=%s" % (cmd, payload.hex()[:40]), flush=True)
            if cmd == 0x41:  # SB_COMMAND_DB_DONE
                # Return code is at payload[1] (after cmd byte, in DBAccess)
                # Actually: [cmd=0x41][tableCmd][return_code]
                rc = payload[2] if len(payload) > 2 else -1
                print("  AddRecord: DB_DONE rc=%d" % rc, flush=True)
                return (rc == 0), rc, payload
            elif cmd == 0x40:
                # Unexpected data response
                print("  AddRecord: unexpected DB_DATA: %s" % payload.hex()[:60], flush=True)
        elif sock == 0 and len(r) >= 8 and r[4] == 0x0B:
            print("  AddRecord: socket closed!", flush=True)
            return False, -1, b''

    return False, -1, b''


def set_record_by_index(bb, desk_ch, table_cmd, db_id, index, rectype, unique_id, data):
    """Set (overwrite) a record by index using SB_DBOP_SET_RECORD_BY_INDEX (0x55).

    Wire format:
      [0x40][tableCmd][0x55][dbId u16 LE][rectype u8][uniqueId u32 LE][0x01][data...]

    But with index_upload format:
      [0x40][tableCmd][0x55][dbId u16 LE][unknown=0x00][index u16 LE][data...]
    """
    # Try indexed upload format
    hdr = struct.pack('<BBB H B H',
        0x40,           # SB_COMMAND_DB_DATA
        table_cmd,
        0x55,           # SB_DBOP_SET_RECORD_BY_INDEX
        db_id,
        0x00,           # unknown
        index,
    )
    pkt = hdr + data
    print("  TX SetRecord: db=0x%02x idx=%d data=%dB" % (db_id, index, len(data)), flush=True)
    bb.tx(barry_frame(desk_ch, pkt))

    for _ in range(30):
        r = bb.rx(5000)
        if r is None:
            return False, -1, b''
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            print("  RX: cmd=0x%02x payload=%s" % (cmd, payload.hex()[:40]), flush=True)
            if cmd == 0x41:
                rc = payload[2] if len(payload) > 2 else -1
                return (rc == 0), rc, payload
        elif sock == 0 and len(r) >= 8 and r[4] == 0x0B:
            return False, -1, b''

    return False, -1, b''


def build_tks_cert_record(label, cert_der):
    """Build a TKS record from a certificate.

    TKS record format (from btool dump analysis):
      Raw record is a sequence of tagged fields (CommonField format):
        [field_type u16 BE][field_len u16 BE][data...]

      Known fields observed in real TKS records:
        - Various text/binary fields with the cert label, type, dates, and DER data

      Since we don't know the exact field IDs, we'll use the raw format
      observed from btool's hex dump of existing records.
    """
    # For now, return raw cert DER as the record data
    # We'll refine after reading a real record to understand the format
    return cert_der


def generate_self_signed_ca():
    """Generate a self-signed root CA certificate (DER format).

    Uses pure Python (no openssl dependency) to create a minimal X.509 v3 cert.
    """
    # We'll use subprocess to call openssl since it's simpler and reliable
    import subprocess, tempfile
    td = tempfile.mkdtemp()
    key_path = os.path.join(td, 'ca.key')
    cert_path = os.path.join(td, 'ca.pem')
    der_path = os.path.join(td, 'ca.der')

    subprocess.run([
        'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', key_path, '-out', cert_path,
        '-days', '3650', '-subj', '/CN=BB9900 Test Root CA/O=Test/C=PT',
    ], capture_output=True, check=True)

    subprocess.run([
        'openssl', 'x509', '-in', cert_path, '-outform', 'DER', '-out', der_path,
    ], capture_output=True, check=True)

    with open(der_path, 'rb') as f:
        der = f.read()
    with open(key_path, 'rb') as f:
        key_pem = f.read()
    with open(cert_path, 'rb') as f:
        cert_pem = f.read()

    # Clean up temp files
    for p in [key_path, cert_path, der_path]:
        os.unlink(p)
    os.rmdir(td)

    return der, key_pem, cert_pem


def main():
    print("Desktop DB Write — AddRecord via Desktop channel", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    desk_ch = negotiate_and_open_desktop(bb)

    # Phase 1: Load command table
    print("\n=== Phase 1: Command Table ===", flush=True)
    table_cmd = load_command_table(bb, desk_ch)
    if table_cmd == 0:
        print("  FATAL: No valid tableCmd found", flush=True)
        sys.exit(1)

    # Phase 2: Read TKS record state table to understand format
    print("\n=== Phase 2: TKS Record State Table (DB 0x7d) ===", flush=True)
    TKS_DB = 0x7d
    records, rst_raw = get_record_state_table(bb, desk_ch, table_cmd, TKS_DB)
    print("  %d records found" % len(records), flush=True)
    for rec in records[:5]:
        print("    idx=%d type=%d dirty=%d uid=0x%08x" % (
            rec['index'], rec['type'], rec['dirty'], rec['uid']), flush=True)

    # Phase 3: Read first existing TKS record to understand the data format
    print("\n=== Phase 3: Read existing TKS record ===", flush=True)
    first_rec_data = b''
    first_rec_type = 0
    first_rec_uid = 0
    if records:
        first_rec = records[0]
        rtype, uid, rdata, _ = get_record_by_index(bb, desk_ch, table_cmd, TKS_DB, first_rec['index'])
        if rdata:
            first_rec_data = rdata
            first_rec_type = rtype
            first_rec_uid = uid
            print("  Record data: %d bytes" % len(rdata), flush=True)
            for off in range(0, min(len(rdata), 160), 32):
                chunk = rdata[off:off+32]
                asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                print("    %04x: %s  |%s|" % (off, chunk.hex(), asc), flush=True)

            dump_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tks_record_0.bin'
            with open(dump_path, 'wb') as f:
                f.write(rdata)
            print("  Saved to %s" % dump_path, flush=True)
        else:
            print("  Record read returned no data", flush=True)
    else:
        print("  No records in RST", flush=True)

    # Phase 4: Also read AppPerms record state table
    print("\n=== Phase 4: AppPerms RST (DB 0x07) ===", flush=True)
    APPPERM_DB = 0x07
    ap_records, ap_raw = get_record_state_table(bb, desk_ch, table_cmd, APPPERM_DB)
    print("  %d records found" % len(ap_records), flush=True)
    for rec in ap_records[:5]:
        print("    idx=%d type=%d dirty=%d uid=0x%08x" % (
            rec['index'], rec['type'], rec['dirty'], rec['uid']), flush=True)

    # Phase 5: Try AddRecord on TKS with a test certificate
    print("\n=== Phase 5: AddRecord to TKS ===", flush=True)

    existing_uids = set(r['uid'] for r in records)
    test_uid = 0xBB990001
    while test_uid in existing_uids:
        test_uid += 1

    # Attempt 1: Send exact copy of existing record data with new UID
    # This isolates whether the PROTOCOL format is correct from content validation
    if first_rec_data:
        print("\n  Attempt 1: Exact clone of record 0 with new UID 0x%08x" % test_uid, flush=True)
        ok1, rc1, resp1 = add_record(bb, desk_ch, table_cmd, TKS_DB,
                                      first_rec_type, test_uid, first_rec_data)
        print("  Result: ok=%s rc=%d" % (ok1, rc1), flush=True)

        # Attempt 2: Try without the initial unknown bytes (skip first CommonField)
        # First parse the record to understand its structure
        print("\n  Parsing TKS record CommonFields (LE sizes):", flush=True)
        pos = 0
        fields = []
        while pos + 3 <= len(first_rec_data):
            fsize = struct.unpack_from('<H', first_rec_data, pos)[0]
            ftype = first_rec_data[pos + 2]
            if fsize == 0 or pos + 3 + fsize > len(first_rec_data):
                print("    [%04x] BAD: size=%d type=0x%02x (stop)" % (pos, fsize, ftype), flush=True)
                break
            fdata = first_rec_data[pos+3:pos+3+fsize]
            # Try to decode as text
            try:
                text = fdata.decode('ascii')
                if all(32 <= b < 127 or b == 0 for b in fdata):
                    print("    [%04x] type=0x%02x size=%d text='%s'" % (
                        pos, ftype, fsize, text.rstrip('\x00')), flush=True)
                else:
                    raise ValueError()
            except (ValueError, UnicodeDecodeError):
                print("    [%04x] type=0x%02x size=%d data=%s" % (
                    pos, ftype, fsize, fdata[:16].hex()), flush=True)
            fields.append((pos, ftype, fsize, fdata))
            pos += 3 + fsize
        print("  Total parsed: %d fields, %d/%d bytes" % (len(fields), pos, len(first_rec_data)), flush=True)

    # Attempt 3: Build a proper TKS record with our cert
    print("\n  Attempt 3: Build TKS record from scratch", flush=True)
    cert_der, key_pem, cert_pem = generate_self_signed_ca()
    print("  CA cert: %d bytes DER" % len(cert_der), flush=True)

    ca_dir = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/test_ca'
    os.makedirs(ca_dir, exist_ok=True)
    with open(os.path.join(ca_dir, 'ca.der'), 'wb') as f: f.write(cert_der)
    with open(os.path.join(ca_dir, 'ca.key'), 'wb') as f: f.write(key_pem)
    with open(os.path.join(ca_dir, 'ca.pem'), 'wb') as f: f.write(cert_pem)

    # Build a TKS record with proper CommonField structure
    def make_field(ftype, data):
        return struct.pack('<H', len(data)) + bytes([ftype]) + data

    if fields:
        label = b'BB9900 Test Root CA\x00'
        display = b'BB9900 Test Root CA'
        cert_type = b'X509\x00'

        new_record = b''
        new_record += make_field(0x1b, b'\x01\x00\x00\x00')
        new_record += make_field(0x01, label)
        new_record += make_field(0x20, display)
        new_record += make_field(0x04, cert_type)
        new_record += make_field(0x06, b'\x00\x00\x00\x00')
        new_record += make_field(0x07, b'\x00\x00\x00\x00\x00\x00\x00\x00')
        new_record += make_field(0x08, b'\x00\x00\x00\x00\x00\x00\x00\x00')
        new_record += make_field(0x09, b'\x00\x00\x00\x00\x00\x00\x00\x00')
        new_record += make_field(0x05, cert_der)
        new_record += make_field(0x16, b'\x00\x00\x00\x00')
        new_record += make_field(0x26, b'\x01')
        new_record += make_field(0x18, b'\x00')

        test_uid3 = test_uid + 2
        while test_uid3 in existing_uids:
            test_uid3 += 1

        print("\n  Attempt 4: Proper X509 TKS record (%d bytes) uid=0x%08x" % (
            len(new_record), test_uid3), flush=True)
        ok4, rc4, resp4 = add_record(bb, desk_ch, table_cmd, TKS_DB, 0, test_uid3, new_record)
        print("  Result: ok=%s rc=%d" % (ok4, rc4), flush=True)

        if ok4:
            print("\n  *** X509 TKS RECORD ADDED! ***", flush=True)
            print("  'BB9900 Test Root CA' now in Trusted Key Store", flush=True)
            print("  CA key: %s/ca.key" % ca_dir, flush=True)
            print("  CA cert: %s/ca.pem" % ca_dir, flush=True)

    # Phase 6: AppPerms — read ALL records, parse, try SetRecord
    print("\n=== Phase 6: AppPerms deep analysis (DB 0x07) ===", flush=True)
    if ap_records:
        for rec in ap_records[:6]:
            ap_type, ap_uid, ap_data, _ = get_record_by_index(
                bb, desk_ch, table_cmd, APPPERM_DB, rec['index'])
            if not ap_data:
                continue
            print("\n  Record idx=%d uid=0x%08x type=%d (%d bytes):" % (
                rec['index'], rec['uid'], ap_type, len(ap_data)), flush=True)

            # Parse CommonFields
            pos = 0
            while pos + 3 <= len(ap_data):
                fsize = struct.unpack_from('<H', ap_data, pos)[0]
                ftype = ap_data[pos + 2]
                if fsize == 0 or pos + 3 + fsize > len(ap_data):
                    break
                fdata = ap_data[pos+3:pos+3+fsize]
                print("    [%04x] type=0x%02x size=%d data=%s" % (
                    pos, ftype, fsize, fdata.hex()), flush=True)
                pos += 3 + fsize

        # Try SetRecordByIndex on record 0 (modify existing permissions)
        ap0 = ap_records[0]
        ap_type0, ap_uid0, ap_data0, _ = get_record_by_index(
            bb, desk_ch, table_cmd, APPPERM_DB, ap0['index'])
        if ap_data0:
            # Grant all permissions: set all permission fields to 0xFF
            modified = bytearray(ap_data0)
            # Parse and find permission bitmask fields
            pos = 0
            perm_fields = []
            while pos + 3 <= len(modified):
                fsize = struct.unpack_from('<H', modified, pos)[0]
                ftype = modified[pos + 2]
                if fsize == 0 or pos + 3 + fsize > len(modified):
                    break
                if ftype in (0x09, 0x07) and fsize >= 4:
                    perm_fields.append((pos+3, fsize, ftype))
                pos += 3 + fsize

            print("\n  SetRecordByIndex: idx=%d uid=0x%08x (unmodified clone)" % (
                ap0['index'], ap0['uid']), flush=True)
            ok_s, rc_s, resp_s = set_record_by_index(
                bb, desk_ch, table_cmd, APPPERM_DB,
                ap0['index'], ap_type0, ap0['uid'], ap_data0)
            print("  SetRecord result: ok=%s rc=%d" % (ok_s, rc_s), flush=True)

            if ok_s:
                # Now try with elevated permissions
                elevated = bytearray(ap_data0)
                for pf_off, pf_size, pf_type in perm_fields:
                    for i in range(pf_size):
                        elevated[pf_off + i] = 0xFF
                print("\n  SetRecordByIndex: elevated permissions", flush=True)
                ok_e, rc_e, resp_e = set_record_by_index(
                    bb, desk_ch, table_cmd, APPPERM_DB,
                    ap0['index'], ap_type0, ap0['uid'], bytes(elevated))
                print("  Elevated result: ok=%s rc=%d" % (ok_e, rc_e), flush=True)

        # Build a full-permissions AppPerms record
        def make_ap_record(app_hash, perms=0x3FFFFFFF, timestamp=0x35b3d866):
            rec = b''
            rec += make_field(0xFF, struct.pack('<H', 0x0009))
            rec += make_field(0x00, app_hash)
            rec += make_field(0x07, struct.pack('<H', 0x0001))
            rec += make_field(0x01, struct.pack('<I', timestamp))
            rec += make_field(0x02, struct.pack('<I', perms))
            rec += make_field(0x03, struct.pack('<I', perms))
            rec += make_field(0x04, struct.pack('<I', 0x0E800000) + struct.pack('<I', timestamp))
            rec += make_field(0x05, struct.pack('<Q', 0))
            rec += make_field(0x06, struct.pack('<I', 0x73C00000) + struct.pack('<I', perms))
            return rec

        # Try with all-zeros hash (wildcard / system-like)
        print("\n  AddRecord: full perms with zero hash", flush=True)
        full_perm_rec = make_ap_record(b'\x00' * 20)
        test_ap_uid = 0x27f08d71
        existing_ap_uids = set(r['uid'] for r in ap_records)
        while test_ap_uid in existing_ap_uids:
            test_ap_uid += 1
        ok_fp, rc_fp, _ = add_record(bb, desk_ch, table_cmd, APPPERM_DB,
                                      1, test_ap_uid, full_perm_rec)
        print("  UID 0x%08x: ok=%s rc=%d (%d bytes)" % (
            test_ap_uid, ok_fp, rc_fp, len(full_perm_rec)), flush=True)

        # Try with all-FF hash
        print("\n  AddRecord: full perms with FF hash", flush=True)
        ff_perm_rec = make_ap_record(b'\xFF' * 20)
        test_ap_uid2 = test_ap_uid + 1
        while test_ap_uid2 in existing_ap_uids:
            test_ap_uid2 += 1
        ok_ff, rc_ff, _ = add_record(bb, desk_ch, table_cmd, APPPERM_DB,
                                      1, test_ap_uid2, ff_perm_rec)
        print("  UID 0x%08x: ok=%s rc=%d" % (test_ap_uid2, ok_ff, rc_ff), flush=True)

        if ok_fp or ok_ff:
            print("\n  *** AppPerms RECORD(S) ADDED! ***", flush=True)
            print("  Full permissions (0x3FFFFFFF) for apps", flush=True)

        # List all databases
        print("\n=== Phase 7: DBDB (Database Directory) ===", flush=True)
        raw = get_dbdb(bb, desk_ch, table_cmd)
        if raw:
            # Parse DBDBField entries (from Barry protostructs.h):
            # [dbNumber u16 LE][unknown1 u8][dbSize u32 LE][dbRecordCount u32 LE]
            # [unknown2 u16 LE][nameSize u16 LE][unknown3 u8][name[nameSize]][trailing u16 LE]
            # Fixed header = 16 bytes, total = 16 + nameSize + 2
            pos = 0
            db_map = {}  # name -> (dbNumber, recordCount)
            print("  Parsing DBDBField entries from %d bytes..." % len(raw), flush=True)
            while pos + 16 < len(raw):
                db_num = struct.unpack_from('<H', raw, pos)[0]
                db_size = struct.unpack_from('<I', raw, pos + 3)[0]
                rec_cnt = struct.unpack_from('<I', raw, pos + 7)[0]
                name_sz = struct.unpack_from('<H', raw, pos + 13)[0]
                if name_sz == 0 or pos + 16 + name_sz + 2 > len(raw):
                    print("  STOP at pos=%d: name_sz=%d end=%d rawlen=%d hex=%s" % (
                        pos, name_sz, pos+16+name_sz+2, len(raw), raw[pos:pos+20].hex()), flush=True)
                    break
                name = raw[pos+16:pos+16+name_sz-1].decode('ascii', errors='replace')
                db_map[name] = (db_num, rec_cnt)
                flag = ""
                for kw in ['Key Store', 'Perm', 'Service Book', 'Policy', 'Security']:
                    if kw.lower() in name.lower(): flag = " **"
                print("    db=0x%04x %-35s recs=%d%s" % (db_num, name, rec_cnt, flag), flush=True)
                pos += 16 + name_sz + 2
            print("  Total: %d databases" % len(db_map), flush=True)
            for interest in ['Trusted Key Store', 'Handheld Key Store', 'PGP Key Store',
                             'Application Permissions', 'Service Book', 'Policy',
                             'Key Store Options', 'Device Options', 'Firewall Options']:
                if interest in db_map:
                    num, cnt = db_map[interest]
                    print("  >> %-30s db=0x%04x recs=%d" % (interest, num, cnt), flush=True)

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
