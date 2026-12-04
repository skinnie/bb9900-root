#!/usr/bin/env python3 -Iu
"""Deep exploration of Device Options, Options, and other security-relevant DBs.

Goal: find where the signing enforcement / NVS property 0x32 equivalent lives
in the Desktop-accessible databases.

Databases to explore:
  0x26 Device Options       — runtime device settings
  0x4e Options              — Java system properties/options
  0x2f Firewall Options     — network/app firewall rules
  0x3c Key Store Options    — key store configuration
  0x36 Handheld Key Store   — 95 certs (sample)
  0x34 Handheld Agent       — module hashes (for AppPerms targeting)
  0x59 Policy               — try known BES IT Policy formats
"""
import usb.core, usb.util, struct, sys, time, os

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


def negotiate_and_open_desktop(bb):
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
    bb.tx(build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
    for _ in range(3): bb.rx(2000)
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
    padded = ('RIM Desktop' + '\x00' * 5).encode('ascii')
    bb.tx(build_cp(7, 0xFF, pl=padded))
    desk_ch = None
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 8: desk_ch = r[5]; break
            elif r[4] == 9: sys.exit("Desktop REJECTED")
    if desk_ch is None: sys.exit("Desktop timeout")
    bb.tx(build_cp(0x0A, desk_ch, pl=struct.pack('<I', 0x00031000)))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[4] == 0x10: break
    bb.drain(1000)
    return desk_ch


def send_next_record(bb, desk_ch):
    bb.tx(barry_frame(desk_ch, struct.pack('BBB', 0x41, 0x00, 0x00)))


def load_command_table(bb, desk_ch):
    ct_req = struct.pack('BBBBB', 0x40, 0x00, 0x01, 0x00, 0x00)
    bb.tx(barry_frame(desk_ch, ct_req))
    all_data = b''
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            if cmd == 0x41: break
            elif cmd in (0x40, 0x60):
                all_data += payload[2:]
                send_next_record(bb, desk_ch)
    pos = 0
    entries = {}
    while pos < len(all_data):
        if pos + 2 > len(all_data): break
        name_size = all_data[pos]
        code = all_data[pos + 1]
        if name_size == 0: pos += 2; continue
        if pos + 2 + name_size > len(all_data): break
        name = all_data[pos+2:pos+2+name_size].decode('ascii', errors='replace')
        entries[name] = code
        pos += 2 + name_size
    return entries


def db_request(bb, desk_ch, table_cmd, operation, db_id, extra=b''):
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
            if cmd == 0x41:
                if current_frag: responses.append(current_frag)
                break
            elif cmd == 0x60:
                current_frag += payload[2:]
                send_next_record(bb, desk_ch)
            elif cmd == 0x40:
                if current_frag:
                    current_frag += payload[2:]
                    responses.append(current_frag)
                    current_frag = b''
                else:
                    responses.append(payload[2:])
                send_next_record(bb, desk_ch)
    return responses


def get_rst(bb, desk_ch, table_cmd, db_id):
    responses = db_request(bb, desk_ch, table_cmd, 0x53, db_id)
    all_entries = b''
    for resp in responses:
        if len(resp) > 6: all_entries += resp[6:]
    records = []
    pos = 0
    while pos + 12 <= len(all_entries):
        rtype = all_entries[pos]
        idx = struct.unpack_from('>H', all_entries, pos + 1)[0]
        uid = struct.unpack_from('>I', all_entries, pos + 3)[0]
        flags = all_entries[pos + 7]
        records.append({'index': idx, 'type': rtype, 'uid': uid, 'dirty': flags & 1})
        pos += 12
    return records


def get_record(bb, desk_ch, table_cmd, db_id, index):
    responses = db_request(bb, desk_ch, table_cmd, 0x46, db_id, struct.pack('>H', index))
    if not responses: return 0, 0, b''
    all_data = b''.join(responses)
    if all_data and all_data[0] == 0x44:
        for skip in [3, 5, 7, 1]:
            if skip + 8 <= len(all_data):
                test_idx = struct.unpack_from('>H', all_data, skip + 1)[0]
                if test_idx == index:
                    return all_data[skip], struct.unpack_from('>I', all_data, skip + 3)[0], all_data[skip + 8:]
    return 0, 0, all_data


def add_record(bb, desk_ch, table_cmd, db_id, rectype, unique_id, data):
    hdr = struct.pack('<BBB H B I B', 0x40, table_cmd, 0x41, db_id, rectype, unique_id, 0x01)
    bb.tx(barry_frame(desk_ch, hdr + data))
    for _ in range(30):
        r = bb.rx(5000)
        if r is None: return False, -1
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            if payload[0] == 0x41:
                rc = payload[2] if len(payload) > 2 else -1
                return (rc == 0), rc
    return False, -1


def delete_record(bb, desk_ch, table_cmd, db_id, index):
    req = struct.pack('<BBB H', 0x40, table_cmd, 0x52, db_id) + struct.pack('>H', index)
    bb.tx(barry_frame(desk_ch, req))
    for _ in range(30):
        r = bb.rx(5000)
        if r is None: return -1
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            if r[4:][0] == 0x41:
                return r[4:][2] if len(r[4:]) > 2 else -1
    return -1


def make_field(ftype, data):
    return struct.pack('<H', len(data)) + bytes([ftype]) + data


def hexdump(data, max_bytes=256, prefix="    "):
    for off in range(0, min(len(data), max_bytes), 32):
        chunk = data[off:off+32]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print("%s%04x: %-64s |%s|" % (prefix, off, chunk.hex(), asc), flush=True)


def parse_fields(data):
    """Parse CommonField entries from record data."""
    fields = []
    pos = 0
    while pos + 3 <= len(data):
        fsize = struct.unpack_from('<H', data, pos)[0]
        ftype = data[pos + 2]
        if fsize == 0 or pos + 3 + fsize > len(data):
            break
        fdata = data[pos+3:pos+3+fsize]
        fields.append((ftype, fsize, fdata))
        pos += 3 + fsize
    return fields


def print_fields(fields, prefix="    "):
    for ftype, fsize, fdata in fields:
        # Try text decode
        is_text = fsize > 0 and all(32 <= b < 127 or b == 0 for b in fdata)
        if is_text and fsize > 1:
            text = fdata.rstrip(b'\x00').decode('ascii', errors='replace')
            print("%stype=0x%02x size=%d text='%s'" % (prefix, ftype, fsize, text), flush=True)
        elif fsize <= 8:
            print("%stype=0x%02x size=%d data=%s" % (prefix, ftype, fsize, fdata.hex()), flush=True)
        else:
            print("%stype=0x%02x size=%d data=%s..." % (prefix, ftype, fsize, fdata[:16].hex()), flush=True)


def dump_db(bb, desk_ch, db_cmd, db_id, db_name, max_records=20, dump_dir=None):
    """Read and dump all records from a database."""
    print("\n=== %s (DB 0x%02x) ===" % (db_name, db_id), flush=True)
    recs = get_rst(bb, desk_ch, db_cmd, db_id)
    print("  %d records" % len(recs), flush=True)

    if dump_dir:
        os.makedirs(dump_dir, exist_ok=True)

    for i, rec in enumerate(recs[:max_records]):
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, db_id, rec['index'])
        print("\n  [%d] idx=%d uid=0x%08x type=%d len=%d" % (i, rec['index'], uid, rtype, len(data)), flush=True)

        if not data:
            print("    (empty)", flush=True)
            continue

        # Parse CommonFields
        fields = parse_fields(data)
        if fields:
            print_fields(fields)
        else:
            hexdump(data, 128)

        if dump_dir:
            fn = os.path.join(dump_dir, 'rec_%03d_idx%d_uid%08x.bin' % (i, rec['index'], uid))
            with open(fn, 'wb') as f:
                f.write(data)

    return recs


def main():
    print("Deep DB Explorer — finding signing enforcement", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    print("Negotiating...", flush=True)
    desk_ch = negotiate_and_open_desktop(bb)
    print("  Desktop ch=%d" % desk_ch, flush=True)

    ct = load_command_table(bb, desk_ch)
    db_cmd = ct.get('Database Access', 1)
    print("  DB Access cmd=0x%02x" % db_cmd, flush=True)

    dump_base = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/db_dumps'

    # ================================================================
    # Phase 1: Device Options (0x26) — runtime device settings
    # This is the most likely place for signing enforcement flags
    # ================================================================
    dump_db(bb, desk_ch, db_cmd, 0x26, "Device Options", max_records=50,
            dump_dir=os.path.join(dump_base, 'device_options'))

    # ================================================================
    # Phase 2: Options (0x4e) — Java system properties
    # ================================================================
    dump_db(bb, desk_ch, db_cmd, 0x4e, "Options", max_records=50,
            dump_dir=os.path.join(dump_base, 'options'))

    # ================================================================
    # Phase 3: Firewall Options (0x2f) — app firewall rules
    # ================================================================
    dump_db(bb, desk_ch, db_cmd, 0x2f, "Firewall Options", max_records=20,
            dump_dir=os.path.join(dump_base, 'firewall_options'))

    # ================================================================
    # Phase 4: Key Store Options (0x3c) — key store config
    # ================================================================
    dump_db(bb, desk_ch, db_cmd, 0x3c, "Key Store Options", max_records=10,
            dump_dir=os.path.join(dump_base, 'keystore_options'))

    # ================================================================
    # Phase 5: Policy DB (0x59) — check if our earlier test records are still there
    # and try known BES IT Policy wire formats
    # ================================================================
    print("\n=== Policy DB (0x59) — current state ===", flush=True)
    pol_recs = get_rst(bb, desk_ch, db_cmd, 0x59)
    print("  %d records" % len(pol_recs), flush=True)
    for rec in pol_recs:
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, 0x59, rec['index'])
        print("  idx=%d uid=0x%08x type=%d len=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            fields = parse_fields(data)
            if fields: print_fields(fields)
            else: hexdump(data, 64)

    # Clean up any old test records
    for rec in pol_recs:
        if rec['uid'] >= 0xBB990000:
            rc = delete_record(bb, desk_ch, db_cmd, 0x59, rec['index'])
            print("  Deleted test uid=0x%08x rc=%d" % (rec['uid'], rc), flush=True)

    # ================================================================
    # Phase 6: Try known BES IT Policy record formats
    # ================================================================
    print("\n=== Phase 6: IT Policy injection ===", flush=True)

    # The BB ITPolicy Java class reads policies by (group, id) or by string name.
    # BES stores them in DB 0x59.
    #
    # Known policy rule names from BES documentation:
    #   "Disallow Third Party Application Download" (boolean)
    #   "Allow Third Party Apps to Use Persistent Store" (boolean)
    #   "Password Required" (boolean)
    #   etc.
    #
    # The wire format is likely one of:
    # Format A: One big record with all policy key-value pairs
    # Format B: One record per policy rule
    #
    # Since the DB normally has 0 records (no BES), and the ITPolicy defaults
    # kick in when no record is found, the firmware probably:
    # 1. Reads all records from DB 0x59
    # 2. Parses them into a policy dictionary
    # 3. ITPolicy.getBoolean("name", default) looks up in that dictionary
    #
    # Let's try different formats to see which ones survive a reboot:

    # Format A: Single record with all policies packed as name=value pairs
    # Using CommonField format where type=0x01 is string name, type=0x02 is value
    policy_a = b''
    # "Disallow Third Party Application Download" = false (allow)
    policy_a += make_field(0x01, b'Disallow Third Party Application Download\x00')
    policy_a += make_field(0x02, b'\x00')  # false
    # "Allow Third Party Apps to Use Persistent Store" = true
    policy_a += make_field(0x01, b'Allow Third Party Apps to Use Persistent Store\x00')
    policy_a += make_field(0x02, b'\x01')  # true

    ok, rc = add_record(bb, desk_ch, db_cmd, 0x59, 0, 0xBB990200, policy_a)
    print("  Format A (name+value pairs): ok=%s rc=%d" % (ok, rc), flush=True)

    # Format B: Single record using Java property style (key=value\n)
    # This is how Configuration Channel (0x20) stores its data
    policy_b_text = (
        "Disallow Third Party Application Download=false\n"
        "Allow Third Party Apps to Use Persistent Store=true\n"
        "Allow Third Party Apps to Use Internal Connections=true\n"
        "Allow Third Party Apps to Use External Connections=true\n"
        "Allow Third Party Apps to Use Phone=true\n"
        "Allow Third Party Apps to Use GPS=true\n"
        "Allow Third Party Apps to Use WiFi=true\n"
        "Allow Third Party Apps to Use Bluetooth=true\n"
        "Allow Third Party Apps to Use USB=true\n"
        "Allow Third Party Apps to Use Cross Application Communication=true\n"
    ).encode('utf-8')
    policy_b = make_field(0x01, policy_b_text)

    ok, rc = add_record(bb, desk_ch, db_cmd, 0x59, 0, 0xBB990201, policy_b)
    print("  Format B (Java properties): ok=%s rc=%d" % (ok, rc), flush=True)

    # Format C: BES-style with policy ID numbers
    # From BES 5.x policy reference:
    #   Group 2 = "Security" group
    #   ID 36 = "Disallow Third Party Application Download" (boolean)
    #   ID 37 = "Allow Third Party Apps to Use Persistent Store" (boolean)
    # Wire: [group u16 LE][id u16 LE][type u8][value_len u16 LE][value...]
    policy_c = b''
    # Disallow Third Party App Download = false (0)
    policy_c += struct.pack('<HH B H', 2, 36, 0x01, 1) + b'\x00'
    # Allow Third Party Apps Persistent Store = true (1)
    policy_c += struct.pack('<HH B H', 2, 37, 0x01, 1) + b'\x01'

    ok, rc = add_record(bb, desk_ch, db_cmd, 0x59, 0, 0xBB990202, policy_c)
    print("  Format C (group+id+type+value): ok=%s rc=%d" % (ok, rc), flush=True)

    # Format D: Single field with the entire policy blob
    # This is what BES might push over the air — a serialized policy object
    # Try a minimal serialization: [version u16][count u16][entries...]
    # Each entry: [name_len u16][name][type u8][value_len u16][value]
    entries_d = []
    for name_str, val in [
        ("Disallow Third Party Application Download", b'\x00'),
        ("Allow Third Party Apps to Use Persistent Store", b'\x01'),
        ("Allow Third Party Apps to Use Internal Connections", b'\x01'),
        ("Allow Third Party Apps to Use External Connections", b'\x01'),
    ]:
        name_bytes = name_str.encode('utf-8')
        entry = struct.pack('<H', len(name_bytes)) + name_bytes
        entry += struct.pack('B', 0x01)  # boolean type
        entry += struct.pack('<H', len(val)) + val
        entries_d.append(entry)

    policy_d = struct.pack('<HH', 1, len(entries_d))
    for e in entries_d:
        policy_d += e

    ok, rc = add_record(bb, desk_ch, db_cmd, 0x59, 0, 0xBB990203, policy_d)
    print("  Format D (version+count+entries): ok=%s rc=%d" % (ok, rc), flush=True)

    # ================================================================
    # Phase 7: Handheld Agent sample — get module hashes for AppPerms
    # ================================================================
    print("\n=== Phase 7: Handheld Agent sample (DB 0x34) ===", flush=True)
    ha_recs = get_rst(bb, desk_ch, db_cmd, 0x34)
    print("  %d records total" % len(ha_recs), flush=True)

    # Read first 5 to understand structure
    for rec in ha_recs[:5]:
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, 0x34, rec['index'])
        print("\n  [idx=%d] uid=0x%08x type=%d len=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        fields = parse_fields(data)
        if fields:
            for ftype, fsize, fdata in fields:
                is_text = fsize > 0 and all(32 <= b < 127 or b == 0 for b in fdata)
                if is_text and fsize > 1:
                    text = fdata.rstrip(b'\x00').decode('ascii', errors='replace')
                    print("    type=0x%02x '%s'" % (ftype, text), flush=True)
                elif fsize == 20:
                    print("    type=0x%02x hash=%s" % (ftype, fdata.hex()), flush=True)
                elif fsize <= 8:
                    print("    type=0x%02x data=%s" % (ftype, fdata.hex()), flush=True)
                else:
                    print("    type=0x%02x %dB data=%s..." % (ftype, fsize, fdata[:16].hex()), flush=True)

    # ================================================================
    # Phase 8: Search for "NVS" or property-like databases
    # ================================================================
    print("\n=== Phase 8: Search interesting databases ===", flush=True)
    # Try some database IDs we haven't explored yet
    interesting_dbs = [
        (0x20, "Configuration Channel"),
        (0x53, "Parental Controls"),
        (0x1b, "Content Store"),
    ]
    for db_id, db_name in interesting_dbs:
        recs = get_rst(bb, desk_ch, db_cmd, db_id)
        print("  0x%02x %-30s %d records" % (db_id, db_name, len(recs)), flush=True)
        for rec in recs[:3]:
            rtype, uid, data = get_record(bb, desk_ch, db_cmd, db_id, rec['index'])
            if data:
                fields = parse_fields(data)
                if fields:
                    for ftype, fsize, fdata in fields:
                        is_text = all(32 <= b < 127 or b == 0 for b in fdata) and fsize > 1
                        if is_text:
                            print("      type=0x%02x '%s'" % (ftype, fdata.rstrip(b'\x00').decode('ascii', errors='replace')), flush=True)

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
