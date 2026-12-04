#!/usr/bin/env python3 -Iu
"""Clean up duplicate TKS/AppPerms records, then explore interesting DBs.

Phase 1: Delete duplicate TKS records (keep only original 119 + our X509 cert)
Phase 2: Delete duplicate AppPerms records (keep only 1 full-perm record per hash)
Phase 3: Read Service Book, Policy, Firewall Options, Key Store Options
Phase 4: Try writing Policy records (may control signing behavior)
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
    db_cmd = 0
    while pos < len(all_data):
        if pos + 2 > len(all_data): break
        name_size = all_data[pos]
        code = all_data[pos + 1]
        if name_size == 0: pos += 2; continue
        if pos + 2 + name_size > len(all_data): break
        name = all_data[pos+2:pos+2+name_size].decode('ascii', errors='replace')
        if name == "Database Access": db_cmd = code
        pos += 2 + name_size
    if db_cmd == 0: db_cmd = 0x01
    return db_cmd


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
                if current_frag: responses.append(current_frag); current_frag = b''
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
                    rtype = all_data[skip]
                    uid = struct.unpack_from('>I', all_data, skip + 3)[0]
                    return rtype, uid, all_data[skip + 8:]
    for hdr in [6, 5, 3, 1]:
        if hdr + 8 <= len(all_data):
            d = all_data[hdr:]
            if struct.unpack_from('>H', d, 1)[0] == index:
                return d[0], struct.unpack_from('>I', d, 3)[0], d[8:]
    return 0, 0, all_data


def delete_record(bb, desk_ch, table_cmd, db_id, index):
    """Delete a record by index (SB_DBOP_DELETE_RECORD_BY_INDEX = 0x52)."""
    req = struct.pack('<BBB H', 0x40, table_cmd, 0x52, db_id) + struct.pack('>H', index)
    bb.tx(barry_frame(desk_ch, req))
    for _ in range(30):
        r = bb.rx(5000)
        if r is None: return -1
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            if payload[0] == 0x41:
                rc = payload[2] if len(payload) > 2 else -1
                return rc
    return -1


def add_record(bb, desk_ch, table_cmd, db_id, rectype, unique_id, data):
    hdr = struct.pack('<BBB H B I B',
        0x40, table_cmd, 0x41, db_id, rectype, unique_id, 0x01)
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


def make_field(ftype, data):
    return struct.pack('<H', len(data)) + bytes([ftype]) + data


def parse_fields(data):
    fields = []
    pos = 0
    while pos + 3 <= len(data):
        fsize = struct.unpack_from('<H', data, pos)[0]
        ftype = data[pos + 2]
        if fsize == 0 or pos + 3 + fsize > len(data): break
        fdata = data[pos+3:pos+3+fsize]
        fields.append((ftype, fdata))
        pos += 3 + fsize
    return fields


def hexdump_short(data, max_bytes=64):
    for off in range(0, min(len(data), max_bytes), 32):
        chunk = data[off:off+32]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print("    %04x: %-64s |%s|" % (off, chunk.hex(), asc), flush=True)


def main():
    print("Desktop Channel: Cleanup & Explore", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    print("Negotiating...", flush=True)
    desk_ch = negotiate_and_open_desktop(bb)
    print("  Desktop ch=%d" % desk_ch, flush=True)

    table_cmd = load_command_table(bb, desk_ch)
    print("  tableCmd=0x%02x" % table_cmd, flush=True)

    # ================================================================
    # Phase 1: TKS cleanup — delete records with UID >= 0xBB990000
    # ================================================================
    print("\n=== Phase 1: TKS Cleanup (DB 0x7d) ===", flush=True)
    TKS_DB = 0x7d
    tks_recs = get_rst(bb, desk_ch, table_cmd, TKS_DB)
    print("  %d TKS records total" % len(tks_recs), flush=True)

    our_tks = [(r['index'], r['uid']) for r in tks_recs if r['uid'] >= 0xBB990000]
    keep_uid = 0xBB990003  # our X509 cert record
    print("  Our records: %d (keeping uid=0x%08x)" % (len(our_tks), keep_uid), flush=True)

    deleted_tks = 0
    for idx, uid in sorted(our_tks, key=lambda x: -x[0]):  # delete from highest index first
        if uid == keep_uid:
            print("    KEEP idx=%d uid=0x%08x" % (idx, uid), flush=True)
            continue
        rc = delete_record(bb, desk_ch, table_cmd, TKS_DB, idx)
        print("    DELETE idx=%d uid=0x%08x rc=%d %s" % (idx, uid, rc, "OK" if rc == 0 else "FAIL"), flush=True)
        if rc == 0: deleted_tks += 1

    print("  Deleted %d TKS duplicates" % deleted_tks, flush=True)

    # Verify count
    tks_recs2 = get_rst(bb, desk_ch, table_cmd, TKS_DB)
    print("  TKS after cleanup: %d records" % len(tks_recs2), flush=True)

    # ================================================================
    # Phase 2: AppPerms cleanup — keep only original + 1 full-perm record
    # ================================================================
    print("\n=== Phase 2: AppPerms Cleanup (DB 0x07) ===", flush=True)
    APPPERM_DB = 0x07
    ap_recs = get_rst(bb, desk_ch, table_cmd, APPPERM_DB)
    print("  %d AppPerms records total" % len(ap_recs), flush=True)

    # Read all records to identify originals vs ours
    for rec in ap_recs:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, APPPERM_DB, rec['index'])
        fields = parse_fields(data) if data else []
        app_hash = b''
        perms_val = 0
        for ft, fd in fields:
            if ft == 0x00 and len(fd) == 20: app_hash = fd
            if ft == 0x02 and len(fd) >= 4: perms_val = struct.unpack_from('<I', fd, 0)[0]
        is_ours = rec['uid'] >= 0x26f08d71 and perms_val == 0x3FFFFFFF
        print("    idx=%d uid=0x%08x hash=%s perms=0x%08x %s" % (
            rec['index'], rec['uid'], app_hash[:4].hex() if app_hash else '????',
            perms_val, "OURS" if is_ours else "orig"), flush=True)

    # Delete all our records except the first one with zero hash
    our_ap = [(r['index'], r['uid']) for r in ap_recs if r['uid'] >= 0x26f08d71]
    kept_one = False
    deleted_ap = 0
    for idx, uid in sorted(our_ap, key=lambda x: x[0]):
        if not kept_one:
            print("    KEEP idx=%d uid=0x%08x (first full-perm)" % (idx, uid), flush=True)
            kept_one = True
            continue
        rc = delete_record(bb, desk_ch, table_cmd, APPPERM_DB, idx)
        print("    DELETE idx=%d uid=0x%08x rc=%d %s" % (idx, uid, rc, "OK" if rc == 0 else "FAIL"), flush=True)
        if rc == 0: deleted_ap += 1

    print("  Deleted %d AppPerms duplicates" % deleted_ap, flush=True)

    ap_recs2 = get_rst(bb, desk_ch, table_cmd, APPPERM_DB)
    print("  AppPerms after cleanup: %d records" % len(ap_recs2), flush=True)

    # ================================================================
    # Phase 3: Explore interesting databases
    # ================================================================

    # --- Service Book (0x6d) ---
    print("\n=== Phase 3a: Service Book (DB 0x6d) ===", flush=True)
    SB_DB = 0x6d
    sb_recs = get_rst(bb, desk_ch, table_cmd, SB_DB)
    print("  %d Service Book records" % len(sb_recs), flush=True)
    for rec in sb_recs[:5]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, SB_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        fields = parse_fields(data)
        for ft, fd in fields:
            try:
                text = fd.decode('ascii')
                if all(32 <= b < 127 or b == 0 for b in fd):
                    print("    type=0x%02x '%s'" % (ft, text.rstrip('\x00')), flush=True)
                    continue
            except: pass
            print("    type=0x%02x [%d bytes] %s" % (ft, len(fd), fd[:20].hex()), flush=True)

    # --- Policy (0x59) ---
    print("\n=== Phase 3b: Policy (DB 0x59) ===", flush=True)
    POLICY_DB = 0x59
    pol_recs = get_rst(bb, desk_ch, table_cmd, POLICY_DB)
    print("  %d Policy records" % len(pol_recs), flush=True)

    # --- Firewall Options (0x2f) ---
    print("\n=== Phase 3c: Firewall Options (DB 0x2f) ===", flush=True)
    FW_DB = 0x2f
    fw_recs = get_rst(bb, desk_ch, table_cmd, FW_DB)
    print("  %d Firewall records" % len(fw_recs), flush=True)
    for rec in fw_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, FW_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        hexdump_short(data)
        fields = parse_fields(data)
        for ft, fd in fields:
            print("    type=0x%02x [%d bytes] %s" % (ft, len(fd), fd.hex()), flush=True)

    # --- Key Store Options (0x3c) ---
    print("\n=== Phase 3d: Key Store Options (DB 0x3c) ===", flush=True)
    KSO_DB = 0x3c
    kso_recs = get_rst(bb, desk_ch, table_cmd, KSO_DB)
    print("  %d Key Store Options records" % len(kso_recs), flush=True)
    for rec in kso_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, KSO_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        hexdump_short(data)
        fields = parse_fields(data)
        for ft, fd in fields:
            print("    type=0x%02x [%d bytes] %s" % (ft, len(fd), fd.hex()), flush=True)

    # --- Handheld Key Store (0x36) sample ---
    print("\n=== Phase 3e: Handheld Key Store (DB 0x36) sample ===", flush=True)
    HKS_DB = 0x36
    hks_recs = get_rst(bb, desk_ch, table_cmd, HKS_DB)
    print("  %d Handheld Key Store records" % len(hks_recs), flush=True)
    if hks_recs:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, HKS_DB, hks_recs[0]['index'])
        print("  First record: idx=%d uid=0x%08x type=%d datalen=%d" % (
            hks_recs[0]['index'], uid, rtype, len(data)), flush=True)
        fields = parse_fields(data)
        for ft, fd in fields[:6]:
            try:
                text = fd.decode('ascii')
                if all(32 <= b < 127 or b == 0 for b in fd):
                    print("    type=0x%02x '%s'" % (ft, text.rstrip('\x00')), flush=True)
                    continue
            except: pass
            print("    type=0x%02x [%d bytes] %s..." % (ft, len(fd), fd[:16].hex()), flush=True)

    # --- Options (0x4e) — 18 records, may contain security settings ---
    print("\n=== Phase 3f: Options (DB 0x4e) sample ===", flush=True)
    OPT_DB = 0x4e
    opt_recs = get_rst(bb, desk_ch, table_cmd, OPT_DB)
    print("  %d Options records" % len(opt_recs), flush=True)
    for rec in opt_recs[:5]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, OPT_DB, rec['index'])
        fields = parse_fields(data)
        name = ""
        for ft, fd in fields:
            try:
                text = fd.decode('ascii')
                if all(32 <= b < 127 or b == 0 for b in fd):
                    name = text.rstrip('\x00')
                    break
            except: pass
        print("  idx=%d uid=0x%08x '%s' datalen=%d" % (rec['index'], uid, name[:40], len(data)), flush=True)

    # ================================================================
    # Phase 4: Try adding a Policy record
    # ================================================================
    print("\n=== Phase 4: Policy record injection ===", flush=True)
    # Policy database was empty. Try adding a permissive policy.
    # Policy records likely control IT admin restrictions.
    # A completely empty/permissive policy might disable signing checks.

    # Build a minimal policy record with a single field
    policy_data = make_field(0x01, b'AllowUnsigned\x00')
    policy_data += make_field(0x02, struct.pack('<I', 1))  # value = 1 (enabled)

    pol_uid = 0xBB990100
    ok, rc = add_record(bb, desk_ch, table_cmd, POLICY_DB, 0, pol_uid, policy_data)
    print("  Policy AddRecord: ok=%s rc=%d" % (ok, rc), flush=True)

    # --- Parental Controls (0x53) — might have signing override ---
    print("\n=== Phase 4b: Parental Controls (DB 0x53) ===", flush=True)
    PC_DB = 0x53
    pc_recs = get_rst(bb, desk_ch, table_cmd, PC_DB)
    print("  %d Parental Controls records" % len(pc_recs), flush=True)
    for rec in pc_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, PC_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        hexdump_short(data)

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
