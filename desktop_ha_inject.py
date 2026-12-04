#!/usr/bin/env python3 -Iu
"""Try injecting a Handheld Agent record (module whitelist entry).

The HA database (0x34) stores every installed module with its SHA-1 hash.
If we can add an entry for our unsigned app, the system might trust it.

Also tries:
- Adding a Certificate Summary Data record (DB 0x1d)
- Writing to Firewall Options (DB 0x2f) and Key Store Options (DB 0x3c)
"""
import usb.core, usb.util, struct, sys, time, os, hashlib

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

    def tx(self, data): self.dev.write(EP_OUT, data, timeout=5000)
    def rx(self, t=5000):
        try: return bytes(self.dev.read(EP_IN, 0x10000, timeout=t))
        except: return None
    def auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            return True
        return False
    def drain(self, t=1000):
        while True:
            r = self.rx(t)
            if r is None: break
            self.auto_seq(r); t = 300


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
            if payload[0] == 0x41: break
            elif payload[0] in (0x40, 0x60):
                all_data += payload[2:]
                send_next_record(bb, desk_ch)
    pos = 0; db_cmd = 0
    while pos < len(all_data):
        if pos + 2 > len(all_data): break
        ns = all_data[pos]; code = all_data[pos+1]
        if ns == 0: pos += 2; continue
        if pos + 2 + ns > len(all_data): break
        name = all_data[pos+2:pos+2+ns].decode('ascii', errors='replace')
        if name == "Database Access": db_cmd = code
        pos += 2 + ns
    return db_cmd or 1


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


def get_rst(bb, desk_ch, table_cmd, db_id):
    req = struct.pack('<BBB H B', 0x40, table_cmd, 0x53, db_id, 0x00)
    bb.tx(barry_frame(desk_ch, req))
    all_entries = b''
    for _ in range(500):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            if cmd == 0x41: break
            elif cmd in (0x40, 0x60):
                resp = payload[2:]
                if len(resp) > 6: all_entries += resp[6:]
                send_next_record(bb, desk_ch)
    records = []
    pos = 0
    while pos + 12 <= len(all_entries):
        rtype = all_entries[pos]
        idx = struct.unpack_from('>H', all_entries, pos + 1)[0]
        uid = struct.unpack_from('>I', all_entries, pos + 3)[0]
        records.append({'index': idx, 'type': rtype, 'uid': uid})
        pos += 12
    return records


def make_field(ftype, data):
    return struct.pack('<H', len(data)) + bytes([ftype]) + data


def main():
    print("Handheld Agent Injection + DB Writes", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    print("Negotiating...", flush=True)
    desk_ch = negotiate_and_open_desktop(bb)
    print("  Desktop ch=%d" % desk_ch, flush=True)
    table_cmd = load_command_table(bb, desk_ch)
    print("  tableCmd=0x%02x" % table_cmd, flush=True)

    # ================================================================
    # Phase 1: Try adding a HA record (module whitelist entry)
    # ================================================================
    print("\n=== Phase 1: Handheld Agent AddRecord (DB 0x34) ===", flush=True)
    HA_DB = 0x34

    # Build an HA record matching the format of existing entries
    # Use a fake hash for a hypothetical unsigned app
    fake_hash = hashlib.sha1(b'bbotp_test_module').digest()
    build_id = bytes.fromhex('2c920c6b')  # same build ID as all existing modules
    version = b'7.1.0.1098\x00'

    ha_record = b''
    ha_record += make_field(0x64, b'\x01')           # unknown flag
    ha_record += make_field(0x01, build_id)           # build ID
    ha_record += make_field(0x03, version)            # version string
    ha_record += make_field(0x04, struct.pack('<I', 0x1000))  # fake size
    ha_record += make_field(0x05, struct.pack('<I', 0x04))    # flags (same as system)
    ha_record += make_field(0x07, struct.pack('<I', 0x01))    # unknown
    ha_record += make_field(0x08, fake_hash)          # SHA-1 hash
    ha_record += make_field(0x02, b'bbotp_test\x00')  # module name

    ha_uid = 0xBB990201
    print("  Record: %d bytes, hash=%s" % (len(ha_record), fake_hash.hex()), flush=True)
    ok, rc = add_record(bb, desk_ch, table_cmd, HA_DB, 1, ha_uid, ha_record)
    print("  HA AddRecord: ok=%s rc=%d" % (ok, rc), flush=True)

    if ok:
        print("  *** HANDHELD AGENT RECORD ADDED! ***", flush=True)
        # Clean up
        ha_recs = get_rst(bb, desk_ch, table_cmd, HA_DB)
        for rec in ha_recs:
            if rec['uid'] == ha_uid:
                rc = delete_record(bb, desk_ch, table_cmd, HA_DB, rec['index'])
                print("  Cleaned up: rc=%d" % rc, flush=True)
                break
    else:
        # Try different record types
        for rtype in [0, 2, 3]:
            ok2, rc2 = add_record(bb, desk_ch, table_cmd, HA_DB, rtype, ha_uid + rtype, ha_record)
            print("  HA type=%d: ok=%s rc=%d" % (rtype, ok2, rc2), flush=True)
            if ok2:
                ha_recs = get_rst(bb, desk_ch, table_cmd, HA_DB)
                for rec in ha_recs:
                    if rec['uid'] == ha_uid + rtype:
                        delete_record(bb, desk_ch, table_cmd, HA_DB, rec['index'])
                break

    # ================================================================
    # Phase 2: Certificate Summary Data injection (DB 0x1d)
    # ================================================================
    print("\n=== Phase 2: Cert Summary Data AddRecord (DB 0x1d) ===", flush=True)
    CSD_DB = 0x1d

    # Read our TKS cert to get its SHA-1 fingerprint
    ca_der_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/test_ca/ca.der'
    if os.path.exists(ca_der_path):
        with open(ca_der_path, 'rb') as f:
            cert_der = f.read()
        cert_sha1 = hashlib.sha1(cert_der).digest()
        print("  CA cert SHA-1: %s" % cert_sha1.hex(), flush=True)

        # Certificate Summary Data record format: [0x7f=0x58][0x01=sha1]
        csd_record = make_field(0x7f, b'\x58') + make_field(0x01, cert_sha1)
        csd_uid = 0xBB990301
        ok, rc = add_record(bb, desk_ch, table_cmd, CSD_DB, 0, csd_uid, csd_record)
        print("  CSD AddRecord: ok=%s rc=%d" % (ok, rc), flush=True)
        if ok:
            print("  *** CERT SUMMARY ADDED! ***", flush=True)
            csd_recs = get_rst(bb, desk_ch, table_cmd, CSD_DB)
            for rec in csd_recs:
                if rec['uid'] == csd_uid:
                    delete_record(bb, desk_ch, table_cmd, CSD_DB, rec['index'])
                    print("  Cleaned up", flush=True)
                    break
    else:
        print("  CA cert not found, skipping", flush=True)

    # ================================================================
    # Phase 3: Try SetRecordByIndex on various DBs
    # ================================================================
    print("\n=== Phase 3: SetRecord tests ===", flush=True)

    # Try SetRecord on Key Store Options (DB 0x3c)
    # This has 1 record — if we can modify it, we might disable cert verification
    KSO_DB = 0x3c
    kso_recs = get_rst(bb, desk_ch, table_cmd, KSO_DB)
    if kso_recs:
        print("  KSO: %d records, first at idx=%d uid=0x%08x" % (
            len(kso_recs), kso_recs[0]['index'], kso_recs[0]['uid']), flush=True)

        # Try SetRecordByIndex (0x55)
        # First try with empty data to see if it's writable
        req = struct.pack('<BBB H B H',
            0x40, table_cmd, 0x55, KSO_DB, 0x00, kso_recs[0]['index'])
        # Include minimal data: just the existing record unmodified
        # Actually let's try writing a modified version that disables restrictions
        # KSO format: type=0x01[8], type=0x02[1], type=0x03[8], type=0x04[1], type=0x05[1]
        modified_kso = b''
        modified_kso += make_field(0x01, bytes(8))      # zeros
        modified_kso += make_field(0x02, b'\x00')       # disable = 0
        modified_kso += make_field(0x03, bytes(8))      # zeros
        modified_kso += make_field(0x04, b'\x00')       # disable = 0
        modified_kso += make_field(0x05, b'\x00')       # disable = 0

        bb.tx(barry_frame(desk_ch, req + modified_kso))
        for _ in range(30):
            r = bb.rx(5000)
            if r is None: break
            if bb.auto_seq(r): continue
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == desk_ch and len(r) > 4:
                payload = r[4:]
                if payload[0] == 0x41:
                    rc = payload[2] if len(payload) > 2 else -1
                    print("  KSO SetRecord: rc=%d %s" % (rc, "OK" if rc == 0 else "DENIED"), flush=True)
                    break

    # Try SetRecord on Firewall Options (DB 0x2f)
    FW_DB = 0x2f
    fw_recs = get_rst(bb, desk_ch, table_cmd, FW_DB)
    if fw_recs:
        print("  FW: %d records, first at idx=%d uid=0x%08x" % (
            len(fw_recs), fw_recs[0]['index'], fw_recs[0]['uid']), flush=True)

        # Firewall with everything allowed
        fw_data = make_field(0x01, struct.pack('<I', 0xFFFFFFFF))  # allow all
        req = struct.pack('<BBB H B H',
            0x40, table_cmd, 0x55, FW_DB, 0x00, fw_recs[0]['index'])
        bb.tx(barry_frame(desk_ch, req + fw_data))
        for _ in range(30):
            r = bb.rx(5000)
            if r is None: break
            if bb.auto_seq(r): continue
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == desk_ch and len(r) > 4:
                payload = r[4:]
                if payload[0] == 0x41:
                    rc = payload[2] if len(payload) > 2 else -1
                    print("  FW SetRecord: rc=%d %s" % (rc, "OK" if rc == 0 else "DENIED"), flush=True)
                    break

    # Try SetRecord on Options (DB 0x4e)
    OPT_DB = 0x4e
    opt_recs = get_rst(bb, desk_ch, table_cmd, OPT_DB)
    if opt_recs:
        print("  Options: %d records" % len(opt_recs), flush=True)
        # Try to set first record
        req = struct.pack('<BBB H B H',
            0x40, table_cmd, 0x55, OPT_DB, 0x00, opt_recs[0]['index'])
        opt_data = make_field(0x01, b'\x00\x00\x00\x00')
        bb.tx(barry_frame(desk_ch, req + opt_data))
        for _ in range(30):
            r = bb.rx(5000)
            if r is None: break
            if bb.auto_seq(r): continue
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == desk_ch and len(r) > 4:
                payload = r[4:]
                if payload[0] == 0x41:
                    rc = payload[2] if len(payload) > 2 else -1
                    print("  Options SetRecord: rc=%d %s" % (rc, "OK" if rc == 0 else "DENIED"), flush=True)
                    break

    # Try SetRecord on Parental Controls (DB 0x53)
    PC_DB = 0x53
    pc_recs = get_rst(bb, desk_ch, table_cmd, PC_DB)
    if pc_recs:
        print("  Parental Controls: %d records" % len(pc_recs), flush=True)
        req = struct.pack('<BBB H B H',
            0x40, table_cmd, 0x55, PC_DB, 0x00, pc_recs[0]['index'])
        # Try setting all permissions to allow
        pc_data = make_field(0x01, b'\xFF\xFF\xFF\xFF')
        bb.tx(barry_frame(desk_ch, req + pc_data))
        for _ in range(30):
            r = bb.rx(5000)
            if r is None: break
            if bb.auto_seq(r): continue
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == desk_ch and len(r) > 4:
                payload = r[4:]
                if payload[0] == 0x41:
                    rc = payload[2] if len(payload) > 2 else -1
                    print("  PC SetRecord: rc=%d %s" % (rc, "OK" if rc == 0 else "DENIED"), flush=True)
                    break

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
