#!/usr/bin/env python3 -Iu
"""Explore Desktop channel databases: DBDB listing, Service Book, Device Options.
Read-only except for cleanup of duplicate TKS records.
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82

seq_ctr = [0]
def next_seq():
    s = seq_ctr[0]; seq_ctr[0] = (s + 1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    return struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, next_seq()) + pl

def barry_frame(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

class BB:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev: sys.exit("No BB device")
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface): self.dev.detach_kernel_driver(iface)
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
            self.tx(build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
            return True
        return False

    def drain(self, t=1000):
        while True:
            r = self.rx(t)
            if r is None: break
            self.auto_seq(r)
            t = 300


def negotiate_and_open_desktop(bb):
    bb.drain()
    seq_ctr[0] = 0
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
    bb.drain(500)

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

    seq_ctr[0] = 0
    padded = ('RIM Desktop' + '\x00' * 16)[:16].encode('ascii')
    bb.tx(build_cp(7, 0xFF, pl=padded))
    desk_ch = None
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 8:
            desk_ch = r[5]; break

    if desk_ch is None: sys.exit("Desktop mode failed")
    bb.tx(build_cp(0x0A, desk_ch, pl=struct.pack('<I', 0x00031000)))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[4] == 0x10: break
    bb.drain(1000)
    return desk_ch


def send_next_record(bb, desk_ch, table_cmd):
    bb.tx(barry_frame(desk_ch, struct.pack('BBB', 0x41, table_cmd, 0x00)))


def load_command_table(bb, desk_ch):
    bb.tx(barry_frame(desk_ch, bytes([0x06, 0x00, 0x0A, 0x00, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00])))
    entries = {}
    for round_num in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock != desk_ch or len(r) <= 4: continue
        payload = r[4:]
        cmd = payload[0] if payload else 0
        if cmd == 0x40 and len(payload) > 3:
            data = payload[3:]
            pos = 0
            while pos < len(data):
                if pos + 2 > len(data): break
                name_len = data[pos]
                code = data[pos + 1]
                if pos + 2 + name_len > len(data): break
                name = data[pos+2:pos+2+name_len].decode('ascii', errors='replace')
                entries[name] = code
                pos += 2 + name_len
            send_next_record(bb, desk_ch, 0x00)
        elif cmd == 0x41:
            break
    return entries


def raw_db_request(bb, desk_ch, payload):
    bb.tx(barry_frame(desk_ch, payload))
    responses = []
    for _ in range(200):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock != desk_ch or len(r) <= 4: continue
        pkt = r[4:]
        cmd = pkt[0] if pkt else 0
        if cmd == 0x40:
            responses.append(pkt[3:])
            send_next_record(bb, desk_ch, pkt[1] if len(pkt) > 1 else 0)
        elif cmd == 0x60:
            responses.append(pkt[3:])
            send_next_record(bb, desk_ch, pkt[1] if len(pkt) > 1 else 0)
        elif cmd == 0x41:
            rc = pkt[2] if len(pkt) > 2 else 0
            responses.append(('DONE', rc))
            break
    return responses


def main():
    print("Desktop Channel Explorer", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    print("Negotiating...", flush=True)
    desk_ch = negotiate_and_open_desktop(bb)
    print("  Desktop ch=%d" % desk_ch, flush=True)

    ct = load_command_table(bb, desk_ch)
    print("\n  Command table:", flush=True)
    for name, code in sorted(ct.items(), key=lambda x: x[1]):
        print("    0x%02x '%s'" % (code, name), flush=True)

    table_cmd = ct.get('Database Access', 1)

    # Phase 1: Get DBDB (database directory)
    print("\n=== DBDB (Database Directory) ===", flush=True)
    # Format: [0x40][tableCmd][0x4A][0x00 0x00 0x00 0x00]
    dbdb_req = struct.pack('BBB', 0x40, table_cmd, 0x4A) + b'\x00\x00\x00\x00'
    resps = raw_db_request(bb, desk_ch, dbdb_req)
    db_data = b''
    for resp in resps:
        if isinstance(resp, tuple):
            print("  DONE rc=%d" % resp[1], flush=True)
        else:
            db_data += resp

    if db_data:
        print("  DBDB: %d bytes" % len(db_data), flush=True)
        # Parse: each entry is [recordCount u16 LE][unknown u16 LE][dbId u16 LE][flags u8][name[n] null-terminated]
        # Actually, Barry DatabaseDatabase::ParseField uses CommonField
        pos = 0
        db_entries = []
        while pos + 3 <= len(db_data):
            fsize = struct.unpack_from('<H', db_data, pos)[0]
            ftype = db_data[pos + 2]
            if fsize == 0 or pos + 3 + fsize > len(db_data):
                break
            fdata = db_data[pos+3:pos+3+fsize]
            if len(fdata) >= 7:
                num_recs = struct.unpack_from('<H', fdata, 0)[0]
                db_id = struct.unpack_from('<H', fdata, 4)[0]
                name_bytes = fdata[7:]
                name = name_bytes.split(b'\x00')[0].decode('ascii', errors='replace')
                db_entries.append((db_id, name, num_recs))
                print("    db=0x%04x %-30s records=%d" % (db_id, name, num_recs), flush=True)
            else:
                print("    raw field type=0x%02x: %s" % (ftype, fdata.hex()), flush=True)
            pos += 3 + fsize

        print("  Total: %d databases" % len(db_entries), flush=True)

    # Phase 2: Try Service Book RST
    sb_cmd = ct.get('Service Book', 3)
    print("\n=== Service Book (tableCmd=0x%02x) ===", flush=True)
    # Get RST for a known Service Book DB ID — try common ones
    # Service Book is typically accessed via its own table command, not db ID
    # The Service Book mode uses a different set of operations
    # Let's try to read using the SB table command directly

    # Try DBDB via Service Book table command
    print("  DBDB via Service Book:", flush=True)
    sb_dbdb = struct.pack('BBB', 0x40, sb_cmd, 0x4A) + b'\x00\x00\x00\x00'
    sb_resps = raw_db_request(bb, desk_ch, sb_dbdb)
    for resp in sb_resps:
        if isinstance(resp, tuple):
            print("    DONE rc=%d" % resp[1], flush=True)
        else:
            pos = 0
            while pos + 3 <= len(resp):
                fsize = struct.unpack_from('<H', resp, pos)[0]
                ftype = resp[pos + 2]
                if fsize == 0 or pos + 3 + fsize > len(resp): break
                fdata = resp[pos+3:pos+3+fsize]
                if len(fdata) >= 7:
                    num_recs = struct.unpack_from('<H', fdata, 0)[0]
                    db_id = struct.unpack_from('<H', fdata, 4)[0]
                    name_bytes = fdata[7:]
                    name = name_bytes.split(b'\x00')[0].decode('ascii', errors='replace')
                    print("    db=0x%04x %-30s records=%d" % (db_id, name, num_recs), flush=True)
                pos += 3 + fsize

    # Phase 3: TKS cleanup — count how many records we added
    print("\n=== TKS Record Count ===", flush=True)
    rst_req = struct.pack('BBBHB', 0x40, table_cmd, 0x53, 0x007d, 0x00)
    rst_resps = raw_db_request(bb, desk_ch, rst_req)
    tks_count = 0
    our_uids = []
    for resp in rst_resps:
        if isinstance(resp, tuple):
            continue
        # Parse RST
        if len(resp) >= 6:
            count = struct.unpack_from('<H', resp, 2)[0]
            tks_count = count
            entries = resp[6:]
            for i in range(0, len(entries) - 11, 12):
                rectype, idx, uid, flags = struct.unpack_from('>BHI', entries, i)
                dirty = entries[i + 7]
                if uid >= 0xBB990000:
                    our_uids.append((idx, uid))
                    print("  OUR record: idx=%d uid=0x%08x" % (idx, uid), flush=True)
    print("  Total TKS records: %d (ours: %d)" % (tks_count, len(our_uids)), flush=True)

    # Delete duplicates if we have too many (keep only the X509 one)
    if len(our_uids) > 1:
        print("\n  Cleaning up duplicate TKS records:", flush=True)
        for idx, uid in our_uids:
            if uid == 0xBB990003:
                print("    KEEP idx=%d uid=0x%08x (X509 cert)" % (idx, uid), flush=True)
            else:
                print("    DELETE idx=%d uid=0x%08x" % (idx, uid), flush=True)
                del_req = struct.pack('BBB', 0x40, table_cmd, 0x52) + \
                          struct.pack('>H', idx) + struct.pack('>I', uid)
                del_resps = raw_db_request(bb, desk_ch, del_req)
                for dr in del_resps:
                    if isinstance(dr, tuple):
                        print("      rc=%d %s" % (dr[1], "OK" if dr[1] == 0 else "FAIL"), flush=True)

    # AppPerms count
    print("\n=== AppPerms Record Count ===", flush=True)
    ap_rst_req = struct.pack('BBBHB', 0x40, table_cmd, 0x53, 0x0007, 0x00)
    ap_resps = raw_db_request(bb, desk_ch, ap_rst_req)
    for resp in ap_resps:
        if isinstance(resp, tuple):
            continue
        if len(resp) >= 6:
            count = struct.unpack_from('<H', resp, 2)[0]
            print("  Total AppPerms records: %d" % count, flush=True)
            entries = resp[6:]
            for i in range(0, len(entries) - 11, 12):
                rectype, idx, uid, flags = struct.unpack_from('>BHI', entries, i)
                print("    idx=%d uid=0x%08x type=%d flags=0x%02x" % (idx, uid, rectype, flags), flush=True)

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
