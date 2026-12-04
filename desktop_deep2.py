#!/usr/bin/env python3 -Iu
"""Deep explore: CMGP + HKS + RuntimeObjects + SRP + SecureStorage.

CMGP (0x1f): Module group metadata — can we change group types?
HKS (0x36): 95 certs, WRITABLE — different from TKS, could be signing certs.
RuntimeObjects (0x55): JVM runtime state.
SRP Private Key (0x67): BES relay key.
Secure Storage (0x6c): General secure data.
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
                if self.dev.is_kernel_driver_active(iface): self.dev.detach_kernel_driver(iface)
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
        records.append({'index': idx, 'type': rtype, 'uid': uid})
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

def set_record(bb, desk_ch, table_cmd, db_id, rectype, index, data):
    req = struct.pack('<BBB H B', 0x40, table_cmd, 0x55, db_id, rectype) + struct.pack('>H', index) + data
    bb.tx(barry_frame(desk_ch, req))
    for _ in range(30):
        r = bb.rx(5000)
        if r is None: return -99
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            if payload[0] == 0x41:
                return payload[2] if len(payload) > 2 else -1
    return -99

def parse_fields(data):
    fields = []
    pos = 0
    while pos + 3 <= len(data):
        fsize = struct.unpack_from('<H', data, pos)[0]
        ftype = data[pos + 2]
        if fsize == 0 or pos + 3 + fsize > len(data): break
        fields.append((ftype, data[pos+3:pos+3+fsize]))
        pos += 3 + fsize
    return fields

def make_field(ftype, data):
    return struct.pack('<H', len(data)) + bytes([ftype]) + data


def main():
    print("Deep Explore: CMGP + HKS + RuntimeObjects + SRP", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    desk_ch = negotiate_and_open_desktop(bb)
    table_cmd = load_command_table(bb, desk_ch)
    print("Desktop ch=%d\n" % desk_ch, flush=True)

    # ================================================================
    # Phase 1: Code Module Group Properties (0x1f)
    # ================================================================
    print("=== Phase 1: Code Module Group Properties (0x1f) ===", flush=True)
    CMGP_DB = 0x1f
    cmgp_recs = get_rst(bb, desk_ch, table_cmd, CMGP_DB)
    print("  %d records" % len(cmgp_recs), flush=True)

    for rec in cmgp_recs[:15]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, CMGP_DB, rec['index'])
        fields = parse_fields(data)
        gtype = ""
        gname = ""
        for ft, fd in fields:
            try:
                text = fd.decode('ascii').rstrip('\x00')
                if ft == 0x01: gtype = text
                elif ft == 0x02: gname = text
            except: pass
        print("  idx=%d uid=0x%08x GroupType='%s' Name='%s'" % (
            rec['index'], uid, gtype, gname), flush=True)

    # Try SetRecord on CMGP
    if cmgp_recs:
        first = cmgp_recs[0]
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, CMGP_DB, first['index'])
        rc = set_record(bb, desk_ch, table_cmd, CMGP_DB, first['type'], first['index'], data)
        print("\n  SetRecord (unchanged): rc=%d %s" % (rc, "OK" if rc == 0 else "DENIED"), flush=True)

    # ================================================================
    # Phase 2: Handheld Key Store (0x36)
    # ================================================================
    print("\n=== Phase 2: Handheld Key Store (0x36) ===", flush=True)
    HKS_DB = 0x36
    hks_recs = get_rst(bb, desk_ch, table_cmd, HKS_DB)
    print("  %d records" % len(hks_recs), flush=True)

    for rec in hks_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, HKS_DB, rec['index'])
        fields = parse_fields(data)
        cert_name = ""
        for ft, fd in fields:
            if ft == 0x03:
                try: cert_name = fd.decode('ascii').rstrip('\x00')
                except: pass
        print("  idx=%d uid=0x%08x '%s' nfields=%d datalen=%d" % (
            rec['index'], uid, cert_name[:40], len(fields), len(data)), flush=True)
        for ft, fd in fields:
            try:
                text = fd.decode('ascii')
                if all(32 <= b < 127 or b == 0 for b in fd):
                    print("      0x%02x [%d] '%s'" % (ft, len(fd), text[:40].rstrip('\x00')), flush=True)
                    continue
            except: pass
            print("      0x%02x [%d] %s" % (ft, len(fd), fd[:20].hex()), flush=True)

    # SetRecord on HKS
    if hks_recs:
        first = hks_recs[0]
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, HKS_DB, first['index'])
        rc = set_record(bb, desk_ch, table_cmd, HKS_DB, first['type'], first['index'], data)
        print("\n  SetRecord (unchanged): rc=%d %s" % (rc, "OK" if rc == 0 else "DENIED"), flush=True)

    # ================================================================
    # Phase 3: Runtime Objects (0x55)
    # ================================================================
    print("\n=== Phase 3: Runtime Objects (0x55) ===", flush=True)
    RO_DB = 0x55
    ro_recs = get_rst(bb, desk_ch, table_cmd, RO_DB)
    print("  %d records" % len(ro_recs), flush=True)
    for rec in ro_recs[:5]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, RO_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            fields = parse_fields(data)
            for ft, fd in fields[:5]:
                try:
                    text = fd.decode('ascii')
                    if all(32 <= b < 127 or b == 0 for b in fd):
                        print("      0x%02x [%d] '%s'" % (ft, len(fd), text[:50].rstrip('\x00')), flush=True)
                        continue
                except: pass
                print("      0x%02x [%d] %s" % (ft, len(fd), fd[:24].hex()), flush=True)

    # ================================================================
    # Phase 4: SRP Private Key (0x67)
    # ================================================================
    print("\n=== Phase 4: SRP Private Key (0x67) ===", flush=True)
    SRP_DB = 0x67
    srp_recs = get_rst(bb, desk_ch, table_cmd, SRP_DB)
    print("  %d records" % len(srp_recs), flush=True)
    for rec in srp_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, SRP_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            fields = parse_fields(data)
            for ft, fd in fields[:5]:
                print("      0x%02x [%d] %s" % (ft, len(fd), fd[:20].hex()), flush=True)

    # ================================================================
    # Phase 5: Secure Storage (0x6c)
    # ================================================================
    print("\n=== Phase 5: Secure Storage (0x6c) ===", flush=True)
    SS_DB = 0x6c
    ss_recs = get_rst(bb, desk_ch, table_cmd, SS_DB)
    print("  %d records" % len(ss_recs), flush=True)
    for rec in ss_recs[:5]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, SS_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            fields = parse_fields(data)
            for ft, fd in fields[:4]:
                try:
                    text = fd.decode('ascii')
                    if all(32 <= b < 127 or b == 0 for b in fd):
                        print("      0x%02x [%d] '%s'" % (ft, len(fd), text[:40].rstrip('\x00')), flush=True)
                        continue
                except: pass
                print("      0x%02x [%d] %s" % (ft, len(fd), fd[:20].hex()), flush=True)

    # ================================================================
    # Phase 6: Device Software Options (0x27)
    # ================================================================
    print("\n=== Phase 6: Device Software Options (0x27) ===", flush=True)
    DSO_DB = 0x27
    dso_recs = get_rst(bb, desk_ch, table_cmd, DSO_DB)
    print("  %d records" % len(dso_recs), flush=True)
    for rec in dso_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, table_cmd, DSO_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            fields = parse_fields(data)
            for ft, fd in fields[:8]:
                try:
                    text = fd.decode('ascii')
                    if all(32 <= b < 127 or b == 0 for b in fd):
                        print("      0x%02x [%d] '%s'" % (ft, len(fd), text[:60].rstrip('\x00')), flush=True)
                        continue
                except: pass
                print("      0x%02x [%d] %s" % (ft, len(fd), fd[:24].hex()), flush=True)

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
