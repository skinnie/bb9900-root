#!/usr/bin/env python3 -Iu
"""Explore Policy record format and Service Book via its own table command.

Policy DB (0x59) now has our injected record. Read it back to verify.
Then explore what real policy fields look like (from BES documentation).
Try adding proper IT Policy fields that might disable code signing checks.

Also try Service Book via tableCmd=0x03 (its own command table entry).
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


def hexdump(data, max_bytes=128):
    for off in range(0, min(len(data), max_bytes), 32):
        chunk = data[off:off+32]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print("    %04x: %-64s |%s|" % (off, chunk.hex(), asc), flush=True)


def main():
    print("Policy & Service Book Explorer", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    print("Negotiating...", flush=True)
    desk_ch = negotiate_and_open_desktop(bb)
    print("  Desktop ch=%d" % desk_ch, flush=True)

    ct = load_command_table(bb, desk_ch)
    print("  Command table:", flush=True)
    for name, code in sorted(ct.items(), key=lambda x: x[1]):
        print("    0x%02x '%s'" % (code, name), flush=True)

    db_cmd = ct.get('Database Access', 1)
    sb_cmd = ct.get('Service Book', 3)

    # ================================================================
    # Phase 1: Verify our Policy record was saved
    # ================================================================
    print("\n=== Phase 1: Policy DB (0x59) via DB Access ===", flush=True)
    POLICY_DB = 0x59
    pol_recs = get_rst(bb, desk_ch, db_cmd, POLICY_DB)
    print("  %d Policy records" % len(pol_recs), flush=True)
    for rec in pol_recs:
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, POLICY_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        hexdump(data)

    # Clean up our test policy record
    if pol_recs:
        for rec in pol_recs:
            if rec['uid'] == 0xBB990100:
                rc = delete_record(bb, desk_ch, db_cmd, POLICY_DB, rec['index'])
                print("  Deleted test policy: rc=%d" % rc, flush=True)

    # ================================================================
    # Phase 2: Try IT Policy format
    # ================================================================
    # BES IT Policies use a specific format: policy ID + setting values
    # Known policy IDs from BES documentation:
    #   - Allow Third Party Application Download: controls unsigned app installs
    #   - Application Control: per-app permissions override
    #   - Allow Third Party Apps: master switch
    #
    # IT Policy record format (from Barry r_saved_message.cc and BES docs):
    #   [CommonField entries with policy_id, type, value]
    #
    # Let's try common policy structures:

    print("\n=== Phase 2: IT Policy injection attempts ===", flush=True)

    # Attempt: build an IT Policy record that sets "Allow Third Party Apps" = true
    # Policy fields (from BES Knowledge Base):
    # Field 0x01: Policy name (string)
    # Field 0x02: Policy group (string)
    # Field 0x03: Policy value (varies)
    # Field 0x04: Policy ID (integer)

    # Try different record structures to see what's accepted
    attempts = [
        ("Minimal empty", b''),
        ("Single zero field", make_field(0x00, b'\x00')),
        ("Name+value", make_field(0x01, b'test\x00') + make_field(0x02, struct.pack('<I', 1))),
        ("IT Policy style",
            make_field(0xFF, struct.pack('<H', 1)) +  # version
            make_field(0x01, b'AllowThirdPartyApps\x00') +
            make_field(0x02, struct.pack('<I', 1)) +  # allow = 1
            make_field(0x03, struct.pack('<I', 0)) +  # no restrictions
            make_field(0x04, b'\x01')  # boolean type
        ),
    ]

    test_uid = 0xBB990101
    for name, data in attempts:
        ok, rc = add_record(bb, desk_ch, db_cmd, POLICY_DB, 0, test_uid, data)
        print("  '%s': ok=%s rc=%d" % (name, ok, rc), flush=True)
        if ok:
            # Read it back
            pol2 = get_rst(bb, desk_ch, db_cmd, POLICY_DB)
            for rec in pol2:
                if rec['uid'] == test_uid:
                    rtype, uid, rdata = get_record(bb, desk_ch, db_cmd, POLICY_DB, rec['index'])
                    print("    readback: %d bytes: %s" % (len(rdata), rdata.hex()[:60]), flush=True)
                    # Delete it for next test
                    delete_record(bb, desk_ch, db_cmd, POLICY_DB, rec['index'])
            test_uid += 1

    # ================================================================
    # Phase 3: Service Book via its own table command
    # ================================================================
    print("\n=== Phase 3: Service Book (tableCmd=0x%02x) ===" % sb_cmd, flush=True)

    # Try DBDB via Service Book command
    print("  DBDB via SB command:", flush=True)
    sb_dbdb_req = struct.pack('BBB', 0x40, sb_cmd, 0x4A)
    bb.tx(barry_frame(desk_ch, sb_dbdb_req))
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            print("    cmd=0x%02x len=%d data=%s" % (cmd, len(payload), payload[:40].hex()), flush=True)
            if cmd == 0x41: break
            elif cmd in (0x40, 0x60):
                send_next_record(bb, desk_ch)

    # Try RST via Service Book command for the Service Book DB
    SB_DB = 0x6d
    print("\n  RST via SB command for DB 0x6d:", flush=True)
    sb_rst_req = struct.pack('<BBB H B', 0x40, sb_cmd, 0x53, SB_DB, 0x00)
    bb.tx(barry_frame(desk_ch, sb_rst_req))
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            cmd = payload[0]
            print("    cmd=0x%02x len=%d data=%s" % (cmd, len(payload), payload[:60].hex()), flush=True)
            if cmd == 0x41: break
            elif cmd in (0x40, 0x60):
                send_next_record(bb, desk_ch)

    # Try reading Service Book records via DB Access (maybe the RST was successful earlier)
    print("\n  Service Book RST via DB Access:", flush=True)
    sb_recs = get_rst(bb, desk_ch, db_cmd, SB_DB)
    print("  %d records found" % len(sb_recs), flush=True)
    for rec in sb_recs[:5]:
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, SB_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            hexdump(data)

    # ================================================================
    # Phase 4: Explore Configuration Channel (0x20, 5 records)
    # ================================================================
    print("\n=== Phase 4: Configuration Channel (DB 0x20) ===", flush=True)
    CONFIG_DB = 0x20
    cfg_recs = get_rst(bb, desk_ch, db_cmd, CONFIG_DB)
    print("  %d records" % len(cfg_recs), flush=True)
    for rec in cfg_recs[:5]:
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, CONFIG_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            hexdump(data)

    # ================================================================
    # Phase 5: Code Module Group Properties (0x1f, 51 records)
    # These might reveal signing key info
    # ================================================================
    print("\n=== Phase 5: Code Module Group Properties (DB 0x1f) sample ===", flush=True)
    CMGP_DB = 0x1f
    cmgp_recs = get_rst(bb, desk_ch, db_cmd, CMGP_DB)
    print("  %d records" % len(cmgp_recs), flush=True)
    for rec in cmgp_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, CMGP_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            hexdump(data, 96)

    # ================================================================
    # Phase 6: Handheld Agent (0x34, 574 records) — sample first few
    # Might contain signing state / module list
    # ================================================================
    print("\n=== Phase 6: Handheld Agent (DB 0x34) sample ===", flush=True)
    HA_DB = 0x34
    ha_recs = get_rst(bb, desk_ch, db_cmd, HA_DB)
    print("  %d records" % len(ha_recs), flush=True)
    for rec in ha_recs[:3]:
        rtype, uid, data = get_record(bb, desk_ch, db_cmd, HA_DB, rec['index'])
        print("  idx=%d uid=0x%08x type=%d datalen=%d" % (rec['index'], uid, rtype, len(data)), flush=True)
        if data:
            hexdump(data, 64)

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
