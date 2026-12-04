#!/usr/bin/env python3 -Iu
"""Test AddRecord on specific security-relevant databases by ID.
The full DBDB scan was truncated; test the interesting ones directly.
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

def try_add_delete(bb, desk_ch, table_cmd, db_id, db_name, data=b''):
    uid = 0xBB99FE00 | (db_id & 0xFF)
    hdr = struct.pack('<BBB H B I B', 0x40, table_cmd, 0x41, db_id, 0, uid, 0x01)
    bb.tx(barry_frame(desk_ch, hdr + data))
    rc = -99
    for _ in range(30):
        r = bb.rx(3000)
        if r is None: break
        if bb.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desk_ch and len(r) > 4:
            payload = r[4:]
            if payload[0] == 0x41:
                rc = payload[2] if len(payload) > 2 else -1
                break

    status = "WRITABLE" if rc == 0 else "DENIED rc=%d" % rc
    print("  0x%04x %-40s %s" % (db_id, db_name, status), flush=True)

    if rc == 0:
        # Try to find and delete our test record
        req = struct.pack('<BBB H', 0x40, table_cmd, 0x53, db_id)
        bb.tx(barry_frame(desk_ch, req))
        all_entries = b''
        for _ in range(100):
            r = bb.rx(3000)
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
        pos = 0
        while pos + 12 <= len(all_entries):
            rec_uid = struct.unpack_from('>I', all_entries, pos + 3)[0]
            if rec_uid == uid:
                idx = struct.unpack_from('>H', all_entries, pos + 1)[0]
                del_req = struct.pack('<BBB H', 0x40, table_cmd, 0x52, db_id) + struct.pack('>H', idx)
                bb.tx(barry_frame(desk_ch, del_req))
                for _ in range(30):
                    r = bb.rx(3000)
                    if r is None: break
                    if bb.auto_seq(r): continue
                    sock2 = r[0] | (r[1] << 8) if len(r) >= 4 else -1
                    if sock2 == desk_ch and len(r) > 4:
                        if r[4:][0] == 0x41: break
                break
            pos += 12

    return rc


def main():
    print("Targeted Database Write Tests", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    desk_ch = negotiate_and_open_desktop(bb)
    table_cmd = load_command_table(bb, desk_ch)
    print("Desktop ch=%d\n" % desk_ch, flush=True)

    # Test specific security-relevant databases
    targets = [
        (0x1f, "Code Module Group Properties"),
        (0x20, "Configuration Channel"),
        (0x21, "Configuration Channel - All"),
        (0x22, "Content Store"),
        (0x23, "Content Store - All"),
        (0x24, "Content Store Options"),
        (0x25, "DCME"),
        (0x26, "Device Options"),
        (0x27, "Device Software Options"),
        (0x28, "Display App Drawer Options"),
        (0x29, "Display Screen Options"),
        (0x2a, "DTLS Properties"),
        (0x2b, "EAP Options"),
        (0x2c, "Email Account Data"),
        (0x2d, "Event Logger"),
        (0x2e, "File System"),
        (0x2f, "Firewall Options"),
        (0x30, "Flash Storage"),
        (0x31, "Global Address Lookup Cache"),
        (0x32, "GS Connections"),
        (0x33, "GSM/GPRS Phone"),
        (0x34, "Handheld Agent"),
        (0x35, "Handheld Agent Options"),
        (0x36, "Handheld Key Store"),
        (0x37, "Handheld Key Store - Enc"),
        (0x38, "Home Screen"),
        (0x39, "HTTP Authentication"),
        (0x3a, "Input Method Options"),
        (0x3b, "Intrinsic Key Store"),
        (0x3c, "Key Store Options"),
        (0x3d, "KeyStoreManager"),
        (0x3e, "Locale"),
        (0x3f, "MDS Service Connection"),
        (0x40, "Memo Pad"),
        (0x41, "Messages"),
        (0x42, "Messages - All"),
        (0x43, "Messages - MMS"),
        (0x44, "Messages - SMS"),
        (0x45, "MMS Options"),
        (0x46, "Music Options"),
        (0x47, "Networking"),
        (0x48, "OCSP Cache"),
        (0x49, "OCSP Options"),
        (0x4a, "OTASync Account Data"),
        (0x4b, "OTASync Email Mapping"),
        (0x4c, "OTASync Status Data"),
        (0x4d, "OTASync Timeline Mapping"),
        (0x4e, "Options"),
        (0x4f, "PGP Key Store"),
        (0x50, "PGP Key Store - Enc"),
        (0x51, "Phone Call Logs"),
        (0x52, "Phone Options"),
        (0x53, "Parental Controls"),
        (0x54, "Ringtone Sounds"),
        (0x55, "Runtime Objects"),
        (0x56, "Runtime Perms"),
        (0x57, "Runtime Perms IPC"),
        (0x58, "SMIME Options"),
        (0x59, "Policy"),
        (0x5a, "Profiles"),
        (0x5b, "Profiles - Sounds"),
        (0x5c, "Push Registrations"),
        (0x5d, "Push Registrations - System"),
        (0x5e, "Quick Compose"),
        (0x5f, "Quick Search Options"),
        (0x60, "Random Pool"),
        (0x61, "Rijndael Encrypted File"),
        (0x62, "Service Book"),
        (0x63, "SMS Options"),
        (0x64, "Spell Check Options"),
        (0x65, "SQLite Keys"),
        (0x66, "SQLite PKIX Cache"),
        (0x67, "SRP Private Key"),
        (0x68, "SCEP Options"),
        (0x69, "Secure Cert Data"),
        (0x6a, "Secure Cert Hashes"),
        (0x6b, "Secure Credentials"),
        (0x6c, "Secure Storage"),
        (0x6d, "Service Book"),
        (0x6e, "Tasks"),
        (0x6f, "Tasks - All"),
        (0x70, "Theme Data"),
        (0x71, "Time Management Options"),
        (0x72, "Transport Options"),
        (0x73, "UDID"),
        (0x74, "User Authenticator Options"),
        (0x75, "Video Camera Options"),
        (0x76, "VPN Options"),
        (0x77, "WLAN CC Options"),
        (0x78, "WLAN Options"),
        (0x79, "WLAN Options - Saved"),
        (0x7a, "Word Substitution"),
        (0x7b, "Word Substitution - All"),
    ]

    # Skip already tested
    skip = {0x34, 0x1d, 0x07, 0x59, 0x7d}

    for db_id, db_name in targets:
        if db_id in skip: continue
        try_add_delete(bb, desk_ch, table_cmd, db_id, db_name)

    bb.drain(1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
