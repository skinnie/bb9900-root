#!/usr/bin/env python3 -Iu
"""Desktop channel muxer tool — read/write BB databases via Database Access.

BREAKTHROUGH: The Desktop channel (not Bypass!) has a rich muxer with real sub-channels.
Protocol decoded from desktopmanager.pcap Windows capture.

Muxer framing:
  0x40 [sub_ch] [cmd/data...]  = single-packet message
  0x60 [sub_ch] [cmd/data...]  = continuation packet
  0x41 [sub_ch] 00             = ACK (must send after receiving data)

Sub-channels (from INFO_REPLY 0204):
  0: muxer control
  1: Database Access
  2: Service Book
  3: Device Options

Database Access commands (from pcap):
  0x56 = VERSION (reply: 2 bytes)
  0x57 = CAPABILITY (reply: 2 bytes)
  0x4a = DB_LIST (reply: multi-packet list)
  0x49 = CONFIG (params: 7 bytes)
  0x53 = RECORD_DUMP (params: db_index u16) — read all records
  0x50 = DEV_INFO_QUERY (params: db_index u16 + record_id u16)
  0x4f = DEV_INFO_REPLY (from device)
  0x41 = SET_RECORD (params: db_index u16 + flags + unique_id + type + data)
  0x43 = CLEAR_DATABASE (params: db_index u16)

Security-relevant database indices (from pcap db list):
  39 (0x27) = Device Options
  89 (0x59) = Policy
   8 (0x08) = Application Permissions
  48 (0x30) = Firewall Options
  54 (0x36) = Handheld Configuration
  55 (0x37) = Handheld Key Store
 125 (0x7D) = Trusted Key Store
  32 (0x20) = Code Module Group Properties
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82
seq = [0]

SECURITY_DBS = {
    39: "Device Options",
    89: "Policy",
     8: "Application Permissions",
    48: "Firewall Options",
    54: "Handheld Configuration",
    55: "Handheld Key Store",
   125: "Trusted Key Store",
    32: "Code Module Group Properties",
}

def next_seq():
    s = seq[0]; seq[0] = (s + 1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    s = next_seq()
    return struct.pack('<BBHBBBB', 0, 0, 8 + len(pl), op, ch, fl, s) + pl

def barry_pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def tx(dev, data, label=""):
    if label:
        print("  -> %s [%dB]: %s" % (label, len(data), data.hex()[:80]), flush=True)
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, t=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=t))
    except usb.core.USBTimeoutError: return None
    except usb.core.USBError as e:
        print("  USB err: %s" % e, flush=True)
        return None

def auto_seq(dev, r):
    if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
        tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
        return True
    return False

def drain(dev, t=1000):
    while rx(dev, t): t = 300

def recv_all(dev, desktop_ch, timeout=5000, max_reads=200):
    """Receive all data on the desktop channel, collecting muxer packets."""
    results = []
    for i in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        if auto_seq(dev, r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desktop_ch and len(r) > 4:
            data = r[4:]
            results.append(data)
            if len(data) > 2:
                frame = data[0]
                sub = data[1]
                fl = {0x40: 'S', 0x60: 'C', 0x41: 'A'}.get(frame, '?')
                if fl != 'C':  # don't spam continuation packets
                    asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[2:50])
                    print("  <- [%s] sub=%d [%dB] %s |%s|" % (fl, sub, len(data)-2, data[2:50].hex(), asc), flush=True)
        elif sock == 0:
            pass
        timeout = 2000
    return results

def muxer_ack(dev, desktop_ch):
    tx(dev, barry_pkt(desktop_ch, b'\x41\x00\x00'), "ACK")

def muxer_cmd(dev, desktop_ch, sub_ch, cmd_data, label="", quiet=False):
    """Send a muxer command on a sub-channel and collect the response."""
    pkt = bytes([0x40, sub_ch]) + cmd_data
    tx(dev, barry_pkt(desktop_ch, pkt), label)
    results = recv_all(dev, desktop_ch, 5000, 200)
    muxer_ack(dev, desktop_ch)
    for _ in range(5):
        r = rx(dev, 2000)
        if r is None: break
        if auto_seq(dev, r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == desktop_ch and len(r) > 4:
            data = r[4:]
            if data[0] == 0x41:
                break
    return results

def reassemble_muxer_data(results, sub_ch):
    """Reassemble multi-packet muxer response data from a sub-channel."""
    data = bytearray()
    for r in results:
        if len(r) < 3: continue
        frame = r[0]
        sub = r[1]
        if sub != sub_ch: continue
        if frame in (0x40, 0x60):
            data.extend(r[2:])
    return bytes(data)


def barry_handshake(dev):
    drain(dev)
    tx(dev, struct.pack('<HH', 0, 16) + struct.pack('BBBB', 1, 0xFF, 0, 0) + os.urandom(8), "ECHO")
    seq[0] = 1
    for _ in range(5):
        r = rx(dev, 3000)
        if r and len(r) >= 8 and r[4] == 0x02: break

    attrs = [
        (0x01, 0x14), (0x04, 0x08), (0x05, 0x04), (0x06, 0x04),
        (0x07, 0x04), (0x08, 0x04), (0x0A, 0x04), (0x0B, 0x04),
        (0x0C, 0x02), (0x02, 0x07D0), (0x03, 0x07D0),
        (0x0D, 0x08), (0x0F, 0x0F), (0x10, 0x01), (0x11, 0x04),
    ]
    for atype, bsize in attrs:
        tx(dev, build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = rx(dev, 3000)
            if r is None: break
            if len(r) >= 8 and r[4] == 0x06: break
    drain(dev, 500)

    tx(dev, build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)), "RESET_MODE2")
    for _ in range(5):
        r = rx(dev, 3000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x1C: break
    drain(dev, 500)

    tx(dev, build_cp(5, 0xFF, pl=struct.pack('<HH', 4, 0x11)))
    for _ in range(5):
        r = rx(dev, 3000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x06: break
    drain(dev, 500)


def open_desktop(dev):
    tx(dev, build_cp(7, 0xFF, pl=b'RIM Desktop\x00\x00\x00\x00\x00'), "SELECT Desktop")
    desktop_ch = None
    for _ in range(15):
        r = rx(dev, 5000)
        if r is None: break
        if auto_seq(dev, r): continue
        if len(r) >= 8 and r[4] == 0x08:
            desktop_ch = r[5]
            break
        elif len(r) >= 8 and r[4] == 0x09:
            print("  Desktop: MODE_SELECTED (busy/rejected)", flush=True)
            return None
    if desktop_ch is None:
        print("  Desktop: no reply", flush=True)
        return None

    tx(dev, build_cp(0x0A, desktop_ch), "OPEN_SOCKET")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if auto_seq(dev, r): continue
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)
    return desktop_ch


def setup_db_access(dev, desktop_ch, db_sub):
    """Do the version+capability handshake on the Database Access sub-channel."""
    print("  Version handshake...", flush=True)
    muxer_cmd(dev, desktop_ch, db_sub, bytes([0x56]), "DB version")
    muxer_cmd(dev, desktop_ch, db_sub, bytes([0x57]), "DB capability")


def read_database(dev, desktop_ch, db_sub, db_index, name=""):
    """Read all records from a database via 0x53 RECORD_DUMP."""
    label = "DB read %s (db %d)" % (name, db_index)
    print("\n  --- %s ---" % label, flush=True)
    results = muxer_cmd(dev, desktop_ch, db_sub,
                        bytes([0x53]) + struct.pack('<H', db_index),
                        label)
    raw = reassemble_muxer_data(results, db_sub)
    if raw and raw[0] == 0x53:
        raw = raw[1:]  # strip command echo
    print("  Got %d bytes of record data" % len(raw), flush=True)
    if raw:
        # Hex dump first 512 bytes
        for off in range(0, min(512, len(raw)), 32):
            chunk = raw[off:off+32]
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print("    %04x: %s |%s|" % (off, chunk.hex(), asc), flush=True)
        if len(raw) > 512:
            print("    ... (%d more bytes)" % (len(raw) - 512), flush=True)
    return raw


def query_device_info(dev, desktop_ch, db_sub, db_index, record_id):
    """Query device info for a specific record via 0x50."""
    results = muxer_cmd(dev, desktop_ch, db_sub,
                        bytes([0x50]) + struct.pack('<HH', db_index, record_id),
                        "DEV_INFO db=%d rec=0x%04x" % (db_index, record_id))
    raw = reassemble_muxer_data(results, db_sub)
    if raw and raw[0] == 0x4f:
        raw = raw[1:]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)
        print("  DevInfo reply [%dB]: %s |%s|" % (len(raw), raw[:80].hex(), asc[:60]), flush=True)
    return raw


def muxer_setup(dev, desktop_ch):
    """Do the muxer INFO exchange and return the sub-channel map."""
    print("=== Muxer INFO ===", flush=True)
    tx(dev, barry_pkt(desktop_ch, b'\x40\x00\x00\x01\x00\x00'), "INFO_REQ")
    results = recv_all(dev, desktop_ch, 5000, 20)

    info_reply = None
    for r in results:
        if len(r) >= 6 and r[0] == 0x40 and r[1] == 0x00 and r[2] == 0x00 and r[3] == 0x02:
            info_reply = r
            print("  INFO_REPLY: %s (expected 0204)" % r[4:].hex(), flush=True)
            break

    if info_reply is None:
        print("  No INFO_REPLY received!", flush=True)
        muxer_ack(dev, desktop_ch)
        drain(dev, 2000)
        return {}

    print("\n=== ACK → Sub-channel list ===", flush=True)
    muxer_ack(dev, desktop_ch)
    list_results = recv_all(dev, desktop_ch, 5000, 20)

    sub_channels = {}
    for r in list_results:
        if len(r) >= 4 and r[0] == 0x40 and r[1] == 0x00:
            entries = r[2:]
            off = 0
            while off + 2 <= len(entries):
                nlen = entries[off]
                sid = entries[off + 1]
                if nlen == 0 or off + 2 + nlen > len(entries): break
                name = entries[off + 2:off + 2 + nlen].decode('ascii', errors='replace')
                sub_channels[sid] = name
                print("  Sub-channel %d: '%s'" % (sid, name), flush=True)
                off += 2 + nlen

    muxer_ack(dev, desktop_ch)
    for _ in range(5):
        r = rx(dev, 2000)
        if r is None: break
        if auto_seq(dev, r): continue

    return sub_channels


def main():
    print("=== Desktop Channel Muxer Tool ===\n", flush=True)

    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev:
        sys.exit('No BB device (0x0FCA:0x8004)')
    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface): dev.detach_kernel_driver(iface)
        except: pass
    usb.util.claim_interface(dev, 0)

    print("--- Barry handshake ---", flush=True)
    barry_handshake(dev)

    print("\n--- Open Desktop ---", flush=True)
    desktop_ch = open_desktop(dev)
    if desktop_ch is None:
        sys.exit("Failed to open Desktop channel")
    print("Desktop channel: %d\n" % desktop_ch, flush=True)

    sub_channels = muxer_setup(dev, desktop_ch)
    if not sub_channels:
        sys.exit("No sub-channels")

    # Find Database Access sub-channel
    db_sub = None
    for sid, name in sub_channels.items():
        if 'Database' in name:
            db_sub = sid
            break
    if db_sub is None:
        sys.exit("No Database Access sub-channel")

    # DB version/capability handshake
    setup_db_access(dev, desktop_ch, db_sub)

    # Phase 1: Read all security-relevant databases
    print("\n" + "="*60, flush=True)
    print("=== PHASE 1: Reading security databases ===", flush=True)
    print("="*60, flush=True)

    db_dumps = {}
    for db_idx, db_name in sorted(SECURITY_DBS.items()):
        try:
            raw = read_database(dev, desktop_ch, db_sub, db_idx, db_name)
            db_dumps[db_idx] = raw
        except Exception as e:
            print("  ERROR reading %s: %s" % (db_name, e), flush=True)

    # Phase 2: Try Device Options muxer sub-channel (sub=3)
    opt_sub = None
    for sid, name in sub_channels.items():
        if 'Device' in name or 'Options' in name:
            opt_sub = sid
            break

    if opt_sub is not None:
        print("\n" + "="*60, flush=True)
        print("=== PHASE 2: Device Options sub-channel (sub=%d) ===" % opt_sub, flush=True)
        print("="*60, flush=True)

        # Probe with known commands
        for cmd_byte in [0x56, 0x57, 0x4a, 0x48, 0x49, 0x4b, 0x4c,
                         0x50, 0x51, 0x52, 0x53, 0x54, 0x55]:
            print("  cmd 0x%02x:" % cmd_byte, flush=True)
            muxer_cmd(dev, desktop_ch, opt_sub, bytes([cmd_byte]),
                      "Opt 0x%02x" % cmd_byte)

        # Try with payloads too
        for cmd_byte in [0x53, 0x50]:
            for db_idx in [39, 0, 1]:
                print("  cmd 0x%02x db=%d:" % (cmd_byte, db_idx), flush=True)
                muxer_cmd(dev, desktop_ch, opt_sub,
                          bytes([cmd_byte]) + struct.pack('<H', db_idx),
                          "Opt 0x%02x db=%d" % (cmd_byte, db_idx))

    # Phase 3: Query device info for security databases
    print("\n" + "="*60, flush=True)
    print("=== PHASE 3: Device info queries ===", flush=True)
    print("="*60, flush=True)

    for db_idx in [39, 89, 8, 48, 54]:
        db_name = SECURITY_DBS.get(db_idx, "db%d" % db_idx)
        raw = db_dumps.get(db_idx, b'')
        if raw:
            # Extract record IDs from the dump and query first few
            # Record entries in 0x53 response: [record_id u16] [data...]
            # Let's try querying with the first record
            first_rec = struct.unpack_from('<H', raw, 0)[0] if len(raw) >= 2 else 0
            print("\n  Device info for %s, first_rec=0x%04x:" % (db_name, first_rec), flush=True)
            query_device_info(dev, desktop_ch, db_sub, db_idx, first_rec)

    # Cleanup
    tx(dev, build_cp(0x0B, desktop_ch), "CLOSE")
    drain(dev, 1000)

    # Save dumps to files
    dump_dir = os.path.dirname(os.path.abspath(__file__))
    for db_idx, raw in db_dumps.items():
        if raw:
            fname = os.path.join(dump_dir, "db_%03d_%s.bin" % (db_idx, SECURITY_DBS.get(db_idx, "unknown").replace(" ", "_").lower()))
            with open(fname, 'wb') as f:
                f.write(raw)
            print("  Saved %s (%d bytes)" % (fname, len(raw)), flush=True)

    print("\n=== Done ===", flush=True)


if __name__ == '__main__':
    main()
