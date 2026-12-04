#!/usr/bin/env python3 -Iu
"""Read-only NVS diagnostic dump via JL 0x78/0x79 and JAVADIAG 0x93.

No writes. No erases. Only reads to understand the NVS layout.
"""
import usb.core, usb.util, struct, sys, time, os, hashlib

EP_OUT = 0x02; EP_IN = 0x82

def find_dev():
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev: sys.exit('No BB device')
    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface): dev.detach_kernel_driver(iface)
        except: pass
    try: dev.set_configuration()
    except: pass
    usb.util.claim_interface(dev, 0)
    return dev

def tx(dev, data, label=""):
    if label: print("  -> [%s]" % label, flush=True)
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, timeout=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
    except usb.core.USBTimeoutError: return None
    except usb.core.USBError: return None

def drain(dev, timeout=1000):
    while rx(dev, timeout): timeout = 300

seq = [0]
def build_cp(op, ch=0xFF, fl=0, pl=b''):
    pkt = struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, seq[0]) + pl
    seq[0] = (seq[0] + 1) & 0xFF
    return pkt

def barry_handshake(dev):
    tx(dev, struct.pack('<HH', 0, 16) + struct.pack('BBBB', 1, 0xFF, 0, 0) + os.urandom(8), "ECHO")
    seq[0] = 1
    for _ in range(5):
        r = rx(dev, 3000)
        if r and len(r) >= 8 and r[4] == 0x02: break
    for atype, bsize in [(0x01,0x14),(0x04,0x08),(0x02,0x08),(0x05,0x04),(0x06,0x04),(0x07,0x04),(0x08,0x04)]:
        tx(dev, build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = rx(dev, 3000)
            if r is None: break
            if len(r) >= 8 and r[4] == 0x06: break
    drain(dev, 500)

def jl_frame(ch, data):
    return struct.pack('<HH', ch, 4 + len(data)) + data

def jl_recv_all(dev, ch, timeout=5000):
    pkts = []
    for _ in range(100):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == ch and len(r) > 4:
            pkts.append(r[4:])
        timeout = 2000
    return pkts

def open_jl(dev):
    barry_handshake(dev)
    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'), "JL")
    ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08: ch = r[5]; break
    if ch is None: sys.exit("JL mode failed")
    tx(dev, build_cp(0x0A, ch))
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)
    tx(dev, jl_frame(ch, b'\x64\x00\x00\x00'), "HELLO")
    drain(dev, 3000)
    return ch

def extract_data(pkts):
    """Extract payload data from JL response packets."""
    for pkt in pkts:
        if pkt[0] == 0x6E and len(pkt) > 4:
            return pkt[4:]
        if pkt[0] not in (0x64, 0x6E, 0x00):
            return pkt
    for pkt in pkts:
        if pkt[0] == 0x00 and len(pkt) > 4:
            return pkt
    return None


def main():
    print("Read-only NVS diagnostic dump", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    jl_ch = open_jl(dev)
    print("  JL ch=%d\n" % jl_ch, flush=True)

    # 1. BootROM Metrics (0x79) — NVS property table
    print("=== BootROM Metrics (0x79) ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79")
    pkts = jl_recv_all(dev, jl_ch, 5000)
    bootrom_data = b''
    for pkt in pkts:
        if pkt[0] not in (0x64,):
            bootrom_data += pkt
    if bootrom_data:
        print("  %d bytes total" % len(bootrom_data), flush=True)
        needle = bytes([0x01, 0x13, 0x02, 0xa6])
        for i in range(len(bootrom_data) - len(needle)):
            if bootrom_data[i:i+len(needle)] == needle:
                print("  *** NVS props at offset %d ***" % i, flush=True)
                prop_region = bootrom_data[i:i+32]
                pairs = []
                for j in range(0, len(prop_region) - 1, 2):
                    k, v = prop_region[j], prop_region[j+1]
                    if k == 0xFF: break
                    pairs.append("%02x:%02x" % (k, v))
                print("  Properties: %s" % " ".join(pairs), flush=True)
        for off in range(0, min(len(bootrom_data), 350), 32):
            chunk = bootrom_data[off:off+32]
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print("  %04x: %s  |%s|" % (off, chunk.hex(), asc), flush=True)

    # 2. OS Metrics (0x78) — flash addresses
    print("\n=== OS Metrics (0x78) ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x78\x00\x00\x00\x00\x00\x00\x00'), "0x78")
    pkts = jl_recv_all(dev, jl_ch, 5000)
    os_data = b''
    for pkt in pkts:
        if pkt[0] not in (0x64,):
            os_data += pkt
    if os_data:
        print("  %d bytes total" % len(os_data), flush=True)
        for off in range(0, min(len(os_data), 300), 32):
            chunk = os_data[off:off+32]
            vals = []
            for i in range(0, len(chunk) - 3, 4):
                v = struct.unpack_from('<I', chunk, i)[0]
                if 0x40000000 <= v <= 0x4FFFFFFF:
                    vals.append("0x%08x" % v)
            extra = " " + " ".join(vals) if vals else ""
            print("  %04x: %s%s" % (off, chunk.hex(), extra), flush=True)

    # 3. Enter JAVADIAG sub-protocol
    print("\n=== JAVADIAG_DUMP 0x93 ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x93\x00\x00\x00'), "0x93 enter")
    pkts = jl_recv_all(dev, jl_ch, 3000)
    for pkt in pkts:
        if pkt[0] == 0x64:
            print("  ACK received", flush=True)

    # 4. Sub-protocol property read (sub-cmd 0x00)
    print("\n=== Sub-protocol property read ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x00\x00\x00\x00'), "prop read")
    pkts = jl_recv_all(dev, jl_ch, 5000)
    for pkt in pkts:
        print("  pkt (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:80]), flush=True)

    # 5. FORM section sub-pages: read twice each for stability
    print("\n=== FORM sub-page stability check ===", flush=True)
    stable_pages = {}
    for page in range(0, 32):
        tx(dev, jl_frame(jl_ch, bytes([0x68, 0x00, page])))
        p1 = jl_recv_all(dev, jl_ch, 2000)
        d1 = extract_data(p1)

        time.sleep(0.05)

        tx(dev, jl_frame(jl_ch, bytes([0x68, 0x00, page])))
        p2 = jl_recv_all(dev, jl_ch, 2000)
        d2 = extract_data(p2)

        if d1 is None and d2 is None:
            continue

        if d1 is not None and d2 is not None and len(d1) > 0:
            stable = (d1 == d2)
            h1 = hashlib.sha1(d1).hexdigest()[:10]
            h2 = hashlib.sha1(d2).hexdigest()[:10]
            tag = "STABLE" if stable else "VARIES"
            print("  page[%02d]: %4dB %s (sha1 %s / %s)" % (page, len(d1), tag, h1, h2), flush=True)

            if stable:
                stable_pages[page] = d1
                asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d1[:24])
                print("    head: %s  |%s|" % (d1[:24].hex(), asc), flush=True)
                # Search for NVS property bytes
                for needle_name, needle in [
                    ("props 01:13", bytes([0x01, 0x13])),
                    ("FORM", b'FORM'),
                    ("REDF", b'REDF'),
                    ("EKEY", b'EKEY'),
                ]:
                    if needle in d1:
                        idx = d1.index(needle)
                        print("    ** '%s' at offset %d" % (needle_name, idx), flush=True)
        elif d1 is None and d2 is not None:
            print("  page[%02d]: first=None second=%dB" % (page, len(d2)), flush=True)
        elif d1 is not None and d2 is None:
            print("  page[%02d]: first=%dB second=None" % (page, len(d1)), flush=True)
        else:
            print("  page[%02d]: both empty" % page, flush=True)

    # 6. Other section types: check stability
    print("\n=== Other section types ===", flush=True)
    for sect_idx in range(1, 16):
        tx(dev, jl_frame(jl_ch, bytes([0x68, sect_idx])))
        p1 = jl_recv_all(dev, jl_ch, 2000)
        d1 = extract_data(p1)
        if d1 is None:
            continue

        tx(dev, jl_frame(jl_ch, bytes([0x68, sect_idx])))
        p2 = jl_recv_all(dev, jl_ch, 2000)
        d2 = extract_data(p2)

        stable = d1 == d2 if d2 is not None else False
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d1[:16])
        tag = "STABLE" if stable else "VARIES"
        print("  sect[%02d]: %4dB %s data=%s  |%s|" % (
            sect_idx, len(d1), tag, d1[:16].hex(), asc), flush=True)

    # 7. Close sub-protocol
    tx(dev, jl_frame(jl_ch, b'\x7a\x00\x00\x00'), "DONE")
    drain(dev, 1000)

    # 8. Close JL
    tx(dev, jl_frame(jl_ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE")
    drain(dev, 1000)

    # Summary
    print("\n=== Summary ===", flush=True)
    print("  Stable FORM pages: %s" % sorted(stable_pages.keys()), flush=True)
    print("  Total stable data: %d bytes" % sum(len(v) for v in stable_pages.values()), flush=True)

    # Save
    dump_dir = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_dump'
    os.makedirs(dump_dir, exist_ok=True)
    for page, data in stable_pages.items():
        fn = os.path.join(dump_dir, 'form_page_%02d.bin' % page)
        with open(fn, 'wb') as f:
            f.write(data)
    if bootrom_data:
        with open(os.path.join(dump_dir, 'bootrom_79.bin'), 'wb') as f:
            f.write(bootrom_data)
    if os_data:
        with open(os.path.join(dump_dir, 'os_metrics_78.bin'), 'wb') as f:
            f.write(os_data)
    print("  Saved to %s" % dump_dir, flush=True)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
