#!/usr/bin/env python3 -Iu
"""Full NVS flash dump via JAVADIAG 0x93.

Goals:
1. Read FORM section sub-pages (0-255) twice each to verify stability
2. Dump stable pages to find the 11 NVS properties from 0x79:
   01:13 02:a6 03:02 04:09 07:01 0b:01 3b:02 41:01 43:06 49:05 51:01 ff:ff
3. Also try RECOVER_FLASH (0x89) parameter probing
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
    if label: print("  -> [%dB] [%s]" % (len(data), label), flush=True)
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

def jl_recv_data(dev, ch, timeout=5000):
    """Receive and collect all data from JL sub-protocol response."""
    all_data = b''
    for _ in range(100):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == ch and len(r) > 4:
            pkt = r[4:]
            if pkt[0] == 0x6E and len(pkt) >= 4:
                data_len = pkt[2] | (pkt[3] << 8)
                if len(pkt) > 4:
                    all_data += pkt[4:]
                elif data_len == 4:
                    pass
            elif pkt[0] == 0x64:
                pass
            elif pkt[0] == 0x00 and pkt == b'\x00\x04\x00\x00':
                return None  # "not found"
            else:
                all_data += pkt
        timeout = 2000
    return all_data if all_data else None

def open_session(dev):
    barry_handshake(dev)
    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'), "JL")
    ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08: ch = r[5]; break
    if ch is None: sys.exit("JL failed")
    tx(dev, build_cp(0x0A, ch))
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)
    tx(dev, jl_frame(ch, b'\x64\x00\x00\x00'), "HELLO")
    drain(dev, 3000)
    return ch

def read_nvs_props_79(dev, ch):
    """Read NVS property table via JL 0x79 (BootROM Metrics)."""
    print("\n=== NVS Properties (JL 0x79) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79")
    data = jl_recv_data(dev, ch, 5000)
    if data:
        print("  Response: %d bytes" % len(data), flush=True)
        # Look for property pattern
        # Properties from NOTES: 01:13 02:a6 03:02 04:09 07:01 0b:01 3b:02 41:01 43:06 49:05 51:01 ff:ff
        needle = bytes([0x01, 0x13, 0x02, 0xa6, 0x03, 0x02])
        for i in range(len(data) - len(needle)):
            if data[i:i+len(needle)] == needle:
                print("  *** FOUND property pattern at offset %d! ***" % i, flush=True)
                # Dump surrounding context
                start = max(0, i - 16)
                end = min(len(data), i + 48)
                print("  Context: %s" % data[start:end].hex(), flush=True)
        # Also dump full hex in chunks
        for off in range(0, min(len(data), 300), 32):
            chunk = data[off:off+32]
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print("  %04x: %s  |%s|" % (off, chunk.hex(), asc), flush=True)
    return data

def jdiag_enter(dev, ch):
    """Enter JAVADIAG_DUMP sub-protocol."""
    tx(dev, jl_frame(ch, b'\x93\x00\x00\x00'), "0x93")
    drain(dev, 3000)

def jdiag_read(dev, ch, params):
    """Read flash via sub-cmd 0x68 with given params."""
    tx(dev, jl_frame(ch, b'\x68' + params))
    return jl_recv_data(dev, ch, 3000)

def jdiag_prop_read(dev, ch):
    """Read NVS properties via sub-cmd 0x00."""
    tx(dev, jl_frame(ch, b'\x00\x00\x00\x00'), "PROP_READ")
    return jl_recv_data(dev, ch, 3000)


def main():
    print("Full NVS flash dump + property correlation", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    jl_ch = open_session(dev)
    print("  JL session ch=%d\n" % jl_ch, flush=True)

    # 1. Read NVS properties via 0x79
    props_79 = read_nvs_props_79(dev, jl_ch)

    # 2. Enter JAVADIAG sub-protocol
    print("\n=== JAVADIAG_DUMP ===", flush=True)
    jdiag_enter(dev, jl_ch)

    # 3. Read sub-protocol properties (sub-cmd 0x00)
    print("\n=== Sub-protocol NVS read ===", flush=True)
    props_93 = jdiag_prop_read(dev, jl_ch)
    if props_93:
        print("  Props (0x93): %s" % props_93.hex(), flush=True)
    else:
        print("  Props (0x93): empty/none", flush=True)

    # 4. Dump FORM section sub-pages with stability check
    print("\n=== FORM section page dump ===", flush=True)
    stable_pages = {}
    for page in range(0, 32):  # test pages 0-31
        d1 = jdiag_read(dev, jl_ch, bytes([0x00, page]))
        time.sleep(0.05)
        d2 = jdiag_read(dev, jl_ch, bytes([0x00, page]))

        if d1 is None and d2 is None:
            continue
        elif d1 is None or d2 is None:
            print("  page[%d]: inconsistent (one None)" % page, flush=True)
            continue

        h1 = hashlib.sha1(d1).hexdigest()[:12]
        h2 = hashlib.sha1(d2).hexdigest()[:12]
        stable = (d1 == d2)
        status = "STABLE" if stable else "UNSTABLE"
        print("  page[%d]: %dB %s (sha1: %s / %s)" % (page, len(d1), status, h1, h2), flush=True)

        if stable and len(d1) > 0:
            stable_pages[page] = d1
            # Look for NVS property pattern
            needle = bytes([0x01, 0x13, 0x02, 0xa6])
            if needle in d1:
                print("  *** page[%d] CONTAINS NVS PROPERTIES! ***" % page, flush=True)
            # Show first 64 bytes
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d1[:32])
            print("    head: %s |%s|" % (d1[:32].hex(), asc), flush=True)

    # 5. Dump other sections
    print("\n=== Other sections ===", flush=True)
    for sect in range(1, 8):
        d1 = jdiag_read(dev, jl_ch, bytes([sect]))
        d2 = jdiag_read(dev, jl_ch, bytes([sect]))
        if d1 is None:
            continue
        stable = d1 == d2
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d1[:16])
        print("  sect[%d]: %dB %s data=%s |%s|" % (
            sect, len(d1), "STABLE" if stable else "UNSTABLE",
            d1[:16].hex(), asc), flush=True)

    # 6. Exit sub-protocol
    tx(dev, jl_frame(jl_ch, b'\x7a\x00\x00\x00'), "DONE")
    drain(dev, 1000)

    # 7. Try RECOVER_FLASH (0x89) parameter probing
    print("\n=== RECOVER_FLASH 0x89 probing ===", flush=True)
    # Standard JL command format: [cmd u8][unk=0][param u16 BE] + optional data
    test_params = [
        (b'\x89\x00\x00\x00', "bare"),
        (b'\x89\x00\x00\x01', "param=1"),
        (b'\x89\x00\x00\x02', "param=2"),
        (b'\x89\x00\x00\x04', "param=4"),
        (b'\x89\x01\x00\x00', "byte1=1"),
    ]
    for pkt, label in test_params:
        print("  [%s]" % label, flush=True)
        tx(dev, jl_frame(jl_ch, pkt), "0x89 %s" % label)
        data = jl_recv_data(dev, jl_ch, 3000)
        if data:
            print("    -> %dB: %s" % (len(data), data.hex()[:60]), flush=True)
        else:
            print("    -> (none)", flush=True)

    # 8. Also try reading the 0x78 response (flash addresses)
    print("\n=== Flash info (0x78) ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x78\x00\x00\x00\x00\x00\x00\x00'), "0x78")
    data = jl_recv_data(dev, jl_ch, 5000)
    if data:
        print("  Response: %d bytes" % len(data), flush=True)
        for off in range(0, min(len(data), 300), 32):
            chunk = data[off:off+32]
            # Also show any u32 values
            vals = []
            for i in range(0, len(chunk) - 3, 4):
                v = struct.unpack_from('<I', chunk, i)[0]
                if v > 0x40000000:
                    vals.append("@%d:0x%08x" % (off + i, v))
            extra = " " + " ".join(vals) if vals else ""
            print("  %04x: %s%s" % (off, chunk.hex(), extra), flush=True)

    # Close
    tx(dev, jl_frame(jl_ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE")
    drain(dev, 1000)

    # Summary
    print("\n=== Summary ===", flush=True)
    print("  Stable FORM pages: %s" % sorted(stable_pages.keys()), flush=True)
    print("  Total stable data: %d bytes" % sum(len(v) for v in stable_pages.values()), flush=True)

    # Save dumps
    dump_dir = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_dump'
    os.makedirs(dump_dir, exist_ok=True)
    for page, data in stable_pages.items():
        fn = os.path.join(dump_dir, 'form_page_%02d.bin' % page)
        with open(fn, 'wb') as f:
            f.write(data)
    if props_79:
        fn = os.path.join(dump_dir, 'bootrom_79.bin')
        with open(fn, 'wb') as f:
            f.write(props_79)
    print("  Dumps saved to %s" % dump_dir, flush=True)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
