#!/usr/bin/env python3 -Iu
"""Write NVS property 0x32 = 0x01 via JAVADIAG_DUMP 0x93.

Strategy: read NVS via 0x79 (reliable), then enter 0x93 for writing.
"""
import usb.core, usb.util, struct, sys, time, os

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
    if label: print("  -> [%dB] %s" % (len(data), label), flush=True)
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

def jl_frame(ch, data):
    return struct.pack('<HH', ch, 4 + len(data)) + data

def jl_recv_data(dev, ch, timeout=5000):
    """Exact copy of jl_nvs_dump.py's proven recv function."""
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
                return None
            else:
                all_data += pkt
        timeout = 2000
    return all_data if all_data else None

def jl_recv_debug(dev, ch, timeout=5000):
    """Recv with full debug output."""
    all_data = b''
    raw_pkts = []
    for i in range(100):
        r = rx(dev, timeout)
        if r is None:
            print("    rx[%d]: timeout" % i, flush=True)
            break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == 0 and len(r) >= 8:
            print("    rx[%d]: ctrl op=0x%02x" % (i, r[4]), flush=True)
            if r[4] == 0x13:
                tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            continue
        if sock == ch and len(r) > 4:
            pkt = r[4:]
            raw_pkts.append(pkt)
            print("    rx[%d]: jl(0x%02x, %dB) %s" % (i, pkt[0], len(pkt), pkt.hex()[:60]), flush=True)
            if pkt[0] == 0x6E and len(pkt) >= 4:
                if len(pkt) > 4:
                    all_data += pkt[4:]
            elif pkt[0] == 0x64 or pkt[0] == 0x65:
                pass
            else:
                all_data += pkt
        else:
            print("    rx[%d]: sock=%d %dB" % (i, sock, len(r)), flush=True)
        timeout = 2000
    return all_data, raw_pkts


def open_jl(dev):
    drain(dev)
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

    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'), "JL mode")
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


def find_prop_table(data):
    needle = bytes([0x01, 0x13, 0x02, 0xa6, 0x03, 0x02])
    idx = data.find(needle)
    if idx < 0: return None, None
    pos = idx
    props = []
    while pos + 1 < len(data):
        pid, pval = data[pos], data[pos + 1]
        props.append((pid, pval))
        pos += 2
        if pid == 0xFF and pval == 0xFF: break
    return idx, props


def insert_prop(props, new_id, new_val):
    result = []
    inserted = False
    for pid, pval in props:
        if pid == 0xFF and pval == 0xFF:
            if not inserted: result.append((new_id, new_val))
            result.append((0xFF, 0xFF))
            break
        if not inserted and pid > new_id:
            result.append((new_id, new_val))
            inserted = True
        elif pid == new_id:
            result.append((new_id, new_val))
            inserted = True
            continue
        result.append((pid, pval))
    return result


def build_modified_nvs(nvs_data, offset, old_props, new_props):
    old_bytes = bytes(b for pid, pval in old_props for b in (pid, pval))
    new_bytes = bytes(b for pid, pval in new_props for b in (pid, pval))
    modified = bytearray(nvs_data[:offset])
    modified += new_bytes
    skip = len(old_bytes) + (len(new_bytes) - len(old_bytes))
    modified += bytearray(nvs_data[offset + skip:])
    if len(modified) != len(nvs_data):
        if len(modified) < len(nvs_data):
            modified += b'\xFF' * (len(nvs_data) - len(modified))
        else:
            modified = modified[:len(nvs_data)]
    return bytes(modified)


def main():
    print("NVS Property 0x32 Writer v2", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    ch = open_jl(dev)
    print("  JL session ch=%d" % ch, flush=True)

    # Phase 1: Read NVS via 0x79 (proven reliable)
    print("\n=== Phase 1: Read NVS (0x79) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79")
    nvs_data = jl_recv_data(dev, ch, 5000)
    if not nvs_data or len(nvs_data) < 100:
        print("  FAILED: 0x79 returned %d bytes" % (len(nvs_data) if nvs_data else 0), flush=True)
        return
    print("  NVS: %d bytes" % len(nvs_data), flush=True)

    # Parse
    offset, props = find_prop_table(nvs_data)
    if offset is None:
        print("  Property table not found!", flush=True)
        return

    print("  Properties at offset %d:" % offset, flush=True)
    for pid, pval in props:
        mark = ''
        if pid == 0x32: mark = ' <-- EXISTS'
        elif pid == 0xFF: mark = ' (term)'
        print("    %02x:%02x%s" % (pid, pval, mark), flush=True)

    if any(p == (0x32, 0x01) for p in props):
        print("\n  Already 0x01 — root active!", flush=True)
        return

    # Build modified
    new_props = insert_prop(props, 0x32, 0x01)
    modified = build_modified_nvs(nvs_data, offset, props, new_props)
    chk_off, chk_props = find_prop_table(modified)
    assert any(p == (0x32, 0x01) for p in chk_props)
    print("  Modified NVS ready, 0x32=0x01 confirmed", flush=True)

    for path, data in [('nvs_original.bin', nvs_data), ('nvs_modified.bin', modified)]:
        with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/' + path, 'wb') as f:
            f.write(data)

    # Phase 2: Enter 0x93 sub-protocol for writing
    print("\n=== Phase 2: Enter 0x93 ===", flush=True)
    tx(dev, jl_frame(ch, b'\x93\x00\x00\x00'), "JAVADIAG 0x93")
    data_93, pkts_93 = jl_recv_debug(dev, ch, 5000)
    ok_93 = any(p[0] == 0x64 for p in pkts_93)
    if not ok_93:
        print("  WARNING: No 0x64 ACK — trying anyway", flush=True)

    # Debug: try read within sub-protocol
    print("\n  Debug: NVS READ within 0x93 sub-protocol", flush=True)
    tx(dev, jl_frame(ch, b'\x00\x00\x00\x00'), "NVS READ (0x00)")
    data_00, pkts_00 = jl_recv_debug(dev, ch, 5000)
    print("  Sub-cmd 0x00 got %d bytes data, %d pkts" % (len(data_00), len(pkts_00)), flush=True)

    # Phase 3: Write attempts
    new_prop_bytes = bytes(b for pid, pval in new_props for b in (pid, pval))

    def try_write(payload, label):
        tx(dev, jl_frame(ch, payload), label)
        wd, wp = jl_recv_debug(dev, ch, 5000)
        return wd, wp

    # A: 0x68 + full modified blob
    print("\n--- A: 0x68 + full blob (%dB) ---" % len(modified), flush=True)
    try_write(b'\x68' + modified, "A")

    # B: 0x01 + full blob
    print("\n--- B: 0x01 + full blob ---", flush=True)
    try_write(b'\x01' + modified, "B")

    # C: SEND_DATA format
    print("\n--- C: SEND_DATA (0x68 00 size data) ---", flush=True)
    hdr = struct.pack('>BBH', 0x68, 0x00, len(modified))
    try_write(hdr + modified, "C")

    # D: 0x68 + 0x7F8 padded chunk
    print("\n--- D: 0x68 + 0x7F8 chunk ---", flush=True)
    chunk = bytearray(0x7F8)
    chunk[:len(modified)] = modified
    try_write(b'\x68' + bytes(chunk), "D")

    # E: 0x68 + offset(BE) + props
    print("\n--- E: 0x68 + offset + props ---", flush=True)
    try_write(b'\x68' + struct.pack('>H', offset) + new_prop_bytes, "E")

    # F: 0x68 01 (put mode?) + blob
    print("\n--- F: 0x68 01 + blob ---", flush=True)
    try_write(b'\x68\x01' + modified, "F")

    # G: Probe sub-cmds 0x02-0x10
    print("\n--- G: Probe sub-cmds ---", flush=True)
    for subcmd in range(0x02, 0x11):
        tx(dev, jl_frame(ch, bytes([subcmd]) + modified[:8]), "0x%02x" % subcmd)
        _, wp = jl_recv_debug(dev, ch, 2000)

    # H: Broad probe 0x40-0x70
    print("\n--- H: Broad probe 0x40-0x70 ---", flush=True)
    for subcmd in [0x40, 0x44, 0x48, 0x4C, 0x50, 0x54, 0x58, 0x5C, 0x60, 0x64, 0x66, 0x69, 0x6A, 0x6C, 0x70]:
        tx(dev, jl_frame(ch, bytes([subcmd]) + b'\x00\x00\x00'), "0x%02x" % subcmd)
        _, wp = jl_recv_debug(dev, ch, 2000)

    # Read back after all attempts
    print("\n=== Final read-back ===", flush=True)
    tx(dev, jl_frame(ch, b'\x00\x00\x00\x00'), "NVS READ (verify)")
    verify_data, verify_pkts = jl_recv_debug(dev, ch, 5000)
    if verify_data and len(verify_data) > 100:
        v_off, v_props = find_prop_table(verify_data)
        if v_props:
            for pid, pval in v_props:
                if pid == 0x32:
                    print("  *** 0x32=0x%02x found! ***" % pval, flush=True)

    # Exit and verify via 0x79
    print("\n=== Exit 0x93, verify via 0x79 ===", flush=True)
    tx(dev, jl_frame(ch, b'\x7a\x00\x00\x00'), "DONE")
    drain(dev, 2000)
    tx(dev, jl_frame(ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79 verify")
    verify79 = jl_recv_data(dev, ch, 5000)
    if verify79 and len(verify79) > 100:
        v_off, v_props = find_prop_table(verify79)
        if v_props:
            print("  Properties after all attempts:", flush=True)
            for pid, pval in v_props:
                mark = ''
                if pid == 0x32: mark = ' <-- *** WRITTEN! ***'
                elif pid == 0xFF: mark = ' (term)'
                print("    %02x:%02x%s" % (pid, pval, mark), flush=True)
            if any(p == (0x32, 0x01) for p in v_props):
                print("\n  *** SUCCESS: 0x32=0x01 written! Reboot to activate! ***", flush=True)
            elif verify79 == nvs_data:
                print("\n  NVS unchanged after all attempts", flush=True)
            else:
                print("\n  NVS changed but 0x32 not found", flush=True)

    # Cleanup
    tx(dev, jl_frame(ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, ch), "CLOSE_CH")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
