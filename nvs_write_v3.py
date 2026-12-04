#!/usr/bin/env python3 -Iu
"""NVS write v3 — exhaustive attempt.

Strategy 1: Two-step 0x68 within 0x93 (send sub-cmd, get current, send replacement)
Strategy 2: JL RECOVER_FLASH (0x89) — ungated, may allow arbitrary flash write
Strategy 3: JL FORCE_ERASE (0x91) + SAVE_MODULE sequence
Strategy 4: Send raw data after 0x68 response (chunk upload)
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

def jl_recv_debug(dev, ch, timeout=5000, max_pkts=50, label=""):
    all_data = b''
    raw_pkts = []
    for i in range(max_pkts):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == 0 and len(r) >= 8 and r[4] == 0x13:
            tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            continue
        if sock == 0 and len(r) >= 8:
            continue
        if sock == ch and len(r) > 4:
            pkt = r[4:]
            raw_pkts.append(pkt)
            print("    %s rx[%d]: (0x%02x, %dB) %s" % (label, i, pkt[0], len(pkt), pkt.hex()[:60]), flush=True)
            if pkt[0] == 0x6E and len(pkt) > 4:
                all_data += pkt[4:]
            elif pkt[0] not in (0x64, 0x65):
                all_data += pkt
        timeout = 2000
    return all_data, raw_pkts

def jl_recv_data(dev, ch, timeout=5000):
    all_data = b''
    for _ in range(100):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == ch and len(r) > 4:
            pkt = r[4:]
            if pkt[0] == 0x6E and len(pkt) > 4:
                all_data += pkt[4:]
            elif pkt[0] == 0x64: pass
            elif pkt[0] == 0x00 and pkt == b'\x00\x04\x00\x00': return None
            else: all_data += pkt
        timeout = 2000
    return all_data if all_data else None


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


def main():
    print("NVS Write v3 — Exhaustive", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    ch = open_jl(dev)
    print("JL ch=%d" % ch, flush=True)

    # Read NVS via 0x79
    print("\n=== Read NVS (0x79) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79")
    nvs_data = jl_recv_data(dev, ch, 5000)
    if not nvs_data or len(nvs_data) < 100:
        print("FAILED", flush=True); return
    print("  NVS: %d bytes" % len(nvs_data), flush=True)

    offset, props = find_prop_table(nvs_data)
    if offset is None:
        print("  No property table!", flush=True); return
    print("  Props at offset %d, 0x32 present: %s" % (offset, any(p[0]==0x32 for p in props if p[0]!=0xFF)), flush=True)

    # Build modified NVS with 0x32=0x01
    new_props = []
    inserted = False
    for pid, pval in props:
        if pid == 0xFF:
            if not inserted: new_props.append((0x32, 0x01))
            new_props.append((0xFF, 0xFF)); break
        if not inserted and pid > 0x32:
            new_props.append((0x32, 0x01)); inserted = True
        elif pid == 0x32:
            new_props.append((0x32, 0x01)); inserted = True; continue
        new_props.append((pid, pval))

    old_bytes = bytes(b for p,v in props for b in (p,v))
    new_bytes = bytes(b for p,v in new_props for b in (p,v))
    extra = len(new_bytes) - len(old_bytes)
    modified = bytearray(nvs_data[:offset]) + new_bytes + bytearray(nvs_data[offset+len(old_bytes)+extra:])
    if len(modified) < len(nvs_data): modified += b'\xFF' * (len(nvs_data) - len(modified))
    modified = bytes(modified[:len(nvs_data)])
    assert find_prop_table(modified)[1] is not None and any(p==(0x32,0x01) for p in find_prop_table(modified)[1])
    print("  Modified NVS ready (%d bytes)" % len(modified), flush=True)

    # ===== STRATEGY 1: Two-step 0x68 within 0x93 =====
    print("\n" + "="*60, flush=True)
    print("STRATEGY 1: Two-step 0x68 (request → send data)", flush=True)
    print("="*60, flush=True)

    # Enter 0x93
    tx(dev, jl_frame(ch, b'\x93\x00\x00\x00'), "0x93")
    _, p93 = jl_recv_debug(dev, ch, 5000, 10, "93")

    # Step 1: Send 0x68 [00][00] to request section 0 page 0
    print("\n  Step 1: Request page 0", flush=True)
    tx(dev, jl_frame(ch, b'\x68\x00\x00'), "0x68 s0p0")
    page_data, page_pkts = jl_recv_debug(dev, ch, 5000, 20, "s1")
    print("  Got %d bytes page data" % len(page_data), flush=True)

    if page_data:
        # Step 2: Send modified data as raw 0x7F8 chunk
        print("  Step 2: Send replacement data (0x7F8 raw)", flush=True)
        # Build a 0x7F8 chunk with the modified NVS at the right position
        write_chunk = bytearray(page_data[:0x7F8] if len(page_data) >= 0x7F8 else page_data + b'\xFF'*(0x7F8-len(page_data)))
        # Find where NVS properties are in this page
        pg_off, pg_props = find_prop_table(bytes(write_chunk))
        if pg_off is not None:
            print("  Found property table in page at offset %d!" % pg_off, flush=True)
            # Splice new properties in
            new_prop_in_page = bytearray(write_chunk[:pg_off]) + new_bytes
            pg_old = bytes(b for p,v in pg_props for b in (p,v))
            new_prop_in_page += bytearray(write_chunk[pg_off+len(pg_old)+extra:])
            write_chunk = bytes(new_prop_in_page[:0x7F8])
        else:
            print("  Property table NOT in this page data", flush=True)
            # Send modified NVS blob directly as chunk
            write_chunk = bytearray(0x7F8)
            write_chunk[:len(modified)] = modified

        # Send raw chunk (no sub-command prefix)
        tx(dev, jl_frame(ch, bytes(write_chunk)), "raw 0x7F8")
        _, raw_pkts = jl_recv_debug(dev, ch, 5000, 20, "s2")

        # Also try with 0x68 prefix
        print("  Step 2b: Send with 0x68 prefix", flush=True)
        tx(dev, jl_frame(ch, b'\x68' + bytes(write_chunk)), "0x68+chunk")
        _, prefix_pkts = jl_recv_debug(dev, ch, 5000, 20, "s2b")

    # Read back via 0x00
    print("\n  Read back (0x00):", flush=True)
    tx(dev, jl_frame(ch, b'\x00\x00\x00\x00'), "READ")
    rd, rd_pkts = jl_recv_debug(dev, ch, 5000, 50, "rd")
    if rd and len(rd) > 100:
        _, rp = find_prop_table(rd)
        if rp and any(p==(0x32,0x01) for p in rp):
            print("  *** STRATEGY 1 SUCCESS! ***", flush=True)
            tx(dev, jl_frame(ch, b'\x7a\x00\x00\x00'), "DONE"); drain(dev,2000); return

    # Exit 0x93
    tx(dev, jl_frame(ch, b'\x7a\x00\x00\x00'), "DONE")
    drain(dev, 2000)

    # ===== STRATEGY 2: RECOVER_FLASH (0x89) =====
    print("\n" + "="*60, flush=True)
    print("STRATEGY 2: RECOVER_FLASH (0x89) — flash-level write", flush=True)
    print("="*60, flush=True)

    # 0x89 is a JL command (not inside 0x93)
    # Try various formats to see what it expects
    print("  2a: bare 0x89", flush=True)
    tx(dev, jl_frame(ch, b'\x89\x00\x00\x00'), "0x89 bare")
    _, p89a = jl_recv_debug(dev, ch, 5000, 10, "89a")

    print("  2b: 0x89 + addr(BE) + size(BE)", flush=True)
    # NVS area might be at a known flash address
    # Try address 0 first
    tx(dev, jl_frame(ch, struct.pack('>BII', 0x89, 0x00000000, len(modified))), "0x89+addr+size")
    _, p89b = jl_recv_debug(dev, ch, 5000, 10, "89b")

    print("  2c: 0x89 + data", flush=True)
    tx(dev, jl_frame(ch, b'\x89' + modified[:64]), "0x89+data")
    _, p89c = jl_recv_debug(dev, ch, 5000, 10, "89c")

    # ===== STRATEGY 3: Standard JL module upload sequence =====
    print("\n" + "="*60, flush=True)
    print("STRATEGY 3: JL module upload (SET_SIZE → SEND_DATA → SAVE)", flush=True)
    print("="*60, flush=True)

    # SET_COD_FILENAME
    print("  3a: SET_COD_FILENAME", flush=True)
    tx(dev, jl_frame(ch, b'\x80\x00' + struct.pack('>H', 8) + b'NVSTORE\x00'), "SET_FILENAME")
    _, p3a = jl_recv_debug(dev, ch, 3000, 10, "3a")

    # SET_COD_SIZE
    print("  3b: SET_COD_SIZE", flush=True)
    tx(dev, jl_frame(ch, struct.pack('>BxH', 0x67, len(modified))), "SET_SIZE")
    _, p3b = jl_recv_debug(dev, ch, 3000, 10, "3b")

    # SEND_DATA (standard format: 0x68 00 size(BE) data)
    print("  3c: SEND_DATA", flush=True)
    tx(dev, jl_frame(ch, struct.pack('>BBH', 0x68, 0x00, len(modified)) + modified), "SEND_DATA")
    _, p3c = jl_recv_debug(dev, ch, 5000, 20, "3c")

    # SAVE_MODULE
    print("  3d: SAVE_MODULE (0x69)", flush=True)
    tx(dev, jl_frame(ch, b'\x69\x00\x00\x00'), "SAVE(0x69)")
    _, p3d = jl_recv_debug(dev, ch, 5000, 10, "3d")

    print("  3e: SAVE_MODULE (0x7E)", flush=True)
    tx(dev, jl_frame(ch, b'\x7e\x00\x00\x00'), "SAVE(0x7E)")
    _, p3e = jl_recv_debug(dev, ch, 5000, 10, "3e")

    # ===== STRATEGY 4: NVS write via 0x00 (send data as "read response") =====
    print("\n" + "="*60, flush=True)
    print("STRATEGY 4: Send modified NVS as 0x6E data (like a response)", flush=True)
    print("="*60, flush=True)

    # Enter 0x93 again
    tx(dev, jl_frame(ch, b'\x93\x00\x00\x00'), "0x93 re-enter")
    _, p93b = jl_recv_debug(dev, ch, 5000, 10, "93b")

    # Try sending data in 0x6E format (like the device would)
    print("  4a: Send as 0x6E data frame", flush=True)
    data_frame = struct.pack('<BBH', 0x6E, 0x00, 4 + len(modified)) + modified
    tx(dev, jl_frame(ch, data_frame), "0x6E frame")
    _, p4a = jl_recv_debug(dev, ch, 5000, 10, "4a")

    # Try sending modified NVS with 0x00 prefix (reverse of read)
    print("  4b: Send as 0x00 + data (reverse read)", flush=True)
    tx(dev, jl_frame(ch, b'\x00' + modified), "0x00+data")
    _, p4b = jl_recv_debug(dev, ch, 5000, 20, "4b")

    # Strategy 5: Send NVS in vtable[0x34] format
    print("  4c: Send with 0x19 prefix (NVS blob first byte)", flush=True)
    tx(dev, jl_frame(ch, modified), "raw NVS")
    _, p4c = jl_recv_debug(dev, ch, 5000, 10, "4c")

    # Exit
    tx(dev, jl_frame(ch, b'\x7a\x00\x00\x00'), "DONE")
    drain(dev, 2000)

    # Final verify via 0x79
    print("\n=== Final verify (0x79) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79")
    verify = jl_recv_data(dev, ch, 5000)
    if verify and len(verify) > 100:
        _, vp = find_prop_table(verify)
        if vp:
            has32 = any(p==(0x32,0x01) for p in vp)
            print("  0x32=0x01 present: %s" % has32, flush=True)
            if has32:
                print("  *** SUCCESS! ***", flush=True)
            elif verify == nvs_data:
                print("  NVS unchanged", flush=True)
            else:
                print("  NVS changed but 0x32 not found", flush=True)

    # Cleanup
    tx(dev, jl_frame(ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, ch), "CLOSE_CH")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
