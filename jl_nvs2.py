#!/usr/bin/env python3 -Iu
"""Clean NVS read/write via JAVADIAG_DUMP 0x93 sub-protocol.

Protocol (confirmed):
  JavaLoader → HELLO (0x64) → ACK (0x65)
  → 0x93 → 0x64 ACK (sub-protocol active)

  Sub-commands:
  → 0x00 → 0x64 + len + property data (NVS READ by properties)
  → 0x68 → 0x6E + 0x07F8 + 2040 bytes (raw NVS flash dump)
  → 0x7A → (completion/commit)

Firmware notes say: "0x68: Host uploads data (0x7F8-byte chunks, ACK'd with 0x6E)"
Test shows: 0x68 first RETURNS current 2040 bytes, then may accept new data.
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
    if label: print("  -> %s [%s]" % (data.hex()[:80], label), flush=True)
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
    echo = struct.pack('<HH', 0, 16) + struct.pack('BBBB', 1, 0xFF, 0, 0) + os.urandom(8)
    tx(dev, echo, "ECHO")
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

def jl_send(dev, ch, data, label=""):
    frame = struct.pack('<HH', ch, 4 + len(data)) + data
    tx(dev, frame, label)

def jl_recv_all(dev, ch, timeout=5000, max_reads=50):
    """Collect all JL channel data, return list of (opcode, data) tuples."""
    results = []
    for _ in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == ch and len(r) > 4:
            results.append(r[4:])
        timeout = 3000
    return results

def open_jl(dev):
    """Open JavaLoader channel, do HELLO, return channel number."""
    barry_handshake(dev)
    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'), "SELECT JL")
    jl_ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08:
            jl_ch = r[5]; break
    if jl_ch is None: sys.exit("JL open failed")
    tx(dev, build_cp(0x0A, jl_ch), "OPEN_SOCKET")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)
    jl_send(dev, jl_ch, b'\x64\x00\x00\x00', "HELLO")
    r = jl_recv_all(dev, jl_ch, 5000, 10)
    if not any(pkt[0] == 0x65 for pkt in r if pkt):
        sys.exit("JL HELLO failed")
    return jl_ch

def close_jl(dev, jl_ch):
    jl_send(dev, jl_ch, b'\x8d\x00\x00\x00', "JL CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE_SOCKET")
    drain(dev, 1000)

def start_subproto(dev, jl_ch):
    """Start 0x93 sub-protocol. Returns True on 0x64 ACK."""
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93")
    r = jl_recv_all(dev, jl_ch, 5000, 10)
    return any(pkt[0] == 0x64 for pkt in r if pkt)


def main():
    print("NVS Read/Write via 0x93 sub-protocol", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    jl_ch = open_jl(dev)
    print("  JavaLoader ch=%d, HELLO OK" % jl_ch, flush=True)

    # Phase 1: Start sub-protocol
    print("\n=== Phase 1: Start 0x93 sub-protocol ===", flush=True)
    if not start_subproto(dev, jl_ch):
        sys.exit("Sub-protocol failed")
    print("  Sub-protocol active", flush=True)

    # Phase 2: Property-level read (sub-cmd 0x00)
    print("\n=== Phase 2: Property read (0x00) ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00")
    r = jl_recv_all(dev, jl_ch, 5000, 20)
    prop_data = b''
    for pkt in r:
        if pkt[0] == 0x64:
            # Header: 0x64 + 00 + length LE u16
            if len(pkt) >= 4:
                data_len = pkt[2] | (pkt[3] << 8)
                print("  Property response: opcode=0x64, data_len=%d" % data_len, flush=True)
        else:
            prop_data += pkt
            print("  Property data (%dB): %s" % (len(pkt), pkt.hex()[:100]), flush=True)
    print("  Total property data: %d bytes = %s" % (len(prop_data), prop_data.hex()), flush=True)

    # Phase 3: Raw flash read (sub-cmd 0x68)
    print("\n=== Phase 3: Raw flash dump (0x68) ===", flush=True)
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "sub=0x68")
    r = jl_recv_all(dev, jl_ch, 8000, 50)
    flash_header = None
    flash_data = b''
    for pkt in r:
        if pkt[0] == 0x6E:
            flash_header = pkt
            if len(pkt) >= 4:
                chunk_len = pkt[2] | (pkt[3] << 8)
                print("  Flash response: opcode=0x6E, chunk_len=%d" % chunk_len, flush=True)
        else:
            flash_data += pkt
    print("  Flash data: %d bytes" % len(flash_data), flush=True)
    print("  First 32 bytes: %s" % flash_data[:32].hex(), flush=True)
    print("  Last 32 bytes: %s" % flash_data[-32:].hex() if len(flash_data) >= 32 else "  <short>", flush=True)

    # Save the raw flash dump
    dump_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_dump.bin'
    with open(dump_path, 'wb') as f:
        f.write(flash_data)
    print("  Saved to nvs_dump.bin (%d bytes)" % len(flash_data), flush=True)

    # Phase 4: Try a property-level read AGAIN (to see if 0x68 changed state)
    print("\n=== Phase 4: Property read again ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00")
    r = jl_recv_all(dev, jl_ch, 5000, 20)
    for pkt in r:
        print("  pkt (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    # Phase 5: Send DONE
    print("\n=== Phase 5: DONE (0x7A) ===", flush=True)
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "sub=0x7A")
    r = jl_recv_all(dev, jl_ch, 3000, 10)
    for pkt in r:
        print("  pkt (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    close_jl(dev, jl_ch)

    # Phase 6: Fresh session — read again to verify consistency
    print("\n=== Phase 6: Fresh session — verify ===", flush=True)
    usb.util.release_interface(dev, 0)
    usb.util.dispose_resources(dev)
    time.sleep(1.5)
    dev = find_dev()
    jl_ch = open_jl(dev)

    if not start_subproto(dev, jl_ch):
        sys.exit("Sub-protocol failed on 2nd session")

    # Raw flash read again
    print("\n  Reading flash dump again...", flush=True)
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "sub=0x68")
    r = jl_recv_all(dev, jl_ch, 8000, 50)
    flash_data2 = b''
    for pkt in r:
        if pkt[0] == 0x6E:
            if len(pkt) >= 4:
                chunk_len = pkt[2] | (pkt[3] << 8)
                print("  Flash response: chunk_len=%d" % chunk_len, flush=True)
        else:
            flash_data2 += pkt
    print("  Flash data: %d bytes" % len(flash_data2), flush=True)
    print("  First 32 bytes: %s" % flash_data2[:32].hex(), flush=True)

    if flash_data2 == flash_data:
        print("  ** MATCH — flash reads are consistent", flush=True)
    else:
        print("  ** MISMATCH — flash data differs between sessions!", flush=True)
        for i in range(min(len(flash_data), len(flash_data2))):
            if flash_data[i] != flash_data2[i]:
                print("  First diff at offset %d: %02x vs %02x" % (i, flash_data[i], flash_data2[i]), flush=True)
                break

    # Property read in new session
    print("\n  Property read in new session...", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00")
    r = jl_recv_all(dev, jl_ch, 5000, 20)
    for pkt in r:
        print("  pkt (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "sub=0x7A DONE")
    drain(dev, 2000)
    close_jl(dev, jl_ch)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
