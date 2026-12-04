#!/usr/bin/env python3 -Iu
"""Flash R/W probing via 0x93 sub-protocol.

Findings:
  0x68 params select sections: bare=FORM, 01=REDF, 00 00=EKEY, 01 00 00=EDMP
  0x68 with 3-byte addr reads flash: 00 00 00=256B, 04 00 00=2040B, FF 00 00=16B

  Hypothesis: payload > 3 bytes → address (3B) + write data
  Or: specific section writes need different protocol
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
    if label: print("  -> [%dB] %s%s [%s]" % (len(data), data.hex()[:80], '...' if len(data.hex())>80 else '', label), flush=True)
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

def jl_send(dev, ch, data, label=""):
    frame = struct.pack('<HH', ch, 4 + len(data)) + data
    tx(dev, frame, label)

def jl_recv(dev, ch, timeout=5000, max_reads=50):
    results = []
    for _ in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == ch and len(r) > 4:
            results.append(r[4:])
        timeout = 2000
    return results

def show(pkts, prefix="  "):
    for pkt in pkts:
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in pkt[:20])
        print("%s(0x%02x, %dB): %s  |%s|" % (prefix, pkt[0], len(pkt), pkt.hex()[:80], asc), flush=True)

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
    jl_send(dev, ch, b'\x64\x00\x00\x00', "HELLO")
    jl_recv(dev, ch, 5000, 10)
    jl_send(dev, ch, b'\x93\x00\x00\x00', "0x93")
    r = jl_recv(dev, ch, 5000, 10)
    return ch


def main():
    print("Flash R/W probing via 0x93 sub-protocol", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    jl_ch = open_session(dev)
    print("  Session active ch=%d\n" % jl_ch, flush=True)

    # First: map the flash sections by reading the type IDs
    print("=== Flash section mapping ===", flush=True)
    for idx in range(16):
        jl_send(dev, jl_ch, bytes([0x68, idx]), "section %d" % idx)
        r = jl_recv(dev, jl_ch, 2000, 10)
        if r:
            for pkt in r:
                if pkt[0] == 0x6E:
                    continue
                asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in pkt)
                print("  section[%d] = %s  (%s)" % (idx, pkt.hex(), asc), flush=True)
        else:
            print("  section[%d] = (timeout)" % idx, flush=True)

    # Read FORM section content (NVS properties)
    print("\n=== FORM section content ===", flush=True)
    # Bare 0x68 → "FORM" (4 bytes). Try reading actual content:
    # Maybe the content follows after the type ID?
    # Try 0x68 with 2-byte params: first byte = section, second = sub-offset
    for sub in range(8):
        jl_send(dev, jl_ch, bytes([0x68, 0x00, sub]), "FORM sub=%d" % sub)
        r = jl_recv(dev, jl_ch, 2000, 10)
        if r:
            data_pkts = [p for p in r if p[0] != 0x6E]
            for pkt in r:
                if pkt[0] == 0x6E:
                    length = pkt[2] | (pkt[3] << 8) if len(pkt) >= 4 else 0
                    if length > 4:
                        print("  FORM[%d]: len=%d" % (sub, length), flush=True)
                elif len(pkt) > 0:
                    asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in pkt[:20])
                    print("  FORM[%d] data (%dB): %s  |%s|" % (sub, len(pkt), pkt.hex()[:60], asc), flush=True)

    # Try write: 0x68 + addr (3B) + write data
    print("\n=== Write attempt: addr 00 00 00 + data ===", flush=True)
    # Read current value at addr 0x000000 first
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "read addr 0")
    r = jl_recv(dev, jl_ch, 3000, 10)
    baseline = b''
    for pkt in r:
        if pkt[0] != 0x6E:
            baseline = pkt
    print("  Current value at 0: %s (%d bytes)" % (baseline.hex()[:40], len(baseline)), flush=True)

    # Now try: addr (3B) + write data
    write_payload = b'\x68\x00\x00\x00' + b'\xDE\xAD\xBE\xEF'  # addr 0 + 4 test bytes
    jl_send(dev, jl_ch, write_payload, "write addr 0 + DEADBEEF")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r)

    # Read back
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "re-read addr 0")
    r = jl_recv(dev, jl_ch, 3000, 10)
    after = b''
    for pkt in r:
        if pkt[0] != 0x6E:
            after = pkt
    print("  After write at 0: %s (%d bytes)" % (after.hex()[:40], len(after)), flush=True)
    if baseline != after:
        print("  ** DATA CHANGED!", flush=True)
    else:
        print("  No change", flush=True)

    # Try the EKEY section — maybe keys can be modified
    print("\n=== EKEY section ===", flush=True)
    jl_send(dev, jl_ch, b'\x68\x00\x00', "read EKEY")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r)

    # Read the gatekeeper struct address area
    # Gatekeeper global at VA 0x47800348
    # Try reading that as a flash address
    print("\n=== Try reading gatekeeper region ===", flush=True)
    for addr in [0x000000, 0x000070, 0x000078,
                 0x478003, 0x800348, 0x000348]:
        a0, a1, a2 = addr & 0xFF, (addr >> 8) & 0xFF, (addr >> 16) & 0xFF
        jl_send(dev, jl_ch, bytes([0x68, a0, a1, a2]), "addr 0x%06x" % addr)
        r = jl_recv(dev, jl_ch, 2000, 10)
        if r:
            for pkt in r:
                if pkt[0] == 0x6E:
                    length = pkt[2] | (pkt[3] << 8) if len(pkt) >= 4 else 0
                    print("  0x%06x: len=%d" % (addr, length), flush=True)
                elif len(pkt) > 0:
                    print("  0x%06x data: %s" % (addr, pkt.hex()[:40]), flush=True)
        else:
            print("  0x%06x: (timeout)" % addr, flush=True)

    # Close
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "DONE")
    drain(dev, 1000)
    jl_send(dev, jl_ch, b'\x8d\x00\x00\x00', "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
