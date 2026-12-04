#!/usr/bin/env python3 -Iu
"""Probe 0x68 sub-command parameters and try write-mode signaling.

0x68 with payload [00 00 00] → 0x6E + "FORM" (read)
Maybe [01 00 00] or [01 F8 07] = write mode?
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
    if label: print("  -> [%dB] %s [%s]" % (len(data), data.hex()[:80], label), flush=True)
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

def open_jl_subproto(dev):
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
    if not any(pkt[0] == 0x64 for pkt in r if pkt):
        sys.exit("0x93 failed")
    return ch


def main():
    print("0x68 parameter probing", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    jl_ch = open_jl_subproto(dev)
    print("  Sub-protocol active, ch=%d\n" % jl_ch, flush=True)

    # Test various 0x68 parameter bytes
    params_to_try = [
        (b'\x68',                "0x68 bare (1B)"),
        (b'\x68\x00',           "0x68 00"),
        (b'\x68\x01',           "0x68 01"),
        (b'\x68\x00\x00',       "0x68 00 00"),
        (b'\x68\x01\x00',       "0x68 01 00"),
        (b'\x68\x00\x01',       "0x68 00 01"),
        (b'\x68\x00\x00\x00',   "0x68 00 00 00 (baseline)"),
        (b'\x68\x01\x00\x00',   "0x68 01 00 00"),
        (b'\x68\x00\x01\x00',   "0x68 00 01 00"),
        (b'\x68\x00\x00\x01',   "0x68 00 00 01"),
        (b'\x68\xff\x00\x00',   "0x68 FF 00 00"),
        (b'\x68\xf8\x07\x00',   "0x68 F8 07 00"),
        (b'\x68\x00\xf8\x07',   "0x68 00 F8 07"),
        (b'\x68\x04\x00\x00',   "0x68 04 00 00"),
        (b'\x68\x00\x04\x00',   "0x68 00 04 00"),
    ]

    for data, label in params_to_try:
        print("--- %s ---" % label, flush=True)
        jl_send(dev, jl_ch, data, label)
        r = jl_recv(dev, jl_ch, 2000, 10)
        if r:
            show(r)
        else:
            print("  (no response)", flush=True)

    # Also try 0x00 with different params
    print("\n=== 0x00 parameter probing ===", flush=True)
    for data, label in [
        (b'\x00\x01\x00\x00', "0x00 01 00 00 (write mode?)"),
        (b'\x00\x32\x00\x00', "0x00 32 00 00 (prop 0x32)"),
        (b'\x00\x00\x32\x00', "0x00 00 32 00"),
        (b'\x00\x00\x00\x32', "0x00 00 00 32"),
    ]:
        print("--- %s ---" % label, flush=True)
        jl_send(dev, jl_ch, data, label)
        r = jl_recv(dev, jl_ch, 2000, 10)
        if r:
            show(r)
        else:
            print("  (no response)", flush=True)

    # Try sub-commands that MIGHT be write-related
    # Maybe the write uses a DIFFERENT sub-cmd than 0x68
    # Look for undocumented sub-commands near 0x68
    print("\n=== Sub-commands around 0x68 ===", flush=True)
    for subcmd in [0x60, 0x61, 0x62, 0x63, 0x66, 0x67, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6F, 0x70]:
        label = "sub=0x%02x" % subcmd
        jl_send(dev, jl_ch, bytes([subcmd, 0, 0, 0]), label)
        r = jl_recv(dev, jl_ch, 2000, 10)
        if r:
            for pkt in r:
                if pkt[0] != 0x00 or pkt != b'\x00\x04\x00\x00':
                    print("  0x%02x → (0x%02x, %dB): %s" % (subcmd, pkt[0], len(pkt), pkt.hex()[:60]), flush=True)

    # Maybe 0x6E is the WRITE sub-command (host sends 0x6E with data)
    print("\n=== Try 0x6E as write sub-cmd ===", flush=True)
    # 0x6E with length and data (mirror the read format)
    write_data = b'FORM' + struct.pack('<BHB', 0x32, 1, 0x00)  # FORM + property
    pkt = struct.pack('<BH', 0x6E, len(write_data)) + b'\x00' + write_data
    jl_send(dev, jl_ch, pkt, "0x6E write attempt")
    r = jl_recv(dev, jl_ch, 5000, 10)
    show(r)

    # Try 0x6E + 00 + F8 07 + 2040 bytes (mirror the read response format)
    print("\n=== 0x6E + header + 0x7F8 data (mirror read format) ===", flush=True)
    chunk = bytearray(0x7F8 + 4)  # 0x6E + 00 + F8 07 header + 0x7F8 data
    chunk[0] = 0x6E
    chunk[1] = 0x00
    struct.pack_into('<H', chunk, 2, 0x07F8)
    # NVS data: FORM + property 0x32
    chunk[4:8] = b'FORM'
    chunk[8] = 0x32
    chunk[9] = 0x01
    chunk[10] = 0x00
    jl_send(dev, jl_ch, bytes(chunk), "0x6E full chunk")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # Clean close
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "DONE")
    drain(dev, 1000)
    jl_send(dev, jl_ch, b'\x8d\x00\x00\x00', "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
