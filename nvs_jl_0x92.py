#!/usr/bin/env python3
"""Try NVS write via 0x92 on the JL channel directly.

0x92 (NvStoreDump) format from firmware RE:
  sub-cmd 0x01 = READ: struct.pack('<BBI', 0x92, 0x01, prop_id)
  sub-cmd 0x02 = WRITE: struct.pack('<BBI', 0x92, 0x02, prop_id) + value_bytes

Firmware says 0x92 is gated by struct[0x70] and struct[0x78], but let's
actually test it — the RE might be wrong or flags might be clear.

Also try 0x92 with sub-cmd 0x00 (might be a different read mode)
and other sub-cmds to map the protocol.
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82

seq = [0]
def build_cp(op, ch=0xFF, fl=0, pl=b''):
    pkt = struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, seq[0]) + pl
    seq[0] = (seq[0] + 1) & 0xFF
    return pkt

def jl_frame(ch, data):
    return struct.pack('<HH', ch, 4 + len(data)) + data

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
    if label: print("  -> %s" % label, flush=True)
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, timeout=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
    except usb.core.USBTimeoutError: return None
    except usb.core.USBError: return None

def drain(dev, timeout=1000):
    while rx(dev, timeout): timeout = 300

def jl_recv(dev, ch, timeout=5000, max_pkts=20):
    pkts = []
    for _ in range(max_pkts):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == 0 and len(r) >= 8 and r[4] == 0x13:
            tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            continue
        if sock == ch and len(r) > 4:
            pkt = r[4:]
            pkts.append(pkt)
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in pkt[:20])
            print("    jl(0x%02x,%dB): %s |%s|" % (pkt[0], len(pkt), pkt.hex()[:60], asc), flush=True)
        timeout = 2000
    return pkts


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


def main():
    print("NVS Write via 0x92 on JL Channel", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    ch = open_jl(dev)
    print("JL ch=%d\n" % ch, flush=True)

    # First confirm 0x79 NVS read works
    print("=== 0x79 NVS read (baseline) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79")
    pkts = jl_recv(dev, ch, 5000, 50)
    nvs_ok = any(p[0] == 0x6E for p in pkts) if pkts else False
    print("  0x79: %s\n" % ("OK (got data)" if nvs_ok else "FAILED"), flush=True)

    # Try 0x92 sub-commands
    print("=== 0x92 NvStoreDump sub-commands ===", flush=True)

    # Sub-cmd 0x00: unknown
    print("\n--- 0x92 sub=0x00 ---", flush=True)
    tx(dev, jl_frame(ch, struct.pack('<BB', 0x92, 0x00)), "0x92+0x00")
    jl_recv(dev, ch, 3000, 10)

    # Sub-cmd 0x01: READ property
    print("\n--- 0x92 sub=0x01, prop=0x01 ---", flush=True)
    tx(dev, jl_frame(ch, struct.pack('<BBI', 0x92, 0x01, 0x01)), "0x92 READ prop1")
    jl_recv(dev, ch, 3000, 10)

    # Sub-cmd 0x01: READ property 0x32
    print("\n--- 0x92 sub=0x01, prop=0x32 ---", flush=True)
    tx(dev, jl_frame(ch, struct.pack('<BBI', 0x92, 0x01, 0x32)), "0x92 READ prop0x32")
    jl_recv(dev, ch, 3000, 10)

    # Sub-cmd 0x02: WRITE property 0x32 = 0x00 (signing bypass)
    print("\n--- 0x92 sub=0x02, prop=0x32 = 0x00 (THE WRITE) ---", flush=True)
    tx(dev, jl_frame(ch, struct.pack('<BBI', 0x92, 0x02, 0x32) + b'\x00'), "0x92 WRITE prop0x32=0")
    pkts92 = jl_recv(dev, ch, 5000, 10)

    # Analyze the response
    if not pkts92:
        print("  No response (timeout) — might be gated", flush=True)
    else:
        for p in pkts92:
            if p[0] == 0x64:
                print("  ** ACK — command accepted! **", flush=True)
            elif p[0] == 0x00 and p == b'\x00\x04\x00\x00':
                print("  ERR(0x00040000) — command rejected (gated?)", flush=True)
            else:
                print("  Response: 0x%02x" % p[0], flush=True)

    # Try other sub-cmds for 0x92
    print("\n--- 0x92 sub-cmd scan (0x03-0x10) ---", flush=True)
    for sub in range(0x03, 0x11):
        tx(dev, jl_frame(ch, struct.pack('<BBI', 0x92, sub, 0x32)), "0x92 sub=0x%02x" % sub)
        pkts = jl_recv(dev, ch, 2000, 5)
        if pkts and not all(p == b'\x00\x04\x00\x00' for p in pkts):
            print("  ** INTERESTING response for sub=0x%02x **" % sub, flush=True)

    # Try 0x92 with different payload formats
    print("\n--- 0x92 alternate formats ---", flush=True)
    formats = [
        (struct.pack('<BB', 0x92, 0x02) + struct.pack('>I', 0x32) + b'\x00', "BE prop_id"),
        (struct.pack('<BB', 0x92, 0x02) + struct.pack('<H', 0x32) + b'\x00', "u16 prop_id"),
        (struct.pack('<BB', 0x92, 0x02) + bytes([0x32, 0x00]), "byte prop+val"),
        (struct.pack('<BB', 0x92, 0x02) + bytes([0x32]) + struct.pack('<I', 0), "byte+u32 val"),
        (b'\x92' + struct.pack('<I', 0x32) + b'\x00', "no subcmd"),
        (b'\x92\x02\x32\x00', "minimal 4byte"),
    ]
    for payload, label in formats:
        print("  [%s] %s" % (label, payload.hex()), flush=True)
        tx(dev, jl_frame(ch, payload), label)
        pkts = jl_recv(dev, ch, 2000, 5)

    # Verify NVS unchanged
    print("\n=== Final 0x79 verify ===", flush=True)
    tx(dev, jl_frame(ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79 verify")
    pkts = jl_recv(dev, ch, 5000, 50)
    nvs_data = b''
    for p in pkts:
        if p[0] == 0x6E and len(p) > 4:
            nvs_data += p[4:]
        elif p[0] not in (0x64, 0x00):
            nvs_data += p
    if nvs_data:
        needle = bytes([0x01, 0x13, 0x02, 0xa6])
        idx = nvs_data.find(needle)
        if idx >= 0:
            pos = idx
            print("  Properties:", flush=True)
            while pos + 1 < len(nvs_data):
                pid, pval = nvs_data[pos], nvs_data[pos + 1]
                mark = ''
                if pid == 0x32: mark = ' <-- WRITTEN!'
                elif pid == 0xFF: mark = ' (term)'
                print("    %02x:%02x%s" % (pid, pval, mark), flush=True)
                pos += 2
                if pid == 0xFF: break

    # Cleanup
    tx(dev, jl_frame(ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, ch), "CLOSE_CH")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
