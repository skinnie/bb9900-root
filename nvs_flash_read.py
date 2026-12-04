#!/usr/bin/env python3 -u
"""Read raw NVS flash via JVM Debug memory read (0x50).

The NVS base is at 0x479FFFFC (from OS Metrics 0x78).
Flash is memory-mapped on ARM, so JVM Debug 0x50 can read it.

JVM Debug framing: [sock u16 LE][size u16 LE][inner_size u16 BE][cmd u8][params]

Also reads the BootROM Metrics (0x79) property table for comparison.
No writes. No erases. Read-only diagnostic.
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

def jvm_pkt(sock, cmd, params=b''):
    inner_size = 1 + len(params)
    total = 4 + 2 + 1 + len(params)
    return struct.pack('<HH', sock, total) + struct.pack('>H', inner_size) + bytes([cmd]) + params

def recv_all(dev, want_sock, timeout=5000, max_reads=30):
    pkts = []
    for _ in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == want_sock and len(r) > 4:
            pkts.append(r[4:])
        elif sock == 0 and len(r) >= 8 and r[4] == 0x13:
            # Auto-ACK seq handshake
            ack = build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4)
            tx(dev, ack, "SEQ_ACK")
        timeout = 2000
    return pkts

def open_mode(dev, mode_name):
    barry_handshake(dev)
    padded = (mode_name + '\x00' * 16)[:16].encode('ascii')
    tx(dev, build_cp(7, 0xFF, pl=padded), mode_name)
    ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08: ch = r[5]; break
        if len(r) >= 8 and r[4] == 0x09:
            print("  Mode %s REJECTED" % mode_name, flush=True)
            return None
    if ch is None:
        print("  Mode %s timeout" % mode_name, flush=True)
        return None
    tx(dev, build_cp(0x0A, ch))
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)
    return ch

def hexdump(data, offset=0, width=32):
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print("  %08x: %s  |%s|" % (offset + i, chunk.hex(), asc), flush=True)


def main():
    print("NVS Flash Read — JVM Debug memory read + JL 0x79", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()

    # Phase 1: JL channel — read BootROM Metrics for reference
    print("\n=== Phase 1: JL 0x79 (BootROM Metrics) ===", flush=True)
    jl_ch = open_mode(dev, 'RIM_JavaLoader')
    if jl_ch is None:
        sys.exit("JL failed")
    print("  JL ch=%d" % jl_ch, flush=True)

    tx(dev, jl_frame(jl_ch, b'\x64\x00\x00\x00'), "HELLO")
    drain(dev, 3000)

    tx(dev, jl_frame(jl_ch, b'\x79\x00\x00\x00\x00\x00\x00\x00'), "0x79")
    pkts = recv_all(dev, jl_ch, 5000)
    bootrom_data = b''
    for pkt in pkts:
        if pkt[0] != 0x64:
            bootrom_data += pkt

    prop_offset = -1
    if bootrom_data:
        print("  BootROM Metrics: %d bytes" % len(bootrom_data), flush=True)
        needle = bytes([0x01, 0x13, 0x02, 0xa6])
        for i in range(len(bootrom_data) - len(needle)):
            if bootrom_data[i:i+len(needle)] == needle:
                prop_offset = i
                break
        if prop_offset >= 0:
            prop_region = bootrom_data[prop_offset:prop_offset+32]
            pairs = []
            for j in range(0, len(prop_region) - 1, 2):
                k, v = prop_region[j], prop_region[j+1]
                if k == 0xFF: break
                pairs.append("%02x:%02x" % (k, v))
            print("  Properties: %s" % " ".join(pairs), flush=True)
            print("  %d properties, terminator at 0x79 offset %d" % (len(pairs), prop_offset + len(pairs) * 2), flush=True)
            ctx_start = max(0, prop_offset - 32)
            ctx_end = min(len(bootrom_data), prop_offset + 48)
            hexdump(bootrom_data[ctx_start:ctx_end], ctx_start)

    # Also read OS Metrics for NVS base address confirmation
    tx(dev, jl_frame(jl_ch, b'\x78\x00\x00\x00\x00\x00\x00\x00'), "0x78")
    pkts78 = recv_all(dev, jl_ch, 5000)
    os_data = b''
    for pkt in pkts78:
        if pkt[0] != 0x64:
            os_data += pkt
    if os_data:
        print("\n  OS Metrics: %d bytes" % len(os_data), flush=True)
        # Find 0x479FFFFC in the data
        for i in range(0, len(os_data) - 3, 4):
            v = struct.unpack_from('<I', os_data, i)[0]
            if v == 0x479FFFFC:
                print("  NVS base 0x479FFFFC at OS Metrics offset %d" % i, flush=True)
                hexdump(os_data[max(0,i-16):i+32], max(0,i-16))

    # Close JL
    tx(dev, jl_frame(jl_ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE")
    drain(dev, 1000)

    # Phase 2: JVM Debug — read memory at NVS flash region
    print("\n=== Phase 2: JVM Debug memory read ===", flush=True)

    usb.util.release_interface(dev, 0)
    time.sleep(0.5)
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev:
        sys.exit("Device lost")
    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface): dev.detach_kernel_driver(iface)
        except: pass
    usb.util.claim_interface(dev, 0)
    seq[0] = 0

    jvm_ch = open_mode(dev, 'RIM_JVMDebug')
    if jvm_ch is None:
        sys.exit("JVM Debug mode failed")

    print("  JVM ch=%d" % jvm_ch, flush=True)

    # Init JVM debug
    print("  JVM init (0x53)...", flush=True)
    tx(dev, jvm_pkt(jvm_ch, 0x53), "JVM_INIT")
    for _ in range(5):
        r = rx(dev, 3000)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == jvm_ch:
            print("  Init resp: %s" % r[4:].hex()[:40], flush=True)

    # JVM status (0x01) to verify channel works
    print("  JVM status (0x01)...", flush=True)
    tx(dev, jvm_pkt(jvm_ch, 0x01), "JVM_STATUS")
    pkts = recv_all(dev, jvm_ch, 5000)
    for pkt in pkts:
        print("  Status: %s" % pkt.hex()[:60], flush=True)

    if not pkts:
        print("  ** No JVM response — trying alternative init **", flush=True)
        # Send the HELLO (0x64) that JL uses
        tx(dev, jvm_pkt(jvm_ch, 0x64, b'\x00\x00\x00'), "JVM_HELLO")
        pkts = recv_all(dev, jvm_ch, 5000)
        for pkt in pkts:
            print("  Hello resp: %s" % pkt.hex()[:60], flush=True)

        # Retry status
        tx(dev, jvm_pkt(jvm_ch, 0x01), "JVM_STATUS")
        pkts = recv_all(dev, jvm_ch, 5000)
        for pkt in pkts:
            print("  Status2: %s" % pkt.hex()[:60], flush=True)

    # Try memory read (0x50) with address
    NVS_BASE = 0x479FFFFC

    print("\n=== Memory Read 0x50 at NVS base 0x%08x ===" % NVS_BASE, flush=True)
    tx(dev, jvm_pkt(jvm_ch, 0x50, struct.pack('>I', NVS_BASE)), "MEM_READ")
    pkts = recv_all(dev, jvm_ch, 5000)
    for pkt in pkts:
        print("  Read resp (%dB): %s" % (len(pkt), pkt.hex()[:80]), flush=True)

    # Try memory read at a known code address (should definitely be readable)
    CODE_ADDR = 0x40000000
    print("\n=== Memory Read 0x50 at code base 0x%08x ===" % CODE_ADDR, flush=True)
    tx(dev, jvm_pkt(jvm_ch, 0x50, struct.pack('>I', CODE_ADDR)), "MEM_READ code")
    pkts = recv_all(dev, jvm_ch, 5000)
    for pkt in pkts:
        print("  Code resp (%dB): %s" % (len(pkt), pkt.hex()[:80]), flush=True)

    # Try memory read at RAM (0x00000000)
    print("\n=== Memory Read 0x50 at RAM 0x00000000 ===", flush=True)
    tx(dev, jvm_pkt(jvm_ch, 0x50, struct.pack('>I', 0)), "MEM_READ ram")
    pkts = recv_all(dev, jvm_ch, 5000)
    for pkt in pkts:
        print("  RAM resp (%dB): %s" % (len(pkt), pkt.hex()[:80]), flush=True)

    # Try the gatekeeper struct address (known from firmware RE: 0x47800348)
    print("\n=== Memory Read 0x50 at gatekeeper 0x47800348 ===", flush=True)
    tx(dev, jvm_pkt(jvm_ch, 0x50, struct.pack('>I', 0x47800348)), "MEM_READ gate")
    pkts = recv_all(dev, jvm_ch, 5000)
    for pkt in pkts:
        print("  Gate resp (%dB): %s" % (len(pkt), pkt.hex()[:80]), flush=True)

    # Try a few more JVM commands to see what responds
    for cmd, name in [(0x03, "Unknown3"), (0x0B, "Unknown0B"), (0x0C, "ModList"),
                       (0x09, "Unknown09"), (0x0E, "ThreadInfo")]:
        print("\n  JVM cmd 0x%02x (%s):" % (cmd, name), flush=True)
        tx(dev, jvm_pkt(jvm_ch, cmd), "JVM_%s" % name)
        pkts = recv_all(dev, jvm_ch, 3000, max_reads=5)
        for pkt in pkts:
            print("    resp (%dB): %s" % (len(pkt), pkt.hex()[:60]), flush=True)
        if not pkts:
            print("    (no response)", flush=True)

    # Close
    tx(dev, build_cp(0x0B, jvm_ch), "CLOSE")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
