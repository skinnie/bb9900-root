#!/usr/bin/env python3 -Iu
"""NVS write via JAVADIAG_DUMP (0x93) sub-protocol on JavaLoader.

Sub-protocol confirmed working:
  0x93 → 0x64 (HELLO ACK) → session active
  0x00 → NVS READ → 0x64 + len + data (currently 00 00 = empty)
  0x68 → NVS WRITE (sends 0x7F8-byte chunks, ACK'd with 0x6E)
  0x7A → DONE

This tool attempts to write NVS property 0x32 to bypass code signing.
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82

def find_dev():
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev:
        sys.exit('No BB device (0x8004)')
    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface):
                dev.detach_kernel_driver(iface)
        except: pass
    try: dev.set_configuration()
    except: pass
    usb.util.claim_interface(dev, 0)
    return dev

def tx(dev, data, label=""):
    if label:
        print("  -> %s [%s]" % (data.hex(), label), flush=True)
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, timeout=5000):
    try:
        return bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        print("  USB err: %s" % e, flush=True)
        return None

def drain(dev, timeout=1000):
    while True:
        r = rx(dev, timeout)
        if r is None: break
        timeout = 300

seq = [0]

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    pkt = struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, seq[0]) + pl
    seq[0] = (seq[0] + 1) & 0xFF
    return pkt

def barry_handshake(dev):
    nonce = os.urandom(8)
    echo = struct.pack('<HH', 0, 16) + struct.pack('BBBB', 1, 0xFF, 0, 0) + nonce
    tx(dev, echo, "ECHO")
    seq[0] = 1
    attrs = [
        (0x01, 0x14), (0x04, 0x08), (0x02, 0x08),
        (0x05, 0x04), (0x06, 0x04), (0x07, 0x04), (0x08, 0x04),
    ]
    for atype, bsize in attrs:
        pkt = build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype))
        tx(dev, pkt)
        for _ in range(5):
            r = rx(dev, 3000)
            if r is None: break
            if len(r) >= 8 and r[4] == 0x06:
                break
    drain(dev, 500)
    print("  Barry handshake OK", flush=True)

def jl_send(dev, ch, data, label=""):
    frame = struct.pack('<HH', ch, 4 + len(data)) + data
    tx(dev, frame, label)

def jl_recv(dev, ch, timeout=5000, max_reads=30):
    results = []
    for _ in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == ch:
            data = r[4:]
            results.append(data)
            hx = data.hex()
            print("    jl (%dB): %s%s" % (
                len(data), hx[:200], '...' if len(hx) > 200 else ''), flush=True)
        elif sock == 0:
            if len(r) >= 8 and r[4] == 0x13:
                pass
            else:
                print("    sock0: %s" % r.hex()[:60], flush=True)
        timeout = 3000
    return results


def main():
    print("NVS Write via JAVADIAG_DUMP 0x93 sub-protocol", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)

    # Open JavaLoader
    print("\n=== Selecting RIM_JavaLoader ===", flush=True)
    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'), "SELECT JavaLoader")
    jl_ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08:
            jl_ch = r[5]
            print("  JavaLoader ch=%d" % jl_ch, flush=True)
            break
    if jl_ch is None:
        sys.exit("Could not open JavaLoader")

    # Open socket
    tx(dev, build_cp(0x0A, jl_ch), "OPEN_SOCKET")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10:
            print("  Socket opened!", flush=True)
            break
    drain(dev, 2000)

    # JL HELLO
    print("\n=== JL HELLO ===", flush=True)
    jl_send(dev, jl_ch, b'\x64\x00\x00\x00', "HELLO")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=10)
    hello_ok = any(pkt[0] == 0x65 for pkt in r if pkt)
    if not hello_ok:
        sys.exit("JL HELLO failed")
    print("  HELLO OK", flush=True)

    # Start 0x93 sub-protocol
    print("\n=== Start 0x93 sub-protocol ===", flush=True)
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93 start")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=10)
    sub_ok = any(pkt[0] == 0x64 for pkt in r if pkt)
    if not sub_ok:
        sys.exit("0x93 sub-protocol failed to start")
    print("  Sub-protocol active (got 0x64 ACK)", flush=True)

    # Read NVS first
    print("\n=== NVS READ (sub-cmd 0x00) ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00 READ")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=30)
    nvs_data = b''
    for pkt in r:
        if pkt and pkt[0] != 0x64:
            nvs_data += pkt
    print("  NVS data (%d bytes): %s" % (len(nvs_data), nvs_data.hex()), flush=True)

    # Try NVS WRITE (sub-cmd 0x68) with various data formats
    # Format hypothesis 1: NVS image with property records
    # [count u16 LE][propid u8][value_len u16 LE][value...]
    print("\n=== NVS WRITE attempt 1: 0x68 + minimal NVS image ===", flush=True)
    # Single property: id=0x32, value=0x00 (1 byte)
    nvs_image = struct.pack('<H', 1)  # count=1
    nvs_image += struct.pack('<BHB', 0x32, 1, 0x00)  # prop 0x32, len=1, val=0
    jl_send(dev, jl_ch, b'\x68' + nvs_image, "sub=0x68 write img1")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=10)
    for pkt in r:
        if pkt:
            print("  resp: 0x%02x %s" % (pkt[0], pkt.hex()), flush=True)
            if pkt[0] == 0x6E:
                print("  ** Got 0x6E ACK! Write accepted!", flush=True)

    # Format hypothesis 2: 0x68 is just the sub-cmd, followed by raw NVS data
    print("\n=== NVS WRITE attempt 2: 0x68 as bare sub-cmd, then data ===", flush=True)
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "sub=0x68")
    r = jl_recv(dev, jl_ch, timeout=3000, max_reads=10)
    for pkt in r:
        if pkt:
            print("  resp: 0x%02x %s" % (pkt[0], pkt.hex()), flush=True)

    # Then send the data chunk
    nvs_chunk = bytearray(0x7F8)  # 2040 bytes, padded with zeros
    # Put a simple NVS record at the start
    struct.pack_into('<H', nvs_chunk, 0, 1)  # count=1
    struct.pack_into('<BHB', nvs_chunk, 2, 0x32, 1, 0x00)  # prop 0x32=0
    jl_send(dev, jl_ch, bytes(nvs_chunk), "NVS data chunk")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=10)
    for pkt in r:
        if pkt:
            print("  resp: 0x%02x %s" % (pkt[0], pkt.hex()), flush=True)
            if pkt[0] == 0x6E:
                print("  ** Got 0x6E ACK!", flush=True)

    # Format hypothesis 3: Property ID in the sub-cmd byte
    # 0x68 might mean "write property", not "write NVS image"
    print("\n=== NVS WRITE attempt 3: prop_id=0x32 val=0x00 ===", flush=True)
    jl_send(dev, jl_ch, struct.pack('BBB', 0x68, 0x32, 0x00), "0x68 0x32 0x00")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=10)
    for pkt in r:
        if pkt:
            print("  resp: 0x%02x %s" % (pkt[0], pkt.hex()), flush=True)

    # Read NVS again to check if anything changed
    print("\n=== NVS READ again ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00 READ")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=30)
    nvs_data2 = b''
    for pkt in r:
        if pkt and pkt[0] != 0x64:
            nvs_data2 += pkt
    print("  NVS data (%d bytes): %s" % (len(nvs_data2), nvs_data2.hex()), flush=True)
    if nvs_data2 != nvs_data:
        print("  ** NVS CHANGED!", flush=True)
    else:
        print("  NVS unchanged", flush=True)

    # Send DONE
    print("\n=== DONE (sub-cmd 0x7A) ===", flush=True)
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "sub=0x7A DONE")
    r = jl_recv(dev, jl_ch, timeout=3000, max_reads=10)

    # Close
    print("\n=== Close ===", flush=True)
    jl_send(dev, jl_ch, b'\x8d\x00\x00\x00', "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE_SOCKET")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
