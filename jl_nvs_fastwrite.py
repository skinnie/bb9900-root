#!/usr/bin/env python3 -Iu
"""NVS fast-write: send 0x68 + data with no read gap.

Hypothesis: the 0x68 write handler has a short internal timeout.
If the host reads the 0x6E ACK before sending data, the handler
times out and returns to normal sub-command dispatch.

Try: send 0x68 and write data back-to-back (no reads between).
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
    if label: print("  -> [%dB] %s%s [%s]" % (len(data), data.hex()[:60], '...' if len(data)>30 else '', label), flush=True)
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
    tx(dev, jl_frame(ch, b'\x64\x00\x00\x00'), "HELLO")
    jl_recv(dev, ch, 5000, 10)
    tx(dev, jl_frame(ch, b'\x93\x00\x00\x00'), "0x93")
    r = jl_recv(dev, ch, 5000, 10)
    return ch


def main():
    print("NVS fast-write experiments", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    jl_ch = open_session(dev)
    print("  Session active ch=%d\n" % jl_ch, flush=True)

    # Read baseline properties
    print("=== Baseline ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x00\x00\x00\x00'), "READ props")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # NVS write data: simple property record
    # Trying different NVS image formats
    nvs_data = bytearray(0x7F8)
    nvs_data[0:4] = b'FORM'
    # Property 0x32 at offset 4
    nvs_data[4] = 0x32
    nvs_data[5] = 0x00

    # Test 1: Back-to-back — send 0x68 + immediately send data chunk
    print("\n=== Test 1: Back-to-back 0x68 + data ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x68\x00\x00\x00'), "0x68")
    tx(dev, jl_frame(jl_ch, bytes(nvs_data)), "data chunk")
    r = jl_recv(dev, jl_ch, 8000, 30)
    show(r)
    has_6e = any(pkt[0] == 0x6E for pkt in r if pkt)
    print("  0x6E ACK: %s" % has_6e, flush=True)

    # Test 2: Send 0x68 + data in SAME USB bulk write
    print("\n=== Test 2: 0x68 + data in same USB write ===", flush=True)
    combined = jl_frame(jl_ch, b'\x68\x00\x00\x00') + jl_frame(jl_ch, bytes(nvs_data))
    print("  -> [%dB combined] ..." % len(combined), flush=True)
    dev.write(EP_OUT, combined, timeout=5000)
    r = jl_recv(dev, jl_ch, 8000, 30)
    show(r)

    # Test 3: Maybe the write handler expects the response code 0x6E FROM the host
    # (like a "ping-pong" protocol: device sends 0x6E, host echoes 0x6E with data)
    print("\n=== Test 3: Host sends 0x6E (echo-write) ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x68\x00\x00\x00'), "0x68 read")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r, "  read: ")
    # Now echo 0x6E back with new data
    write_pkt = struct.pack('<BxH', 0x6E, 4) + b'FORM' + struct.pack('<BHB', 0x32, 1, 0x00)
    tx(dev, jl_frame(jl_ch, write_pkt), "0x6E echo-write")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  resp: ")

    # Test 4: Maybe the write data must be prefixed with 0x68 (not 0x00/0x6E)
    # and the TOTAL frame size must be exactly 0x7FC (sock header + 0x7F8)
    # But the sub-cmd 0x68 is the first byte, leaving 0x7F7 for data
    print("\n=== Test 4: Exact 0x7F8 frame with 0x68 prefix ===", flush=True)
    # First 0x68 = read
    tx(dev, jl_frame(jl_ch, b'\x68\x00\x00\x00'), "0x68 read")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r, "  read: ")
    # Then: 0x68 + 0x7F7 bytes = 0x7F8 total (matching the chunk size)
    write_chunk = bytearray(0x7F8)
    write_chunk[0] = 0x68
    write_chunk[1:5] = b'FORM'
    write_chunk[5] = 0x01  # 1 property (LE: 01 00)
    write_chunk[6] = 0x00
    write_chunk[7] = 0x32  # property ID
    write_chunk[8] = 0x01  # value length
    write_chunk[9] = 0x00  # value = 0
    tx(dev, jl_frame(jl_ch, bytes(write_chunk)), "0x68+FORM+prop")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  resp: ")

    # Test 5: What if the first 0x68 reads, and the write expects the data
    # WITHOUT any sub-command prefix? Just raw FORM data?
    # We need to bypass the sub-command dispatch.
    # Maybe use channel protocol flags? Or a different socket operation?
    print("\n=== Test 5: Back-to-back 0x68+data with 10ms delay ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x68\x00\x00\x00'), "0x68")
    time.sleep(0.01)  # 10ms — fast enough for firmware, slow enough for USB
    tx(dev, jl_frame(jl_ch, bytes(nvs_data)), "data")
    r = jl_recv(dev, jl_ch, 8000, 30)
    show(r)

    # Test 6: What about using the OPEN_SOCKET payload mechanism?
    # Maybe write data should go through the channel protocol, not JL frames
    print("\n=== Test 6: Write data as channel protocol frame ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x68\x00\x00\x00'), "0x68")
    time.sleep(0.01)
    # Send as channel protocol (sock=0, type=data) instead of JL frame
    cp_data = build_cp(0x0A, jl_ch, pl=bytes(nvs_data[:256]))
    tx(dev, cp_data, "CP data")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # Check if properties changed
    print("\n=== Final property read ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x00\x00\x00\x00'), "READ props")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # Close
    tx(dev, jl_frame(jl_ch, b'\x7a\x00\x00\x00'), "DONE")
    drain(dev, 1000)
    tx(dev, jl_frame(jl_ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
