#!/usr/bin/env python3 -Iu
"""Explore 0x93 sub-protocol: probe 0x68 write flow.

Findings so far:
  0x00 → 0x64 response, len=2, data=0000 (0 properties)
  0x68 → 0x6E response, len=4, data="FORM" (NVS format header)

Hypothesis: after 0x68 returns "FORM", the device is ready to receive
0x7F8-byte chunks of NVS write data, ACK'd with 0x6E per the firmware notes.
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
        timeout = 3000
    return results


def main():
    print("NVS 0x93 sub-protocol — write flow exploration", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)

    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'), "SELECT JL")
    jl_ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08: jl_ch = r[5]; break
    if jl_ch is None: sys.exit("JL failed")
    tx(dev, build_cp(0x0A, jl_ch))
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)

    jl_send(dev, jl_ch, b'\x64\x00\x00\x00', "HELLO")
    r = jl_recv(dev, jl_ch, 5000, 10)
    print("  JL ch=%d HELLO OK" % jl_ch, flush=True)

    # Start 0x93
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93")
    r = jl_recv(dev, jl_ch, 5000, 10)
    print("  Sub-protocol active", flush=True)

    # Test 1: Send 0x68, then immediately a 0x7F8-byte chunk
    print("\n=== Test 1: 0x68 → read response → send 0x7F8 chunk ===", flush=True)
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "sub=0x68")
    r = jl_recv(dev, jl_ch, 5000, 20)
    for pkt in r:
        print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    # Now send a 0x7F8-byte (2040) NVS image
    # Start with an NVS image: "FORM" header + property records
    # Format guess: FORM [size BE u32] [type 4cc] [properties...]
    nvs_img = bytearray(0x7F8)
    # Try: simple property format after FORM header
    # FORM header
    nvs_img[0:4] = b'FORM'
    # Total size (BE) of the FORM content
    struct.pack_into('>I', nvs_img, 4, 0x7F0)  # rest of chunk
    # Type tag
    nvs_img[8:12] = b'NVST'  # guess: NV STorage
    # Property: id=0x32, len=4, value=0x00000000
    # Chunk: "PROP" + size(4 BE) + id(2 BE) + value
    nvs_img[12:16] = b'PROP'
    struct.pack_into('>I', nvs_img, 16, 6)  # chunk size = 2 (id) + 4 (value)
    struct.pack_into('>H', nvs_img, 20, 0x32)  # property id
    struct.pack_into('>I', nvs_img, 22, 0)  # property value = 0

    print("  Sending 0x7F8-byte NVS image (FORM format)...", flush=True)
    jl_send(dev, jl_ch, bytes(nvs_img), "NVS img 0x7F8")
    r = jl_recv(dev, jl_ch, 8000, 30)
    for pkt in r:
        print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)
        if pkt[0] == 0x6E:
            print("    ** 0x6E ACK received!", flush=True)

    # Read back properties to check
    print("\n=== Property read after write ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00")
    r = jl_recv(dev, jl_ch, 5000, 20)
    for pkt in r:
        print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    # Try DONE
    print("\n=== DONE (0x7A) ===", flush=True)
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "sub=0x7A")
    r = jl_recv(dev, jl_ch, 3000, 10)
    for pkt in r:
        print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    # Test 2: Try a different approach — just send 0x68 with the property data inline
    print("\n=== Test 2: Fresh 0x93 → 0x68 with inline data ===", flush=True)
    # Need fresh sub-protocol
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93 fresh")
    r = jl_recv(dev, jl_ch, 5000, 10)
    for pkt in r:
        print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    # Try different data formats after 0x68
    # Maybe the "FORM" is telling us the READ format, not asking for FORM-formatted writes
    # Try sending raw property data
    print("\n  Test 2a: 0x68 + raw property (id=0x32, val=0x00)", flush=True)
    jl_send(dev, jl_ch, struct.pack('>BHI', 0x68, 0x32, 0), "0x68 prop write")
    r = jl_recv(dev, jl_ch, 5000, 20)
    for pkt in r:
        print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    # Test 3: Maybe the protocol is: send 0x68, get back current NVS,
    # modify it, send it back, get ACK. The "FORM" response IS the beginning of the dump,
    # and there's more coming if we keep reading.
    print("\n=== Test 3: 0x93 → 0x68 → long read ===", flush=True)
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93")
    r = jl_recv(dev, jl_ch, 5000, 10)

    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "sub=0x68")
    # Read with longer timeout and more iterations
    r = jl_recv(dev, jl_ch, 10000, 100)
    total = b''
    for pkt in r:
        total += pkt
        if len(total) <= 100 or len(r) < 5:
            print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)
    print("  Total received: %d bytes, %d packets" % (len(total), len(r)), flush=True)
    if len(total) > 4:
        print("  Full data: %s" % total.hex()[:200], flush=True)

    # Test 4: Send sub-cmd 0x00 with parameters (maybe prop ID)
    print("\n=== Test 4: Sub-cmd 0x00 with prop ID 0x32 ===", flush=True)
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93")
    r = jl_recv(dev, jl_ch, 5000, 10)

    # Maybe 0x00 takes a property ID as parameter
    jl_send(dev, jl_ch, struct.pack('>BH', 0x00, 0x32), "sub=0x00 prop=0x32")
    r = jl_recv(dev, jl_ch, 5000, 20)
    for pkt in r:
        print("    resp (0x%02x, %dB): %s" % (pkt[0], len(pkt), pkt.hex()[:100]), flush=True)

    # Test 5: Send all 256 possible sub-commands to find anything we missed
    print("\n=== Test 5: Sub-command scan (non-destructive) ===", flush=True)
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93")
    r = jl_recv(dev, jl_ch, 5000, 10)

    interesting = []
    for subcmd in range(0x100):
        if subcmd in (0x00, 0x68, 0x7A, 0x93, 0x64, 0x65, 0x6E):
            continue  # skip known
        jl_send(dev, jl_ch, bytes([subcmd, 0, 0, 0]), "sub=0x%02x" % subcmd)
        r = jl_recv(dev, jl_ch, 1000, 5)
        if r:
            for pkt in r:
                if pkt[0] != 0x00 or (len(pkt) > 1 and pkt[1:] != b'\x04\x00\x00'):
                    interesting.append((subcmd, pkt))
                    print("  0x%02x → 0x%02x (%dB): %s" % (subcmd, pkt[0], len(pkt), pkt.hex()[:60]), flush=True)

    if not interesting:
        print("  No interesting sub-commands found (all returned default 0x00+04+0000)", flush=True)
    else:
        print("  Found %d interesting sub-commands" % len(interesting), flush=True)

    # Close
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "DONE")
    drain(dev, 1000)
    jl_send(dev, jl_ch, b'\x8d\x00\x00\x00', "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE_SOCKET")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
