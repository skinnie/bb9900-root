#!/usr/bin/env python3 -Iu
"""NVS write via 0x93 sub-protocol — focused write attempts.

Confirmed protocol:
  JL HELLO → 0x65 ACK
  0x93 → 0x64 (sub-protocol)
  0x00 → property read: 0x64 + len=2 + 0000 (empty)
  0x68 → 0x6E + len=4 + "FORM" (NVS magic, write ready)

Hypothesis: each sub-command is the first byte of the JL frame data.
To write: send 0x68 + NVS data (0x7F7 bytes) = total 0x7F8.
Or: first 0x68 = read current, second 0x68 + data = write new.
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
        timeout = 3000
    return results

def show(pkts, prefix=""):
    for pkt in pkts:
        hx = pkt.hex()
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in pkt[:20])
        print("%s  (0x%02x, %dB): %s  |%s|" % (prefix, pkt[0], len(pkt), hx[:80], asc), flush=True)


def main():
    print("NVS Write — focused protocol attempts", flush=True)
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
    print("  JL ch=%d" % jl_ch, flush=True)

    # Start sub-protocol
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93")
    r = jl_recv(dev, jl_ch, 5000, 10)
    if not any(pkt[0] == 0x64 for pkt in r if pkt):
        sys.exit("0x93 failed")
    print("  Sub-protocol active\n", flush=True)

    # Read properties first
    print("=== Baseline property read ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "READ props")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  ")

    # Read flash (0x68) — initial
    print("\n=== Flash read (0x68) — initial ===", flush=True)
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "0x68 read")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  ")

    # Attempt A: Send ANOTHER 0x68 with data (write chunk)
    # Payload: 0x68 + 0x7F7 bytes of NVS data
    print("\n=== Attempt A: 0x68 + 0x7F7 bytes NVS data ===", flush=True)
    nvs = bytearray(0x7F7)
    # NVS FORM format with one property
    nvs[0:4] = b'FORM'
    # Property 0x32 = 0 (bypass signing)
    # Guess the property encoding: [prop_id u8][value_len u8][value...]
    nvs[4] = 0x32  # property ID
    nvs[5] = 0x01  # value length
    nvs[6] = 0x00  # value = 0

    write_pkt = b'\x68' + bytes(nvs)
    jl_send(dev, jl_ch, write_pkt, "0x68+data A")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  ")
    got_ack = any(pkt[0] == 0x6E for pkt in r if pkt)
    if got_ack:
        print("  ** 0x6E WRITE ACK!", flush=True)

    # Attempt B: Send the data chunk WITHOUT 0x68 prefix but with FORM header
    print("\n=== Attempt B: Raw 0x7F8 FORM data (no 0x68 prefix) ===", flush=True)
    nvs2 = bytearray(0x7F8)
    nvs2[0:4] = b'FORM'
    nvs2[4] = 0x32
    nvs2[5] = 0x01
    nvs2[6] = 0x00
    jl_send(dev, jl_ch, bytes(nvs2), "raw FORM data")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  ")

    # Attempt C: Maybe the NVS is simpler — just property records, no FORM header
    print("\n=== Attempt C: 0x68 + raw property (no FORM) ===", flush=True)
    nvs3 = bytearray(0x7F7)
    # Property count (2 bytes LE) + property records
    struct.pack_into('<H', nvs3, 0, 1)  # 1 property
    # Property: [id u16 LE][len u16 LE][value...]
    struct.pack_into('<HHB', nvs3, 2, 0x32, 1, 0x00)
    jl_send(dev, jl_ch, b'\x68' + bytes(nvs3), "0x68+props C")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  ")
    got_ack = any(pkt[0] == 0x6E for pkt in r if pkt)
    if got_ack:
        print("  ** 0x6E WRITE ACK!", flush=True)

    # Attempt D: Send a full 0x7F8-byte chunk where byte 0 is 0x68
    # and the rest is the ENTIRE NVS image (including FORM)
    print("\n=== Attempt D: Exactly 0x7F8 bytes starting with 0x68 ===", flush=True)
    chunk = bytearray(0x7F8)
    chunk[0] = 0x68
    chunk[1:5] = b'FORM'
    # rest zeros = empty NVS with FORM header
    jl_send(dev, jl_ch, bytes(chunk), "0x7F8 chunk")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  ")
    got_ack = any(pkt[0] == 0x6E for pkt in r if pkt)
    if got_ack:
        print("  ** 0x6E WRITE ACK!", flush=True)

    # Read properties again
    print("\n=== Property read after writes ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "READ props")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  ")

    # Send DONE
    print("\n=== DONE ===", flush=True)
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "DONE")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r, "  ")

    # Close
    jl_send(dev, jl_ch, b'\x8d\x00\x00\x00', "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE_SOCKET")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
