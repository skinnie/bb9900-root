#!/usr/bin/env python3 -Iu
"""NVS write using proper JL SEND_DATA format.

Barry protocol.h:
  SB_COMMAND_JL_SEND_DATA = 0x68
  Format: [0x68][00][size BE u16][data...]

  SB_COMMAND_JL_GET_DATA_ENTRY = 0x6E (device→host data)

My earlier 0x68 sent [0x68][00][00][00] = SEND_DATA with size=0.
The device responded with 0x6E data entries (NVS sections).

For a WRITE: [0x68][00][size_BE][NVS_data...]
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
    if label: print("  -> [%dB] %s%s [%s]" % (len(data), data.hex()[:80], '...' if len(data)>40 else '', label), flush=True)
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
    if not any(pkt[0] == 0x64 for pkt in r if pkt):
        sys.exit("0x93 failed")
    return ch


def main():
    print("NVS write using JL SEND_DATA format", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    jl_ch = open_session(dev)
    print("  Session active ch=%d\n" % jl_ch, flush=True)

    # Baseline property read
    print("=== Baseline property read ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x00\x00\x00\x00'), "READ")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # JL SEND_DATA format: [0x68][00][size_BE u16][data...]
    # The sub-protocol receives this, dispatches on first byte (0x68)
    # Handler sees [00][size_BE u16][data...] as the payload

    # NVS data to write: start with "FORM" header + property record
    nvs_data = b'FORM'
    # Add a property record: [count LE u16][id LE u16][len LE u16][value...]
    prop_data = struct.pack('<HHH', 1, 0x32, 1) + b'\x00'  # 1 prop, id=0x32, len=1, val=0
    nvs_data += prop_data

    # Test 1: SEND_DATA with small NVS image
    print("\n=== Test 1: SEND_DATA (0x68 00 size_BE data) ===", flush=True)
    send_pkt = struct.pack('>BBH', 0x68, 0x00, len(nvs_data)) + nvs_data
    tx(dev, jl_frame(jl_ch, send_pkt), "SEND_DATA small")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # Test 2: SEND_DATA with 0x7F8-byte chunk (matching firmware's expected size)
    print("\n=== Test 2: SEND_DATA 0x7F8 chunk ===", flush=True)
    chunk_data = bytearray(0x7F8)
    chunk_data[0:4] = b'FORM'
    chunk_data[4:12] = prop_data
    send_pkt = struct.pack('>BBH', 0x68, 0x00, 0x07F8) + bytes(chunk_data)
    tx(dev, jl_frame(jl_ch, send_pkt), "SEND_DATA 0x7F8")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # Test 3: SEND_DATA with size=0 first (request), then SEND_DATA with data
    print("\n=== Test 3: SEND_DATA(size=0) then SEND_DATA(data) ===", flush=True)
    tx(dev, jl_frame(jl_ch, struct.pack('>BBH', 0x68, 0x00, 0)), "SEND_DATA size=0")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r, "  req: ")
    # Now send with actual data
    tx(dev, jl_frame(jl_ch, struct.pack('>BBH', 0x68, 0x00, 0x07F8) + bytes(chunk_data)), "SEND_DATA data")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  data: ")

    # Test 4: Maybe the sub-protocol uses the SECOND byte as the sub-sub-command
    # 0x68 00 = read (GET_DATA with no size)
    # 0x68 01 = write (PUT_DATA?)
    print("\n=== Test 4: 0x68 01 (put mode?) + size + data ===", flush=True)
    send_pkt = struct.pack('>BBH', 0x68, 0x01, len(nvs_data)) + nvs_data
    tx(dev, jl_frame(jl_ch, send_pkt), "0x68 01 put")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r)

    # Test 5: What if the write uses 0x67 (SET_COD_SIZE) to set size,
    # then 0x68 to send data? This matches the standard module upload flow:
    # SET_COD_SIZE → SEND_DATA → SAVE_MODULE
    print("\n=== Test 5: SET_COD_SIZE + SEND_DATA ===", flush=True)
    # Set size first
    tx(dev, jl_frame(jl_ch, struct.pack('>BBH', 0x67, 0x00, len(nvs_data))), "SET_COD_SIZE")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r, "  size: ")
    # Then send data
    tx(dev, jl_frame(jl_ch, struct.pack('>BBH', 0x68, 0x00, len(nvs_data)) + nvs_data), "SEND_DATA")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  data: ")

    # Test 6: Try the full module upload sequence inside the sub-protocol
    # SET_COD_FILENAME → SET_COD_SIZE → SEND_DATA → SAVE_MODULE
    print("\n=== Test 6: Full upload sequence ===", flush=True)
    # SET_COD_FILENAME (0x80)
    filename = b'NVSTORE\x00'
    tx(dev, jl_frame(jl_ch, b'\x80\x00' + struct.pack('>H', len(filename)) + filename), "SET_FILENAME")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r, "  fn: ")
    # SET_COD_SIZE (0x67) with size BE
    total_size = 0x7F8
    tx(dev, jl_frame(jl_ch, struct.pack('>BBH', 0x67, 0x00, total_size)), "SET_SIZE")
    r = jl_recv(dev, jl_ch, 3000, 10)
    show(r, "  sz: ")
    # SEND_DATA (0x68) with 0x7F8 bytes
    tx(dev, jl_frame(jl_ch, struct.pack('>BBH', 0x68, 0x00, 0x07F8) + bytes(chunk_data)), "SEND_DATA")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  sd: ")
    # SAVE_MODULE (0x7E) with module ID 0
    tx(dev, jl_frame(jl_ch, struct.pack('>BBH', 0x7E, 0x00, 0x0000)), "SAVE_MODULE")
    r = jl_recv(dev, jl_ch, 5000, 20)
    show(r, "  sv: ")

    # Check properties
    print("\n=== Final property read ===", flush=True)
    tx(dev, jl_frame(jl_ch, b'\x00\x00\x00\x00'), "READ")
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
