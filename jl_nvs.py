#!/usr/bin/env python3 -Iu
"""Send JAVADIAG_DUMP (0x93) on the JavaLoader channel.

0x93 is a LOADER opcode (jump table 2 at VA 0x40224A38, handler 0x40225C34).
Previous attempts sent it on JVM debug — wrong channel.
The JL protocol: [opcode u8][params...] on the opened socket.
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
    for _ in range(5):
        r = rx(dev, 3000)
        if r and len(r) >= 8 and r[4] == 0x02:
            break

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

def main():
    print("JAVADIAG_DUMP 0x93 via JavaLoader channel", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)

    # Open JavaLoader mode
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
        elif len(r) >= 8 and r[4] == 0x09:
            print("  JavaLoader REJECTED!", flush=True)
            break
        print("  pkt: %s" % r.hex(), flush=True)

    if jl_ch is None:
        sys.exit("Could not open JavaLoader")

    # Open socket
    print("\n=== OPEN_SOCKET ===", flush=True)
    tx(dev, build_cp(0x0A, jl_ch), "OPEN_SOCKET")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10:
            print("  Socket opened!", flush=True)
            break
        print("  pkt: %s" % r.hex(), flush=True)

    # Drain initial data
    drain(dev, 2000)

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
                print("    jl (%dB): resp=0x%02x %s%s" % (
                    len(data), data[0] if data else 0,
                    hx[:200], '...' if len(hx) > 200 else ''), flush=True)
            elif sock == 0:
                if len(r) >= 8 and r[4] == 0x13:
                    pass  # SEQ
                else:
                    print("    sock0: %s" % r.hex()[:60], flush=True)
            timeout = 3000
        return results

    # Step 1: Send JL HELLO (0x64) — required to start the session
    print("\n=== JL HELLO (0x64) ===", flush=True)
    jl_send(dev, jl_ch, b'\x64\x00\x00\x00', "HELLO")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=10)
    if r:
        for pkt in r:
            if pkt and pkt[0] == 0x65:
                print("  ** HELLO_ACK received!", flush=True)
            elif pkt and pkt[0] == 0x6F:
                print("  ** ERROR response", flush=True)

    # Step 2: Send 0x92 (NV_STORE_DUMP) — expected to be GATED
    print("\n=== NV_STORE_DUMP (0x92) — expect gated/error ===", flush=True)
    jl_send(dev, jl_ch, b'\x92\x00\x00\x00', "0x92 NvStoreDump")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=10)

    # Step 3: Send 0x93 (JAVADIAG_DUMP) — UNGATED!
    print("\n=== JAVADIAG_DUMP (0x93) — UNGATED! ===", flush=True)
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93 JavaDiagDump")
    r = jl_recv(dev, jl_ch, timeout=8000, max_reads=30)
    if r:
        total = b''.join(r)
        print("  Total received: %d bytes" % len(total), flush=True)
        # Check for 0x64 ACK (sub-protocol hello)
        for pkt in r:
            if pkt and pkt[0] == 0x64:
                print("  ** Got 0x64 (sub-protocol HELLO ACK)!", flush=True)

    # Step 4: If 0x93 started a sub-protocol, send sub-command 0x00 (NVS READ)
    print("\n=== Sub-cmd 0x00 (NVS READ) ===", flush=True)
    jl_send(dev, jl_ch, b'\x00', "sub=0x00 READ")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=30)

    # Step 5: Try different sub-command framings
    print("\n=== Sub-cmd 0x00 with 3-byte padding ===", flush=True)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00 padded")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=30)

    # Step 6: Try 0x93 with no params (just the opcode byte)
    print("\n=== 0x93 bare (1 byte) ===", flush=True)
    jl_send(dev, jl_ch, b'\x93', "0x93 bare")
    r = jl_recv(dev, jl_ch, timeout=5000, max_reads=30)

    # Step 7: Maybe the sub-protocol uses a different framing
    # From firmware: handler sends 0x64 ACK, registers callbacks, enters receive loop
    # Sub-commands might be raw bytes, not JL frames
    print("\n=== Fresh 0x93, then immediate sub-cmds ===", flush=True)
    jl_send(dev, jl_ch, b'\x93\x00\x00\x00', "0x93 fresh")
    time.sleep(0.1)
    jl_send(dev, jl_ch, b'\x00\x00\x00\x00', "sub=0x00")
    time.sleep(0.1)
    jl_send(dev, jl_ch, b'\x68\x00\x00\x00', "sub=0x68")
    time.sleep(0.1)
    jl_send(dev, jl_ch, b'\x7a\x00\x00\x00', "sub=0x7A DONE")
    r = jl_recv(dev, jl_ch, timeout=8000, max_reads=30)

    # Close
    print("\n=== Close ===", flush=True)
    jl_send(dev, jl_ch, b'\x8d\x00\x00\x00', "0x8D CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, jl_ch), "CLOSE_SOCKET")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
