#!/usr/bin/env python3 -Iu
"""Send JAVADIAG_DUMP 0x93 through JVM Debug — matching bjvmdebug exactly."""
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

seq = [0]  # global seq counter

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    pkt = struct.pack('<HHBBBB', 0, 8 + len(pl), op, ch, fl, seq[0]) + pl
    seq[0] = (seq[0] + 1) & 0xFF
    return pkt

def barry_frame(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def barry_handshake(dev):
    """Exactly matching bjvmdebug's attribute exchange (7 attrs, no ExtProp)."""
    # ECHO
    nonce = os.urandom(8)
    echo = struct.pack('<HHBBBB', 0, 16, 1, 0xFF, 0, 0) + nonce
    tx(dev, echo, "ECHO")
    seq[0] = 1
    for _ in range(5):
        r = rx(dev, 3000)
        if r and len(r) >= 8 and r[4] == 0x02:
            break

    # Only the 7 attributes bjvmdebug sends (from the verbose trace)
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
    print("  Barry handshake OK (7 attrs)", flush=True)

def main():
    print("JAVADIAG_DUMP 0x93 via JVM Debug (bjvmdebug-matched)", flush=True)
    print("=" * 60, flush=True)

    # Phase 1: attribute exchange (no close/reopen — that kills the channel)
    dev = find_dev()
    barry_handshake(dev)

    # Phase 3: select JVMDebug mode
    print("\n=== Selecting JVMDebug ===", flush=True)
    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JVMDebug\x00\x00\x00\x00'), "SELECT JVMDebug")
    jvm_ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08:
            jvm_ch = r[5]
            print("  JVMDebug ACCEPTED ch=%d" % jvm_ch, flush=True)
            print("  full: %s" % r.hex(), flush=True)
            break

    if jvm_ch is None:
        sys.exit("JVMDebug mode rejected")

    # Phase 4: OPEN_SOCKET — NO PAYLOAD (matching bjvmdebug exactly)
    print("\n=== OPEN_SOCKET (no payload) ===", flush=True)
    tx(dev, build_cp(0x0A, jvm_ch), "OPEN_SOCKET")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        print("  pkt: %s" % r.hex(), flush=True)
        if len(r) >= 8 and r[4] == 0x10:
            print("  Socket opened!", flush=True)
            break

    # Phase 5: read initial data (DON'T ack SEQ — just read & consume)
    print("\n=== Initial JVM data ===", flush=True)
    for _ in range(10):
        r = rx(dev, 2000)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        print("  sock=%d: %s" % (sock, r.hex()), flush=True)
        if sock == jvm_ch:
            print("  ** JVM init: %s" % r[4:].hex(), flush=True)

    # Phase 6: send status commands like bjvmdebug does (all use seq=1)
    print("\n=== Status commands ===", flush=True)
    for opcode, label in [(0x53, "GetStatus"), (0x01, "Cmd01"), (0x6F, "Cmd6F"),
                           (0x8A, "Cmd8A"), (0x90, "Cmd90")]:
        payload = struct.pack('BBB', 0, 1, opcode)  # JVM: [00][seq=1][opcode]
        frame = barry_frame(jvm_ch, payload)
        tx(dev, frame, label)
        for _ in range(10):
            r = rx(dev, 3000)
            if r is None: break
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == jvm_ch:
                print("  [%s] JVM resp (%dB): %s" % (label, len(r) - 4, r[4:].hex()), flush=True)
            elif sock == 0 and len(r) >= 8 and r[4] == 0x13:
                pass  # Consume SEQ, don't ack
            else:
                print("  [%s] other: %s" % (label, r.hex()[:60]), flush=True)

    # Phase 7: send JAVADIAG_DUMP 0x93
    print("\n=== JAVADIAG_DUMP 0x93 ===", flush=True)
    payload = struct.pack('BBB', 0, 1, 0x93)  # JVM: [00][seq=1][0x93]
    frame = barry_frame(jvm_ch, payload)
    tx(dev, frame, "JAVADIAG 0x93")
    for _ in range(15):
        r = rx(dev, 5000)
        if r is None:
            print("  (timeout)", flush=True)
            break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        print("  sock=%d (%dB): %s" % (sock, len(r), r.hex()[:160]), flush=True)
        if sock == jvm_ch:
            data = r[4:]
            print("  ** JVM DATA: %s" % data.hex(), flush=True)

    # Phase 8: 0x93 sub-protocol — rapid-fire approach
    # Hypothesis: 0x93 starts a session, sub-commands must arrive quickly

    def jvm_cmd(dev, ch, data, label=""):
        frame = barry_frame(ch, data)
        tx(dev, frame, label)

    def jvm_read(dev, ch, timeout=3000, max_reads=20):
        results = []
        for _ in range(max_reads):
            r = rx(dev, timeout)
            if r is None: break
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == ch:
                data = r[4:]
                results.append(data)
                hx = data.hex()
                print("    jvm (%dB): %s%s" % (len(data), hx[:200], '...' if len(hx)>200 else ''), flush=True)
            elif sock == 0 and len(r) >= 8 and r[4] == 0x13:
                pass
            timeout = 2000
        return results

    # Test A: Send 0x93, read JUST the first 2 response packets (no timeout wait),
    # then immediately send sub-command 0x00
    print("\n=== Test A: 0x93 → quick read → sub=0x00 ===", flush=True)
    jvm_cmd(dev, jvm_ch, struct.pack('BBB', 0, 1, 0x93), "0x93")
    # Read the 2 expected response packets (0004 + 00000000) with short timeout
    r1 = jvm_read(dev, jvm_ch, timeout=2000, max_reads=5)
    # Immediately send sub-command 0x00 (NVS READ)
    jvm_cmd(dev, jvm_ch, struct.pack('BBB', 0, 1, 0x00), "sub=0x00")
    r2 = jvm_read(dev, jvm_ch, timeout=3000, max_reads=10)
    if r2:
        print("  ** GOT SUB RESPONSE!", flush=True)

    # Test B: Send 0x93 and 0x00 back-to-back WITHOUT reading in between
    print("\n=== Test B: 0x93 + sub=0x00 back-to-back ===", flush=True)
    jvm_cmd(dev, jvm_ch, struct.pack('BBB', 0, 1, 0x93), "0x93")
    time.sleep(0.05)  # tiny delay
    jvm_cmd(dev, jvm_ch, struct.pack('BBB', 0, 1, 0x00), "sub=0x00")
    r = jvm_read(dev, jvm_ch, timeout=5000, max_reads=20)
    print("  Got %d responses" % len(r), flush=True)

    # Test C: Send 0x93 with 0x68 appended in SAME frame (not separate)
    print("\n=== Test C: 0x93 0x68 in same JVM frame ===", flush=True)
    jvm_cmd(dev, jvm_ch, struct.pack('BBBB', 0, 1, 0x93, 0x68), "0x93+0x68 same frame")
    r = jvm_read(dev, jvm_ch)

    # Test D: 0x93 as opcode, then separately send raw sub-cmd bytes
    print("\n=== Test D: 0x93 → raw 0x00 (1 byte, no JVM framing) ===", flush=True)
    jvm_cmd(dev, jvm_ch, struct.pack('BBB', 0, 1, 0x93), "0x93")
    r1 = jvm_read(dev, jvm_ch, timeout=2000, max_reads=5)
    # Send raw 0x00 without JVM header
    jvm_cmd(dev, jvm_ch, b'\x00', "raw 0x00")
    r2 = jvm_read(dev, jvm_ch)

    # Test E: Maybe the firmware expects the LOADER channel protocol
    # (0x93 is a LOADER opcode, not JVM debug opcode)
    # On the loader, the protocol is: [cmd_byte][params...] without the [00][seq] header
    print("\n=== Test E: 0x93 as loader-style (no JVM header) ===", flush=True)
    jvm_cmd(dev, jvm_ch, b'\x93', "loader-style 0x93")
    r = jvm_read(dev, jvm_ch)

    print("\n=== Test F: loader-style 0x93 then 0x00 ===", flush=True)
    jvm_cmd(dev, jvm_ch, b'\x93', "loader 0x93")
    r1 = jvm_read(dev, jvm_ch, timeout=2000, max_reads=5)
    jvm_cmd(dev, jvm_ch, b'\x00', "loader sub=0x00")
    r2 = jvm_read(dev, jvm_ch)

    # Test G: The 0x93 response `00 04` might mean "send 4 bytes"
    # Try responding with 4 bytes
    print("\n=== Test G: 0x93 → respond with 4-byte payload ===", flush=True)
    jvm_cmd(dev, jvm_ch, struct.pack('BBB', 0, 1, 0x93), "0x93")
    r1 = jvm_read(dev, jvm_ch, timeout=2000, max_reads=5)
    jvm_cmd(dev, jvm_ch, struct.pack('BBBBBB', 0, 1, 0x00, 0x32, 0x00, 0x00), "resp 0x00 prop=0x32")
    r2 = jvm_read(dev, jvm_ch)

    # Close
    print("\n=== Close ===", flush=True)
    tx(dev, build_cp(0x0B, jvm_ch), "CLOSE")
    drain(dev, 1000)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
