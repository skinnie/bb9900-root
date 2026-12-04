#!/usr/bin/env python3 -Iu
"""BbDevMgr v2 — clean approach, no USB-crashing operations."""

import struct, sys, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def send(dev, sock, data, label=""):
    pkt = struct.pack('<HH', sock, len(data) + 4) + data
    dev.write(EP_OUT, pkt, timeout=3000)
    if label:
        print("  OUT sock=%d %s: %s" % (sock, label, fmt(data)))

def recv(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        if len(raw) < 4:
            return -1, raw
        sock = struct.unpack_from('<H', raw, 0)[0]
        return sock, raw[4:]
    except usb.core.USBTimeoutError:
        return -1, None

def recv_all(dev, timeout=1000, limit=10):
    r = []
    for _ in range(limit):
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break
        r.append((s, d))
    return r

def fmt(data, n=48):
    h = ' '.join('%02x' % b for b in data[:n])
    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:n])
    return "%s | %s" % (h, a)

def main():
    print("[*] Resetting device...")
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return
    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost device"); return

    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        # Drain
        recv_all(dev, timeout=500)

        # INIT
        token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        send(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00')
        s, d = recv(dev)
        if d is None or d[0] != 0x02:
            print("INIT failed"); return
        print("[+] INIT OK")

        # Select RIM Bypass
        send(dev, 0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00')
        for _ in range(5):
            s, d = recv(dev, timeout=3000)
            if d is None: break
            if s == 0 and d[0] == 0x08:
                print("[+] RIM Bypass accepted")
                break

        recv_all(dev, timeout=1000)
        send(dev, 0, b'\x0a\x07\x00\x02\x10\x03\x00\x00')
        recv_all(dev, timeout=1000)

        # Open muxer
        send(dev, 7, b'\x40\x00\x00\x01\x00\x00')
        for _ in range(5):
            s, d = recv(dev, timeout=2000)
            if d is None: break
            if s == 7 and b'muxer' in d:
                print("[+] Muxer OK")
                break

        recv_all(dev, timeout=500)

        print("\n=== Testing JAVADIAG_DUMP on various sockets ===")

        # Test: send on socket 7 (muxer)
        # NVS read all: just send 0x93 alone
        print("\n[1] JAVADIAG 0x93 alone on sock 7:")
        send(dev, 7, b'\x93')
        for s, d in recv_all(dev, timeout=2000):
            print("  IN sock=%d: %s" % (s, fmt(d)))

        # Test: send on socket 0
        print("\n[2] JAVADIAG 0x93 alone on sock 0:")
        send(dev, 0, b'\x93')
        for s, d in recv_all(dev, timeout=2000):
            print("  IN sock=%d: %s" % (s, fmt(d)))

        # Test: socket 7 with JAVADIAG NVS read format
        # From bbdevmgr_auth_decoded.md: JAVADIAG_DUMP packet format may be different
        # Try: [length:2LE][0x93][sub_cmd][data]
        print("\n[3] JAVADIAG framed [len:2LE][0x93][0x01] on sock 7:")
        send(dev, 7, struct.pack('<H', 2) + b'\x93\x01')
        for s, d in recv_all(dev, timeout=2000):
            print("  IN sock=%d: %s" % (s, fmt(d)))

        # Test: try using the muxer's channel open command
        # Muxer cmd 0x40 = open channel, 0x00 = channel type?, followed by params
        # Try opening a named channel for MAIN
        print("\n[4] Muxer OPEN CHANNEL 'MAIN' on sock 7:")
        # Channel open in muxer format: 40 [type] [id:2] [name]
        name = b'\\MAIN\x00'
        mux_cmd = b'\x40\x01' + struct.pack('<H', 1) + name
        send(dev, 7, mux_cmd)
        for s, d in recv_all(dev, timeout=2000):
            print("  IN sock=%d: %s" % (s, fmt(d)))

        # Test: BbDevMgr protocol via socket 0 with proper framing
        # From bbdevmgr_auth_decoded.md, the BbDevMgr uses:
        # INFO_REQUEST = 0x01, CHANNEL_OPEN = 0x03
        # Try INFO_REQUEST (safe, should not crash)
        print("\n[5] BbDevMgr INFO_REQUEST (0x01) on sock 0:")
        send(dev, 0, b'\x01\x00\x00\x00')
        for s, d in recv_all(dev, timeout=2000):
            print("  IN sock=%d: %s" % (s, fmt(d)))

        # Test: open a new socket on a different number via OPEN_SOCKET
        # The pcap shows sockets open with 0x13 notifications
        # After muxer opens, try to open socket 3 or 9 for BbDevMgr
        print("\n[6] Open socket 3 (possible BbDevMgr):")
        # From the control protocol, opening a socket might need a specific command
        # Socket 0x13 notifications showed socket counts incrementing
        # Try using the extended properties channel (0x1B from pcap) to list channels
        send(dev, 0, b'\x1b\xff\x00\x03\x02\x00\x00\x00')  # Open channel type 2
        for s, d in recv_all(dev, timeout=2000):
            print("  IN sock=%d: %s" % (s, fmt(d)))

        print("\n[7] NVS-specific protocol identifiers from EQS:")
        # Try the protocol identifiers found in Crot.dll: nVs?, nVsC, nVSc, tNVSP
        for tag in [b'nVs?', b'nVsC', b'nVSc', b'tNVSP']:
            print("  Trying '%s' on sock 7:" % tag.decode())
            send(dev, 7, tag)
            for s, d in recv_all(dev, timeout=1000):
                print("    IN sock=%d: %s" % (s, fmt(d)))

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("\n[!] USB Error: %s" % e)
        print("[!] Device may have disconnected/crashed")
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except: pass

if __name__ == '__main__':
    main()
