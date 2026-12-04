#!/usr/bin/env python3 -Iu
"""BbDevMgr v4 - Open channel and send JAVADIAG_DUMP.

PROVEN:
  - INFO_REQUEST (0x01) on sock 0 -> INFO_REPLY (0x02) WORKS
  - QUERY_INFO (0x12) on sock 0 -> QUERY_INFO_REPLY (0x13) WORKS
  - CHANNEL_OPEN with JUST 0x03 (1 byte) -> 0x04 0x01 0x00 0x00 = channel 1 OPEN
  - Any extra bytes after 0x03 -> USB CRASH

This version: open channel, then try sending data on it.
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def send(dev, sock, data, label=""):
    pkt = struct.pack('<HH', sock, len(data) + 4) + data
    dev.write(EP_OUT, pkt, timeout=3000)
    h = ' '.join('%02x' % b for b in data[:48])
    print("  -> sock=%d %s: %s" % (sock, label, h))

def recv(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        if len(raw) < 4:
            return -1, raw
        sock = struct.unpack_from('<H', raw, 0)[0]
        data = raw[4:]
        h = ' '.join('%02x' % b for b in data[:64])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:48])
        print("  <- sock=%d (%d B): %s" % (sock, len(data), h))
        if any(32 <= b < 127 for b in data[:48]):
            print("     ascii: %s" % a)
        return sock, data
    except usb.core.USBTimeoutError:
        return -1, None
    except usb.core.USBError as e:
        print("  <- USB ERROR: %s" % e)
        raise

def drain(dev, timeout=500):
    while True:
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break

def establish(dev):
    drain(dev)

    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "INIT")
    s, d = recv(dev)
    if d is None or d[0] != 0x02:
        return False

    send(dev, 0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00', "SELECT_MODE")

    mode_id = None
    for _ in range(5):
        s, d = recv(dev, timeout=3000)
        if d is None: break
        if s == 0 and len(d) >= 2 and d[0] == 0x08:
            mode_id = d[1]
            print("[+] Mode accepted, mode_id=%d" % mode_id)
            break

    if mode_id is None:
        print("[-] Mode failed")
        return False

    drain(dev, timeout=500)

    # MODE_SELECTED with correct mode_id
    confirm = bytes([0x0a, mode_id, 0x00, 0x02, 0x10, 0x03, 0x00, 0x00])
    send(dev, 0, confirm, "MODE_SELECTED")
    drain(dev, timeout=500)

    # Open muxer on socket 7
    send(dev, 7, b'\x40\x00\x00\x01\x00\x00', "MUXER_OPEN")
    drain(dev, timeout=1000)

    return True

def main():
    print("BbDevMgr v4 - Channel open + JAVADIAG_DUMP")
    print("=" * 50)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost device"); return

    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        if not establish(dev):
            print("Failed to establish"); return

        print("\n--- Step 1: Open BbDevMgr channel ---")
        send(dev, 0, b'\x03', "CHANNEL_OPEN")
        s, d = recv(dev, timeout=3000)

        if d is None or len(d) < 2 or d[0] != 0x04:
            print("[-] Channel open failed")
            return

        channel_id = d[1]
        print("[+] Channel %d opened!" % channel_id)

        # Drain any extra notifications
        drain(dev, timeout=500)

        print("\n--- Step 2: Try sending data on channel %d ---" % channel_id)

        # Method A: Send on the channel's socket (socket = channel_id = 1?)
        # From the pcap, socket numbers map to channels
        # Socket 1 was opened by SOCKET_OPENED notification

        # Try JAVADIAG_DUMP 0x93 on socket 1 (the opened channel)
        print("\n[A] JAVADIAG 0x93 on socket %d:" % channel_id)
        try:
            send(dev, channel_id, b'\x93', "JAVADIAG")
            for _ in range(3):
                s, d = recv(dev, timeout=3000)
                if d is None: break
        except usb.core.USBError as e:
            print("  USB Error: %s" % e)

        # Method B: Send with channel framing on socket 0
        # Maybe the data needs: [channel_id:1][data...]
        print("\n[B] JAVADIAG with channel prefix on sock 0:")
        try:
            send(dev, 0, bytes([channel_id, 0x93]), "ch%d+JAVADIAG" % channel_id)
            for _ in range(3):
                s, d = recv(dev, timeout=3000)
                if d is None: break
        except usb.core.USBError as e:
            print("  USB Error: %s" % e)

        # Method C: Send AUTH_CHALLENGE first (maybe channel needs auth)
        # From BbDevMgr RE: auth uses RC4 with e=1
        # Challenge format might be: [0x05][challenge_data]
        print("\n[C] AUTH_CHALLENGE on sock 0:")
        try:
            send(dev, 0, b'\x05', "AUTH_CHALLENGE")
            for _ in range(3):
                s, d = recv(dev, timeout=3000)
                if d is None: break
        except usb.core.USBError as e:
            print("  USB Error: %s" % e)

        # Method D: Try DATA_SEND command (maybe cmd 0x06 or 0x07)
        print("\n[D] DATA commands on sock 0:")
        for cmd in [0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]:
            try:
                send(dev, 0, bytes([cmd]), "cmd_0x%02x" % cmd)
                s, d = recv(dev, timeout=1000)
                if d is not None and len(d) > 0:
                    print("  [!] Got response to 0x%02x!" % cmd)
            except usb.core.USBError as e:
                print("  USB Error on 0x%02x: %s" % (cmd, e))
                break

        # Method E: Try JAVADIAG with the NVS read format
        # Maybe it's: [0x93][record_num:1=0x32][read_flag:1=0x00]
        print("\n[E] NVS read format variations on sock 0:")
        for payload in [
            b'\x93\x01',  # JAVADIAG cmd=1 (read?)
            b'\x93\x01\x32',  # Read prop 0x32
            b'\x93\x01\x32\x00',  # Read prop 0x32
            b'\x93\x01\x01',  # Read prop 0x01 (known to exist)
        ]:
            try:
                send(dev, 0, payload, "NVS")
                s, d = recv(dev, timeout=1000)
                if d is not None and len(d) > 1:
                    print("  [!] Multi-byte response!")
            except usb.core.USBError as e:
                print("  USB Error: %s" % e)
                break

        print("\n--- Done ---")

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except: pass

if __name__ == '__main__':
    main()
