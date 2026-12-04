#!/usr/bin/env python3 -Iu
"""BbDevMgr v3 - careful channel open and NVS access.

Proven: BbDevMgr protocol responds on socket 0 in RIM Bypass mode.
  INFO_REQUEST (0x01) -> INFO_REPLY (0x02) WORKS

This version carefully tries QUERY_INFO and CHANNEL_OPEN.
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def send(dev, sock, data, label=""):
    pkt = struct.pack('<HH', sock, len(data) + 4) + data
    dev.write(EP_OUT, pkt, timeout=3000)
    h = ' '.join('%02x' % b for b in data[:32])
    if label:
        print("  -> sock=%d %s: %s" % (sock, label, h))

def recv(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        if len(raw) < 4:
            return -1, raw
        sock = struct.unpack_from('<H', raw, 0)[0]
        data = raw[4:]
        h = ' '.join('%02x' % b for b in data[:48])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:48])
        print("  <- sock=%d (%d B): %s | %s" % (sock, len(data), h, a))
        return sock, data
    except usb.core.USBTimeoutError:
        print("  <- (timeout)")
        return -1, None

def drain(dev, timeout=500, limit=10):
    for _ in range(limit):
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break

def establish(dev):
    drain(dev, timeout=500)
    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "INIT")
    s, d = recv(dev)
    if d is None or d[0] != 0x02:
        print("INIT failed"); return False

    send(dev, 0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00', "SELECT_MODE")
    for _ in range(5):
        s, d = recv(dev, timeout=3000)
        if d is None: break
        if s == 0 and len(d) >= 1 and d[0] == 0x08:
            break

    drain(dev, timeout=500)
    send(dev, 0, b'\x0a\x07\x00\x02\x10\x03\x00\x00', "MODE_SELECTED")
    drain(dev, timeout=500)

    send(dev, 7, b'\x40\x00\x00\x01\x00\x00', "MUXER_OPEN")
    for _ in range(5):
        s, d = recv(dev, timeout=2000)
        if d is None: break
        if s == 7 and b'muxer' in d:
            print("[+] Connected!")
            return True
    return True

def main():
    print("BbDevMgr v3 — careful channel probe")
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
        establish(dev)
        drain(dev, timeout=500)

        # Test 1: INFO_REQUEST (should return INFO_REPLY)
        print("\n--- Test 1: INFO_REQUEST ---")
        send(dev, 0, b'\x01\x00\x00\x00', "INFO_REQ")
        recv(dev)

        # Test 2: QUERY_INFO (0x12)
        # From NOTES.md: QUERY_INFO_REQUEST (0x12) → QUERY_INFO_REPLY (0x13)
        # Format: [0x12][data...]
        print("\n--- Test 2: QUERY_INFO ---")
        send(dev, 0, b'\x12\x00\x00\x00', "QUERY_INFO")
        recv(dev)

        # Test 3: Extended QUERY_INFO with specific request
        print("\n--- Test 3: QUERY_INFO extended ---")
        send(dev, 0, b'\x12\x01\x00\x00\x00\x00\x00\x00', "QUERY_INFO_ext")
        recv(dev)

        # Test 4: Carefully try CHANNEL_OPEN (0x03)
        # From RE: cmd=3, channel=0xFF, flags=0, data_len=0 → 8 bytes total
        # Previously crashed USB. This time, handle it very carefully.
        print("\n--- Test 4: CHANNEL_OPEN (0x03, ch=0xFF) ---")
        print("[!] This may crash the USB connection. Reading any response with short timeout.")

        # Try minimal: just cmd byte
        send(dev, 0, b'\x03', "CHANNEL_OPEN_minimal")
        try:
            s, d = recv(dev, timeout=3000)
            if d is not None:
                print("[+] Got response to minimal CHANNEL_OPEN!")
        except usb.core.USBError as e:
            print("[!] USB Error: %s" % e)
            print("[!] USB connection may be dead")
            return

        # Test 5: If we survived, try with channel=0, not 0xFF
        print("\n--- Test 5: CHANNEL_OPEN ch=0 ---")
        send(dev, 0, b'\x03\x00', "CHANNEL_OPEN_ch0")
        try:
            s, d = recv(dev, timeout=3000)
        except usb.core.USBError as e:
            print("[!] USB Error: %s" % e)
            return

        # Test 6: Try with full format: cmd=3, ch=0, flags=0
        print("\n--- Test 6: CHANNEL_OPEN ch=0 flags=0 ---")
        send(dev, 0, b'\x03\x00\x00\x00', "CHANNEL_OPEN_ch0_f0")
        try:
            for _ in range(3):
                s, d = recv(dev, timeout=3000)
                if d is None: break
        except usb.core.USBError as e:
            print("[!] USB Error: %s" % e)
            return

        # Test 7: Try CHANNEL_OPEN with ch=1 and length=0
        print("\n--- Test 7: CHANNEL_OPEN ch=1 ---")
        send(dev, 0, b'\x03\x01\x00\x00\x00\x00\x00\x00', "CHANNEL_OPEN_ch1")
        try:
            for _ in range(3):
                s, d = recv(dev, timeout=3000)
                if d is None: break
        except usb.core.USBError as e:
            print("[!] USB Error: %s" % e)
            return

        # Test 8: If all good, try ch=0xFF (the BbDevMgr channel)
        print("\n--- Test 8: CHANNEL_OPEN ch=0xFF ---")
        send(dev, 0, b'\x03\xff\x00\x00\x00\x00\x00\x00', "CHANNEL_OPEN_chFF")
        try:
            for _ in range(5):
                s, d = recv(dev, timeout=3000)
                if d is None: break
                if s == 0 and len(d) >= 1:
                    if d[0] == 0x04:
                        print("[+] CHANNEL_OPEN_REPLY (0x04)!")
                        # Channel is open! Now we need to auth and send JAVADIAG
        except usb.core.USBError as e:
            print("[!] USB Error: %s" % e)
            return

        print("\n--- All tests complete ---")

    except usb.core.USBError as e:
        print("\n[!] Fatal USB Error: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except: pass

if __name__ == '__main__':
    main()
