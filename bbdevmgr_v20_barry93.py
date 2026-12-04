#!/usr/bin/env python3 -Iu
"""BbDevMgr v20 — Send 0x93 (JAVADIAG_DUMP) via Barry's JavaLoader socket.

v18/v19 findings:
  - TERM_REQ returns `93 00 00 00 JavaLoader` — the 0x93 byte might mean
    the JavaLoader channel supports opcode 0x93.
  - If so, we can bypass BbDevMgr entirely and use Barry protocol!

This version:
  1. Init Barry protocol on EP2 (ECHO, etc)
  2. Open JavaLoader channel (socket 5)
  3. Send JAVADIAG_DUMP 0x93 on that socket
  4. If accepted, read/write NVS property 0x32

Barry protocol format:
  Outgoing: [socket:2LE][size:2LE][data...]
  Socket 0 = control, socket 5 = JavaLoader

JavaLoader commands (from Barry source):
  HELLO = 0x64, DEVICE_INFO = 0x71, PUT_LOAD = 0x65, etc.
  For raw commands: [cmd:1][unk:1][data_size:2LE] then [data...]
"""

import struct, time
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

SOCK_CTRL = 0
SOCK_JAVALOADER = 5


def barry_pkt(socket, data):
    return struct.pack('<HH', socket, len(data)) + data


def parse_barry(raw):
    if len(raw) < 4:
        return None, None, raw
    sock, size = struct.unpack_from('<HH', raw)
    data = raw[4:4+size]
    return sock, size, data


def connect():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return None
    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        return None
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)
    while True:
        try: dev.read(EP_IN, 65536, timeout=300)
        except: break
    return dev


def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=3000)
    print("  -> %s (%dB): %s" % (label, len(data), ' '.join('%02x' % b for b in data[:48])))


def rx(dev, timeout=3000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        print("  <- ERR: %s" % e)
        return b'ERROR'


def rx_all(dev, timeout=1000, count=5):
    results = []
    for _ in range(count):
        r = rx(dev, timeout)
        if r is None:
            break
        if r == b'ERROR':
            results.append(r)
            break
        results.append(r)
    return results


def show_barry(raw, prefix="  "):
    if raw == b'ERROR':
        print("%s[ERROR]" % prefix); return
    sock, size, data = parse_barry(raw)
    if sock is not None:
        print("%ssock=%d size=%d: %s" % (prefix, sock, size,
              ' '.join('%02x' % b for b in data[:64])))
        if data:
            try:
                ascii_str = data.decode('ascii', errors='replace')
                if any(c.isalpha() for c in ascii_str):
                    print("%s  ascii: %s" % (prefix, ascii_str[:80]))
            except:
                pass
    else:
        print("%sraw: %s" % (prefix, raw[:64].hex()))


def main():
    print("BbDevMgr v20 — JAVADIAG_DUMP via Barry JavaLoader")
    print("=" * 60)

    dev = connect()
    if not dev:
        return

    try:
        # === Step 1: Barry ECHO ===
        print("\n=== Step 1: Barry ECHO ===")
        # Barry sends ECHO on socket 0: data = random bytes
        echo_data = b'\x01\x00\x00\x00'
        tx(dev, barry_pkt(SOCK_CTRL, echo_data), "ECHO")
        r = rx(dev, 3000)
        if r:
            show_barry(r)
            sock, _, data = parse_barry(r)
            if sock == 0:
                print("  [+] Socket 0 response")
            else:
                print("  [-] Unexpected socket %s" % sock)

        # Read any additional control data
        for r in rx_all(dev, timeout=1000, count=5):
            show_barry(r)

        # === Step 2: Send JavaLoader HELLO (0x64) on socket 5 ===
        print("\n\n=== Step 2: JavaLoader HELLO ===")
        # JavaLoader packets: [cmd:1][padding:1][data_size:2LE][data...]
        # HELLO: cmd=0x64, no data
        jl_hello = struct.pack('<BBH', 0x64, 0x00, 0x0000)
        tx(dev, barry_pkt(SOCK_JAVALOADER, jl_hello), "JL HELLO")
        for r in rx_all(dev, timeout=3000, count=5):
            show_barry(r)

        # === Step 3: Try 0x93 (JAVADIAG_DUMP) directly on socket 5 ===
        print("\n\n=== Step 3: JAVADIAG_DUMP 0x93 on socket 5 ===")
        # Format: [0x93][0x00][data_size:2LE][data...]
        # Sub-command 0x00 = read NVS
        # Data: [sub_cmd=0x00][prop_id=0x32]
        jl_93_read = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
        tx(dev, barry_pkt(SOCK_JAVALOADER, jl_93_read), "JL 0x93 read NVS 0x32")
        for r in rx_all(dev, timeout=3000, count=5):
            show_barry(r)
            if r != b'ERROR':
                sock, _, data = parse_barry(r)
                if sock == SOCK_JAVALOADER and data:
                    if data[0] == 0x93:
                        print("  *** 0x93 RESPONSE! ***")
                    elif data[0] == 0x6F:
                        print("  [-] 0x6F = unknown command")

        # === Step 4: Try 0x93 without data ===
        print("\n\n=== Step 4: 0x93 no data ===")
        jl_93_bare = struct.pack('<BBH', 0x93, 0x00, 0)
        tx(dev, barry_pkt(SOCK_JAVALOADER, jl_93_bare), "JL 0x93 bare")
        for r in rx_all(dev, timeout=3000, count=5):
            show_barry(r)

        # === Step 5: Try 0x92 (NvStoreDump) on socket 5 ===
        print("\n\n=== Step 5: NvStoreDump 0x92 on socket 5 ===")
        jl_92 = struct.pack('<BBH', 0x92, 0x00, 0)
        tx(dev, barry_pkt(SOCK_JAVALOADER, jl_92), "JL 0x92 NvStoreDump")
        for r in rx_all(dev, timeout=3000, count=5):
            show_barry(r)

        # === Step 6: Try on loader socket (socket 8 = Bypass data?) ===
        print("\n\n=== Step 6: 0x93 on various sockets ===")
        for sock in [3, 4, 6, 7, 8, 9, 10, 0xE02 & 0xFFFF]:
            jl_93 = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
            tx(dev, barry_pkt(sock, jl_93), "0x93 sock=%d" % sock)
            for r in rx_all(dev, timeout=1000, count=3):
                show_barry(r)
                if r != b'ERROR':
                    s, _, d = parse_barry(r)
                    if s == sock and d:
                        print("  ** RESPONSE on socket %d! **" % sock)

        # === Step 7: Try DEVICE_INFO (0x71) on socket 5 ===
        print("\n\n=== Step 7: DEVICE_INFO 0x71 ===")
        jl_devinfo = struct.pack('<BBH', 0x71, 0x00, 0)
        tx(dev, barry_pkt(SOCK_JAVALOADER, jl_devinfo), "JL DEVICE_INFO")
        for r in rx_all(dev, timeout=3000, count=5):
            show_barry(r)

        # === Step 8: Try DEBUG_MODE (0x70) then 0x93 ===
        print("\n\n=== Step 8: DEBUG_MODE then 0x93 ===")
        jl_debug = struct.pack('<BBH', 0x70, 0x00, 0)
        tx(dev, barry_pkt(SOCK_JAVALOADER, jl_debug), "JL DEBUG_MODE")
        for r in rx_all(dev, timeout=2000, count=3):
            show_barry(r)

        jl_93_read2 = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
        tx(dev, barry_pkt(SOCK_JAVALOADER, jl_93_read2), "JL 0x93 (after debug)")
        for r in rx_all(dev, timeout=3000, count=5):
            show_barry(r)

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
