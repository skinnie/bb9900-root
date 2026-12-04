#!/usr/bin/env python3 -Iu
"""BbDevMgr v21 — Proper Barry init then JavaLoader 0x93.

v20 problem: sent Barry packets without init — device ignored everything.

This version does full Barry initialization:
  1. USB reset → wait for SEQ_HANDSHAKE
  2. ECHO response
  3. FETCH_ATTRIBUTE (minimum set)
  4. RIM Bypass mode (optional)
  5. Open JavaLoader socket
  6. Try 0x93 on JavaLoader
"""

import struct, time
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82


def barry_pkt(socket, data):
    return struct.pack('<HH', socket, len(data)) + data


def parse_barry(raw):
    if len(raw) < 4:
        return {'sock': -1, 'size': 0, 'data': raw}
    sock, size = struct.unpack_from('<HH', raw)
    data = raw[4:4+size] if size <= len(raw)-4 else raw[4:]
    return {'sock': sock, 'size': size, 'data': data}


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
    return dev


def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=5000)
    print("  -> %s (%dB): %s" % (label, len(data),
          ' '.join('%02x' % b for b in data[:64])))


def rx(dev, timeout=3000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        print("  <- ERR: %s" % e)
        return b'ERROR'


def rx_all(dev, timeout=2000, count=10):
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


def show(raw, prefix="  <- "):
    if raw == b'ERROR':
        print("%s[ERROR]" % prefix); return None
    p = parse_barry(raw)
    data_hex = ' '.join('%02x' % b for b in p['data'][:64])
    print("%ssock=%d size=%d: %s" % (prefix, p['sock'], p['size'], data_hex))
    if p['data']:
        try:
            txt = p['data'].decode('ascii', errors='replace')
            if sum(1 for c in txt if c.isalpha()) > 3:
                print("%s  ascii: %s" % (prefix, txt[:80]))
        except:
            pass
    return p


def barry_init(dev):
    """Full Barry protocol initialization."""
    # Wait for the device to send us something (SEQ_HANDSHAKE)
    print("  Waiting for device handshake...")
    for _ in range(10):
        r = rx(dev, 3000)
        if r and r != b'ERROR':
            p = show(r)
            if p and p['sock'] == 0:
                print("  [+] Got socket 0 handshake")
                break
    else:
        print("  [-] No handshake received, trying anyway")

    # Send ECHO on socket 0: typically 4 bytes of random data
    echo = barry_pkt(0, b'\x01\x00\x00\x00')
    tx(dev, echo, "ECHO")
    for r in rx_all(dev, timeout=3000, count=5):
        show(r)

    # FETCH_ATTRIBUTE: type in [u8] on socket 0
    # From desktop.pcap: types 0x01-0x11 are queried
    # Minimum: type 0x04 (device PIN), type 0x05 (description)
    print("\n  FETCH_ATTRIBUTE scan...")
    for attr_type in [0x04, 0x05, 0x08, 0x0A]:
        fetch = barry_pkt(0, struct.pack('<B', attr_type))
        tx(dev, fetch, "FETCH_ATTR 0x%02x" % attr_type)
        for r in rx_all(dev, timeout=1500, count=3):
            p = show(r)

    # Read any remaining control data
    print("\n  Draining remaining...")
    for r in rx_all(dev, timeout=1000, count=10):
        show(r)

    return True


def main():
    print("BbDevMgr v21 — Barry init + JavaLoader 0x93")
    print("=" * 60)

    dev = connect()
    if not dev:
        return

    try:
        # === Step 1: Barry init ===
        print("\n=== Step 1: Barry Init ===")
        if not barry_init(dev):
            print("Init failed"); return

        # === Step 2: RIM_JavaLoader HELLO on socket 5 ===
        print("\n\n=== Step 2: JavaLoader on socket 5 ===")
        # From Barry: JavaLoader uses socket 5
        # First, try sending HELLO (0x64)
        jl_hello = struct.pack('<BBH', 0x64, 0x00, 0x0000)
        tx(dev, barry_pkt(5, jl_hello), "JL HELLO sock=5")
        for r in rx_all(dev, timeout=3000, count=5):
            p = show(r)
            if p and p['sock'] == 5:
                print("  ** JavaLoader responded! **")

        # === Step 3: Try DEVICE_INFO (0x71) ===
        print("\n\n=== Step 3: DEVICE_INFO on sock 5 ===")
        jl_devinfo = struct.pack('<BBH', 0x71, 0x00, 0x0000)
        tx(dev, barry_pkt(5, jl_devinfo), "JL DEVINFO")
        for r in rx_all(dev, timeout=3000, count=5):
            p = show(r)
            if p and p['sock'] == 5:
                print("  ** Got device info! **")

        # === Step 4: Try 0x93 on socket 5 ===
        print("\n\n=== Step 4: JAVADIAG_DUMP 0x93 on sock 5 ===")
        # Sub-command 0x00 = read, prop 0x32
        jl_93 = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
        tx(dev, barry_pkt(5, jl_93), "JL 0x93 read 0x32")
        for r in rx_all(dev, timeout=5000, count=10):
            p = show(r)
            if p:
                if p['sock'] == 5 and p['data']:
                    if p['data'][0] == 0x93:
                        print("  *** 0x93 RESPONSE — NVS DATA! ***")
                    elif p['data'][0] == 0x6F:
                        print("  [-] 0x6F = unknown command")
                    else:
                        print("  [?] Response cmd=0x%02x" % p['data'][0])

        # === Step 5: Try 0x93 bare ===
        print("\n\n=== Step 5: 0x93 bare ===")
        jl_93_bare = struct.pack('<BBH', 0x93, 0x00, 0)
        tx(dev, barry_pkt(5, jl_93_bare), "JL 0x93 bare")
        for r in rx_all(dev, timeout=3000, count=5):
            show(r)

        # === Step 6: Try 0x92 (NvStoreDump) ===
        print("\n\n=== Step 6: NvStoreDump 0x92 ===")
        jl_92 = struct.pack('<BBH', 0x92, 0x00, 0)
        tx(dev, barry_pkt(5, jl_92), "JL 0x92")
        for r in rx_all(dev, timeout=3000, count=5):
            show(r)

        # === Step 7: Try on other sockets ===
        print("\n\n=== Step 7: 0x93 on other sockets ===")
        for sock in [3, 4, 6, 7, 8]:
            jl_93s = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
            tx(dev, barry_pkt(sock, jl_93s), "0x93 sock=%d" % sock)
            for r in rx_all(dev, timeout=1500, count=3):
                p = show(r)
                if p and p['sock'] == sock:
                    print("  ** RESPONSE on sock=%d! **" % sock)

        # === Step 8: RIM Bypass mode then try ===
        print("\n\n=== Step 8: RIM Bypass mode ===")
        # Bypass password: send on socket 0 with specific format
        # From Barry: RIM_Bypass uses a specific packet format
        # The bypass_pkt from desktop.pcap: socket 0, data = "RIM Bypass" mode
        bypass_data = b'\x52\x49\x4d\x20\x42\x79\x70\x61\x73\x73'  # "RIM Bypass"
        tx(dev, barry_pkt(0, bypass_data), "RIM Bypass")
        for r in rx_all(dev, timeout=3000, count=5):
            p = show(r)
            if p and p['sock'] != 0:
                print("  ** Got response on sock=%d (data socket?) **" % p['sock'])

        # After bypass, try on the data socket
        print("\n  Try 0x93 on bypass data sockets...")
        for sock in [5, 7, 8]:
            jl_93s = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
            tx(dev, barry_pkt(sock, jl_93s), "0x93 sock=%d (after bypass)" % sock)
            for r in rx_all(dev, timeout=2000, count=3):
                p = show(r)
                if p and p['sock'] == sock:
                    print("  ** RESPONSE! **")

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
