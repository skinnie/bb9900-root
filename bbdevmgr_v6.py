#!/usr/bin/env python3 -Iu
"""BbDevMgr v6 - Rapid-fire command probing after CHANNEL_OPEN.

PROVEN: Sending commands immediately after CHANNEL_OPEN (back-to-back)
avoids the USB crash. The device responds before it has time to enforce
protocol ordering.

Strategy: CHANNEL_OPEN + test_cmd in rapid succession, then read all responses.
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def pkt(sock, data):
    return struct.pack('<HH', sock, len(data) + 4) + data

def send_raw(dev, data):
    dev.write(EP_OUT, data, timeout=3000)

def recv(dev, timeout=2000, bufsize=65536):
    try:
        raw = bytes(dev.read(EP_IN, bufsize, timeout=timeout))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        return b'ERR:' + str(e).encode()

def recv_all(dev, timeout=1000):
    results = []
    for _ in range(10):
        r = recv(dev, timeout=timeout)
        if r is None: break
        results.append(r)
    return results

def fmt(raw, limit=48):
    h = ' '.join('%02x' % b for b in raw[:limit])
    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw[:min(len(raw), limit)])
    return "%s | %s" % (h, a) if len(raw) > 0 else "(empty)"

def establish(dev):
    for _ in range(3):
        r = recv(dev, timeout=200)
        if r is None: break

    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send_raw(dev, pkt(0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00'))
    r = recv(dev)
    if r is None: return False

    send_raw(dev, pkt(0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00'))
    for _ in range(5):
        r = recv(dev, timeout=3000)
        if r is None: break
        if len(r) >= 5 and r[4] == 0x08: break

    for _ in range(3):
        r = recv(dev, timeout=200)
        if r is None: break

    send_raw(dev, pkt(0, b'\x0a\x09\x00\x02\x10\x03\x00\x00'))
    for _ in range(3):
        r = recv(dev, timeout=200)
        if r is None: break

    send_raw(dev, pkt(7, b'\x40\x00\x00\x01\x00\x00'))
    for _ in range(3):
        r = recv(dev, timeout=500)
        if r is None: break

    return True

def reset_and_connect():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev: return None
    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev: return None
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)
    if establish(dev):
        return dev
    return None

def test_rapid(dev, test_data, label):
    """Send CHANNEL_OPEN + test_data back-to-back, return responses."""
    # Send both packets without reading between them
    send_raw(dev, pkt(0, b'\x03'))  # CHANNEL_OPEN
    send_raw(dev, pkt(0, test_data))  # Test command

    # Read all responses
    results = recv_all(dev, timeout=2000)

    print("  %s: %d responses" % (label, len(results)))
    for i, r in enumerate(results):
        # Strip socket/size framing
        if len(r) >= 4:
            sock = struct.unpack_from('<H', r, 0)[0]
            data = r[4:]
            print("    [%d] sock=%d (%d B): %s" % (i, sock, len(data), fmt(data)))
        else:
            print("    [%d] raw: %s" % (i, fmt(r)))

    return results

def main():
    print("BbDevMgr v6 - Rapid-fire protocol exploration")
    print("=" * 50)

    # Test 1: JAVADIAG 0x93 alone
    print("\n--- Test 1: CHANNEL_OPEN + JAVADIAG 0x93 ---")
    dev = reset_and_connect()
    if dev:
        test_rapid(dev, b'\x93', "JAVADIAG bare")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 2: JAVADIAG with NVS read format (read prop 0x01)
    print("\n--- Test 2: CHANNEL_OPEN + JAVADIAG read prop 0x01 ---")
    dev = reset_and_connect()
    if dev:
        test_rapid(dev, b'\x93\x01\x01\x00', "JAVADIAG read 0x01")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 3: JAVADIAG with NVS read prop 0x32
    print("\n--- Test 3: CHANNEL_OPEN + JAVADIAG read prop 0x32 ---")
    dev = reset_and_connect()
    if dev:
        test_rapid(dev, b'\x93\x01\x32\x00', "JAVADIAG read 0x32")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 4: AUTH command after CHANNEL_OPEN
    # BbDevMgr auth: might start with 0x05 (challenge request)
    print("\n--- Test 4: CHANNEL_OPEN + AUTH (0x05) ---")
    dev = reset_and_connect()
    if dev:
        test_rapid(dev, b'\x05', "AUTH 0x05")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 5: Scan commands 0x00-0x20 for responses
    print("\n--- Test 5: CHANNEL_OPEN + command scan ---")
    dev = reset_and_connect()
    if dev:
        for cmd in range(0x00, 0x21):
            # Quick re-establish for each command
            test_rapid(dev, bytes([cmd]), "cmd 0x%02x" % cmd)
            # Check if device is still alive
            time.sleep(0.1)
            try:
                send_raw(dev, pkt(0, b'\x01\x00\x00\x00'))  # INFO_REQ
                r = recv(dev, timeout=1000)
                if r is None or b'ERR' in (r if isinstance(r, bytes) else b''):
                    print("  [!] Device dead after cmd 0x%02x, reconnecting..." % cmd)
                    try: usb.util.release_interface(dev, 0)
                    except: pass
                    dev = reset_and_connect()
                    if not dev:
                        print("  [!] Cannot reconnect!")
                        break
            except:
                try: usb.util.release_interface(dev, 0)
                except: pass
                dev = reset_and_connect()
                if not dev:
                    print("  [!] Cannot reconnect!")
                    break
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 6: Send JAVADIAG on socket 9 (the mode socket)
    print("\n--- Test 6: JAVADIAG on socket 9 ---")
    dev = reset_and_connect()
    if dev:
        # Send CHANNEL_OPEN on sock 0, then JAVADIAG on sock 9
        send_raw(dev, pkt(0, b'\x03'))
        send_raw(dev, pkt(9, b'\x93\x01\x01\x00'))
        results = recv_all(dev, timeout=2000)
        for i, r in enumerate(results):
            if len(r) >= 4:
                sock = struct.unpack_from('<H', r, 0)[0]
                print("  [%d] sock=%d: %s" % (i, sock, fmt(r[4:])))
        try: usb.util.release_interface(dev, 0)
        except: pass

    print("\n=== All tests complete ===")

if __name__ == '__main__':
    main()
