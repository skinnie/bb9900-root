#!/usr/bin/env python3 -Iu
"""BbDevMgr v8 - Rapid-fire protocol experiments.

PROVEN:
  - CHANNEL_OPEN (bare 0x03) → ACK (0x04) works
  - After ACK, USB crashes on next read OR send
  - EXCEPT: if second packet already queued in USB buffer (rapid-fire)
  - In rapid-fire, JAVADIAG 0x93 got response 0x00 (RESET = not understood)

From RE: JAVADIAG goes via LARGE_MSG (opcode 0x14) wrapper.
BbDevMgr packet format: [00][00][len:2LE][cmd][ch_id][flags][seq][payload]

This version tests different data formats after CHANNEL_OPEN in rapid-fire mode.
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def pkt(sock, data):
    return struct.pack('<HH', sock, len(data) + 4) + data

def send_raw(dev, data):
    dev.write(EP_OUT, data, timeout=3000)

def recv_raw(dev, timeout=2000):
    try:
        return bytes(dev.read(EP_IN, 65536, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        return b'ERR:' + str(e).encode()

def parse(raw):
    if raw is None: return -1, None
    if raw[:4] == b'ERR:': return -2, raw
    if len(raw) < 4: return -1, raw
    return struct.unpack_from('<H', raw, 0)[0], raw[4:]

def fmt(d):
    if d is None: return "(none)"
    return ' '.join('%02x' % b for b in d[:64])

def establish(dev):
    for _ in range(3):
        if recv_raw(dev, 200) is None: break

    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send_raw(dev, pkt(0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00'))
    recv_raw(dev)
    send_raw(dev, pkt(0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00'))

    for _ in range(5):
        r = recv_raw(dev, 3000)
        if r is None: break
        s, d = parse(r)
        if s == 0 and d and len(d) >= 2 and d[0] == 0x08: break

    for _ in range(3):
        if recv_raw(dev, 200) is None: break

    send_raw(dev, pkt(0, b'\x0a\x09\x00\x02\x10\x03\x00\x00'))
    for _ in range(3):
        if recv_raw(dev, 300) is None: break

    send_raw(dev, pkt(7, b'\x40\x00\x00\x01\x00\x00'))
    for _ in range(3):
        if recv_raw(dev, 500) is None: break

    return True

def reset_connect():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev: return None
    dev.reset(); time.sleep(2)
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

def rapid_test(dev, test_data, label):
    """CHANNEL_OPEN + test_data rapid-fire, read all responses."""
    send_raw(dev, pkt(0, b'\x03'))
    send_raw(dev, pkt(0, test_data))

    responses = []
    for _ in range(5):
        r = recv_raw(dev, 2000)
        if r is None: break
        s, d = parse(r)
        if s == -2:
            print("  %s: USB ERROR" % label)
            return responses
        responses.append((s, d))

    print("  %s → %d responses:" % (label, len(responses)))
    for i, (s, d) in enumerate(responses):
        print("    [%d] sock=%d: %s" % (i, s, fmt(d)))

    return responses

def main():
    print("BbDevMgr v8 — Rapid-fire data format probing")
    print("=" * 60)

    # Test 1: LARGE_MSG (0x14) wrapping JAVADIAG
    print("\n--- Test 1: LARGE_MSG(0x14) + JAVADIAG ---")
    dev = reset_connect()
    if dev:
        # LARGE_MSG format: [0x14][payload_with_javadiag]
        rapid_test(dev, b'\x14\x93', "LARGE_MSG+JAVADIAG")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 2: BbDevMgr-framed JAVADIAG
    print("\n--- Test 2: BbDevMgr-framed JAVADIAG ---")
    dev = reset_connect()
    if dev:
        # [00][00][0c 00][93][ff][00][01][01 32 00 00]
        bbdm = b'\x00\x00\x0c\x00\x93\xff\x00\x01\x01\x32\x00\x00'
        rapid_test(dev, bbdm, "BbDevMgr-framed JAVADIAG")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 3: BbDevMgr-framed LARGE_MSG wrapping JAVADIAG
    print("\n--- Test 3: BbDevMgr LARGE_MSG(JAVADIAG) ---")
    dev = reset_connect()
    if dev:
        # JAVADIAG_DUMP NVS read property 0x01:
        # Sub-protocol: [0x93][subcmd=read][prop_id][flags]
        javadiag_data = b'\x93\x01\x01\x00'
        # LARGE_MSG wrapper: [00][00][len:2LE][0x14][0xFF][00][01][payload]
        total_len = 8 + len(javadiag_data)
        bbdm = struct.pack('<HHBBBB', 0, total_len, 0x14, 0xFF, 0, 1) + javadiag_data
        rapid_test(dev, bbdm, "BbDevMgr LARGE_MSG")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 4: AUTH_CHALLENGE_REQUEST (maybe we need to request it)
    print("\n--- Test 4: AUTH requests after CHANNEL_OPEN ---")
    dev = reset_connect()
    if dev:
        # Maybe we need to request auth: opcode 0x0A for AUTH_CHALLENGE
        # But 0x0A is from device. Try AUTH_RESPONSE (0x0B) with empty data
        rapid_test(dev, b'\x0b', "AUTH_RESP bare")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 5: AUTH_RESPONSE_NO_UI (0x11)
    print("\n--- Test 5: AUTH_RESPONSE_NO_UI ---")
    dev = reset_connect()
    if dev:
        rapid_test(dev, b'\x11', "AUTH_RESP_NO_UI")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 6: Triple rapid-fire: CHANNEL_OPEN + cmd1 + cmd2
    print("\n--- Test 6: Triple rapid-fire ---")
    dev = reset_connect()
    if dev:
        send_raw(dev, pkt(0, b'\x03'))      # CHANNEL_OPEN
        send_raw(dev, pkt(0, b'\x0b'))      # AUTH_RESPONSE (bare)
        send_raw(dev, pkt(0, b'\x93'))      # JAVADIAG

        for i in range(8):
            r = recv_raw(dev, 2000)
            if r is None: break
            s, d = parse(r)
            if s == -2:
                print("  ERROR after %d responses" % i)
                break
            print("  [%d] sock=%d: %s" % (i, s, fmt(d)))
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 7: Send on socket 1 (opened by SOCKET_OPENED notification)
    print("\n--- Test 7: Data on socket 1 (data socket) ---")
    dev = reset_connect()
    if dev:
        send_raw(dev, pkt(0, b'\x03'))      # CHANNEL_OPEN on sock 0
        send_raw(dev, pkt(1, b'\x93'))      # JAVADIAG on sock 1

        for i in range(5):
            r = recv_raw(dev, 2000)
            if r is None: break
            s, d = parse(r)
            if s == -2:
                print("  ERROR after %d responses" % i)
                break
            print("  [%d] sock=%d: %s" % (i, s, fmt(d)))
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 8: BbDevMgr-framed JAVADIAG on socket 1
    print("\n--- Test 8: BbDevMgr JAVADIAG on socket 1 ---")
    dev = reset_connect()
    if dev:
        jd = b'\x00\x00\x09\x00\x93\xff\x00\x01'
        send_raw(dev, pkt(0, b'\x03'))      # CHANNEL_OPEN on sock 0
        send_raw(dev, pkt(1, jd))           # BbDevMgr JAVADIAG on sock 1

        for i in range(5):
            r = recv_raw(dev, 2000)
            if r is None: break
            s, d = parse(r)
            if s == -2:
                print("  ERROR after %d responses" % i)
                break
            print("  [%d] sock=%d: %s" % (i, s, fmt(d)))
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 9: Maybe we need to use CHANNEL_AUTH_RESPONSE2 (0x1C)
    print("\n--- Test 9: AUTH_RESPONSE2 (0x1C) ---")
    dev = reset_connect()
    if dev:
        rapid_test(dev, b'\x1c', "AUTH_RESP2")
        try: usb.util.release_interface(dev, 0)
        except: pass

    # Test 10: What about sending JAVADIAG WITHOUT channel open?
    # Just direct on sock 0, with BbDevMgr framing
    print("\n--- Test 10: Direct JAVADIAG (no CHANNEL_OPEN) ---")
    dev = reset_connect()
    if dev:
        # Try BbDevMgr-framed JAVADIAG directly
        jd = b'\x00\x00\x09\x00\x93\x00\x00\x01'
        send_raw(dev, pkt(0, jd))
        for i in range(3):
            r = recv_raw(dev, 2000)
            if r is None: break
            s, d = parse(r)
            print("  [%d] sock=%d: %s" % (i, s, fmt(d)))
        try: usb.util.release_interface(dev, 0)
        except: pass

    print("\n=== All tests complete ===")

if __name__ == '__main__':
    main()
