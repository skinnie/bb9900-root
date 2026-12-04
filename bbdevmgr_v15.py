#!/usr/bin/env python3 -Iu
"""BbDevMgr v15 — Probe CHANNEL_OPEN variants on raw USB.

v14 findings:
  - Raw ChannelPacket on EP2 (no Barry) = WORKS for INFO_REQUEST
  - CHANNEL_OPEN (ch=0xFF) → OPEN_ACK → USB crash (I/O error)
  - Same crash as all previous attempts (bbypass, v9, v12)

Hypothesis: the device crashes because it expects something we're not sending,
or because the channel_id or format is wrong despite getting OPEN_ACK.

This version:
  1. Try CHANNEL_OPEN with different channel_ids (0x00, 0x01, 0x02, 0xFF)
  2. After each OPEN_ACK, do ultra-fast reads to catch AUTH_CHALLENGE
  3. Try sending CHANNEL_OPEN with OPEN_READY name payloads
  4. Try QUERY_INFO first (opcode 18) to get channel list
  5. Try AUTH_RESPONSE_NO_UI (opcode 17) if no challenge comes
"""

import struct, time, random, sys
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82


def build_pkt(opcode, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total_len = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total_len, opcode, channel_id, flags, seq) + payload


def parse_pkt(data):
    if len(data) < 8:
        return None
    _, _, tlen, op, ch, fl, sq = struct.unpack_from('<BBHBBBB', data)
    pl = data[8:max(8, tlen)] if tlen > 8 else b''
    names = {0:'RESET', 1:'INFO_REQ', 2:'INFO_REPLY', 3:'OPEN_REQ', 4:'OPEN_ACK',
             5:'OPEN_NAK', 6:'OPEN_READY', 7:'TERM_REQ', 8:'TERM_ACK',
             10:'AUTH_CHALLENGE', 11:'AUTH_RESP', 12:'AUTH_SUCCESS', 13:'AUTH_FAIL',
             17:'AUTH_RESP_NOUI', 18:'QUERY_REQ', 19:'QUERY_REPLY', 20:'LARGE_MSG',
             21:'AUTH_CHALLENGE2', 28:'AUTH_RESP2'}
    return {'op': op, 'name': names.get(op, 'UNK_%02x'%op), 'ch': ch, 'fl': fl, 'sq': sq, 'pl': pl}


def connect():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return None
    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost after reset"); return None
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)
    # Drain
    while True:
        try:
            dev.read(EP_IN, 65536, timeout=300)
        except Exception:
            break
    return dev


def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=3000)
    print("  -> %s: %s" % (label, ' '.join('%02x' % b for b in data[:48])))


def rx(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        print("  <- (%dB): %s" % (len(raw), ' '.join('%02x' % b for b in raw[:48])))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        print("  <- USB_ERR: %s" % e)
        return b'ERROR'


def fast_rx_all(dev, timeout=200, count=20):
    """Ultra-fast reads to catch everything before a crash."""
    results = []
    for _ in range(count):
        try:
            raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
            print("  <- (%dB): %s" % (len(raw), ' '.join('%02x' % b for b in raw[:64])))
            results.append(raw)
        except usb.core.USBTimeoutError:
            break
        except usb.core.USBError as e:
            print("  <- USB_ERR: %s" % e)
            results.append(b'ERROR')
            break
    return results


def verify_info(dev):
    """Send INFO_REQUEST, verify INFO_REPLY."""
    tx(dev, build_pkt(1, channel_id=0, seq=0), "INFO_REQ")
    r = rx(dev, timeout=3000)
    if r and len(r) >= 8:
        p = parse_pkt(r)
        if p and p['op'] == 2:
            print("  [+] INFO_REPLY OK")
            return True
    print("  [-] No INFO_REPLY")
    return False


def main():
    print("BbDevMgr v15 — CHANNEL_OPEN variant probe")
    print("=" * 60)

    # === Test 1: QUERY_INFO (opcode 18) — maybe lists channels ===
    print("\n=== Test 1: QUERY_INFO_REQUEST ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify_info(dev):
            return

        tx(dev, build_pkt(18, channel_id=0, seq=1), "QUERY_INFO_REQ")
        results = fast_rx_all(dev, timeout=3000, count=5)
        for r in results:
            if r == b'ERROR':
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d payload=%dB" % (p['name'], p['ch'], len(p['pl'])))
                    if p['pl']:
                        print("      %s" % p['pl'].hex())

        # Test INFO_EXTENDED (opcode 23)
        tx(dev, build_pkt(23, channel_id=0, seq=2), "INFO_EXTENDED_REQ")
        results = fast_rx_all(dev, timeout=3000, count=5)
        for r in results:
            if r == b'ERROR':
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d payload=%dB" % (p['name'], p['ch'], len(p['pl'])))
                    if p['pl']:
                        print("      %s" % p['pl'].hex())

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    # === Test 2: CHANNEL_OPEN with ch=0xFF + ultra-fast read ===
    print("\n\n=== Test 2: OPEN ch=0xFF + ultra-fast read ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify_info(dev):
            return

        tx(dev, build_pkt(3, channel_id=0xFF, seq=1), "OPEN ch=0xFF")
        # Read EVERYTHING as fast as possible
        results = fast_rx_all(dev, timeout=500, count=20)
        for r in results:
            if r == b'ERROR':
                print("  [crash detected]")
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d fl=0x%02x sq=%d pl=%dB" % (
                        p['name'], p['ch'], p['fl'], p['sq'], len(p['pl'])))
                    if p['pl']:
                        print("      %s" % p['pl'][:128].hex())

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    # === Test 3: CHANNEL_OPEN with ch=0x00 ===
    print("\n\n=== Test 3: OPEN ch=0x00 ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify_info(dev):
            return

        tx(dev, build_pkt(3, channel_id=0x00, seq=1), "OPEN ch=0x00")
        results = fast_rx_all(dev, timeout=500, count=20)
        for r in results:
            if r == b'ERROR':
                print("  [crash]")
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d fl=0x%02x sq=%d pl=%dB" % (
                        p['name'], p['ch'], p['fl'], p['sq'], len(p['pl'])))
                    if p['pl']:
                        print("      %s" % p['pl'][:128].hex())

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    # === Test 4: CHANNEL_OPEN with ch=0x01 ===
    print("\n\n=== Test 4: OPEN ch=0x01 ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify_info(dev):
            return

        tx(dev, build_pkt(3, channel_id=0x01, seq=1), "OPEN ch=0x01")
        results = fast_rx_all(dev, timeout=500, count=20)
        for r in results:
            if r == b'ERROR':
                print("  [crash]")
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d fl=0x%02x sq=%d pl=%dB" % (
                        p['name'], p['ch'], p['fl'], p['sq'], len(p['pl'])))
                    if p['pl']:
                        print("      %s" % p['pl'][:128].hex())

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    # === Test 5: CHANNEL_OPEN + immediate AUTH_RESPONSE_NO_UI ===
    print("\n\n=== Test 5: OPEN + immediate AUTH_RESP_NO_UI ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify_info(dev):
            return

        # Send OPEN and AUTH_RESP_NO_UI back-to-back (maybe device needs fast response)
        open_pkt = build_pkt(3, channel_id=0xFF, seq=1)
        # AUTH_RESPONSE_NO_UI with empty payload (no password)
        auth_noui = build_pkt(17, channel_id=0xFF, seq=2)

        tx(dev, open_pkt, "OPEN ch=0xFF")
        # Read OPEN_ACK first
        r = rx(dev, timeout=2000)
        if r and r != b'ERROR' and len(r) >= 8:
            p = parse_pkt(r)
            if p:
                print("  Got: %s ch=%d" % (p['name'], p['ch']))
                if p['op'] == 4:
                    # Immediately send AUTH_RESPONSE_NO_UI
                    tx(dev, auth_noui, "AUTH_RESP_NOUI (immediate)")
                    results = fast_rx_all(dev, timeout=1000, count=10)
                    for r2 in results:
                        if r2 == b'ERROR':
                            print("  [crash]")
                            break
                        if len(r2) >= 8:
                            p2 = parse_pkt(r2)
                            if p2:
                                print("  [!] %s ch=%d pl=%dB" % (p2['name'], p2['ch'], len(p2['pl'])))
                                if p2['pl']:
                                    print("      %s" % p2['pl'][:64].hex())

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    # === Test 6: OPEN with a name payload (maybe device NEEDS a channel name) ===
    print("\n\n=== Test 6: OPEN with channel name 'Desktop' ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify_info(dev):
            return

        # Try a known channel name
        name = b'Desktop\x00'
        tx(dev, build_pkt(3, channel_id=0xFF, seq=1, payload=name), "OPEN 'Desktop'")
        results = fast_rx_all(dev, timeout=1000, count=10)
        for r in results:
            if r == b'ERROR':
                print("  [crash]")
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d pl=%dB" % (p['name'], p['ch'], len(p['pl'])))
                    if p['pl']:
                        print("      %s" % p['pl'][:128].hex())

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    # === Test 7: OPEN with name 'Loader' ===
    print("\n\n=== Test 7: OPEN with channel name 'Loader' ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify_info(dev):
            return

        name = b'Loader\x00'
        tx(dev, build_pkt(3, channel_id=0xFF, seq=1, payload=name), "OPEN 'Loader'")
        results = fast_rx_all(dev, timeout=1000, count=10)
        for r in results:
            if r == b'ERROR':
                print("  [crash]")
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d pl=%dB" % (p['name'], p['ch'], len(p['pl'])))
                    if p['pl']:
                        print("      %s" % p['pl'][:128].hex())

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    print("\n\n=== All tests done ===")


if __name__ == '__main__':
    main()
