#!/usr/bin/env python3 -Iu
"""BbDevMgr v16 — Burst-mode CHANNEL_OPEN: send everything before crash.

v15 findings:
  - CHANNEL_OPEN → OPEN_ACK → immediate USB crash (no AUTH_CHALLENGE)
  - The crash happens in the OPEN callback, not from timeout
  - QUERY_INFO works (returns ffffffff)
  - INFO_EXTENDED → RESET (unsupported)

Hypothesis: device expects a follow-up packet BEFORE it finishes the OPEN callback.
Or the packet format is slightly wrong.

This version tries:
  1. Send OPEN_REQ + AUTH_RESP_NO_UI in one USB transfer (concatenated)
  2. Send OPEN_REQ + OPEN_READY in one USB transfer
  3. Send OPEN_REQ with flags=0x01 (maybe flow control bit)
  4. Send OPEN_REQ with total_len=0 instead of 8 (maybe size doesn't include header)
  5. Send OPEN_REQ with the first two bytes non-zero (maybe they're routing bytes)
"""

import struct, time
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82


def build_pkt(opcode, channel_id=0xFF, flags=0, seq=0, payload=b'', r0=0, r1=0):
    total_len = 8 + len(payload)
    return struct.pack('<BBHBBBB', r0, r1, total_len, opcode, channel_id, flags, seq) + payload


def parse_pkt(data):
    if len(data) < 8:
        return None
    r0, r1, tlen, op, ch, fl, sq = struct.unpack_from('<BBHBBBB', data)
    pl = data[8:max(8, tlen)] if tlen > 8 else b''
    names = {0:'RESET', 1:'INFO_REQ', 2:'INFO_REPLY', 3:'OPEN_REQ', 4:'OPEN_ACK',
             5:'OPEN_NAK', 6:'OPEN_READY', 10:'AUTH_CHALLENGE', 11:'AUTH_RESP',
             12:'AUTH_SUCCESS', 13:'AUTH_FAIL', 17:'AUTH_RESP_NOUI',
             18:'QUERY_REQ', 19:'QUERY_REPLY', 20:'LARGE_MSG', 21:'AUTH_CHALLENGE2'}
    return {'op': op, 'name': names.get(op, 'UNK_%02x'%op), 'ch': ch, 'fl': fl, 'sq': sq,
            'pl': pl, 'r0': r0, 'r1': r1}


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
    while True:
        try: dev.read(EP_IN, 65536, timeout=300)
        except: break
    return dev


def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=3000)
    print("  -> %s: %s" % (label, ' '.join('%02x' % b for b in data[:64])))


def fast_rx(dev, timeout=500, count=20):
    results = []
    for _ in range(count):
        try:
            raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
            print("  <- (%dB): %s" % (len(raw), ' '.join('%02x' % b for b in raw[:64])))
            results.append(raw)
        except usb.core.USBTimeoutError:
            break
        except usb.core.USBError as e:
            print("  <- ERR: %s" % e)
            results.append(None)
            break
    return results


def verify_info(dev):
    tx(dev, build_pkt(1, channel_id=0, seq=0), "INFO_REQ")
    for r in fast_rx(dev, timeout=3000, count=3):
        if r and len(r) >= 8:
            p = parse_pkt(r)
            if p and p['op'] == 2:
                print("  [+] INFO OK")
                return True
    return False


def test(dev, label, packets_to_send):
    """Send packets and do ultra-fast reads."""
    print("\n--- %s ---" % label)
    dev2 = connect()
    if not dev2:
        print("  [!] Can't reconnect")
        return None

    try:
        if not verify_info(dev2):
            return None

        for pkt_data, pkt_label in packets_to_send:
            tx(dev2, pkt_data, pkt_label)

        results = fast_rx(dev2, timeout=1000, count=20)
        parsed = []
        for r in results:
            if r is None:
                print("  [crash]")
                break
            if len(r) >= 8:
                p = parse_pkt(r)
                if p:
                    print("  [!] %s ch=%d fl=0x%02x sq=%d pl=%dB r0=%d r1=%d" % (
                        p['name'], p['ch'], p['fl'], p['sq'], len(p['pl']), p['r0'], p['r1']))
                    if p['pl']:
                        print("      %s" % p['pl'][:128].hex())
                    parsed.append(p)
        return parsed
    except usb.core.USBError as e:
        print("  [!] %s" % e)
        return None
    finally:
        try: usb.util.release_interface(dev2, 0)
        except: pass


def main():
    print("BbDevMgr v16 — Burst-mode CHANNEL_OPEN")
    print("=" * 60)

    dev = None  # placeholder

    # Test 1: OPEN + AUTH_RESP_NO_UI in ONE write
    open_req = build_pkt(3, channel_id=0xFF, seq=1)
    auth_noui = build_pkt(17, channel_id=0xFF, seq=2)
    test(dev, "T1: OPEN + AUTH_NOUI concatenated",
         [(open_req + auth_noui, "OPEN+AUTH_NOUI (16B)")])

    # Test 2: OPEN + OPEN_READY in ONE write
    open_ready = build_pkt(6, channel_id=0xFF, seq=2)
    test(dev, "T2: OPEN + OPEN_READY concatenated",
         [(open_req + open_ready, "OPEN+READY (16B)")])

    # Test 3: OPEN with flags=0x01
    test(dev, "T3: OPEN flags=0x01",
         [(build_pkt(3, channel_id=0xFF, flags=1, seq=1), "OPEN fl=1")])

    # Test 4: OPEN with total_len NOT including header (len=0 for empty payload)
    pkt_alt = struct.pack('<BBHBBBB', 0, 0, 0, 3, 0xFF, 0, 1)
    test(dev, "T4: OPEN total_len=0",
         [(pkt_alt, "OPEN len=0")])

    # Test 5: First two bytes = 0x01, 0x00 (maybe routing/interface ID)
    test(dev, "T5: OPEN r0=1,r1=0",
         [(build_pkt(3, channel_id=0xFF, seq=1, r0=1, r1=0), "OPEN r0=1")])

    # Test 6: First byte = device channel from QUERY_INFO
    test(dev, "T6: OPEN r0=0xFF (match query)",
         [(build_pkt(3, channel_id=0xFF, seq=1, r0=0xFF, r1=0xFF), "OPEN r0=FF")])

    # Test 7: Use the BbDevMgr frame format with sub_channel in byte[0]
    # Maybe byte[0] = sub_channel, byte[1] = channel_id
    # From the original bbypass: 00 00 08 00 03 FF 00 01
    # What if it should be: 00 FF 08 00 03 00 00 01 (ch_id in byte[1], not byte[5])
    pkt_swapped = struct.pack('<BBHBBBB', 0x00, 0xFF, 8, 0x03, 0x00, 0x00, 0x01)
    test(dev, "T7: ch_id in byte[1] instead of byte[5]",
         [(pkt_swapped, "OPEN ch@byte1")])

    # Test 8: Send OPEN_REQ, then immediately (before read) send AUTH_RESP_NO_UI
    print("\n--- T8: OPEN then AUTH_NOUI (two rapid writes) ---")
    dev2 = connect()
    if dev2:
        try:
            if verify_info(dev2):
                tx(dev2, open_req, "OPEN ch=0xFF")
                tx(dev2, auth_noui, "AUTH_NOUI (immediate)")
                results = fast_rx(dev2, timeout=1000, count=20)
                for r in results:
                    if r is None:
                        print("  [crash]")
                        break
                    if len(r) >= 8:
                        p = parse_pkt(r)
                        if p:
                            print("  [!] %s ch=%d pl=%dB" % (p['name'], p['ch'], len(p['pl'])))
                            if p['pl']:
                                print("      %s" % p['pl'][:64].hex())
        except usb.core.USBError as e:
            print("  [!] %s" % e)
        finally:
            try: usb.util.release_interface(dev2, 0)
            except: pass

    # Test 9: Try opcode scan 0x04-0x20 (maybe there's another useful command)
    print("\n--- T9: Opcode scan (safe, no CHANNEL_OPEN) ---")
    dev2 = connect()
    if dev2:
        try:
            if verify_info(dev2):
                for op in range(4, 32):
                    if op in (1, 2, 3):  # skip known
                        continue
                    tx(dev2, build_pkt(op, channel_id=0, seq=op), "op=0x%02x" % op)
                    for r in fast_rx(dev2, timeout=500, count=3):
                        if r is None:
                            print("  [crash at op=0x%02x!]" % op)
                            break
                        if len(r) >= 8:
                            p = parse_pkt(r)
                            if p and p['op'] != 0:  # skip RESET
                                print("  [!] op 0x%02x → %s ch=%d pl=%dB" % (
                                    op, p['name'], p['ch'], len(p['pl'])))
                                if p['pl']:
                                    print("      %s" % p['pl'][:32].hex())
                    # Alive check
                    tx(dev2, build_pkt(1, channel_id=0, seq=99), "alive")
                    alive = False
                    for r in fast_rx(dev2, timeout=1000, count=2):
                        if r and len(r) >= 8:
                            p = parse_pkt(r)
                            if p and p['op'] == 2:
                                alive = True
                    if not alive:
                        print("  [!] Dead at op=0x%02x" % op)
                        break
        except usb.core.USBError as e:
            print("  [!] %s" % e)
        finally:
            try: usb.util.release_interface(dev2, 0)
            except: pass

    print("\n=== Done ===")


if __name__ == '__main__':
    main()
