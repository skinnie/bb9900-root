#!/usr/bin/env python3 -Iu
"""BbDevMgr v19 — Exploit the OPEN_NAK → OPEN_READY path.

v18 findings:
  - OPEN_NAK (op 5) → OPEN_READY (op 6) with payload! No crash!
  - TERM_REQ (op 7) → lists "RIM_JavaLoader" on ch=6
  - AUTH_RESPONSE on ch=0xFF → AUTH_FAIL (not crash!)
  - Extended Properties queryable via op 0x1B

This version:
  1. OPEN_NAK → OPEN_READY → try sending loader commands on the channel
  2. Try TERM_REQ to enumerate all channels
  3. Try opening specific channel IDs found
  4. Try LARGE_MSG with 0x93 on each open channel
  5. Try data packets on ch=6 (JavaLoader) and ch=0xFF
"""

import struct, time
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82


def build_pkt(opcode, channel_id=0, flags=0, seq=0, payload=b''):
    total_len = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total_len, opcode, channel_id, flags, seq) + payload


def parse_pkt(data):
    if len(data) < 8:
        return {'raw': data.hex()}
    r0, r1, tlen, op, ch, fl, sq = struct.unpack_from('<BBHBBBB', data)
    pl = data[8:max(8, tlen)] if tlen > 8 else b''
    names = {0:'RESET', 1:'INFO_REQ', 2:'INFO_REPLY', 3:'OPEN_REQ', 4:'OPEN_ACK',
             5:'OPEN_NAK', 6:'OPEN_READY', 7:'TERM_REQ', 8:'TERM_ACK',
             9:'UNK_09', 10:'AUTH_CHAL', 11:'AUTH_RESP', 12:'AUTH_OK', 13:'AUTH_FAIL',
             17:'AUTH_NOUI', 18:'QUERY_REQ', 19:'QUERY_REPLY', 20:'LARGE_MSG',
             21:'AUTH_CHAL2', 28:'AUTH_RESP2'}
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
    while True:
        try: dev.read(EP_IN, 65536, timeout=300)
        except: break
    return dev


seq_counter = 0
def next_seq():
    global seq_counter
    seq_counter = (seq_counter + 1) & 0xFF
    return seq_counter


def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=3000)
    print("  -> %s: %s" % (label, ' '.join('%02x' % b for b in data[:64])))


def rx(dev, timeout=2000):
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


def show(data, prefix="  "):
    if data == b'ERROR':
        print("%s[ERROR]" % prefix)
        return None
    if data and len(data) >= 8:
        p = parse_pkt(data)
        print("%s%s ch=%d fl=0x%02x sq=%d pl=%dB" % (
            prefix, p['name'], p['ch'], p['fl'], p['sq'], len(p['pl'])))
        if p['pl']:
            # Try ASCII decode
            try:
                ascii_str = p['pl'].decode('ascii', errors='replace')
                if any(c.isalpha() for c in ascii_str):
                    print("%s  ascii: %s" % (prefix, ascii_str[:80]))
            except:
                pass
            print("%s  hex: %s" % (prefix, p['pl'][:128].hex()))
        return p
    elif data:
        print("%sraw: %s" % (prefix, data.hex()))
    return None


def main():
    print("BbDevMgr v19 — OPEN_NAK channel exploit")
    print("=" * 60)

    dev = connect()
    if not dev:
        return

    try:
        # Verify alive
        tx(dev, build_pkt(1, channel_id=0, seq=next_seq()), "INFO_REQ")
        r = rx(dev, 3000)
        if not r or r == b'ERROR':
            print("Device not responding"); return
        show(r)

        # === Phase 1: Channel enumeration via TERM_REQ ===
        print("\n=== Phase 1: Channel enumeration ===")
        for ch in range(0, 16):
            tx(dev, build_pkt(7, channel_id=ch, seq=next_seq()), "TERM_REQ ch=%d" % ch)
            for r in rx_all(dev, timeout=800, count=3):
                p = show(r)
                if p and p['op'] not in (0, 2):
                    print("  ** Channel %d has data! **" % ch)

        # Also try ch=0xFF
        tx(dev, build_pkt(7, channel_id=0xFF, seq=next_seq()), "TERM_REQ ch=0xFF")
        for r in rx_all(dev, timeout=800, count=3):
            show(r)

        # === Phase 2: OPEN_NAK on various channels ===
        print("\n\n=== Phase 2: OPEN_NAK → OPEN_READY ===")
        for ch in [0, 1, 6, 0xFF]:
            tx(dev, build_pkt(5, channel_id=ch, seq=next_seq()), "OPEN_NAK ch=%d" % ch)
            for r in rx_all(dev, timeout=800, count=3):
                p = show(r)
                if p and p['op'] == 6:
                    print("  ** OPEN_READY on ch=%d! **" % ch)

        # === Phase 3: After OPEN_NAK ch=0, try loader commands ===
        print("\n\n=== Phase 3: Loader commands after OPEN_NAK ===")

        # First, re-do OPEN_NAK on ch=0 to establish
        tx(dev, build_pkt(5, channel_id=0, seq=next_seq()), "OPEN_NAK ch=0")
        for r in rx_all(dev, timeout=800, count=3):
            show(r)

        # Try LARGE_MSG (op 20) with JAVADIAG_DUMP 0x93 on ch=0
        # LARGE_MSG payload: [sub_opcode][data]
        payload_93_read = bytes([0x93, 0x00, 0x32, 0x00])  # 0x93, sub_cmd=0x00(read), prop=0x32, padding
        tx(dev, build_pkt(20, channel_id=0, seq=next_seq(), payload=payload_93_read),
           "LARGE_MSG 0x93 read NVS 0x32 on ch=0")
        for r in rx_all(dev, timeout=2000, count=5):
            p = show(r)
            if p and p['op'] == 20:
                print("  *** LARGE_MSG RESPONSE! ***")

        # Try direct opcode 0x93 on ch=0
        tx(dev, build_pkt(0x93, channel_id=0, seq=next_seq()), "op=0x93 ch=0")
        for r in rx_all(dev, timeout=1000, count=3):
            show(r)

        # Try on ch=6 (JavaLoader channel from TERM_REQ)
        tx(dev, build_pkt(5, channel_id=6, seq=next_seq()), "OPEN_NAK ch=6")
        for r in rx_all(dev, timeout=800, count=3):
            show(r)

        tx(dev, build_pkt(20, channel_id=6, seq=next_seq(), payload=payload_93_read),
           "LARGE_MSG 0x93 on ch=6")
        for r in rx_all(dev, timeout=2000, count=5):
            p = show(r)
            if p and p['op'] == 20:
                print("  *** LARGE_MSG RESPONSE on ch=6! ***")

        # Try direct loader opcodes as ChannelPacket opcodes on ch=6
        for loader_op in [0x92, 0x93, 0x64, 0x71]:
            tx(dev, build_pkt(loader_op, channel_id=6, seq=next_seq()),
               "op=0x%02x ch=6" % loader_op)
            for r in rx_all(dev, timeout=800, count=3):
                p = show(r)
                if p and p['op'] not in (0, 2):
                    print("  *** RESPONSE to 0x%02x on ch=6! ***" % loader_op)

        # === Phase 4: Try AUTH_CHALLENGE (send us a challenge) ===
        print("\n\n=== Phase 4: Trigger auth challenge ===")
        # Maybe we can REQUEST an auth challenge
        tx(dev, build_pkt(10, channel_id=0xFF, seq=next_seq()), "AUTH_CHAL ch=0xFF")
        for r in rx_all(dev, timeout=1500, count=5):
            p = show(r)
            if p and p['op'] in (10, 21):
                print("  *** GOT AUTH CHALLENGE! ***")
                with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/auth_challenge.bin', 'wb') as f:
                    f.write(r)

        # Try AUTH_NOUI on ch=0xFF (device has state there per v18)
        tx(dev, build_pkt(17, channel_id=0xFF, seq=next_seq()), "AUTH_NOUI ch=0xFF")
        for r in rx_all(dev, timeout=1500, count=5):
            p = show(r)
            if p and p['op'] == 12:
                print("  *** AUTH_SUCCESS! ***")

        # Try AUTH_CHALLENGE2 (op 21) as a request
        tx(dev, build_pkt(21, channel_id=0xFF, seq=next_seq()), "AUTH_CHAL2 ch=0xFF")
        for r in rx_all(dev, timeout=1500, count=5):
            p = show(r)
            if p and p['op'] in (10, 21):
                print("  *** GOT AUTH CHALLENGE! ***")

        # === Phase 5: Extended Properties deep query ===
        print("\n\n=== Phase 5: Extended Properties ===")
        # Op 0x1B returned ext props. Try with payloads to query specific props
        for prop_id in range(0, 8):
            payload = struct.pack('<H', prop_id)
            tx(dev, build_pkt(0x1B, channel_id=0, seq=next_seq(), payload=payload),
               "ExtProps query %d" % prop_id)
            for r in rx_all(dev, timeout=800, count=3):
                p = show(r)
                if p and p['op'] not in (0, 2):
                    print("  ** ExtProp %d has data **" % prop_id)

        # === Phase 6: Try data on ch=0xFF after OPEN_NAK ===
        print("\n\n=== Phase 6: Raw data on ch=0xFF ===")
        tx(dev, build_pkt(5, channel_id=0xFF, seq=next_seq()), "OPEN_NAK ch=0xFF")
        for r in rx_all(dev, timeout=800, count=3):
            show(r)

        # Try LARGE_MSG on ch=0xFF
        tx(dev, build_pkt(20, channel_id=0xFF, seq=next_seq(), payload=payload_93_read),
           "LARGE_MSG 0x93 on ch=0xFF")
        for r in rx_all(dev, timeout=2000, count=5):
            p = show(r)
            if p and p['op'] == 20:
                print("  *** GOT LARGE_MSG RESPONSE on 0xFF! ***")

        # Alive check
        tx(dev, build_pkt(1, channel_id=0, seq=next_seq()), "alive")
        r = rx(dev, 2000)
        if r and r != b'ERROR':
            print("\n[+] Device still alive!")
        else:
            print("\n[-] Device dead")

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
