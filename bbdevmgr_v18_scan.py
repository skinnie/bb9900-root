#!/usr/bin/env python3 -Iu
"""BbDevMgr v18 — Pure opcode scan. No CHANNEL_OPEN. No crashes.

Scan opcodes 0x00-0x3F on channel 0 (control). Skip opcode 3 (CHANNEL_OPEN).
Check alive after each. Log everything.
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
             14:'UNK_0E', 15:'UNK_0F', 16:'UNK_10', 17:'AUTH_NOUI',
             18:'QUERY_REQ', 19:'QUERY_REPLY', 20:'LARGE_MSG', 21:'AUTH_CHAL2',
             22:'UNK_16', 23:'UNK_17', 24:'UNK_18', 25:'UNK_19',
             26:'UNK_1A', 27:'UNK_1B', 28:'AUTH_RESP2'}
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


def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=3000)
    print("  -> %s: %s" % (label, ' '.join('%02x' % b for b in data[:48])))


def rx(dev, timeout=1000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError:
        return b'ERROR'


def alive(dev):
    tx(dev, build_pkt(1, channel_id=0, seq=99), "alive")
    r = rx(dev, 2000)
    if r and r != b'ERROR' and len(r) >= 8:
        p = parse_pkt(r)
        if p.get('op') == 2:
            return True
    return False


def main():
    print("BbDevMgr v18 — Safe opcode scan")
    print("=" * 60)

    dev = connect()
    if not dev:
        return

    try:
        if not alive(dev):
            print("Device not responding to INFO_REQUEST")
            return

        print("\n[+] Device alive, starting scan\n")
        results = {}

        for op in range(0x00, 0x40):
            if op in (0x00, 0x03, 0x0B):
                print("  [skip op=0x%02x]" % op)
                continue

            tx(dev, build_pkt(op, channel_id=0, seq=op & 0xFF), "op=0x%02x" % op)

            # Read up to 3 responses
            got = []
            for _ in range(3):
                r = rx(dev, timeout=800)
                if r is None:
                    break
                if r == b'ERROR':
                    got.append({'error': True})
                    break
                p = parse_pkt(r)
                got.append(p)

            # Log results
            for p in got:
                if p.get('error'):
                    print("  ** CRASH at op=0x%02x **" % op)
                    results[op] = 'CRASH'
                    return
                if p.get('op') == 0 and not p.get('pl'):
                    # RESET with no payload = "unknown command", skip printing
                    results[op] = 'RESET'
                elif p.get('op') == 2:
                    # INFO_REPLY echo (from alive check leaking)
                    pass
                else:
                    print("  op 0x%02x → %s ch=%d fl=%d sq=%d pl=%d" % (
                        op, p.get('name', '?'), p.get('ch', 0),
                        p.get('fl', 0), p.get('sq', 0), len(p.get('pl', b''))))
                    if p.get('pl'):
                        print("    payload: %s" % p['pl'][:128].hex())
                    results[op] = p

            # Alive check after each
            if not alive(dev):
                print("  [!] DEAD after op=0x%02x" % op)
                results[op] = 'DEAD'
                break

        # Summary
        print("\n\n=== RESULTS ===")
        interesting = {k:v for k,v in results.items() if v not in ('RESET', None)}
        if interesting:
            for op, v in sorted(interesting.items()):
                if isinstance(v, dict):
                    print("  0x%02x: %s ch=%d payload=%s" % (
                        op, v.get('name','?'), v.get('ch',0),
                        v['pl'].hex() if v.get('pl') else '(none)'))
                else:
                    print("  0x%02x: %s" % (op, v))
        else:
            print("  All opcodes returned RESET (unknown command)")

        # Also try with channel_id=0xFF (the CHANNEL_OPEN channel)
        print("\n\n=== Scan opcodes on ch=0xFF (no OPEN first) ===")
        for op in [0x06, 0x07, 0x0A, 0x0B, 0x0C, 0x0D, 0x11, 0x14, 0x15, 0x93]:
            if op == 0x03:
                continue
            tx(dev, build_pkt(op, channel_id=0xFF, seq=op & 0xFF), "op=0x%02x ch=FF" % op)
            for _ in range(3):
                r = rx(dev, timeout=800)
                if r is None:
                    break
                if r == b'ERROR':
                    print("  ** CRASH at op=0x%02x ch=FF **" % op)
                    return
                p = parse_pkt(r)
                if p.get('op') != 0:
                    print("  op 0x%02x ch=FF → %s ch=%d fl=%d sq=%d pl=%d" % (
                        op, p.get('name','?'), p.get('ch',0), p.get('fl',0),
                        p.get('sq',0), len(p.get('pl', b''))))
                    if p.get('pl'):
                        print("    %s" % p['pl'][:64].hex())

            if not alive(dev):
                print("  [!] DEAD after op=0x%02x ch=FF" % op)
                break

        # Try LARGE_MSG (op 20) with loader opcode 0x93 as payload
        # Maybe we can send loader commands without opening a channel
        print("\n\n=== Try LARGE_MSG with 0x93 payload (no channel) ===")
        # LARGE_MSG format: opcode=20, then payload with sub-opcode
        payload_93 = struct.pack('<BH', 0x93, 0)  # 0x93, length=0
        tx(dev, build_pkt(20, channel_id=0, seq=1, payload=payload_93), "LARGE_MSG 0x93 ch=0")
        for _ in range(3):
            r = rx(dev, timeout=2000)
            if r is None:
                break
            if r == b'ERROR':
                print("  CRASH!")
                return
            p = parse_pkt(r)
            print("  → %s ch=%d pl=%d" % (p.get('name','?'), p.get('ch',0), len(p.get('pl',b''))))
            if p.get('pl'):
                print("    %s" % p['pl'][:64].hex())

        if not alive(dev):
            print("  [!] DEAD after LARGE_MSG")
        else:
            # Also try on ch=0xFF
            tx(dev, build_pkt(20, channel_id=0xFF, seq=2, payload=payload_93), "LARGE_MSG 0x93 ch=FF")
            for _ in range(3):
                r = rx(dev, timeout=2000)
                if r is None:
                    break
                if r == b'ERROR':
                    print("  CRASH!")
                    return
                p = parse_pkt(r)
                print("  → %s ch=%d pl=%d" % (p.get('name','?'), p.get('ch',0), len(p.get('pl',b''))))
                if p.get('pl'):
                    print("    %s" % p['pl'][:64].hex())

        print("\n[+] Scan complete")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
