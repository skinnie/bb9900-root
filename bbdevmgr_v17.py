#!/usr/bin/env python3 -Iu
"""BbDevMgr v17 — Safe opcode scan + targeted CHANNEL_OPEN experiments.

Part 1: Full opcode scan (0x04-0x1F) EXCLUDING CHANNEL_OPEN (0x03).
        This is safe — no crashes expected.

Part 2: CHANNEL_OPEN with name payloads, one at a time with reconnect.
        Each test crashes the device, waits for reboot, reconnects.
"""

import struct, time, sys
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82


def build_pkt(opcode, channel_id=0, flags=0, seq=0, payload=b''):
    total_len = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total_len, opcode, channel_id, flags, seq) + payload


def parse_pkt(data):
    if len(data) < 8:
        return None
    r0, r1, tlen, op, ch, fl, sq = struct.unpack_from('<BBHBBBB', data)
    pl = data[8:max(8, tlen)] if tlen > 8 else b''
    names = {0:'RESET', 1:'INFO_REQ', 2:'INFO_REPLY', 3:'OPEN_REQ', 4:'OPEN_ACK',
             5:'OPEN_NAK', 6:'OPEN_READY', 10:'AUTH_CHAL', 11:'AUTH_RESP',
             12:'AUTH_OK', 13:'AUTH_FAIL', 17:'AUTH_NOUI',
             18:'QUERY_REQ', 19:'QUERY_REPLY', 20:'LARGE_MSG', 21:'AUTH_CHAL2'}
    return {'op': op, 'name': names.get(op, 'UNK_%02x'%op), 'ch': ch, 'fl': fl, 'sq': sq, 'pl': pl}


def wait_device(timeout=120):
    for i in range(timeout):
        dev = usb.core.find(idVendor=0x0fca)
        if dev:
            return dev
        time.sleep(1)
    return None


def connect():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("  Waiting for device...")
        dev = wait_device(60)
        if not dev:
            print("  No device after 60s"); return None
    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("  Lost after reset, waiting...")
        dev = wait_device(60)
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
    h = ' '.join('%02x' % b for b in data[:48])
    print("  -> %s: %s" % (label, h))


def rx(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError:
        return b'ERROR'


def rx_all(dev, timeout=1000, count=5):
    results = []
    for _ in range(count):
        r = rx(dev, timeout)
        if r is None or r == b'ERROR':
            if r == b'ERROR':
                results.append(r)
            break
        results.append(r)
    return results


def verify(dev):
    tx(dev, build_pkt(1, channel_id=0, seq=0), "INFO_REQ")
    r = rx(dev, 3000)
    if r and r != b'ERROR' and len(r) >= 8:
        p = parse_pkt(r)
        if p and p['op'] == 2:
            return True
    return False


def main():
    print("BbDevMgr v17 — Opcode scan + CHANNEL_OPEN experiments")
    print("=" * 60)

    # === Part 1: Safe opcode scan ===
    print("\n=== Part 1: Opcode scan (0x04-0x1F, no CHANNEL_OPEN) ===")
    dev = connect()
    if not dev:
        return

    try:
        if not verify(dev):
            print("No INFO_REPLY"); return

        for op in range(0x04, 0x20):
            if op == 0x03:
                continue  # skip CHANNEL_OPEN!

            # Try with ch_id=0 (control)
            tx(dev, build_pkt(op, channel_id=0, seq=op), "op=0x%02x ch=0" % op)
            responses = rx_all(dev, timeout=1000, count=3)
            for r in responses:
                if r == b'ERROR':
                    print("  [!] CRASH at op=0x%02x!" % op)
                    return
                if len(r) >= 8:
                    p = parse_pkt(r)
                    if p:
                        if p['op'] != 0:  # skip RESET (unknown command)
                            print("  op 0x%02x → %s ch=%d fl=%d sq=%d pl=%dB" % (
                                op, p['name'], p['ch'], p['fl'], p['sq'], len(p['pl'])))
                            if p['pl']:
                                print("    payload: %s" % p['pl'][:64].hex())
                        elif p['pl']:
                            print("  op 0x%02x → RESET with payload: %s" % (op, p['pl'].hex()))

            # Alive check
            tx(dev, build_pkt(1, channel_id=0, seq=99), "alive")
            r = rx(dev, 1500)
            if not r or r == b'ERROR' or len(r) < 8:
                print("  [!] Dead at op=0x%02x" % op)
                break
            p = parse_pkt(r)
            if not p or p['op'] != 2:
                print("  [!] Bad alive at op=0x%02x" % op)
                break

        # Also scan 0x20-0x3F
        print("\n--- Extended scan 0x20-0x3F ---")
        for op in range(0x20, 0x40):
            tx(dev, build_pkt(op, channel_id=0, seq=op & 0xFF), "op=0x%02x" % op)
            responses = rx_all(dev, timeout=500, count=2)
            for r in responses:
                if r == b'ERROR':
                    print("  [!] CRASH at op=0x%02x!" % op)
                    return
                if len(r) >= 8:
                    p = parse_pkt(r)
                    if p and p['op'] != 0:
                        print("  op 0x%02x → %s ch=%d pl=%dB" % (op, p['name'], p['ch'], len(p['pl'])))
                        if p['pl']:
                            print("    payload: %s" % p['pl'][:32].hex())

            tx(dev, build_pkt(1, channel_id=0, seq=99), "alive")
            r = rx(dev, 1000)
            if not r or r == b'ERROR':
                print("  [!] Dead at op=0x%02x" % op)
                break

        print("\n[+] Opcode scan done, device alive")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass

    # === Part 2: CHANNEL_OPEN with payloads ===
    # Each test will crash the device, so we reconnect between each
    channel_names = [
        b'RIMDeviceConfig\x00',
        b'DesktopMgr\x00',
        b'CfpChannel\x00',
        b'\x00',           # just a null byte
    ]

    for name in channel_names:
        label = name.rstrip(b'\x00').decode('ascii', errors='replace') or '(null)'
        print("\n\n=== CHANNEL_OPEN with name '%s' ===" % label)
        print("  (This will crash the device)")
        dev = connect()
        if not dev:
            print("  Can't connect, waiting longer...")
            time.sleep(30)
            dev = connect()
            if not dev:
                print("  Skipping")
                continue

        try:
            if not verify(dev):
                print("  No INFO_REPLY")
                continue

            pkt = build_pkt(3, channel_id=0xFF, seq=1, payload=name)
            tx(dev, pkt, "OPEN '%s'" % label)
            results = rx_all(dev, timeout=1000, count=10)
            for r in results:
                if r == b'ERROR':
                    print("  [crash]")
                    break
                if len(r) >= 8:
                    p = parse_pkt(r)
                    if p:
                        print("  %s ch=%d pl=%dB" % (p['name'], p['ch'], len(p['pl'])))
                        if p['pl']:
                            print("    %s" % p['pl'][:128].hex())
                        if p['op'] == 10 or p['op'] == 21:
                            print("  *** AUTH_CHALLENGE! ***")
                            with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/auth_challenge.bin', 'wb') as f:
                                f.write(r)
                        if p['op'] == 6:
                            print("  *** OPEN_READY — no auth! ***")

        except usb.core.USBError as e:
            print("  [!] %s" % e)
        finally:
            try: usb.util.release_interface(dev, 0)
            except: pass

        # Wait for device to come back
        print("  Waiting 30s for reboot...")
        time.sleep(30)

    # === Part 3: CHANNEL_OPEN with total_len variants ===
    for tlen_val in [4, 0, 12, 16]:
        print("\n\n=== CHANNEL_OPEN total_len=%d ===" % tlen_val)
        dev = connect()
        if not dev:
            time.sleep(30)
            dev = connect()
            if not dev:
                continue

        try:
            if not verify(dev):
                continue

            # Manually build packet with custom total_len
            pkt = struct.pack('<BBHBBBB', 0, 0, tlen_val, 3, 0xFF, 0, 1)
            # Pad to at least 8 bytes
            if len(pkt) < 8:
                pkt += b'\x00' * (8 - len(pkt))
            tx(dev, pkt, "OPEN tlen=%d" % tlen_val)
            results = rx_all(dev, timeout=1000, count=10)
            for r in results:
                if r == b'ERROR':
                    print("  [crash]")
                    break
                if len(r) >= 8:
                    p = parse_pkt(r)
                    if p:
                        print("  %s ch=%d pl=%dB" % (p['name'], p['ch'], len(p['pl'])))
                        if p['pl']:
                            print("    %s" % p['pl'][:64].hex())

        except usb.core.USBError as e:
            print("  [!] %s" % e)
        finally:
            try: usb.util.release_interface(dev, 0)
            except: pass

        print("  Waiting 30s for reboot...")
        time.sleep(30)

    print("\n=== All done ===")


if __name__ == '__main__':
    main()
