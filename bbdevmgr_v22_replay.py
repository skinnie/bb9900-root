#!/usr/bin/env python3 -Iu
"""BbDevMgr v22 — Replay exact Barry sequence, then try 0x93 on JavaLoader.

BREAKTHROUGH from bjavaloader -v output:
  - Channel is opened via TERM_REQ (op 7) with name, NOT CHANNEL_OPEN (op 3)!
  - INFO_REQUEST needs 8-byte payload (host ID)
  - Full handshake: INFO → attributes (OPEN_NAK/OPEN_READY) → TERM_REQ → auth → Barry framing
  - CHANNEL_OPEN (op 3) was NEVER used by Barry — that's why it crashed!

Sequence:
  1. ChannelPacket: INFO_REQUEST with 8B host ID
  2. ChannelPacket: OPEN_NAK/OPEN_READY fetches for attrs 1, 4, 2, 5, 6, 7, 8
  3. Release + re-claim USB
  4. ChannelPacket: TERM_REQ "RIM_JavaLoader" → TERM_ACK ch=6
  5. ChannelPacket: AUTH_CHAL on ch=6 → op 0x10 ack
  6. Barry framing: socket 6 → HELLO (0x64) → HELLO_ACK (0x65)
  7. Barry framing: socket 6 → 0x93 JAVADIAG_DUMP!
"""

import struct, time, os
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82


def build_pkt(opcode, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total_len = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total_len, opcode, channel_id, flags, seq) + payload


def barry_pkt(socket, data):
    return struct.pack('<HH', socket, len(data)) + data


def parse_pkt(data):
    if len(data) < 4:
        return None
    # Check if it's a ChannelPacket (starts with 00 00) or Barry (starts with socket)
    r0, r1 = data[0], data[1]
    if r0 == 0 and r1 == 0 and len(data) >= 8:
        tlen = struct.unpack_from('<H', data, 2)[0]
        op = data[4]
        ch = data[5]
        fl = data[6]
        sq = data[7]
        pl = data[8:max(8, tlen)] if tlen > 8 else b''
        names = {0:'RESET', 1:'INFO_REQ', 2:'INFO_REPLY', 5:'OPEN_NAK', 6:'OPEN_READY',
                 7:'TERM_REQ', 8:'TERM_ACK', 9:'UNK_09', 10:'AUTH_CHAL',
                 0x10:'UNK_10', 0x13:'QUERY_REPLY', 20:'LARGE_MSG'}
        return {'type': 'CP', 'op': op, 'name': names.get(op, 'CP_%02x'%op),
                'ch': ch, 'fl': fl, 'sq': sq, 'pl': pl}
    else:
        # Barry framing
        sock = struct.unpack_from('<H', data, 0)[0]
        size = struct.unpack_from('<H', data, 2)[0]
        bdata = data[4:4+size]
        return {'type': 'BARRY', 'sock': sock, 'size': size, 'data': bdata}


seq_counter = [0]
def next_seq():
    s = seq_counter[0]
    seq_counter[0] = (s + 1) & 0xFF
    return s


def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=5000)
    h = ' '.join('%02x' % b for b in data[:48])
    print("  -> %s: %s" % (label, h))


def rx(dev, timeout=3000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        print("  <- ERR: %s" % e)
        return b'ERROR'


def rx_show(dev, timeout=3000, count=5, prefix="  <- "):
    results = []
    for _ in range(count):
        r = rx(dev, timeout)
        if r is None:
            break
        if r == b'ERROR':
            print("%s[ERROR]" % prefix)
            results.append(r)
            break
        p = parse_pkt(r)
        if p:
            if p['type'] == 'CP':
                pl_hex = p['pl'][:64].hex() if p['pl'] else ''
                print("%sCP %s ch=%d sq=%d pl=%dB %s" % (
                    prefix, p['name'], p['ch'], p['sq'], len(p['pl']), pl_hex))
            else:
                d_hex = p['data'][:64].hex() if p['data'] else ''
                print("%sBarry sock=%d size=%d: %s" % (prefix, p['sock'], p['size'], d_hex))
                if p['data']:
                    try:
                        txt = p['data'].decode('ascii', errors='replace')
                        if sum(1 for c in txt if c.isalpha()) > 2:
                            print("%s  ascii: %s" % (prefix, txt[:60]))
                    except:
                        pass
        else:
            print("%sraw (%dB): %s" % (prefix, len(r), r[:32].hex()))
        results.append(r)
    return results


def connect_raw():
    """Connect without USB reset — just claim."""
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return None
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)
    return dev


def connect_reset():
    """Connect with USB reset."""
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


def main():
    print("BbDevMgr v22 — Replay Barry sequence + 0x93")
    print("=" * 60)

    dev = connect_reset()
    if not dev:
        return

    try:
        # === Phase 1: INFO_REQUEST with 8-byte host ID ===
        print("\n=== Phase 1: INFO_REQUEST ===")
        # Barry used: a8 18 da 8d 6c 02 00 00 — probably a random host ID
        host_id = os.urandom(8)
        s = next_seq()
        tx(dev, build_pkt(1, channel_id=0xFF, seq=s, payload=host_id), "INFO_REQ+hostID")
        results = rx_show(dev, timeout=3000, count=3)

        # === Phase 2: Attribute fetch (OPEN_NAK/OPEN_READY) ===
        print("\n\n=== Phase 2: Attribute fetch ===")
        attr_types = [
            (1, 0x14),  # type 1, buf_size=20
            (4, 0x08),  # type 4 (PIN), buf_size=8
            (2, 0x08),  # type 2 (description), buf_size=8
            (5, 0x04),  # type 5, buf_size=4
            (6, 0x04),  # type 6, buf_size=4
            (7, 0x04),  # type 7, buf_size=4
            (8, 0x04),  # type 8, buf_size=4
        ]

        for attr_type, buf_size in attr_types:
            s = next_seq()
            payload = struct.pack('<HH', buf_size, attr_type)
            tx(dev, build_pkt(5, channel_id=0xFF, seq=s, payload=payload),
               "FETCH attr=%d buf=%d" % (attr_type, buf_size))
            results = rx_show(dev, timeout=3000, count=5)

            # Check for PIN in response
            for r in results:
                if r and r != b'ERROR':
                    p = parse_pkt(r)
                    if p and p['type'] == 'CP' and p['op'] == 6 and p['pl']:
                        print("  attr %d data: %s" % (attr_type, p['pl'][:32].hex()))

        # === Phase 3: Release + reopen ===
        print("\n\n=== Phase 3: Release + reopen ===")
        usb.util.release_interface(dev, 0)
        time.sleep(0.5)
        dev = connect_raw()
        if not dev:
            print("  Failed to reconnect")
            return

        # === Phase 4: TERM_REQ to open JavaLoader channel ===
        print("\n\n=== Phase 4: TERM_REQ 'RIM_JavaLoader' ===")
        s = next_seq()
        name = b'RIM_JavaLoader\x00\x00'
        tx(dev, build_pkt(7, channel_id=0xFF, seq=s, payload=name), "TERM_REQ JavaLoader")
        results = rx_show(dev, timeout=5000, count=5)

        loader_ch = None
        for r in results:
            if r and r != b'ERROR':
                p = parse_pkt(r)
                if p and p['type'] == 'CP' and p['op'] == 8:
                    loader_ch = p['ch']
                    print("  *** Channel %d opened for JavaLoader! ***" % loader_ch)

        if loader_ch is None:
            print("  [-] No TERM_ACK received, trying ch=6")
            loader_ch = 6

        # === Phase 5: AUTH_CHALLENGE on the channel ===
        print("\n\n=== Phase 5: AUTH_CHALLENGE on ch=%d ===" % loader_ch)
        s = next_seq()
        tx(dev, build_pkt(10, channel_id=loader_ch, seq=s), "AUTH_CHAL ch=%d" % loader_ch)
        results = rx_show(dev, timeout=5000, count=10)

        # Wait for the QUERY_REPLY that signals channel is ready
        channel_ready = False
        for r in results:
            if r and r != b'ERROR':
                p = parse_pkt(r)
                if p and p['type'] == 'CP' and p['op'] == 0x13:
                    print("  *** QUERY_REPLY — channel ready! ***")
                    channel_ready = True
                if p and p['type'] == 'BARRY':
                    print("  *** Barry data on socket %d! ***" % p['sock'])
                    channel_ready = True

        if not channel_ready:
            # Try reading more
            print("  Reading more...")
            results = rx_show(dev, timeout=3000, count=5)

        # === Phase 6: Barry framing — HELLO on socket 6 ===
        print("\n\n=== Phase 6: HELLO on socket %d ===" % loader_ch)
        hello = struct.pack('<BBH', 0x64, 0x00, 0x0000)
        tx(dev, barry_pkt(loader_ch, hello), "HELLO sock=%d" % loader_ch)
        results = rx_show(dev, timeout=5000, count=10)

        got_hello_ack = False
        for r in results:
            if r and r != b'ERROR':
                p = parse_pkt(r)
                if p and p['type'] == 'BARRY' and p['data'] and p['data'][0] == 0x65:
                    print("  *** HELLO_ACK! JavaLoader channel open! ***")
                    got_hello_ack = True

        if not got_hello_ack:
            print("  [-] No HELLO_ACK")

        # === Phase 7: Try 0x93 JAVADIAG_DUMP ===
        print("\n\n=== Phase 7: JAVADIAG_DUMP 0x93 ===")
        # Sub-command 0x00 = read NVS, prop 0x32
        cmd_93 = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
        tx(dev, barry_pkt(loader_ch, cmd_93), "0x93 read NVS 0x32")
        results = rx_show(dev, timeout=5000, count=10)

        for r in results:
            if r and r != b'ERROR':
                p = parse_pkt(r)
                if p and p['type'] == 'BARRY' and p['data']:
                    if p['data'][0] == 0x93:
                        print("  *** 0x93 RESPONSE! NVS DATA! ***")
                        print("  DATA: %s" % p['data'].hex())
                        with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_read_0x32.bin', 'wb') as f:
                            f.write(p['data'])
                    elif p['data'][0] == 0x6F:
                        print("  [-] 0x6F = unknown command on JavaLoader")
                    else:
                        print("  [?] Response: cmd=0x%02x" % p['data'][0])

        # === Phase 8: Try 0x92 NvStoreDump ===
        print("\n\n=== Phase 8: NvStoreDump 0x92 ===")
        cmd_92 = struct.pack('<BBH', 0x92, 0x00, 0)
        tx(dev, barry_pkt(loader_ch, cmd_92), "0x92 NvStoreDump")
        results = rx_show(dev, timeout=5000, count=10)

        # === Phase 9: DEVICE_INFO for context ===
        print("\n\n=== Phase 9: DEVICE_INFO 0x71 ===")
        cmd_71 = struct.pack('<BBH', 0x71, 0x00, 0)
        tx(dev, barry_pkt(loader_ch, cmd_71), "DEVICE_INFO")
        results = rx_show(dev, timeout=5000, count=10)

        # === Phase 10: Try opening a Loader channel ===
        print("\n\n=== Phase 10: Try other channel names ===")
        for name_str in [b'RIM_Loader\x00\x00\x00\x00\x00\x00',
                         b'RIM_DeviceConfig',
                         b'RIM_CfpLoader\x00\x00',
                         b'Loader\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00']:
            name_padded = name_str[:16]  # 16 bytes like JavaLoader
            s = next_seq()
            tx(dev, build_pkt(7, channel_id=0xFF, seq=s, payload=name_padded),
               "TERM_REQ '%s'" % name_padded.rstrip(b'\x00').decode('ascii', errors='replace'))
            results = rx_show(dev, timeout=3000, count=5)
            for r in results:
                if r and r != b'ERROR':
                    p = parse_pkt(r)
                    if p and p['type'] == 'CP' and p['op'] == 8:
                        print("  *** Channel %d opened for '%s'! ***" % (
                            p['ch'], name_padded.rstrip(b'\x00').decode()))

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
