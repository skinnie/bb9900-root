#!/usr/bin/env python3 -Iu
"""BbDevMgr v23 — Tight-loop JavaLoader session with 0x93.

v22 proven:
  - Full handshake works (INFO + attrs + TERM_REQ → ch 6)
  - AUTH on ch 6 works (UNK_10 + QUERY_REPLY + Barry handshake)
  - HELLO got no ACK — timing issue?

This version: single tight loop, send HELLO immediately after Barry handshake.
Then try every loader opcode on the working channel.
"""

import struct, time, os, sys
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

seq_counter = [0]
def next_seq():
    s = seq_counter[0]
    seq_counter[0] = (s + 1) & 0xFF
    return s

def build_cp(opcode, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total_len = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total_len, opcode, channel_id, flags, seq) + payload

def barry(socket, data):
    total = 4 + len(data)  # size field = total packet length including header!
    return struct.pack('<HH', socket, total) + data

def tx(dev, data, label=""):
    dev.write(EP_OUT, data, timeout=5000)
    sys.stdout.write("  -> %s: %s\n" % (label, data[:48].hex()))
    sys.stdout.flush()

def rx(dev, timeout=3000):
    try:
        return bytes(dev.read(EP_IN, 65536, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        sys.stdout.write("  <- ERR: %s\n" % e)
        sys.stdout.flush()
        return b'ERROR'

def classify(raw):
    if not raw or raw == b'ERROR':
        return raw
    if len(raw) >= 8 and raw[0] == 0 and raw[1] == 0:
        tlen = struct.unpack_from('<H', raw, 2)[0]
        op = raw[4]
        ch = raw[5]
        sq = raw[7]
        pl = raw[8:max(8, tlen)] if tlen > 8 else b''
        return ('CP', op, ch, sq, pl)
    elif len(raw) >= 4:
        sock = struct.unpack_from('<H', raw, 0)[0]
        size = struct.unpack_from('<H', raw, 2)[0]
        data = raw[4:4+size]
        return ('BARRY', sock, size, data)
    return ('RAW', raw)

def show(c, prefix="  <- "):
    if c == b'ERROR':
        sys.stdout.write("%s[ERROR]\n" % prefix)
    elif c is None:
        return
    elif c[0] == 'CP':
        _, op, ch, sq, pl = c
        names = {0:'RESET', 1:'INFO_REQ', 2:'INFO_REPLY', 5:'OPEN_NAK', 6:'OPEN_READY',
                 7:'TERM_REQ', 8:'TERM_ACK', 9:'UNK_09', 10:'AUTH_CHAL',
                 0x10:'UNK_10', 0x13:'QUERY_REPLY', 20:'LARGE_MSG'}
        n = names.get(op, 'CP_%02x' % op)
        sys.stdout.write("%sCP %s ch=%d sq=%d pl=%dB %s\n" % (
            prefix, n, ch, sq, len(pl), pl[:32].hex() if pl else ''))
    elif c[0] == 'BARRY':
        _, sock, size, data = c
        sys.stdout.write("%sBarry sock=%d size=%d: %s\n" % (
            prefix, sock, size, data[:64].hex() if data else ''))
    elif c[0] == 'RAW':
        sys.stdout.write("%sraw: %s\n" % (prefix, c[1][:32].hex()))
    sys.stdout.flush()


def main():
    print("BbDevMgr v23 — Tight JavaLoader + 0x93")
    print("=" * 60)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return
    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost after reset"); return
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        # Phase 1: INFO_REQUEST
        print("\n--- INFO ---")
        host_id = os.urandom(8)
        tx(dev, build_cp(1, 0xFF, seq=next_seq(), payload=host_id), "INFO_REQ")
        r = rx(dev, 3000)
        c = classify(r)
        show(c)
        if not c or c == b'ERROR' or c[0] != 'CP' or c[1] != 2:
            print("No INFO_REPLY"); return

        # Phase 2: Attribute fetch
        print("\n--- ATTRS ---")
        for atype, bsize in [(1,0x14),(4,0x08),(2,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04)]:
            pl = struct.pack('<HH', bsize, atype)
            tx(dev, build_cp(5, 0xFF, seq=next_seq(), payload=pl), "attr=%d" % atype)
            # Read response — might get duplicate from previous
            for _ in range(5):
                r = rx(dev, 2000)
                if r is None:
                    break
                c = classify(r)
                show(c)
                if c and c[0] == 'CP' and c[1] == 6:
                    break  # got OPEN_READY

        # Phase 3: Release + re-claim
        print("\n--- REOPEN ---")
        usb.util.release_interface(dev, 0)
        time.sleep(0.3)
        dev2 = usb.core.find(idVendor=0x0fca)
        if not dev2:
            print("Lost!"); return
        try:
            if dev2.is_kernel_driver_active(0):
                dev2.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev2, 0)
        dev = dev2

        # Phase 4: TERM_REQ open JavaLoader
        print("\n--- TERM_REQ ---")
        tx(dev, build_cp(7, 0xFF, seq=next_seq(), payload=b'RIM_JavaLoader\x00\x00'), "TERM_REQ JL")
        loader_ch = 6
        for _ in range(5):
            r = rx(dev, 3000)
            if r is None: break
            c = classify(r)
            show(c)
            if c and c[0] == 'CP' and c[1] == 8:
                loader_ch = c[2]
                print("  *** CH=%d ***" % loader_ch)
                break

        # Phase 5: AUTH on channel — immediately send HELLO after Barry handshake
        print("\n--- AUTH + HELLO (tight) ---")
        tx(dev, build_cp(10, loader_ch, seq=next_seq()), "AUTH ch=%d" % loader_ch)

        # Read everything and react to Barry handshake immediately
        got_hello_ack = False
        hello_sent = False
        for i in range(30):
            r = rx(dev, 2000)
            if r is None:
                if hello_sent:
                    break
                continue
            if r == b'ERROR':
                print("  [ERROR]"); break

            c = classify(r)
            show(c)

            if c[0] == 'BARRY' and not hello_sent:
                # Got Barry handshake — send HELLO immediately!
                hello = struct.pack('<BBH', 0x64, 0x00, 0x0000)
                tx(dev, barry(loader_ch, hello), "HELLO sock=%d" % loader_ch)
                hello_sent = True
                continue

            if c[0] == 'BARRY' and hello_sent:
                _, sock, size, data = c
                if data and data[0] == 0x65:
                    print("  *** HELLO_ACK! ***")
                    got_hello_ack = True
                    break
                elif data and data[0] == 0x64:
                    # Could be a response or echo
                    print("  [data response: %s]" % data.hex())

        if not got_hello_ack:
            print("  [-] No HELLO_ACK, trying anyway")

        # Phase 6: Try all interesting commands
        print("\n--- JavaLoader commands ---")

        commands = [
            (0x93, "JAVADIAG_DUMP", struct.pack('<BB', 0x00, 0x32)),  # read NVS 0x32
            (0x92, "NvStoreDump", b''),
            (0x71, "DEVICE_INFO", b''),
            (0x70, "DEBUG_MODE", b'\x01'),
        ]

        for cmd, name, data in commands:
            print("\n  === %s (0x%02x) ===" % (name, cmd))
            if data:
                pkt = struct.pack('<BBH', cmd, 0x00, len(data)) + data
            else:
                pkt = struct.pack('<BBH', cmd, 0x00, 0)
            tx(dev, barry(loader_ch, pkt), name)

            # Read all responses
            for _ in range(10):
                r = rx(dev, 3000)
                if r is None:
                    break
                c = classify(r)
                show(c)

                if c and c[0] == 'BARRY':
                    _, sock, size, bdata = c
                    if bdata:
                        if bdata[0] == 0x64:
                            # Data response
                            dsize = struct.unpack_from('<H', bdata, 2)[0] if len(bdata) >= 4 else 0
                            print("  [response cmd=0x64 data_size=%d]" % dsize)
                            if dsize > 0:
                                # Read the data packet
                                r2 = rx(dev, 3000)
                                if r2:
                                    c2 = classify(r2)
                                    show(c2)
                                    if c2 and c2[0] == 'BARRY':
                                        print("  DATA: %s" % c2[3][:64].hex())
                        elif bdata[0] == 0x6F:
                            print("  [0x6F = UNKNOWN COMMAND]")
                            break
                        elif bdata[0] == 0x65:
                            print("  [0x65 = HELLO_ACK]")
                        elif bdata[0] == cmd:
                            print("  [echo of cmd 0x%02x]" % cmd)
                        else:
                            print("  [response 0x%02x]" % bdata[0])

        # Phase 7: Try DEBUG_MODE then 0x93 (like bjavaloader does)
        print("\n\n--- DEBUG_MODE + close + HELLO + 0x93 ---")
        # bjavaloader: sends 0x70 (DEBUG_MODE), then 0x00 (close?), then HELLO again, then 0x71
        # Let me try the same sequence, then 0x93

        # Send close (single byte 0x00)
        tx(dev, barry(loader_ch, b'\x00'), "close/reset")
        for _ in range(5):
            r = rx(dev, 2000)
            if r is None: break
            c = classify(r)
            show(c)

        # Send HELLO again
        tx(dev, barry(loader_ch, struct.pack('<BBH', 0x64, 0x00, 0)), "HELLO2")
        for _ in range(10):
            r = rx(dev, 3000)
            if r is None: break
            c = classify(r)
            show(c)
            if c and c[0] == 'BARRY':
                _, s, sz, d = c
                if d and d[0] == 0x65:
                    print("  [HELLO_ACK]")
                    break

        # Now try 0x93
        pkt93 = struct.pack('<BBH', 0x93, 0x00, 2) + struct.pack('<BB', 0x00, 0x32)
        tx(dev, barry(loader_ch, pkt93), "0x93 NVS read 0x32")
        for _ in range(10):
            r = rx(dev, 5000)
            if r is None: break
            c = classify(r)
            show(c)
            if c and c[0] == 'BARRY':
                _, s, sz, d = c
                if d and d[0] == 0x64:
                    dsize = struct.unpack_from('<H', d, 2)[0] if len(d) >= 4 else 0
                    print("  *** 0x93 RESPONSE data_size=%d ***" % dsize)
                elif d and d[0] == 0x6F:
                    print("  *** 0x6F = NOT SUPPORTED ON JAVALOADER ***")
                    break

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
