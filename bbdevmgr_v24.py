#!/usr/bin/env python3 -Iu
"""BbDevMgr v24 — Exact bjavaloader sequence + loader channel hunt.

v23 findings:
  - Barry framing: size = TOTAL (including 4B header) ← critical fix
  - HELLO_ACK received! JavaLoader channel fully open!
  - 0x93 got QUERY_REPLY but no data response
  - 0x92 got `64 00 00 00` (empty data response)
  - Other channel names returned UNK_09 (not found)

Plan:
  1. Exact bjavaloader sequence: HELLO → ack → 0x71 → verify data
  2. Try 0x93 in correct state
  3. Try many loader channel names via TERM_REQ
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
    total = 4 + len(data)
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
        op = raw[4]; ch = raw[5]; sq = raw[7]
        pl = raw[8:max(8,tlen)] if tlen > 8 else b''
        return ('CP', op, ch, sq, pl)
    elif len(raw) >= 4:
        sock = struct.unpack_from('<H', raw, 0)[0]
        total = struct.unpack_from('<H', raw, 2)[0]
        data = raw[4:total] if total > 4 else raw[4:]
        return ('BARRY', sock, total, data)
    return ('RAW', raw)

def show(c, prefix="  <- "):
    if c == b'ERROR':
        sys.stdout.write("%sERROR\n" % prefix)
    elif c is None:
        return
    elif c[0] == 'CP':
        _, op, ch, sq, pl = c
        names = {2:'INFO_REPLY', 6:'OPEN_READY', 8:'TERM_ACK', 9:'NAK', 0x10:'AUTH_ACK', 0x13:'FLOW'}
        n = names.get(op, 'cp%02x' % op)
        sys.stdout.write("%s%s ch=%d sq=%d %s\n" % (prefix, n, ch, sq, pl[:16].hex() if pl else ''))
    elif c[0] == 'BARRY':
        _, sock, total, data = c
        sys.stdout.write("%sB:%d [%d] %s\n" % (prefix, sock, len(data), data[:32].hex() if data else ''))
    sys.stdout.flush()

def read_all(dev, timeout=2000, max_reads=10):
    results = []
    for _ in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        if r == b'ERROR': results.append(r); break
        c = classify(r)
        show(c)
        results.append(c)
    return results

def jl_cmd(dev, ch, cmd_byte, data=b'', label=""):
    """Send JavaLoader command and collect response."""
    header = struct.pack('<BBH', cmd_byte, 0x00, len(data))
    if data:
        pkt = barry(ch, header + data)
    else:
        pkt = barry(ch, header)
    tx(dev, pkt, label or ("cmd 0x%02x" % cmd_byte))

    results = []
    response_data = None
    for _ in range(15):
        r = rx(dev, 3000)
        if r is None: break
        if r == b'ERROR': break
        c = classify(r)
        show(c)
        results.append(c)

        if c[0] == 'BARRY':
            bdata = c[3]
            if bdata and len(bdata) >= 4:
                resp_cmd = bdata[0]
                resp_size = struct.unpack_from('<H', bdata, 2)[0]
                if resp_cmd == 0x64 and resp_size > 0:
                    # Data follows in next packet
                    r2 = rx(dev, 3000)
                    if r2 and r2 != b'ERROR':
                        c2 = classify(r2)
                        show(c2)
                        if c2[0] == 'BARRY':
                            response_data = c2[3]
                            print("  DATA(%dB): %s" % (len(response_data), response_data[:64].hex()))
                    break
                elif resp_cmd == 0x64 and resp_size == 0:
                    print("  [empty response]")
                    break
                elif resp_cmd == 0x65:
                    print("  [HELLO_ACK]")
                    break
                elif resp_cmd == 0x6F:
                    print("  [UNKNOWN CMD]")
                    break
                else:
                    print("  [resp 0x%02x]" % resp_cmd)

    return results, response_data


def main():
    print("BbDevMgr v24 — Exact bjavaloader + channel hunt")
    print("=" * 60)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev: print("No device"); return
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev: return
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        # Phase 1: Handshake (must read each response before sending next!)
        print("\n--- Handshake ---")
        host_id = os.urandom(8)
        tx(dev, build_cp(1, 0xFF, seq=next_seq(), payload=host_id), "INFO")
        for _ in range(3):
            r = rx(dev, 3000)
            if r is None: break
            c = classify(r); show(c)
            if c and c[0] == 'CP' and c[1] == 2: break

        for atype, bsize in [(1,0x14),(4,0x08),(2,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04)]:
            pl = struct.pack('<HH', bsize, atype)
            tx(dev, build_cp(5, 0xFF, seq=next_seq(), payload=pl), "a%d" % atype)
            for _ in range(5):
                r = rx(dev, 2000)
                if r is None: break
                c = classify(r)
                if c and c[0] == 'CP' and c[1] == 6: break

        # Reopen
        usb.util.release_interface(dev, 0)
        time.sleep(0.3)
        dev = usb.core.find(idVendor=0x0fca)
        try:
            if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        # Open JavaLoader
        print("\n--- Open JavaLoader ---")
        tx(dev, build_cp(7, 0xFF, seq=next_seq(), payload=b'RIM_JavaLoader\x00\x00'), "TERM")
        loader_ch = 6
        for _ in range(5):
            r = rx(dev, 3000)
            if r is None: break
            c = classify(r); show(c)
            if c and c[0] == 'CP' and c[1] == 8:
                loader_ch = c[2]
                print("  CH=%d" % loader_ch)
                break

        # Auth
        print("\n--- Auth ---")
        tx(dev, build_cp(10, loader_ch, seq=next_seq()), "AUTH")
        hello_sent = False
        for _ in range(20):
            r = rx(dev, 2000)
            if r is None:
                if hello_sent: break
                continue
            c = classify(r)
            show(c)
            if c[0] == 'BARRY' and not hello_sent:
                tx(dev, barry(loader_ch, b'\x64\x00\x00\x00'), "HELLO")
                hello_sent = True
            elif c[0] == 'BARRY' and hello_sent and c[3] and c[3][0] == 0x65:
                print("  HELLO_ACK!")
                break

        # Phase 2: Exact bjavaloader sequence
        print("\n\n--- bjavaloader sequence ---")

        # DEBUG_MODE (0x70) with data_size=1
        print("\n  [DEBUG_MODE]")
        # bjavaloader sends: 06 00 08 00 70 00 01 00
        tx(dev, barry(loader_ch, b'\x70\x00\x01\x00'), "DEBUG 0x70")
        read_all(dev, 2000, 5)

        # Close (single byte 0x00)
        print("\n  [CLOSE]")
        tx(dev, barry(loader_ch, b'\x00'), "close")
        read_all(dev, 2000, 5)

        # HELLO again
        print("\n  [HELLO2]")
        tx(dev, barry(loader_ch, b'\x64\x00\x00\x00'), "HELLO2")
        read_all(dev, 2000, 5)

        # DEVICE_INFO (0x71)
        print("\n  [DEVICE_INFO]")
        jl_cmd(dev, loader_ch, 0x71, label="DEVINFO")

        # Try 0x93 NOW (after proper init)
        print("\n  [JAVADIAG_DUMP 0x93]")
        jl_cmd(dev, loader_ch, 0x93, data=b'\x00\x32', label="0x93 NVS 0x32")

        # Try 0x92
        print("\n  [NvStoreDump 0x92]")
        jl_cmd(dev, loader_ch, 0x92, label="0x92")

        # Phase 3: Channel name hunt
        print("\n\n--- Channel name hunt ---")
        # Release and start fresh for each name
        names_to_try = [
            b'RIM_DevMgr\x00\x00\x00\x00\x00\x00',
            b'RIM_Desktop\x00\x00\x00\x00\x00',
            b'RIM_Debug\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Config\x00\x00\x00\x00\x00\x00',
            b'RIM_Flash\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_CFP\x00\x00\x00\x00\x00\x00\x00\x00\x00',
            b'BbDevMgr\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_BbDevMgr\x00\x00\x00\x00',
            b'RIM_Channel\x00\x00\x00\x00\x00',
            b'RIM_Loader\x00\x00\x00\x00\x00\x00',
            b'RIM_System\x00\x00\x00\x00\x00\x00',
            b'RIM_NVS\x00\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Diag\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_CfpLoader\x00\x00',
            b'RIM_Service\x00\x00\x00\x00\x00',
            b'RIM_Test\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Admin\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_OS\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
            b'DesktopMgr\x00\x00\x00\x00\x00\x00',
            b'RIM_DesktopAPI\x00\x00',
        ]

        for name in names_to_try:
            label = name.rstrip(b'\x00').decode('ascii', errors='replace')
            s = next_seq()
            tx(dev, build_cp(7, 0xFF, seq=s, payload=name[:16]), label)
            found = False
            for _ in range(3):
                r = rx(dev, 1500)
                if r is None: break
                c = classify(r)
                if c and c[0] == 'CP':
                    if c[1] == 8:
                        show(c)
                        print("  *** FOUND: '%s' → ch=%d ***" % (label, c[2]))
                        found = True
                        break
                    elif c[1] == 9:
                        break  # not found
            if not found:
                sys.stdout.write("    '%s' → not found\n" % label)
                sys.stdout.flush()

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
