#!/usr/bin/env python3 -Iu
"""BbDevMgr v26 — Try other USB endpoints + JVMDebug + 0x93.

v25 findings:
  - Interface 0 has 4 EP pairs: 01/81, 02/82, 03/83, 04/84
  - Only using 02/82 so far
  - RIM_JVMDebug opens on ch=7
  - ExtProp (0x1B) returns USB OS descriptor (useless for channels)
  - LARGE_MSG (0x14) causes RESET echo on all channels
  - Attr 15: `030501050003000508080700050607` (service list?)

Plan:
  1. After handshake on 02/82, probe other EPs for data
  2. Try 0x93 on JVMDebug channel
  3. Try handshake on EP 01/81 (the loader might use different EPs)
  4. Try channel open on each EP
"""

import struct, time, os, sys
import usb.core, usb.util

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

def tx(dev, ep_out, data, label=""):
    dev.write(ep_out, data, timeout=5000)
    sys.stdout.write("  -> [EP%02x] %s: %s\n" % (ep_out, label, data[:48].hex()))
    sys.stdout.flush()

def rx(dev, ep_in, timeout=3000):
    try:
        return bytes(dev.read(ep_in, 65536, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        return None

def classify(raw):
    if not raw: return None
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
    if c is None: return
    if c[0] == 'CP':
        _, op, ch, sq, pl = c
        names = {2:'INFO_REPLY', 6:'READY', 8:'TERM_ACK', 9:'NAK', 0x10:'AUTH_ACK', 0x13:'FLOW'}
        n = names.get(op, 'cp%02x' % op)
        sys.stdout.write("%s%s ch=%d sq=%d %s\n" % (prefix, n, ch, sq, pl[:32].hex() if pl else ''))
    elif c[0] == 'BARRY':
        sys.stdout.write("%sB:%d [%d] %s\n" % (prefix, c[1], len(c[3]), c[3][:32].hex() if c[3] else ''))
    elif c[0] == 'RAW':
        sys.stdout.write("%sraw [%d] %s\n" % (prefix, len(c[1]), c[1][:32].hex()))
    sys.stdout.flush()


def main():
    print("BbDevMgr v26 — Other EPs + JVMDebug + 0x93")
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

    EP = 0x02
    EPI = 0x82

    try:
        # Standard handshake on EP 02/82
        print("\n--- Handshake on EP 02/82 ---")
        host_id = os.urandom(8)
        tx(dev, EP, build_cp(1, 0xFF, seq=next_seq(), payload=host_id), "INFO")
        for _ in range(3):
            r = rx(dev, EPI, 3000)
            if r is None: break
            c = classify(r); show(c)
            if c and c[0] == 'CP' and c[1] == 2: break

        for atype, bsize in [(1,0x14),(4,0x08),(2,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04)]:
            pl = struct.pack('<HH', bsize, atype)
            tx(dev, EP, build_cp(5, 0xFF, seq=next_seq(), payload=pl), "a%d" % atype)
            for _ in range(5):
                r = rx(dev, EPI, 2000)
                if r is None: break
                c = classify(r)
                if c and c[0] == 'CP' and c[1] == 6: break

        usb.util.release_interface(dev, 0)
        time.sleep(0.3)
        dev = usb.core.find(idVendor=0x0fca)
        try:
            if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        # Open JavaLoader
        tx(dev, EP, build_cp(7, 0xFF, seq=next_seq(), payload=b'RIM_JavaLoader\x00\x00'), "TERM JL")
        jl_ch = 6
        for _ in range(5):
            r = rx(dev, EPI, 3000)
            if r is None: break
            c = classify(r); show(c)
            if c and c[0] == 'CP' and c[1] == 8:
                jl_ch = c[2]; break

        # Auth + HELLO
        tx(dev, EP, build_cp(10, jl_ch, seq=next_seq()), "AUTH")
        hello_sent = False
        for _ in range(20):
            r = rx(dev, EPI, 2000)
            if r is None:
                if hello_sent: break
                continue
            c = classify(r)
            if c and c[0] == 'BARRY' and not hello_sent:
                tx(dev, EP, barry(jl_ch, b'\x64\x00\x00\x00'), "HELLO")
                hello_sent = True
            elif c and c[0] == 'BARRY' and hello_sent and c[3] and c[3][0] == 0x65:
                print("  HELLO_ACK!")
                break
        print("  JavaLoader ch=%d" % jl_ch)

        # Step 1: Check other endpoints for pending data
        print("\n\n--- Probe other endpoints ---")
        for ep_in in [0x81, 0x83, 0x84]:
            r = rx(dev, ep_in, 1000)
            if r:
                c = classify(r)
                print("  EP 0x%02x:" % ep_in, end="")
                show(c)
            else:
                print("  EP 0x%02x: nothing" % ep_in)

        # Step 2: Open JVMDebug channel
        print("\n\n--- Open JVMDebug ---")
        tx(dev, EP, build_cp(7, 0xFF, seq=next_seq(), payload=b'RIM_JVMDebug\x00\x00\x00\x00'), "TERM JVMDebug")
        jvm_ch = 7
        for _ in range(5):
            r = rx(dev, EPI, 3000)
            if r is None: break
            c = classify(r); show(c)
            if c and c[0] == 'CP' and c[1] == 8:
                jvm_ch = c[2]
                print("  JVMDebug ch=%d" % jvm_ch)
                break

        # Auth on JVMDebug
        print("  Auth on ch=%d..." % jvm_ch)
        tx(dev, EP, build_cp(10, jvm_ch, seq=next_seq()), "AUTH jvm")
        jvm_hello_sent = False
        for _ in range(20):
            r = rx(dev, EPI, 2000)
            if r is None:
                if jvm_hello_sent: break
                continue
            c = classify(r); show(c)
            if c and c[0] == 'BARRY' and not jvm_hello_sent:
                tx(dev, EP, barry(jvm_ch, b'\x64\x00\x00\x00'), "HELLO jvm")
                jvm_hello_sent = True
            elif c and c[0] == 'BARRY' and jvm_hello_sent and c[3] and c[3][0] == 0x65:
                print("  JVM HELLO_ACK!")
                break

        # Try 0x93 on JVMDebug channel
        print("\n  [0x93 on JVMDebug ch=%d]" % jvm_ch)
        pkt = struct.pack('<BBH', 0x93, 0x00, 2) + b'\x00\x32'
        tx(dev, EP, barry(jvm_ch, pkt), "0x93 NVS 0x32")
        for _ in range(10):
            r = rx(dev, EPI, 3000)
            if r is None: break
            c = classify(r); show(c)
            if c and c[0] == 'BARRY' and c[3]:
                print("  [jvm response 0x%02x]" % c[3][0])

        # Try DEVICE_INFO on JVMDebug
        print("\n  [0x71 on JVMDebug]")
        tx(dev, EP, barry(jvm_ch, b'\x71\x00\x00\x00'), "0x71 jvm")
        for _ in range(10):
            r = rx(dev, EPI, 3000)
            if r is None: break
            c = classify(r); show(c)

        # Step 3: Try sending handshake on EP 01/81
        print("\n\n--- Handshake on EP 01/81 ---")
        tx(dev, 0x01, build_cp(1, 0xFF, seq=next_seq(), payload=os.urandom(8)), "INFO on EP01")
        for ep_in in [0x81, 0x82]:
            r = rx(dev, ep_in, 2000)
            if r:
                c = classify(r)
                print("  EP 0x%02x:" % ep_in, end="")
                show(c)

        # Try on EP 03/83
        print("\n--- Handshake on EP 03/83 ---")
        tx(dev, 0x03, build_cp(1, 0xFF, seq=next_seq(), payload=os.urandom(8)), "INFO on EP03")
        for ep_in in [0x83, 0x82]:
            r = rx(dev, ep_in, 2000)
            if r:
                c = classify(r)
                print("  EP 0x%02x:" % ep_in, end="")
                show(c)

        # Try on EP 04/84
        print("\n--- Handshake on EP 04/84 ---")
        tx(dev, 0x04, build_cp(1, 0xFF, seq=next_seq(), payload=os.urandom(8)), "INFO on EP04")
        for ep_in in [0x84, 0x82]:
            r = rx(dev, ep_in, 2000)
            if r:
                c = classify(r)
                print("  EP 0x%02x:" % ep_in, end="")
                show(c)

        # Step 4: Try TERM_REQ on other EPs
        print("\n\n--- TERM_REQ on other EPs ---")
        for ep_out, ep_in in [(0x01, 0x81), (0x03, 0x83), (0x04, 0x84)]:
            tx(dev, ep_out, build_cp(7, 0xFF, seq=next_seq(),
                payload=b'RIM_JavaLoader\x00\x00'), "TERM on EP%02x" % ep_out)
            for ep_check in [ep_in, 0x82]:
                r = rx(dev, ep_check, 1500)
                if r:
                    c = classify(r)
                    print("  EP 0x%02x:" % ep_check, end="")
                    show(c)

        # Step 5: Try raw 0x93 packet on other EPs
        print("\n\n--- Raw 0x93 on other EPs ---")
        raw_93 = struct.pack('<BBH', 0x93, 0x00, 2) + b'\x00\x32'
        for ep_out, ep_in in [(0x01, 0x81), (0x03, 0x83), (0x04, 0x84)]:
            tx(dev, ep_out, raw_93, "raw 0x93 on EP%02x" % ep_out)
            for ep_check in [ep_in, 0x82]:
                r = rx(dev, ep_check, 1500)
                if r:
                    c = classify(r)
                    print("  EP 0x%02x:" % ep_check, end="")
                    show(c)

        # Step 6: Scan ALL supported opcodes more thoroughly
        # Try opcodes 0x20-0x3F that weren't in original scan
        print("\n\n--- Opcode scan 0x15-0x3F on EP 02/82 ---")
        for op in range(0x15, 0x40):
            if op in (0x1B,): continue  # already tested
            tx(dev, EP, build_cp(op, 0xFF, seq=next_seq()), "op 0x%02x" % op)
            r = rx(dev, EPI, 1000)
            if r:
                c = classify(r)
                if c and c[0] == 'CP':
                    sys.stdout.write("  op 0x%02x → ")
                    show(c)

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
