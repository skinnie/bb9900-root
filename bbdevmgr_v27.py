#!/usr/bin/env python3 -Iu
"""BbDevMgr v27 — Full JavaLoader command scan + 0x93 format variants.

v26 findings:
  - Other EPs (01/81, 03/83, 04/84) completely silent
  - JVMDebug NAK with error 04 (not 01) = exists but locked/busy
  - Loader channel NOT reachable via any TERM_REQ name
  - Only EP 02/82 active

Plan:
  1. After HELLO_ACK, scan ALL JavaLoader opcodes 0x00-0xFF
  2. Try 0x93 with different payload formats
  3. After close+reopen, try 0x93 again
  4. Try the DEBUG_MODE + 0x93 sequence specifically
"""

import struct, time, os, sys
import usb.core, usb.util

EP = 0x02
EPI = 0x82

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
    dev.write(EP, data, timeout=5000)
    sys.stdout.write("  -> %s: %s\n" % (label, data[:48].hex()))
    sys.stdout.flush()

def rx(dev, timeout=3000):
    try:
        return bytes(dev.read(EPI, 65536, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError:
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
        sys.stdout.write("%s%s ch=%d sq=%d %s\n" % (prefix, names.get(op, 'cp%02x' % op), ch, sq, pl[:16].hex() if pl else ''))
    elif c[0] == 'BARRY':
        sys.stdout.write("%sB:%d [%d] %s\n" % (prefix, c[1], len(c[3]), c[3][:32].hex() if c[3] else ''))
    sys.stdout.flush()


def handshake(dev):
    host_id = os.urandom(8)
    tx(dev, build_cp(1, 0xFF, seq=next_seq(), payload=host_id), "INFO")
    for _ in range(3):
        r = rx(dev, 3000)
        if r is None: break
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 2: break

    for atype, bsize in [(1,0x14),(4,0x08),(2,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04)]:
        pl = struct.pack('<HH', bsize, atype)
        tx(dev, build_cp(5, 0xFF, seq=next_seq(), payload=pl), "a%d" % atype)
        for _ in range(5):
            r = rx(dev, 2000)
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

    tx(dev, build_cp(7, 0xFF, seq=next_seq(), payload=b'RIM_JavaLoader\x00\x00'), "TERM")
    ch = 6
    for _ in range(5):
        r = rx(dev, 3000)
        if r is None: break
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 8:
            ch = c[2]; break

    tx(dev, build_cp(10, ch, seq=next_seq()), "AUTH")
    hello_sent = False
    for _ in range(20):
        r = rx(dev, 2000)
        if r is None:
            if hello_sent: break
            continue
        c = classify(r)
        if c and c[0] == 'BARRY' and not hello_sent:
            tx(dev, barry(ch, b'\x64\x00\x00\x00'), "HELLO")
            hello_sent = True
        elif c and c[0] == 'BARRY' and hello_sent and c[3] and c[3][0] == 0x65:
            break

    return dev, ch


def jl_send(dev, ch, cmd, payload=b'', label=""):
    """Send JavaLoader command. Return (flow_replies, barry_replies)."""
    header = struct.pack('<BBH', cmd, 0x00, len(payload))
    tx(dev, barry(ch, header + payload), label or ("0x%02x" % cmd))
    flows = []
    barrys = []
    for _ in range(8):
        r = rx(dev, 2000)
        if r is None: break
        c = classify(r)
        if c and c[0] == 'CP':
            flows.append(c)
        elif c and c[0] == 'BARRY':
            barrys.append(c)
    return flows, barrys


def main():
    print("BbDevMgr v27 — Full JavaLoader scan + 0x93 variants")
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
        print("\n--- Handshake ---")
        dev, ch = handshake(dev)
        print("  JavaLoader ch=%d, HELLO_ACK" % ch)

        # Step 1: Full JavaLoader command scan
        # Skip: 0x00 (might be close), 0x64 (HELLO), 0x65 (HELLO_ACK)
        # For each cmd: send with no data, check if we get a Barry response
        print("\n\n--- JavaLoader command scan ---")
        responded = {}
        silent = []
        for cmd in range(0x60, 0x100):
            if cmd in (0x64, 0x65): continue
            flows, barrys = jl_send(dev, ch, cmd, label="scan 0x%02x" % cmd)
            if barrys:
                resp_byte = barrys[0][3][0] if barrys[0][3] else -1
                resp_data = barrys[0][3][:16].hex() if barrys[0][3] else ''
                responded[cmd] = (resp_byte, resp_data, len(barrys))
                print("  0x%02x → B: %s" % (cmd, resp_data))
            else:
                silent.append(cmd)

        print("\n  Responded (%d):" % len(responded))
        for cmd, (rb, rd, n) in sorted(responded.items()):
            print("    0x%02x → 0x%02x %s" % (cmd, rb, rd))
        print("  Silent (%d): %s" % (len(silent),
            ' '.join('0x%02x' % c for c in silent[:30])))

        # Step 2: Try 0x93 with different payload formats
        print("\n\n--- 0x93 format variants ---")
        variants = [
            (b'\x93\x00\x02\x00\x00\x32', "std: cmd+unk+size+sub+prop"),
            (b'\x93\x00\x32', "short: cmd+sub+prop"),
            (b'\x93\x32', "bare: cmd+prop"),
            (b'\x93\x00\x00\x00\x00\x32', "padded: cmd+3x00+00+prop"),
            (b'\x93\x00\x01\x00\x32', "size1: cmd+00+size=1+prop"),
            (b'\x93', "just cmd byte"),
            (b'\x93\x00\x00\x00', "cmd+00+size=0"),
        ]
        for data, desc in variants:
            print("\n  [%s]" % desc)
            tx(dev, barry(ch, data), desc[:30])
            for _ in range(5):
                r = rx(dev, 2000)
                if r is None: break
                c = classify(r); show(c)

        # Step 3: Try DEBUG_MODE (0x70) then 0x93 — maybe debug mode enables it
        print("\n\n--- DEBUG_MODE then 0x93 ---")
        # Send DEBUG_MODE with mode=1
        jl_send(dev, ch, 0x70, payload=b'\x01', label="DEBUG on")
        time.sleep(0.3)
        # Now try 0x93
        flows, barrys = jl_send(dev, ch, 0x93, payload=b'\x00\x32', label="0x93 after debug")
        if barrys:
            print("  *** GOT RESPONSE after DEBUG! ***")
            for b in barrys: show(b)
        else:
            print("  still silent")

        # Step 4: Try commands 0x00-0x5F too (less common range)
        print("\n\n--- Low range 0x01-0x20 ---")
        for cmd in range(0x01, 0x21):
            flows, barrys = jl_send(dev, ch, cmd, label="scan 0x%02x" % cmd)
            if barrys:
                rd = barrys[0][3][:16].hex() if barrys[0][3] else ''
                print("  0x%02x → B: %s" % (cmd, rd))

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
