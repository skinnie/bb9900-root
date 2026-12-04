#!/usr/bin/env python3 -Iu
"""BbDevMgr v25 — Find the loader channel.

v24 findings:
  - JavaLoader fully working (HELLO_ACK, DEVICE_INFO returns 40B)
  - 0x93 SILENTLY DROPPED on JavaLoader (not supported)
  - 0x92 returns empty response (supported but no data)
  - ALL 20 channel names → not found. Only RIM_JavaLoader exists.

The loader handler (0xE02) with 0x93 is NOT on JavaLoader.
Need to find how BbDevMgr.exe reaches it.

Plan:
  1. Dump USB descriptors (look for alternate interfaces)
  2. Try Extended Properties (op 0x1B) to enumerate services
  3. Try many more channel names from Barry/RIM sources
  4. Try LARGE_MSG (op 0x14) with 0x93 directly on CP layer
  5. Try opening loader after DEBUG_MODE enabled on JavaLoader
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
    if c == b'ERROR' or c is None: return
    if c[0] == 'CP':
        _, op, ch, sq, pl = c
        names = {2:'INFO_REPLY', 6:'OPEN_READY', 8:'TERM_ACK', 9:'NAK', 0x10:'AUTH_ACK', 0x13:'FLOW', 0x1B:'EXT_PROP'}
        n = names.get(op, 'cp%02x' % op)
        sys.stdout.write("%s%s ch=%d sq=%d %s\n" % (prefix, n, ch, sq, pl[:32].hex() if pl else ''))
    elif c[0] == 'BARRY':
        _, sock, total, data = c
        sys.stdout.write("%sB:%d [%d] %s\n" % (prefix, sock, len(data), data[:48].hex() if data else ''))
    sys.stdout.flush()


def handshake(dev):
    """Full handshake → returns (dev, loader_ch) with HELLO_ACK received."""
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
    loader_ch = 6
    for _ in range(5):
        r = rx(dev, 3000)
        if r is None: break
        c = classify(r); show(c)
        if c and c[0] == 'CP' and c[1] == 8:
            loader_ch = c[2]
            break

    tx(dev, build_cp(10, loader_ch, seq=next_seq()), "AUTH")
    hello_sent = False
    for _ in range(20):
        r = rx(dev, 2000)
        if r is None:
            if hello_sent: break
            continue
        c = classify(r)
        if c and c[0] == 'BARRY' and not hello_sent:
            tx(dev, barry(loader_ch, b'\x64\x00\x00\x00'), "HELLO")
            hello_sent = True
        elif c and c[0] == 'BARRY' and hello_sent and c[3] and c[3][0] == 0x65:
            print("  HELLO_ACK!")
            break

    return dev, loader_ch


def main():
    print("BbDevMgr v25 — Find the loader channel")
    print("=" * 60)

    # Step 0: USB descriptor dump
    print("\n--- USB Descriptors ---")
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return
    print("  VID:PID = %04x:%04x" % (dev.idVendor, dev.idProduct))
    print("  Configs: %d" % dev.bNumConfigurations)
    for cfg in dev:
        print("  Config %d: %d interfaces" % (cfg.bConfigurationValue, cfg.bNumInterfaces))
        for intf in cfg:
            print("    Interface %d alt %d: class=%d sub=%d proto=%d eps=%d" % (
                intf.bInterfaceNumber, intf.bAlternateSetting,
                intf.bInterfaceClass, intf.bInterfaceSubClass,
                intf.bInterfaceProtocol, intf.bNumEndpoints))
            for ep in intf:
                print("      EP 0x%02x: %s maxpkt=%d" % (
                    ep.bEndpointAddress,
                    "IN" if ep.bEndpointAddress & 0x80 else "OUT",
                    ep.wMaxPacketSize))

    # Reset and do handshake
    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev: return
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        print("\n--- Handshake ---")
        dev, ch = handshake(dev)
        print("  JavaLoader on ch=%d" % ch)

        # Step 1: Extended Properties (op 0x1B)
        print("\n\n--- Extended Properties (op 0x1B) ---")
        # Try various payloads
        for payload in [b'', b'\x00', b'\x01', b'\x02', b'\xff',
                        b'\x00\x00', b'\x01\x00', b'\x02\x0e',
                        b'\x00\x00\x00\x00', b'\xff\xff\xff\xff',
                        b'\x01\x00\x00\x00', b'\x02\x0e\x00\x00']:
            s = next_seq()
            tx(dev, build_cp(0x1B, 0xFF, seq=s, payload=payload), "0x1B pl=%s" % payload.hex())
            for _ in range(3):
                r = rx(dev, 1500)
                if r is None: break
                c = classify(r); show(c)

        # Also try op 0x1B on the loader channel
        print("\n  op 0x1B on ch=%d:" % ch)
        for payload in [b'', b'\x00', b'\x01']:
            tx(dev, build_cp(0x1B, ch, seq=next_seq(), payload=payload), "0x1B ch=%d" % ch)
            for _ in range(3):
                r = rx(dev, 1500)
                if r is None: break
                c = classify(r); show(c)

        # Step 2: Try QUERY (op 0x12) for service enumeration
        print("\n\n--- QUERY (op 0x12) ---")
        for payload in [b'', b'\x00', b'\x01', b'\x02\x0e',
                        b'\x00\x00\x00\x00', b'\xff\xff']:
            tx(dev, build_cp(0x12, 0xFF, seq=next_seq(), payload=payload), "QUERY")
            for _ in range(3):
                r = rx(dev, 1500)
                if r is None: break
                c = classify(r); show(c)

        # Step 3: More channel names from Barry source + BB firmware
        print("\n\n--- Extended channel name hunt ---")
        more_names = [
            b'RIM_SyncServer\x00\x00',
            b'RIM_UsbLoader\x00\x00\x00',
            b'RIM_CdmaLoader\x00\x00',
            b'RIM_Recovery\x00\x00\x00\x00',
            b'RIM_Provision\x00\x00\x00',
            b'RIM_Management\x00\x00',
            b'RIM_MassStorage',
            b'RIM_Bypass\x00\x00\x00\x00\x00\x00',
            b'RIM_Mode\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_JVMDebug\x00\x00\x00\x00',
            b'RIM_LogService\x00\x00',
            b'RIM_Notify\x00\x00\x00\x00\x00\x00',
            b'RIM_Raw\x00\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Security\x00\x00\x00\x00',
            b'RIM_Update\x00\x00\x00\x00\x00\x00',
            b'RIM_Firmware\x00\x00\x00\x00',
            b'RIM_IP\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_IPPP\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Network\x00\x00\x00\x00\x00',
            b'RIM_Phone\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_WAP\x00\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Browser\x00\x00\x00\x00\x00',
            b'RIM_Crypto\x00\x00\x00\x00\x00\x00',
            b'RIM_Address\x00\x00\x00\x00\x00',
            b'RIM_Calendar\x00\x00\x00\x00',
            b'RIM_Memo\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Task\x00\x00\x00\x00\x00\x00\x00\x00',
            b'RIM_Message\x00\x00\x00\x00\x00',
            b'RIM_Serial\x00\x00\x00\x00\x00\x00',
            b'RIM_USB\x00\x00\x00\x00\x00\x00\x00\x00\x00',
        ]

        for name in more_names:
            label = name.rstrip(b'\x00').decode('ascii', errors='replace')
            tx(dev, build_cp(7, 0xFF, seq=next_seq(), payload=name[:16]), label)
            found = False
            for _ in range(3):
                r = rx(dev, 1000)
                if r is None: break
                c = classify(r)
                if c and c[0] == 'CP':
                    if c[1] == 8:
                        show(c)
                        print("  *** FOUND: '%s' → ch=%d ***" % (label, c[2]))
                        found = True; break
                    elif c[1] == 9: break
            if not found:
                sys.stdout.write(".")
                sys.stdout.flush()
        print()

        # Step 4: Try LARGE_MSG (op 0x14) with 0x93 payload directly on CP layer
        print("\n\n--- LARGE_MSG with 0x93 on CP ---")
        # Try on ch=0xFF (broadcast)
        for target_ch in [0xFF, ch, 0x00, 0x01]:
            payload_93 = struct.pack('<BBH', 0x93, 0x00, 2) + b'\x00\x32'
            tx(dev, build_cp(0x14, target_ch, seq=next_seq(), payload=payload_93),
               "LARGE_MSG 0x93 ch=%d" % target_ch)
            for _ in range(5):
                r = rx(dev, 2000)
                if r is None: break
                c = classify(r); show(c)

        # Step 5: Try attribute fetch for higher types (beyond 8)
        print("\n\n--- Attribute types 9-32 ---")
        for atype in range(9, 33):
            pl = struct.pack('<HH', 0x40, atype)
            tx(dev, build_cp(5, 0xFF, seq=next_seq(), payload=pl), "attr=%d" % atype)
            for _ in range(3):
                r = rx(dev, 1000)
                if r is None: break
                c = classify(r)
                if c and c[0] == 'CP' and c[1] == 6:
                    show(c)
                    print("  *** ATTR %d has data! ***" % atype)
                    break

        # Step 6: Try opening a SECOND channel (same name)
        print("\n\n--- Second JavaLoader channel ---")
        tx(dev, build_cp(7, 0xFF, seq=next_seq(), payload=b'RIM_JavaLoader\x00\x00'), "TERM2")
        for _ in range(5):
            r = rx(dev, 2000)
            if r is None: break
            c = classify(r); show(c)
            if c and c[0] == 'CP' and c[1] == 8:
                ch2 = c[2]
                print("  *** Second channel on ch=%d! ***" % ch2)

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
