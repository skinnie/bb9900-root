#!/usr/bin/env python3 -Iu
"""BbDevMgr v5 - Handle channel open + try other endpoints.

PROVEN: CHANNEL_OPEN (0x03) on sock 0 returns 04 and then USB crashes.
Theory: device may switch to different EP or send large data that crashes.

This version:
1. After CHANNEL_OPEN response, try reading from EP1/EP3/EP4
2. Send JAVADIAG immediately after CHANNEL_OPEN (before reading anything else)
3. Try smaller read buffers
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def send(dev, ep_out, sock, data, label=""):
    pkt = struct.pack('<HH', sock, len(data) + 4) + data
    dev.write(ep_out, pkt, timeout=3000)
    h = ' '.join('%02x' % b for b in data[:32])
    print("  -> EP%02x sock=%d %s: %s" % (ep_out, sock, label, h))

def recv_ep(dev, ep_in, timeout=2000, bufsize=4096):
    try:
        raw = bytes(dev.read(ep_in, bufsize, timeout=timeout))
        h = ' '.join('%02x' % b for b in raw[:64])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw[:48])
        print("  <- EP%02x (%d B): %s" % (ep_in, len(raw), h))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        print("  <- EP%02x ERROR: %s" % (ep_in, e))
        return b'ERROR'

def main():
    print("BbDevMgr v5 - Multi-endpoint channel probe")
    print("=" * 50)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost device"); return

    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        # Establish bypass
        recv_ep(dev, EP_IN, timeout=500)

        token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        send(dev, EP_OUT, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "INIT")
        recv_ep(dev, EP_IN)

        send(dev, EP_OUT, 0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00', "MODE")
        for _ in range(5):
            r = recv_ep(dev, EP_IN, timeout=3000)
            if r is None: break
            if len(r) >= 5 and r[4] == 0x08:
                print("[+] Mode accepted")
                break

        # Drain remaining
        while recv_ep(dev, EP_IN, timeout=500): pass

        send(dev, EP_OUT, 0, b'\x0a\x09\x00\x02\x10\x03\x00\x00', "CONFIRM")
        while recv_ep(dev, EP_IN, timeout=500): pass

        # Open muxer
        send(dev, EP_OUT, 7, b'\x40\x00\x00\x01\x00\x00', "MUXER")
        while recv_ep(dev, EP_IN, timeout=500): pass

        print("\n=== CHANNEL_OPEN + immediate JAVADIAG ===")

        # Strategy: Send CHANNEL_OPEN and JAVADIAG back-to-back
        # before reading any response. This avoids the crash from reading.
        print("[*] Sending CHANNEL_OPEN + JAVADIAG back-to-back")

        # Channel open
        pkt1 = struct.pack('<HH', 0, 5) + b'\x03'
        # JAVADIAG_DUMP 0x93 on socket 0 (read NVS property 0x01)
        pkt2 = struct.pack('<HH', 0, 6) + b'\x93\x01'

        dev.write(EP_OUT, pkt1, timeout=3000)
        print("  -> CHANNEL_OPEN sent")
        dev.write(EP_OUT, pkt2, timeout=3000)
        print("  -> JAVADIAG sent")

        # Now try reading responses from ALL endpoints
        print("\n[*] Reading responses from all IN endpoints:")

        for ep_in in [0x81, 0x82, 0x83, 0x84]:
            r = recv_ep(dev, ep_in, timeout=2000, bufsize=4096)
            if r is not None and r != b'ERROR':
                # Try another read from same endpoint
                recv_ep(dev, ep_in, timeout=1000, bufsize=4096)

        # Also check EP5 (interface 1)
        try:
            if dev.is_kernel_driver_active(1):
                dev.detach_kernel_driver(1)
            usb.util.claim_interface(dev, 1)
            r = recv_ep(dev, 0x85, timeout=2000, bufsize=4096)
        except:
            pass

        print("\n=== Approach 2: JAVADIAG directly after CHANNEL_OPEN response ===")

        # Reset and try again
        dev.reset(); time.sleep(2)
        dev = usb.core.find(idVendor=0x0fca)
        if not dev:
            print("Lost device"); return
        try:
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        # Quick re-establish
        recv_ep(dev, EP_IN, timeout=500)
        token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        send(dev, EP_OUT, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "INIT")
        recv_ep(dev, EP_IN)
        send(dev, EP_OUT, 0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00', "MODE")
        for _ in range(5):
            r = recv_ep(dev, EP_IN, timeout=3000)
            if r is None or (len(r) >= 5 and r[4] == 0x08): break
        while recv_ep(dev, EP_IN, timeout=500): pass
        send(dev, EP_OUT, 0, b'\x0a\x09\x00\x02\x10\x03\x00\x00', "CONFIRM")
        while recv_ep(dev, EP_IN, timeout=500): pass
        send(dev, EP_OUT, 7, b'\x40\x00\x00\x01\x00\x00', "MUXER")
        while recv_ep(dev, EP_IN, timeout=500): pass

        # Send CHANNEL_OPEN and read response with small buffer
        print("\n[*] CHANNEL_OPEN with small read buffer:")
        send(dev, EP_OUT, 0, b'\x03', "CH_OPEN")
        r = recv_ep(dev, EP_IN, timeout=3000, bufsize=512)

        if r is not None and r != b'ERROR' and len(r) >= 5 and r[4] == 0x04:
            print("[+] Channel open ACK received!")

            # Immediately send JAVADIAG_DUMP 0x93 (NVS read all)
            # on socket 0 — the BbDevMgr channel
            print("[*] Sending JAVADIAG_DUMP immediately...")
            send(dev, EP_OUT, 0, b'\x93', "JAVADIAG_bare")

            r = recv_ep(dev, EP_IN, timeout=3000, bufsize=512)
            if r is not None and r != b'ERROR':
                print("[!] Got JAVADIAG response!")

            # Also try on other endpoints
            for ep in [0x81, 0x83, 0x84]:
                r = recv_ep(dev, ep, timeout=1000, bufsize=512)
                if r is not None and r != b'ERROR':
                    print("[!] Response on EP%02x!" % ep)

        print("\n=== Approach 3: Skip CHANNEL_OPEN, use mode switch ===")

        # Reset
        dev.reset(); time.sleep(2)
        dev = usb.core.find(idVendor=0x0fca)
        if not dev:
            print("Lost device"); return
        try:
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        # Establish - but try "RIM_Desktop" mode instead
        recv_ep(dev, EP_IN, timeout=500)
        token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        send(dev, EP_OUT, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "INIT")
        recv_ep(dev, EP_IN)

        # Try sending JAVADIAG DIRECTLY without mode selection
        # Maybe the "raw" state before mode select allows direct commands
        print("\n[*] JAVADIAG before mode selection:")
        send(dev, EP_OUT, 0, b'\x93', "JAVADIAG_raw")
        r = recv_ep(dev, EP_IN, timeout=2000)

        send(dev, EP_OUT, 0, b'\x93\x01\x32\x00', "JAVADIAG_NVS_read")
        r = recv_ep(dev, EP_IN, timeout=2000)

        # Try on EP1 (the first endpoint pair)
        print("\n[*] JAVADIAG on EP1:")
        try:
            pkt = struct.pack('<HH', 0, 6) + b'\x93\x01'
            dev.write(0x01, pkt, timeout=3000)
            r = recv_ep(dev, 0x81, timeout=2000, bufsize=4096)
        except usb.core.USBError as e:
            print("  EP1 Error: %s" % e)

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except: pass

if __name__ == '__main__':
    main()
