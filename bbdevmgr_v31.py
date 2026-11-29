#!/usr/bin/env python3 -Iu
"""BbDevMgr v31 — ROOT ATTEMPT via Bypass mode from Linux.

BREAKTHROUGH: Opening "RIM Desktop" first makes "RIM Bypass" accepted!
The device requires Desktop mode active before Bypass mode will open.

Protocol (from desktopmanager.pcap):
  1. ECHO + full attr set + ExtProp + release/reclaim
  2. SELECT_MODE "RIM Desktop" → ch=7
  3. SELECT_MODE "RIM Bypass" → ch=8
  4. OPEN_SOCKET on bypass ch
  5. BbDevMgr INFO_REQUEST → INFO_REPLY + muxer list ("GME Data")
  6. Open muxer sub-channel → AUTH_CHALLENGE
  7. RC4 auth (e=1, key = TLV type=2 nonce)
  8. JAVADIAG_DUMP 0x93 → NVS read/write

AUTH: RSA e=1 means the challenge plaintext IS the ciphertext.
      RC4 key is the TLV type=2 nonce from the AUTH_CHALLENGE.
"""

import struct, time, os, sys
import usb.core, usb.util

EP = 0x02; EPI = 0x82
seq_counter = [0]

def next_seq():
    s = seq_counter[0]; seq_counter[0] = (s+1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, s=0, pl=b''):
    return struct.pack('<BBHBBBB', 0, 0, 8+len(pl), op, ch, fl, s) + pl

def barry(sock, data):
    return struct.pack('<HH', sock, 4+len(data)) + data

class RC4:
    def __init__(self, key):
        self.S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.S[i] + key[i % len(key)]) & 0xFF
            self.S[i], self.S[j] = self.S[j], self.S[i]
        self.i = self.j = 0
    def crypt(self, data):
        out = bytearray(len(data))
        for k in range(len(data)):
            self.i = (self.i + 1) & 0xFF
            self.j = (self.j + self.S[self.i]) & 0xFF
            self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]
            out[k] = data[k] ^ self.S[(self.S[self.i] + self.S[self.j]) & 0xFF]
        return bytes(out)


def tx(dev, data, label=""):
    dev.write(EP, data, timeout=5000)
    sys.stdout.write("  -> %s [%dB]: %s\n" % (label, len(data), data[:48].hex()))
    sys.stdout.flush()

def rx(dev, t=3000):
    try: return bytes(dev.read(EPI, 65536, timeout=t))
    except: return None

def rx_all(dev, t=3000, max_pkts=20):
    """Read all available packets."""
    pkts = []
    for _ in range(max_pkts):
        r = rx(dev, t)
        if r is None: break
        pkts.append(r)
        t = 500  # shorter timeout for subsequent reads
    return pkts

def classify(r):
    if not r: return None
    if len(r) >= 8 and r[0] == 0 and r[1] == 0:
        tlen = struct.unpack_from('<H', r, 2)[0]
        return ('CP', r[4], r[5], r[7], r[8:max(8,tlen)])
    elif len(r) >= 4:
        sock = struct.unpack_from('<H', r, 0)[0]
        total = struct.unpack_from('<H', r, 2)[0]
        return ('BARRY', sock, r[4:min(total, len(r))])
    return None

def show(r, prefix="  <- "):
    c = classify(r)
    if not c: return
    if c[0] == 'CP':
        _, op, ch, sq, pl = c
        names = {2:'ECHO_RPL', 6:'ATTR_RPL', 8:'MODE_OK', 9:'MODE_NAK',
                 0x0C:'CLOSE_ACK', 0x10:'OPENED', 0x13:'SEQ'}
        sys.stdout.write("%s%s op=%d ch=%d sq=%d [%dB] %s\n" % (
            prefix, names.get(op, '0x%02x'%op), op, ch, sq, len(pl), pl[:32].hex() if pl else ''))
    elif c[0] == 'BARRY':
        _, sock, data = c
        sys.stdout.write("%sB:sock=%d [%dB]: %s\n" % (prefix, sock, len(data), data[:64].hex() if data else ''))
    sys.stdout.flush()


def handshake_and_bypass(dev):
    """Full DM handshake → Desktop mode → Bypass mode → BbDevMgr channel."""

    # ECHO
    tx(dev, build_cp(1, 0xFF, s=next_seq(), pl=os.urandom(8)), "ECHO")
    for _ in range(3):
        r = rx(dev)
        if r and len(r) >= 8 and r[4] == 2: break

    # Full DM attribute set (matches pcap exactly)
    attrs = [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
             (0x0A,0x04),(0x0B,0x04),(0x0C,0x02),(2,0x07D0),(3,0x07D0),
             (0x0D,0x08),(0x0F,0x0F),(0x10,0x01),(0x11,0x04)]
    for atype, bsize in attrs:
        tx(dev, build_cp(5, 0xFF, s=next_seq(), pl=struct.pack('<HH', bsize, atype)), "attr %d" % atype)
        for _ in range(5):
            r = rx(dev, 2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break

    # ExtProp
    tx(dev, build_cp(0x1B, 0xFF, s=next_seq(), pl=struct.pack('<I', 1)), "EXTPROP")
    for _ in range(3):
        r = rx(dev, 2000)
        if r is None: break

    # Release + reclaim (like DM does)
    usb.util.release_interface(dev, 0)
    time.sleep(0.3)
    dev = usb.core.find(idVendor=0x0fca)
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    # SELECT_MODE "RIM Desktop" — MUST be first!
    print("\n=== SELECT_MODE 'RIM Desktop' ===")
    tx(dev, build_cp(7, 0xFF, s=next_seq(), pl=b'RIM Desktop\x00\x00\x00\x00\x00'), "DESKTOP")
    desktop_ch = None
    for _ in range(5):
        r = rx(dev, 5000)
        if r is None: break
        show(r)
        if len(r) >= 8 and r[4] == 8:
            desktop_ch = r[5]
            print("  Desktop ch=%d" % desktop_ch)
            break
        elif len(r) >= 8 and r[4] == 9:
            print("  Desktop REJECTED!"); return dev, None, None
    if desktop_ch is None:
        print("  Desktop timeout"); return dev, None, None

    # SELECT_MODE "RIM Bypass"
    print("\n=== SELECT_MODE 'RIM Bypass' ===")
    tx(dev, build_cp(7, 0xFF, s=next_seq(), pl=b'RIM Bypass\x00\x00\x00\x00\x00\x00'), "BYPASS")
    bypass_ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        show(r)
        c = classify(r)
        if c and c[0] == 'CP':
            if c[1] == 8: bypass_ch = c[2]; print("  Bypass ch=%d" % bypass_ch); break
            elif c[1] == 9: print("  Bypass REJECTED!"); return dev, desktop_ch, None
    if bypass_ch is None:
        print("  Bypass timeout"); return dev, desktop_ch, None

    # Drain SEQ packets
    for _ in range(5):
        r = rx(dev, 500)

    # OPEN_SOCKET on bypass channel
    print("\n=== OPEN_SOCKET ch=%d ===" % bypass_ch)
    tx(dev, build_cp(0x0A, bypass_ch, s=next_seq(), pl=struct.pack('<I', 0x00031000)), "OPEN_SOCK")
    socket_opened = False
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        show(r)
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 0x10:
            socket_opened = True; break
        elif c and c[0] == 'CP' and c[1] == 0x13:
            tx(dev, build_cp(0x13, bypass_ch, s=next_seq(), pl=c[4][:4] if c[4] else b'\x00\x00\x00\x00'), "SEQ_RPL")

    if not socket_opened:
        print("  Socket not opened"); return dev, desktop_ch, bypass_ch

    # BbDevMgr INFO_REQUEST
    print("\n=== BbDevMgr INFO_REQUEST ===")
    tx(dev, barry(bypass_ch, bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00])), "INFO_REQ")
    muxer_info = None
    for _ in range(15):
        r = rx(dev, 5000)
        if r is None: break
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 0x13:
            tx(dev, build_cp(0x13, bypass_ch, s=next_seq(), pl=c[4][:4] if c[4] else b'\x00\x00\x00\x00'), "SEQ_RPL")
            continue
        show(r)
        if c and c[0] == 'BARRY' and c[1] == bypass_ch:
            data = c[2]
            if data and data[0] == 0x40 and len(data) > 6:
                sub = data[2] if len(data) > 2 else 0
                if sub == 5:  # muxer info
                    muxer_info = data
                    print("  Muxer: %s" % repr(data[4:].decode('ascii', errors='replace')))

    return dev, desktop_ch, bypass_ch


def try_auth_and_diag(dev, bypass_ch):
    """Try to open muxer sub-channel and authenticate."""

    # From pcap, DM sent on bypass sock: 40 00 00 01 00 00 (INFO)
    # Then got muxer with "GME Data" sub-ch 1
    # Next step: open the muxer sub-channel for auth

    # Try opening GME Data sub-channel (muxer cmd)
    # BbDevMgr muxer open: cmd=0x40, sub=0x01 (open), ch_id=0x01 (GME Data)
    print("\n=== Open muxer sub-channel 'GME Data' (id=1) ===")
    # From cfp.exe analysis: CHANNEL_OPEN is cmd=0x03 or cmd=0x40 sub=0x01
    # Try the DM Desktop channel pattern first (cmd=0x40 sub=0x00 with open flag)

    # Actually let's try cmd=0x40 with different sub-commands
    for sub_cmd, payload_data, label in [
        # Try muxer open command
        (b'\x40\x01\x01', b'', "muxer open ch=1"),
        # Try channel open (from pcap pattern)
        (b'\x40\x00\x01\x01\x00\x00', b'', "ch open 1"),
        # Try bare open
        (b'\x03\x01', b'', "bare open ch=1"),
        (b'\x03\xff', b'', "bare open ch=0xff"),
        # Try JAVADIAG_DUMP directly (0x93)
        (b'\x93\x00\x00\x00', b'', "JAVADIAG direct"),
    ]:
        print("\n  [%s]" % label)
        tx(dev, barry(bypass_ch, sub_cmd + payload_data), label)
        for _ in range(10):
            r = rx(dev, 3000)
            if r is None: break
            c = classify(r)
            if c and c[0] == 'CP' and c[1] == 0x13:
                tx(dev, build_cp(0x13, bypass_ch, s=next_seq(), pl=c[4][:4] if c[4] else b'\x00\x00\x00\x00'), "SEQ")
                continue
            show(r)
            if c and c[0] == 'BARRY' and c[1] == bypass_ch:
                data = c[2]
                print("  Response data: %s" % data.hex())
                # Check for AUTH_CHALLENGE
                if data and data[0] in (0x0A, 0x04):
                    print("  *** Possible AUTH/OPEN response! ***")
                    return data
    return None


def main():
    print("BbDevMgr v31 — ROOT ATTEMPT via Linux Bypass")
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
        dev, desktop_ch, bypass_ch = handshake_and_bypass(dev)

        if bypass_ch is None:
            print("\nFailed to open Bypass mode")
            return

        print("\n\n*** BYPASS MODE OPEN ch=%d ***" % bypass_ch)
        print("*** This is the BbDevMgr channel — root access attempt ***\n")

        result = try_auth_and_diag(dev, bypass_ch)
        if result:
            print("\n=== GOT AUTH/DIAG RESPONSE ===")
            print("Data: %s" % result.hex())

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] USB error: %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
