#!/usr/bin/env python3 -Iu
"""BbDevMgr v29 — Use PROVEN v23 ChannelPacket format for Bypass mode.

v28 failure: used bare Barry format for ECHO, then tried SELECT_MODE.
Device rejected "RIM Bypass". But v23-v27 open JavaLoader fine with
ChannelPacket format (build_cp).

This script uses the EXACT v23 handshake (ChannelPacket format), then
tries "RIM Bypass" with the same format. Also tries:
  - Full DM attribute set before mode select
  - Mode select BEFORE attributes (like Barry's initial probe)
  - Mode select after interface release/reclaim (like DM does)
"""

import struct, time, os, sys
import usb.core, usb.util

EP = 0x02
EPI = 0x82

class RC4:
    def __init__(self, key):
        self.S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.S[i] + key[i % len(key)]) & 0xFF
            self.S[i], self.S[j] = self.S[j], self.S[i]
        self.i = self.j = 0
    def encrypt(self, data):
        out = bytearray(len(data))
        for k in range(len(data)):
            self.i = (self.i + 1) & 0xFF
            self.j = (self.j + self.S[self.i]) & 0xFF
            self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]
            out[k] = data[k] ^ self.S[(self.S[self.i] + self.S[self.j]) & 0xFF]
        return bytes(out)
    decrypt = encrypt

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
    sys.stdout.write("  -> %s: %s\n" % (label, data[:80].hex()))
    sys.stdout.flush()

def rx(dev, timeout=3000):
    try:
        return bytes(dev.read(EPI, 65536, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        sys.stdout.write("  <- ERR: %s\n" % e)
        return None

def classify(raw):
    if not raw: return None
    if len(raw) >= 8 and raw[0] == 0 and raw[1] == 0:
        tlen = struct.unpack_from('<H', raw, 2)[0]
        op = raw[4]; ch = raw[5]; fl = raw[6]; sq = raw[7]
        pl = raw[8:max(8, tlen)] if tlen > 8 else b''
        return ('CP', op, ch, fl, sq, pl)
    elif len(raw) >= 4:
        sock = struct.unpack_from('<H', raw, 0)[0]
        total = struct.unpack_from('<H', raw, 2)[0]
        data = raw[4:total] if total > 4 else raw[4:]
        return ('BARRY', sock, total, data)
    return ('RAW', raw)

def show(c, prefix="  <- "):
    if c is None: return
    if c[0] == 'CP':
        _, op, ch, fl, sq, pl = c
        names = {2:'ECHO_RPL', 6:'ATTR_RPL', 8:'MODE_OK', 9:'MODE_NAK',
                 0x10:'OPENED', 0x13:'SEQ', 0x1C:'EXTPROP_RPL'}
        sys.stdout.write("%s%s op=%d ch=%d fl=%d sq=%d pl=%dB %s\n" %
            (prefix, names.get(op, 'cp%02x'%op), op, ch, fl, sq, len(pl), pl[:32].hex() if pl else ''))
    elif c[0] == 'BARRY':
        sys.stdout.write("%sB:sock=%d [%dB] %s\n" %
            (prefix, c[1], len(c[3]), c[3][:48].hex() if c[3] else ''))
    sys.stdout.flush()


def init_device():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return None
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev: return None
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)
    return dev


def do_echo(dev):
    host_id = os.urandom(8)
    tx(dev, build_cp(1, 0xFF, seq=next_seq(), payload=host_id), "ECHO")
    for _ in range(3):
        r = rx(dev, 3000)
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 2:
            show(c)
            return True
    return False


def do_attrs(dev, attr_list):
    """Fetch attributes. attr_list = [(type, buffer_size), ...]"""
    for atype, bsize in attr_list:
        pl = struct.pack('<HH', bsize, atype)
        tx(dev, build_cp(5, 0xFF, seq=next_seq(), payload=pl), "attr %d" % atype)
        for _ in range(5):
            r = rx(dev, 2000)
            if r is None: break
            c = classify(r)
            if c and c[0] == 'CP' and c[1] == 6:
                show(c)
                break


def try_mode(dev, mode_name_bytes, label=""):
    """Try SELECT_MODE with given name. Returns channel/socket or None."""
    padded = mode_name_bytes + b'\x00' * (16 - len(mode_name_bytes))
    tx(dev, build_cp(7, 0xFF, seq=next_seq(), payload=padded), label)
    for _ in range(5):
        r = rx(dev, 5000)
        c = classify(r)
        if c is None: break
        show(c)
        if c[0] == 'CP':
            if c[1] == 8:  # MODE_OK / TERM_ACK
                return c[2]  # channel/socket number
            elif c[1] == 9:  # MODE_NAK
                return None
    return None


def main():
    print("BbDevMgr v29 — ChannelPacket Bypass attempts")
    print("=" * 60)

    dev = init_device()
    if not dev: return

    try:
        # === Attempt 1: Full DM sequence then Bypass ===
        print("\n=== Attempt 1: Full DM attr sequence + Bypass ===")
        if not do_echo(dev):
            print("  ECHO failed"); return

        # Full Desktop Manager attribute set
        dm_attrs = [
            (1, 0x14), (4, 0x08), (5, 0x04), (6, 0x04), (7, 0x04), (8, 0x04),
            (0x0A, 0x04), (0x0B, 0x04), (0x0C, 0x02),
            (2, 0x07D0), (3, 0x07D0),  # large: NVS table + build info
            (0x0D, 0x08), (0x0F, 0x0F), (0x10, 0x01), (0x11, 0x04),
        ]
        do_attrs(dev, dm_attrs)

        # Extended Properties (0x1B) like DM does
        print("\n  [Extended Properties]")
        tx(dev, build_cp(0x1B, 0xFF, seq=next_seq()), "EXTPROP")
        for _ in range(3):
            r = rx(dev, 2000)
            c = classify(r)
            if c: show(c)
            if r is None: break

        # Now try Bypass
        print("\n  [SELECT_MODE 'RIM Bypass']")
        ch = try_mode(dev, b'RIM Bypass\x00', "BYPASS")
        if ch is not None:
            print("  *** BYPASS OPENED ch=%d ***" % ch)
        else:
            print("  Bypass rejected")

        # Also try with space variations
        for name, label in [
            (b'RIM_Bypass\x00', "RIM_Bypass (underscore)"),
            (b'Bypass\x00', "Bypass"),
            (b'RIM Bypass', "RIM Bypass (no null)"),
            (b'BypassMode\x00', "BypassMode"),
        ]:
            ch = try_mode(dev, name[:16], label)
            if ch is not None:
                print("  *** '%s' OPENED ch=%d ***" % (label, ch))
                break

        # === Attempt 2: Release + reclaim then Bypass (like DM disconnects) ===
        print("\n\n=== Attempt 2: Release + reclaim + Bypass ===")
        usb.util.release_interface(dev, 0)
        time.sleep(0.5)
        dev = usb.core.find(idVendor=0x0fca)
        if not dev:
            print("  Lost device"); return
        try:
            if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        if not do_echo(dev):
            print("  ECHO failed"); return
        do_attrs(dev, [(1, 0x14), (4, 0x08), (7, 0x04), (8, 0x04)])

        ch = try_mode(dev, b'RIM Bypass\x00', "BYPASS after reclaim")
        if ch is not None:
            print("  *** BYPASS OPENED ch=%d ***" % ch)

        # === Attempt 3: Bypass as FIRST command (before attrs) ===
        print("\n\n=== Attempt 3: USB reset + Bypass FIRST ===")
        usb.util.release_interface(dev, 0)
        time.sleep(0.3)
        dev = usb.core.find(idVendor=0x0fca)
        if dev:
            dev.reset()
            time.sleep(2)
        dev = usb.core.find(idVendor=0x0fca)
        if not dev:
            print("  Lost device"); return
        try:
            if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        # ECHO + immediate Bypass (no attrs)
        if not do_echo(dev):
            print("  ECHO failed"); return
        ch = try_mode(dev, b'RIM Bypass\x00', "BYPASS first")
        if ch is not None:
            print("  *** BYPASS OPENED ch=%d ***" % ch)

        # === Attempt 4: Mode byte in intro (like Barry's probe) ===
        print("\n\n=== Attempt 4: Intro with mode=Bypass byte ===")
        usb.util.release_interface(dev, 0)
        time.sleep(0.3)
        dev = usb.core.find(idVendor=0x0fca)
        if dev:
            dev.reset()
            time.sleep(2)
        dev = usb.core.find(idVendor=0x0fca)
        if not dev:
            print("  Lost device"); return
        try:
            if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        # Barry Intro with mode byte embedded
        # From Barry source: Intro is [sock=0][size=5][mode_byte]
        # mode_byte: 0=Desktop, 1=JavaLoader, 5=Bypass(?)
        for mode_byte in [5, 4, 3, 2, 0x14, 0xFF]:
            intro = struct.pack('<HH', 0, 5) + bytes([mode_byte])
            tx(dev, intro, "intro mode=0x%02x" % mode_byte)
            r = rx(dev, 2000)
            if r:
                c = classify(r)
                show(c)
                if r and len(r) >= 5:
                    print("    response cmd=0x%02x" % r[4] if len(r) > 4 else "short")

        # === Attempt 5: Use OPEN_SOCKET directly (like bbypass did) ===
        print("\n\n=== Attempt 5: Direct OPEN_SOCKET for socket 10 ===")
        # bbypass got socket=10 from SelectMode. Try opening it directly.
        usb.util.release_interface(dev, 0)
        time.sleep(0.3)
        dev = usb.core.find(idVendor=0x0fca)
        if dev:
            dev.reset()
            time.sleep(2)
        dev = usb.core.find(idVendor=0x0fca)
        if not dev:
            print("  Lost device"); return
        try:
            if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        if not do_echo(dev):
            print("  ECHO failed"); return
        do_attrs(dev, [(1, 0x14), (4, 0x08)])

        # Try OPEN_SOCKET (op 0x0A) for socket 10 without mode select
        for sock_num in [10, 7, 9, 5, 8]:
            print("\n  [OPEN_SOCKET %d without mode select]" % sock_num)
            payload = struct.pack('<H', sock_num)
            tx(dev, build_cp(0x0A, sock_num, seq=next_seq()), "OPEN sock=%d" % sock_num)
            for _ in range(5):
                r = rx(dev, 3000)
                c = classify(r)
                if c: show(c)
                if r is None: break
                if c and c[0] == 'CP':
                    if c[1] == 0x10:
                        print("    *** SOCKET %d OPENED! ***" % sock_num)
                        break
                    elif c[1] == 0x13:
                        print("    [sequence]")

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
