#!/usr/bin/env python3 -Iu
"""BbDevMgr ROOT v2 — NVS read/write via JAVADIAG_DUMP 0x93.

Protocol:
  1. Barry handshake (ECHO + attrs + ExtProp)
  2. SELECT_MODE "RIM Desktop" → "RIM Bypass" → OPEN_SOCKET
  3. BbDevMgr muxer INFO (0x40 sub=0x00) → muxer list
  4. Open GME Data sub-channel → AUTH_CHALLENGE
  5. RC4 auth (RSA e=1 → key = nonce)
  6. JAVADIAG_DUMP 0x93 → NVS read/write
"""
import struct, time, sys
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

seq_ctr = [0]
def next_seq():
    s = seq_ctr[0]; seq_ctr[0] = (s + 1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    s = next_seq()
    return struct.pack('<BBHBBBB', 0, 0, 8 + len(pl), op, ch, fl, s) + pl

def barry_frame(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data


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


class Device:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev:
            sys.exit("No BB 9900 found")
        for iface in range(2):
            try:
                active = self.dev.is_kernel_driver_active(iface)
                if active:
                    self.dev.detach_kernel_driver(iface)
                    print("  Detached kernel driver from iface %d" % iface, flush=True)
                else:
                    print("  iface %d: no kernel driver" % iface, flush=True)
            except usb.core.USBError as e:
                print("  iface %d detach failed: %s" % (iface, e), flush=True)
        cfg = self.dev.get_active_configuration()
        if cfg is None:
            self.dev.set_configuration()
        usb.util.claim_interface(self.dev, 0)
        # Also claim interface 1 to prevent usb-storage from reclaiming
        try:
            usb.util.claim_interface(self.dev, 1)
            print("  Claimed interface 1", flush=True)
        except usb.core.USBError as e:
            print("  Could not claim iface 1: %s" % e, flush=True)

    def tx(self, data, label=""):
        self.dev.write(EP_OUT, data, timeout=5000)
        tag = (" [%s]" % label) if label else ""
        print("  -> %s%s" % (data[:48].hex(), tag), flush=True)

    def rx(self, t=5000):
        try:
            return bytes(self.dev.read(EP_IN, 65536, timeout=t))
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError as e:
            print("  USB err: %s" % e, flush=True)
            return None

    def drain(self, t=2000):
        while True:
            r = self.rx(t)
            if r is None:
                break
            t = 500

    def auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4), "SEQ_ACK")
            return True
        return False

    def release(self):
        try:
            usb.util.release_interface(self.dev, 0)
        except Exception:
            pass


def classify(r):
    if not r or len(r) < 4:
        return None
    sock = r[0] | (r[1] << 8)
    size = r[2] | (r[3] << 8)
    if sock == 0 and len(r) >= 8:
        return ('CP', r[4], r[5], r[7], r[8:min(size, len(r))])
    elif sock != 0:
        return ('BARRY', sock, r[4:min(size, len(r))])
    return ('RAW', r)


def barry_handshake(d):
    print("\n=== Barry Handshake ===", flush=True)
    import os
    d.drain()
    d.tx(build_cp(1, 0xFF, pl=os.urandom(8)), "ECHO")
    r = d.rx(3000)
    if r:
        print("  ECHO reply: %s" % r.hex()[:60], flush=True)
    else:
        return False

    for atype, bsize in [(1, 0x14), (4, 0x08), (5, 0x04), (6, 0x04), (7, 0x04),
                         (8, 0x04), (0xA, 0x04), (0xB, 0x04), (0xC, 0x02),
                         (2, 0x7D0), (3, 0x7D0), (0xD, 0x08), (0xF, 0x0F),
                         (0x10, 0x01), (0x11, 0x04)]:
        d.tx(build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = d.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6):
                break

    d.tx(build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)), "ExtProp")
    for _ in range(3):
        d.rx(2000)

    usb.util.release_interface(d.dev, 0)
    time.sleep(0.3)
    d.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d.dev:
        print("  Device lost after re-find!", flush=True)
        return False
    for iface in range(2):
        try:
            if d.dev.is_kernel_driver_active(iface):
                d.dev.detach_kernel_driver(iface)
        except Exception:
            pass
    usb.util.claim_interface(d.dev, 0)
    try:
        usb.util.claim_interface(d.dev, 1)
    except Exception:
        pass
    print("  Barry handshake OK", flush=True)
    return True


def open_bypass(d):
    print("\n=== Opening modes ===", flush=True)
    bypass_ch = None

    # SELECT Desktop
    padded = ('RIM Desktop' + '\x00' * 16)[:16].encode('ascii')
    d.tx(build_cp(7, 0xFF, pl=padded), "SELECT RIM Desktop")
    desktop_ch = None
    for _ in range(20):
        r = d.rx(5000)
        if r is None:
            break
        if d.auto_seq(r):
            continue
        c = classify(r)
        if c and c[0] == 'CP':
            if c[1] == 8:
                desktop_ch = c[2]
                print("  Desktop: ACCEPTED ch=%d" % desktop_ch, flush=True)
                break
            elif c[1] == 9:
                print("  Desktop: REJECTED", flush=True)
                break
            else:
                print("  Desktop (interim): cmd=%d raw=%s" % (c[1], r.hex()[:60]), flush=True)

    # After Desktop, check for password challenge or other messages
    print("\n=== Checking for password challenge ===", flush=True)
    for _ in range(10):
        r = d.rx(2000)
        if r is None:
            print("  (no pending messages)", flush=True)
            break
        if d.auto_seq(r):
            continue
        c = classify(r)
        print("  Post-Desktop msg: cmd=%d ch=%d raw=%s" % (
            c[1] if c and c[0] == 'CP' else -1,
            c[2] if c and c[0] == 'CP' else -1,
            r.hex()[:80]), flush=True)
        # cmd=0x0E = DB_HEADER (password seed)
        if c and c[0] == 'CP' and c[1] == 0x0E:
            print("  *** PASSWORD CHALLENGE (0x0E)! ***", flush=True)
            # Respond with empty password hash
            # Barry hashes: SHA1(seed + password_hash)
            # For empty password, the hash might be specific
            import hashlib
            seed = c[4]  # the seed from the challenge
            print("  Seed: %s" % seed.hex()[:40], flush=True)
            # Empty password hash: typically 20 bytes of zeros
            pw_hash = b'\x00' * 20
            combined = hashlib.sha1(seed + pw_hash).digest()
            d.tx(build_cp(3, desktop_ch if desktop_ch else 0xFF, pl=combined), "PASSWORD (empty)")
            pr = d.rx(5000)
            if pr:
                print("  Password reply: %s" % pr.hex()[:80], flush=True)
        elif c and c[0] == 'BARRY':
            print("  Barry data: %s" % c[2].hex()[:80], flush=True)

    d.drain(1000)
    time.sleep(0.5)

    # SELECT Bypass
    padded = ('RIM Bypass' + '\x00' * 16)[:16].encode('ascii')
    d.tx(build_cp(7, 0xFF, pl=padded), "SELECT RIM Bypass")
    bypass_ch = None
    for _ in range(20):
        r = d.rx(5000)
        if r is None:
            break
        if d.auto_seq(r):
            continue
        c = classify(r)
        if c and c[0] == 'CP':
            if c[1] == 8:
                bypass_ch = c[2]
                print("  Bypass: ACCEPTED ch=%d" % bypass_ch, flush=True)
                break
            elif c[1] == 9:
                print("  Bypass: REJECTED", flush=True)
                break
            else:
                print("  Bypass (interim): cmd=%d raw=%s" % (c[1], r.hex()[:60]), flush=True)

    if bypass_ch is None:
        return None

    # Open bypass socket
    print("\n=== OPEN_SOCKET ch=%d ===" % bypass_ch, flush=True)
    d.tx(build_cp(0x0A, bypass_ch, pl=struct.pack('<I', 0x00031000)), "OPEN_SOCK")
    opened = False
    for _ in range(10):
        r = d.rx(5000)
        if r is None:
            break
        if d.auto_seq(r):
            continue
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 0x10:
            opened = True
            print("  Socket opened", flush=True)
            break
        elif r:
            print("  pkt: %s" % r.hex()[:60], flush=True)
    if not opened:
        print("  Socket open failed", flush=True)
        return None
    d.drain(1000)
    return bypass_ch


def muxer_info(d, bypass_ch):
    print("\n=== BbDevMgr INFO (muxer list) ===", flush=True)
    d.tx(barry_frame(bypass_ch, bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00])), "INFO_REQ")
    muxer = None
    for _ in range(15):
        r = d.rx(5000)
        if r is None:
            break
        if d.auto_seq(r):
            continue
        c = classify(r)
        if c and c[0] == 'BARRY' and c[1] == bypass_ch:
            data = c[2]
            print("  Bypass data (%dB): %s" % (len(data), data.hex()[:120]), flush=True)
            if data:
                try:
                    text = data.decode('ascii', errors='replace')
                    print("  Text: %s" % repr(text), flush=True)
                except Exception:
                    pass
                muxer = data
        elif r:
            print("  other: %s" % r.hex()[:60], flush=True)
    return muxer


def try_muxer_open(d, bypass_ch):
    print("\n=== Opening muxer sub-channel ===", flush=True)

    attempts = [
        (b'\x40\x01\x00\x01\x00\x00', "muxer open sub=1 ch=1"),
        (b'\x40\x01\x01', "muxer open ch=1 short"),
        (b'\x40\x00\x01\x01\x00\x00', "muxer variant"),
        (b'\x40\x02\x00\x01\x00\x00', "muxer sub=2 ch=1"),
        (b'\x40\x03\x00\x01\x00\x00', "muxer sub=3 ch=1"),
        (b'\x03\x01\x00\x00', "bare open ch=1"),
        (b'\x03\xff\x00\x00', "bare open ch=0xff"),
        (b'\x40\x01\x00\x01\x00\x00GME Data\x00', "muxer+name"),
        # Try JAVADIAG directly — 0x93 skips gatekeeper
        (b'\x93\x00\x00\x00\x00\x00\x00\x00', "JAVADIAG 0x93 direct"),
        (b'\x92\x00\x00\x00\x00\x00\x00\x00', "NvStoreDump 0x92"),
        # Try as a "command" on the bypass muxer (from BbDevMgr.exe RE)
        (b'\x40\x04\x00\x01\x00\x00', "muxer sub=4"),
        (b'\x40\x05\x00\x01\x00\x00', "muxer sub=5"),
        (b'\x01\x00\x00\x00', "simple cmd=1"),
        (b'\x01\x01\x00\x00', "simple cmd=1 ch=1"),
    ]

    for cmd, label in attempts:
        print("\n  [%s]" % label, flush=True)
        d.tx(barry_frame(bypass_ch, cmd), label)
        got_response = False
        for _ in range(8):
            r = d.rx(2000)
            if r is None:
                break
            if d.auto_seq(r):
                continue
            c = classify(r)
            if c and c[0] == 'BARRY' and c[1] == bypass_ch:
                data = c[2]
                print("  ** Response (%dB): %s" % (len(data), data.hex()[:120]), flush=True)
                got_response = True
                if data and len(data) > 10:
                    for i in range(len(data) - 2):
                        if data[i] == 0x02 and data[i + 1] > 4:
                            print("  ** TLV type=2 at offset %d len=%d" % (i, data[i + 1]), flush=True)
                if data and data[0] in (0x0A, 0x04, 0x15):
                    print("  *** AUTH/OPEN! cmd=0x%02x ***" % data[0], flush=True)
                    return data
                if data and data[0] in (0x93, 0x92):
                    print("  *** JAVADIAG response! ***", flush=True)
                    return data
            elif r:
                print("  other: %s" % r.hex()[:60], flush=True)
                got_response = True
        if not got_response:
            print("  (no response)", flush=True)

    return None


def main():
    print("BbDevMgr ROOT v2 — NVS via JAVADIAG_DUMP 0x93")
    print("=" * 60, flush=True)

    d = Device()

    try:
        if not barry_handshake(d):
            print("Barry handshake failed")
            return

        bypass_ch = open_bypass(d)
        if bypass_ch is None:
            print("\nFailed to open Bypass channel")
            return

        print("\n*** BYPASS ch=%d open ***" % bypass_ch, flush=True)

        mux = muxer_info(d, bypass_ch)
        if mux:
            print("  Got muxer info", flush=True)
        else:
            print("  No muxer info", flush=True)

        # Open Desktop socket too
        print("\n=== OPEN_SOCKET on Desktop ch=8 ===", flush=True)
        d.tx(build_cp(0x0A, 8, pl=struct.pack('<I', 0x00031000)), "OPEN_SOCK Desktop")
        for _ in range(10):
            r = d.rx(5000)
            if r is None:
                break
            if d.auto_seq(r):
                continue
            c = classify(r)
            if c and c[0] == 'CP' and c[1] == 0x10:
                print("  Desktop socket opened", flush=True)
                break
            else:
                print("  pkt: %s" % r.hex()[:60], flush=True)
        d.drain(1000)

        # Desktop INFO
        print("\n=== BbDevMgr INFO on Desktop ===", flush=True)
        d.tx(barry_frame(8, bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00])), "INFO on Desktop")
        for _ in range(10):
            r = d.rx(3000)
            if r is None:
                break
            if d.auto_seq(r):
                continue
            c = classify(r)
            if c and c[0] == 'BARRY':
                print("  Desktop data (%dB): %s" % (len(c[2]), c[2].hex()[:100]), flush=True)
            else:
                print("  pkt: %s" % (r.hex()[:60] if r else 'None'), flush=True)

        # Try JAVADIAG directly on both sockets
        for sock, name in [(8, "Desktop"), (bypass_ch, "Bypass")]:
            print("\n=== JAVADIAG 0x93 on %s socket ===" % name, flush=True)
            d.tx(barry_frame(sock, b'\x93\x00\x00\x00\x00\x00\x00\x00'), "JAVADIAG %s" % name)
            for _ in range(10):
                r = d.rx(3000)
                if r is None:
                    break
                if d.auto_seq(r):
                    continue
                c = classify(r)
                if c and c[0] == 'BARRY':
                    print("  JAVADIAG resp (%dB): %s" % (len(c[2]), c[2].hex()[:100]), flush=True)
                else:
                    print("  pkt: %s" % (r.hex()[:60] if r else 'None'), flush=True)

        # BREAKTHROUGH: muxer open on Desktop socket returns cmd=0x0B!
        # Command: 40 01 00 01 00 00 on Desktop socket (ch=8)
        print("\n=== Muxer open on Desktop (40 01 00 01 00 00) ===", flush=True)
        d.tx(barry_frame(8, b'\x40\x01\x00\x01\x00\x00'), "muxer open ch=1")

        auth_data = None
        for _ in range(20):
            r = d.rx(5000)
            if r is None:
                print("  (timeout)", flush=True)
                break
            if d.auto_seq(r):
                continue
            c = classify(r)
            if c and c[0] == 'CP':
                print("  Socket-0 pkt: cmd=0x%02x ch=%d flags=%d seq=%d payload=%s" % (
                    c[1], c[2], 0, c[3], c[4].hex()[:60] if c[4] else ''), flush=True)
            elif c and c[0] == 'BARRY':
                print("  Barry sock=%d data (%dB): %s" % (c[1], len(c[2]), c[2].hex()[:120]), flush=True)
                auth_data = c[2]
            else:
                print("  raw: %s" % r.hex()[:80], flush=True)

        # After muxer open (0x0B on socket 0), Desktop is silent.
        # Try clearing endpoint halt and probing different endpoints/approaches

        # Clear EP halt
        try:
            d.dev.ctrl_transfer(0x02, 0x01, 0, EP_IN)  # CLEAR_FEATURE HALT on EP_IN
            print("  Cleared EP_IN halt", flush=True)
        except Exception as e:
            print("  EP clear: %s" % e, flush=True)

        # Try reading from different endpoints
        print("\n=== Probing all EPs after muxer open ===", flush=True)
        for ep in [0x82, 0x81, 0x83, 0x84]:
            try:
                data = bytes(d.dev.read(ep, 65536, timeout=2000))
                print("  EP 0x%02x (%dB): %s" % (ep, len(data), data.hex()[:100]), flush=True)
            except usb.core.USBTimeoutError:
                print("  EP 0x%02x: timeout" % ep, flush=True)
            except usb.core.USBError as e:
                print("  EP 0x%02x: %s" % (ep, e), flush=True)

        # Try commands on socket 0 (channel protocol) after muxer open
        print("\n=== Channel protocol commands after muxer ===", flush=True)
        for cmd_val, label in [
            (0x01, "INFO_REQ"),
            (0x05, "FETCH_ATTR"),
            (0x0A, "OPEN_SOCKET ch=8"),
        ]:
            print("\n  [%s cmd=0x%02x]" % (label, cmd_val), flush=True)
            if cmd_val == 0x0A:
                d.tx(build_cp(cmd_val, 8, pl=struct.pack('<I', 0x00031000)), label)
            else:
                d.tx(build_cp(cmd_val, 8), label)
            for _ in range(5):
                r = d.rx(2000)
                if r is None:
                    break
                if d.auto_seq(r):
                    continue
                c = classify(r)
                print("  Response: %s" % (r.hex()[:80] if r else 'None'), flush=True)

        # Try JAVADIAG on Desktop socket after all the probing
        print("\n=== JAVADIAG on Desktop after probes ===", flush=True)
        d.tx(barry_frame(8, b'\x93\x00\x00\x00\x00\x00\x00\x00'), "JAVADIAG")
        for _ in range(10):
            r = d.rx(3000)
            if r is None:
                break
            if d.auto_seq(r):
                continue
            c = classify(r)
            if c and c[0] == 'BARRY':
                print("  ** RESP sock=%d (%dB): %s" % (c[1], len(c[2]), c[2].hex()[:120]), flush=True)
            else:
                print("  pkt: %s" % (r.hex()[:80] if r else 'None'), flush=True)

        # Try on bypass socket
        print("\n=== JAVADIAG on Bypass after muxer ===", flush=True)
        d.tx(barry_frame(bypass_ch, b'\x93\x00\x00\x00\x00\x00\x00\x00'), "JAVADIAG bypass")
        for _ in range(10):
            r = d.rx(3000)
            if r is None:
                break
            if d.auto_seq(r):
                continue
            c = classify(r)
            if c and c[0] == 'BARRY':
                print("  ** RESP sock=%d (%dB): %s" % (c[1], len(c[2]), c[2].hex()[:120]), flush=True)
            else:
                print("  pkt: %s" % (r.hex()[:80] if r else 'None'), flush=True)

    except usb.core.USBError as e:
        print("[!] USB error: %s" % e)
    finally:
        d.release()


if __name__ == '__main__':
    main()
