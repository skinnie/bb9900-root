#!/usr/bin/env python3 -Iu
"""Push modern root CA certificates to BB 9900 SD card via DFTP.

Uploads all .cer files to /SDCard/BlackBerry/ (DFTP doesn't support MKCOL
for new directories, but /SDCard/BlackBerry/ always exists).
Then import on the device: Options > Security > Advanced Security Settings >
Certificates > Menu > Import Media Card Certs.
"""

import struct, time, os, sys, glob

try:
    import usb.core, usb.util
except ImportError:
    print("ERROR: pyusb not installed. Run: pip install pyusb")
    sys.exit(1)

EP = 0x02; EPI = 0x82
CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cert_dump', 'modern_certs')


class BB9900:
    def __init__(self):
        self.dev = None
        self.seq = 0
        self.desktop_ch = None
        self.dftp_ch = None

    def next_seq(self):
        s = self.seq; self.seq = (s + 1) & 0xFF; return s

    def build_cp(self, op, ch=0xFF, fl=0, pl=b''):
        return struct.pack('<BBHBBBB', 0, 0, 8+len(pl), op, ch, fl, self.next_seq()) + pl

    def barry(self, sock, data):
        return struct.pack('<HH', sock, 4+len(data)) + data

    def tx(self, data):
        self.dev.write(EP, data, timeout=5000)

    def rx(self, t=3000):
        try: return bytes(self.dev.read(EPI, 65536, timeout=t))
        except: return None

    def auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(self.build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            return True
        return False

    def read_sock(self, ch, timeout=3000, max_reads=50):
        all_data = []
        for _ in range(max_reads):
            r = self.rx(timeout)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 4:
                sock = struct.unpack_from('<H', r, 0)[0]
                if sock == ch:
                    all_data.append(r[4:])
            timeout = 500
        return all_data

    def dftp_cmd(self, cmd_str, body=b'', timeout=5000):
        raw = (cmd_str + '\r\n\r\n').encode('ascii') + body
        self.tx(self.barry(self.dftp_ch, raw))
        parts = self.read_sock(self.dftp_ch, timeout, max_reads=100)
        return b''.join(parts)

    def dftp_put(self, path, data, timeout=10000):
        header = 'PUT %s DFTP/1.3\r\ncontent-length: %d\r\n\r\n' % (path, len(data))
        raw = header.encode('ascii') + data
        self.tx(self.barry(self.dftp_ch, raw))
        parts = self.read_sock(self.dftp_ch, timeout, max_reads=50)
        resp = b''.join(parts)
        return b'200' in resp

    def connect(self):
        print("Finding BB 9900...")
        self.dev = usb.core.find(idVendor=0x0fca)
        if not self.dev:
            print("ERROR: No BlackBerry device found")
            return False

        print("Found 0FCA:%04X — resetting..." % self.dev.idProduct)
        self.dev.reset()
        time.sleep(2)

        self.dev = usb.core.find(idVendor=0x0fca)
        if not self.dev:
            print("ERROR: Device gone after reset")
            return False

        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(self.dev, 0)

        self.tx(self.build_cp(1, 0xFF, pl=os.urandom(8)))
        for _ in range(3):
            r = self.rx()
            if r and len(r) >= 8 and r[4] == 2: break

        for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                              (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                              (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
            self.tx(self.build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
            for _ in range(5):
                r = self.rx(2000)
                if r is None or (len(r) >= 8 and r[4] == 6): break

        self.tx(self.build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
        for _ in range(3): self.rx(2000)

        usb.util.release_interface(self.dev, 0)
        time.sleep(0.3)
        self.dev = usb.core.find(idVendor=0x0fca)
        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(self.dev, 0)

        print("Barry handshake complete")
        return True

    def open_modes(self):
        self.tx(self.build_cp(7, 0xFF, pl=b'RIM Desktop\x00\x00\x00\x00\x00'))
        for _ in range(5):
            r = self.rx(5000)
            if r and len(r) >= 8 and r[4] == 8:
                self.desktop_ch = r[5]; break
            elif r and len(r) >= 8 and r[4] == 9:
                print("Desktop REJECTED"); return False

        if self.desktop_ch is None:
            print("Desktop timeout"); return False
        print("Desktop ch=%d" % self.desktop_ch)

        self.tx(self.build_cp(7, 0xFF, pl=b'RIM_DFTP\x00\x00\x00\x00\x00\x00\x00\x00'))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 8:
                self.dftp_ch = r[5]; break

        if self.dftp_ch:
            print("DFTP ch=%d" % self.dftp_ch)
        else:
            print("DFTP not available"); return False

        for ch in [self.desktop_ch, self.dftp_ch]:
            if ch is None: continue
            self.tx(self.build_cp(0x0A, ch, pl=struct.pack('<I', 0x00031000)))
            for _ in range(10):
                r = self.rx(5000)
                if r is None: break
                if self.auto_seq(r): continue
                if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10: break

        for _ in range(5): self.rx(500)
        return True

    def disconnect(self):
        try: usb.util.release_interface(self.dev, 0)
        except: pass


def main():
    certs = sorted(glob.glob(os.path.join(CERT_DIR, '*.cer')))
    if not certs:
        print("No .cer files found in %s" % CERT_DIR)
        return

    print("Found %d certificates to push:" % len(certs))
    for c in certs:
        print("  %s (%d bytes)" % (os.path.basename(c), os.path.getsize(c)))

    bb = BB9900()

    try:
        if not bb.connect():
            return
        if not bb.open_modes():
            return

        # Check SD card exists
        resp = bb.dftp_cmd('LIST /SDCard/ DFTP/1.3')
        text = resp.decode('ascii', errors='replace')
        if '200' not in text and 'list' not in text.lower():
            print("ERROR: SD card not accessible")
            return

        print("\nSD card accessible. Pushing certificates...")

        ok = 0
        fail = 0
        for cert_path in certs:
            name = os.path.basename(cert_path)
            data = open(cert_path, 'rb').read()
            dest = '/SDCard/BlackBerry/' + name

            if bb.dftp_put(dest, data):
                print("  OK: %s (%d bytes)" % (name, len(data)))
                ok += 1
            else:
                print("  FAIL: %s" % name)
                fail += 1

        print("\n" + "="*60)
        print("Pushed %d certificates (%d failed)" % (ok, fail))
        print("="*60)
        print("\nNow on the BB 9900:")
        print("  Options > Security > Advanced Security Settings > Certificates")
        print("  Menu key > Import Media Card Certs")
        print("  Then delete any expired certs from the list")

    except usb.core.USBError as e:
        print("USB error: %s" % e)
    except KeyboardInterrupt:
        print("Interrupted")
    finally:
        bb.disconnect()


if __name__ == '__main__':
    main()
