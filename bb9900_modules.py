#!/usr/bin/env python3 -Iu
"""BB 9900 Module Lister + Cert Dumper — list all .cod modules via JavaLoader,
find certificate-related ones, and dump them.

Also tries Desktop channel database reads with varied record formats.
"""

import struct, time, os, sys, datetime

try:
    import usb.core, usb.util
except ImportError:
    print("ERROR: pyusb not installed. Run: pip install pyusb")
    sys.exit(1)

EP = 0x02; EPI = 0x82
OUTDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cert_dump')

def log(msg):
    ts = datetime.datetime.now().strftime('%H:%M:%S.%f')[:12]
    print("[%s] %s" % (ts, msg))


class BB9900:
    def __init__(self):
        self.dev = None
        self.seq = 0
        self.desktop_ch = None
        self.jl_ch = None  # JavaLoader channel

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

    def read_sock(self, ch, timeout=3000, max_reads=100):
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

    def connect(self):
        log("Finding BB 9900...")
        self.dev = usb.core.find(idVendor=0x0fca)
        if not self.dev:
            log("ERROR: No BlackBerry device found")
            return False

        pid = self.dev.idProduct
        log("Found 0FCA:%04X — resetting..." % pid)
        self.dev.reset()
        time.sleep(2)

        self.dev = usb.core.find(idVendor=0x0fca)
        if not self.dev:
            log("ERROR: Device gone after reset")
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

        log("Barry handshake complete")
        return True

    def open_modes(self):
        # Desktop
        self.tx(self.build_cp(7, 0xFF, pl=b'RIM Desktop\x00\x00\x00\x00\x00'))
        for _ in range(5):
            r = self.rx(5000)
            if r and len(r) >= 8 and r[4] == 8:
                self.desktop_ch = r[5]; break
            elif r and len(r) >= 8 and r[4] == 9:
                log("Desktop REJECTED"); return False

        if self.desktop_ch is None:
            log("Desktop timeout"); return False
        log("Desktop ch=%d" % self.desktop_ch)

        # JavaLoader
        self.tx(self.build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 8:
                self.jl_ch = r[5]; break

        if self.jl_ch:
            log("JavaLoader ch=%d" % self.jl_ch)
        else:
            log("JavaLoader not available")

        # Open sockets
        for ch in [self.desktop_ch, self.jl_ch]:
            if ch is None: continue
            self.tx(self.build_cp(0x0A, ch, pl=struct.pack('<I', 0x00031000)))
            for _ in range(10):
                r = self.rx(5000)
                if r is None: break
                if self.auto_seq(r): continue
                if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10: break

        for _ in range(5): self.rx(500)
        return True

    def desktop_init(self):
        if self.desktop_ch is None: return False
        self.tx(self.barry(self.desktop_ch, bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00])))
        self.read_sock(self.desktop_ch)
        self.tx(self.barry(self.desktop_ch, bytes([0x41, 0x00, 0x00])))
        self.read_sock(self.desktop_ch)
        self.tx(self.barry(self.desktop_ch, bytes([0x41, 0x00, 0x00])))
        self.read_sock(self.desktop_ch)
        self.tx(self.barry(self.desktop_ch, bytes([0x40, 0x01, 0x56])))
        self.read_sock(self.desktop_ch)
        self.tx(self.barry(self.desktop_ch, bytes([0x41, 0x00, 0x00])))
        self.read_sock(self.desktop_ch)
        self.tx(self.barry(self.desktop_ch, bytes([0x40, 0x01, 0x57])))
        self.read_sock(self.desktop_ch)
        self.tx(self.barry(self.desktop_ch, bytes([0x41, 0x00, 0x00])))
        self.read_sock(self.desktop_ch)
        return True

    def jl_dir(self):
        """Get module directory via JavaLoader — bjavaloader dir equivalent.

        JavaLoader protocol:
          Command: [len:4LE][cmd:1][data...]
          0x08 = DIR command
          Response is multi-packet with module info.
        """
        if self.jl_ch is None:
            log("JavaLoader not available")
            return []

        log("Sending JavaLoader DIR command...")
        # bjavaloader sends: 04 00 00 00 08
        # 4-byte LE length = 4 (includes the length field? or just the cmd?)
        # Actually Barry's JavaLoader protocol:
        #   [cmd:1] where 0x08 = dir
        cmd = bytes([0x08])
        self.tx(self.barry(self.jl_ch, cmd))

        all_data = []
        for _ in range(500):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 4:
                sock = struct.unpack_from('<H', r, 0)[0]
                if sock == self.jl_ch:
                    all_data.append(r[4:])

        raw = b''.join(all_data)
        log("JavaLoader DIR response: %d bytes" % len(raw))

        # Parse module list
        modules = []
        pos = 0
        while pos < len(raw):
            # Look for module name strings
            if 32 < raw[pos] < 127:
                end = pos
                while end < len(raw) and raw[end] != 0 and 32 <= raw[end] < 127:
                    end += 1
                name = raw[pos:end].decode('ascii', errors='replace')
                if len(name) > 2 and ('.' in name or '_' in name):
                    modules.append(name)
                pos = end + 1
            else:
                pos += 1

        return modules

    def disconnect(self):
        try: usb.util.release_interface(self.dev, 0)
        except: pass


def main():
    os.makedirs(OUTDIR, exist_ok=True)

    bb = BB9900()

    try:
        if not bb.connect():
            return
        if not bb.open_modes():
            return
        bb.desktop_init()

        # List all modules via JavaLoader
        log("\n" + "="*60)
        log("JavaLoader DIR — listing all .cod modules")
        log("="*60)

        modules = bb.jl_dir()
        if modules:
            log("\nFound %d module names" % len(modules))
            cert_modules = []
            for m in sorted(modules):
                is_cert = any(kw in m.lower() for kw in
                    ['cert', 'crypto', 'ssl', 'tls', 'keystore', 'trust',
                     'security', 'x509', 'ca_', 'root_cert', 'cacert'])
                marker = " *** CERT/CRYPTO ***" if is_cert else ""
                log("  %s%s" % (m, marker))
                if is_cert:
                    cert_modules.append(m)

            log("\n--- Certificate/crypto modules ---")
            for m in cert_modules:
                log("  %s" % m)
        else:
            log("No modules found — trying bjavaloader instead")

        log("\n" + "="*60)
        log("DONE")
        log("="*60)

    except usb.core.USBError as e:
        log("USB error: %s" % e)
    except KeyboardInterrupt:
        log("Interrupted")
    finally:
        bb.disconnect()


if __name__ == '__main__':
    main()
