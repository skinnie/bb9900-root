#!/usr/bin/env python3 -Iu
"""BB 9900 Certificate & Config Explorer — find certs, policy, service books on the device.

Uses DFTP to explore the filesystem for:
  - Root CA certificates (for HTTPS)
  - Service books (browser/network config)
  - IT Policy / security config
  - Key stores
  - Any .cer/.crt/.pem/.der/.p12/.pfx/.jks files
  - Crypto/TLS config

Also reads key Desktop databases:
  - 0x57 Policy
  - 0x6B Service Book
  - 0x07 Application Permissions
  - 0x26 Device Options
"""

import struct, time, os, sys, datetime, re, xml.etree.ElementTree as ET

try:
    import usb.core, usb.util
except ImportError:
    print("ERROR: pyusb not installed. Run: pip install pyusb")
    sys.exit(1)

EP = 0x02; EPI = 0x82
OUTDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cert_dump')

LOG = None

def log(msg):
    ts = datetime.datetime.now().strftime('%H:%M:%S.%f')[:12]
    line = "[%s] %s" % (ts, msg)
    print(line)
    if LOG:
        LOG.write(line + '\n')
        LOG.flush()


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

    def send_ack(self, ch):
        self.tx(self.barry(ch, bytes([0x41, 0x00, 0x00])))
        for _ in range(5):
            r = self.rx(2000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 4:
                sock = struct.unpack_from('<H', r, 0)[0]
                if sock == ch and r[4:] == bytes([0x41, 0x00, 0x00]):
                    return True
        return False

    def desk_cmd(self, payload):
        self.tx(self.barry(self.desktop_ch, payload))
        return self.read_sock(self.desktop_ch)

    def dftp_cmd(self, cmd_str, body=b'', timeout=5000):
        raw = (cmd_str + '\r\n\r\n').encode('ascii') + body
        self.tx(self.barry(self.dftp_ch, raw))
        parts = self.read_sock(self.dftp_ch, timeout, max_reads=100)
        return b''.join(parts)

    def dftp_get(self, path, timeout=10000):
        raw = ('GET %s DFTP/1.3\r\n\r\n' % path).encode('ascii')
        self.tx(self.barry(self.dftp_ch, raw))
        parts = self.read_sock(self.dftp_ch, timeout, max_reads=200)
        data = b''.join(parts)
        idx = data.find(b'\r\n\r\n')
        if idx >= 0:
            return data[idx+4:]
        return data

    def dftp_list(self, path):
        resp = self.dftp_cmd('LIST %s DFTP/1.3' % path)
        text = resp.decode('ascii', errors='replace')
        idx = text.find('<?xml')
        if idx < 0:
            idx = text.find('<list')
        if idx >= 0:
            text = text[idx:]
        entries = []
        for m in re.finditer(r'<(file|dir)><name>([^<]+)</name>(?:<size>(\d+)</size>)?', text):
            kind, name, size = m.group(1), m.group(2), m.group(3)
            entries.append((kind, name, int(size) if size else 0))
        return entries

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

        self.tx(self.build_cp(7, 0xFF, pl=b'RIM_DFTP\x00\x00\x00\x00\x00\x00\x00\x00'))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 8:
                self.dftp_ch = r[5]; break

        if self.dftp_ch:
            log("DFTP ch=%d" % self.dftp_ch)
        else:
            log("DFTP not available")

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

    def desktop_init(self):
        if self.desktop_ch is None: return False
        self.desk_cmd(bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00]))
        self.desk_cmd(bytes([0x41, 0x00, 0x00]))
        self.send_ack(self.desktop_ch)
        self.desk_cmd(bytes([0x40, 0x01, 0x56]))
        self.send_ack(self.desktop_ch)
        self.desk_cmd(bytes([0x40, 0x01, 0x57]))
        self.send_ack(self.desktop_ch)
        return True

    def disconnect(self):
        try: usb.util.release_interface(self.dev, 0)
        except: pass


def save_file(relpath, data):
    path = os.path.join(OUTDIR, relpath.lstrip('/'))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    log("  Saved %s (%d bytes)" % (path, len(data)))


def explore_dir(bb, path, depth=0, cert_exts=None):
    if cert_exts is None:
        cert_exts = {'.cer', '.crt', '.pem', '.der', '.p12', '.pfx', '.jks',
                     '.key', '.keystore', '.bks', '.truststore', '.cacerts',
                     '.cert', '.x509'}
    interesting_names = {'certs', 'cert', 'certificates', 'ca', 'ssl', 'tls',
                         'keystore', 'truststore', 'security', 'crypto',
                         'servicebook', 'servicebooks', 'policy', 'it_policy',
                         'itpolicy', 'config'}

    prefix = "  " * depth
    entries = bb.dftp_list(path)
    if not entries:
        log("%s(empty or error)" % prefix)
        return

    for kind, name, size in entries:
        full = path.rstrip('/') + '/' + name
        ext = os.path.splitext(name.lower())[1]
        name_lower = name.lower().replace('.', '').replace('_', '')

        if kind == 'dir':
            log("%s[DIR] %s" % (prefix, name))
            if name_lower in interesting_names or depth < 1:
                explore_dir(bb, full + '/', depth + 1, cert_exts)
        else:
            log("%s%s (%d bytes)" % (prefix, name, size))
            if ext in cert_exts or name_lower in interesting_names:
                log("%s  *** CERT/SECURITY FILE ***" % prefix)
                if size > 0 and size < 1048576:
                    data = bb.dftp_get(full)
                    save_file(full, data)
            elif size > 0 and size < 65536 and ext in {'.xml', '.txt', '.cfg', '.conf', '.ini', '.properties', '.dat'}:
                if any(kw in name_lower for kw in ['cert', 'ca', 'ssl', 'tls', 'key', 'trust', 'secur', 'policy', 'config', 'service']):
                    data = bb.dftp_get(full)
                    save_file(full, data)


def read_desktop_db(bb, db_num, db_name, start=1, count=20):
    log("\n=== Desktop DB 0x%02x: %s ===" % (db_num, db_name))

    resp = bb.desk_cmd(bytes([0x40, 0x01, 0x53, db_num, 0x00]))
    for d in resp:
        log("  Schema: %s" % ' '.join('%02x' % b for b in d[:64]))
    bb.send_ack(bb.desktop_ch)

    all_records = []
    for rec in range(start, start + count):
        resp = bb.desk_cmd(bytes([0x40, 0x01, 0x50, db_num, 0x00, rec, 0x00]))
        if not resp:
            break
        raw = b''.join(resp)
        if len(raw) < 5:
            break
        all_records.append(raw)
        log("  Record %d: %d bytes" % (rec, len(raw)))
        # dump printable text
        text = ''
        for b in raw:
            if 32 <= b < 127:
                text += chr(b)
            elif text and len(text) > 3:
                log("    text: %s" % text)
                text = ''
            else:
                text = ''
        if text and len(text) > 3:
            log("    text: %s" % text)

        bb.send_ack(bb.desktop_ch)

    outpath = os.path.join(OUTDIR, 'db_%02x_%s.bin' % (db_num, db_name.replace(' ', '_')))
    os.makedirs(OUTDIR, exist_ok=True)
    with open(outpath, 'wb') as f:
        for rec in all_records:
            f.write(struct.pack('<I', len(rec)))
            f.write(rec)
    log("  Saved %d records to %s" % (len(all_records), outpath))


def main():
    global LOG

    os.makedirs(OUTDIR, exist_ok=True)
    LOG = open(os.path.join(OUTDIR, 'explore.log'), 'w')

    bb = BB9900()

    try:
        if not bb.connect():
            return
        if not bb.open_modes():
            return
        bb.desktop_init()

        # 1. Explore /system/ for cert files
        log("\n" + "="*60)
        log("PHASE 1: DFTP filesystem scan for certificates")
        log("="*60)

        for root in ['/system/', '/store/']:
            log("\n--- Scanning %s ---" % root)
            explore_dir(bb, root, depth=0)

        # Also check known BB cert paths
        known_paths = [
            '/system/certs/',
            '/system/certificates/',
            '/system/security/',
            '/system/ssl/',
            '/system/crypto/',
            '/system/lib/security/',
            '/system/java/security/',
            '/store/certs/',
            '/store/certificates/',
            '/store/appworld/',
            '/store/home/user/certificates/',
        ]
        for p in known_paths:
            log("\nProbing %s..." % p)
            entries = bb.dftp_list(p)
            if entries:
                log("  FOUND! %d entries" % len(entries))
                for kind, name, size in entries:
                    log("  %s %s (%d)" % ('DIR' if kind == 'dir' else '   ', name, size))
                    if kind == 'file' and size > 0 and size < 1048576:
                        data = bb.dftp_get(p + name)
                        save_file(p + name, data)

        # 2. Read interesting files from /system/
        log("\n" + "="*60)
        log("PHASE 2: Grab known config files")
        log("="*60)

        config_files = [
            '/system/CreationInfo.txt',
            '/system/appworld/config.xml',
            '/system/appworld/appworld.xml',
        ]
        for path in config_files:
            log("\nFetching %s..." % path)
            data = bb.dftp_get(path)
            if data and len(data) > 0 and not data.startswith(b'DFTP'):
                save_file(path, data)
                text = data.decode('ascii', errors='replace')[:500]
                log("  Content: %s" % text)
            else:
                log("  Not found or empty")

        # 3. Desktop databases: Policy, Service Book, Permissions, Options
        log("\n" + "="*60)
        log("PHASE 3: Desktop channel — read key databases")
        log("="*60)

        for db_num, db_name, count in [
            (0x57, 'Policy', 30),
            (0x6B, 'Service Book', 50),
            (0x07, 'Application Permissions', 30),
            (0x26, 'Device Options', 30),
            (0x35, 'Handheld Configuration', 30),
            (0x2F, 'Firewall Options', 20),
            (0x1F, 'Code Module Group Props', 20),
            (0x4E, 'Options', 20),
        ]:
            read_desktop_db(bb, db_num, db_name, count=count)

        log("\n" + "="*60)
        log("DONE — results in %s" % OUTDIR)
        log("="*60)

    except usb.core.USBError as e:
        log("USB error: %s" % e)
    except KeyboardInterrupt:
        log("Interrupted")
    finally:
        bb.disconnect()
        if LOG:
            LOG.close()


if __name__ == '__main__':
    main()
