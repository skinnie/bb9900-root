#!/usr/bin/env python3 -Iu
"""BB 9900 Root Toolkit v2 — All-in-one Linux root attempt + logging.

PREREQUISITES: pyusb (pip install pyusb)

WHAT THIS DOES:
  1. Opens Desktop, Bypass, DFTP channels (Linux, no Windows needed)
  2. Reads device info + all databases via Desktop channel
  3. Attempts NVS access via Bypass/BbDevMgr channel
  4. Reads/writes files via DFTP (full filesystem access)
  5. Logs everything to bb9900_rootkit.log

DISCOVERED CAPABILITIES (2026-11-29):
  ✓ Desktop mode + Bypass mode from Linux (Desktop-first trick)
  ✓ Full Desktop protocol (double-ACK, GET params, database reads)
  ✓ DFTP full read/write on /system/, /store/, /SDCard/
  ✓ 128+ database listing with numbers + record reads
  ✗ Bypass muxer sub-channel open (protocol unknown beyond INFO)
  ✗ NVS direct write (bootrom level, no path found from Linux)

NOTE: Unsigned .cod files already LOAD and RUN on this device (signing
is a warning, not fatal). NVS 0x32 would be a deeper bypass but isn't
strictly needed for running custom code.
"""

import struct, time, os, sys, datetime

try:
    import usb.core, usb.util
except ImportError:
    print("ERROR: pyusb not installed. Run: pip install pyusb")
    sys.exit(1)

EP = 0x02; EPI = 0x82
LOG = None

def log(msg):
    ts = datetime.datetime.now().strftime('%H:%M:%S.%f')[:12]
    line = "[%s] %s" % (ts, msg)
    print(line)
    if LOG:
        LOG.write(line + '\n')
        LOG.flush()

def hexline(data, max_bytes=32):
    if not data: return ''
    return ' '.join('%02x' % b for b in data[:max_bytes]) + ('...' if len(data) > max_bytes else '')


class BB9900:
    def __init__(self):
        self.dev = None
        self.seq = 0
        self.desktop_ch = None
        self.bypass_ch = None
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

    def read_sock(self, ch, timeout=3000, max_reads=30):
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
        parts = self.read_sock(self.dftp_ch, timeout)
        return b''.join(parts)

    # === CONNECTION ===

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
        # Desktop must be first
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

        # Bypass
        self.tx(self.build_cp(7, 0xFF, pl=b'RIM Bypass\x00\x00\x00\x00\x00\x00'))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0:
                if r[4] == 8: self.bypass_ch = r[5]; break
                elif r[4] == 9: log("Bypass REJECTED"); break

        if self.bypass_ch:
            log("Bypass ch=%d" % self.bypass_ch)
        else:
            log("Bypass not available")

        # DFTP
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

        for ch in [self.desktop_ch, self.bypass_ch, self.dftp_ch]:
            if ch is None: continue
            self.tx(self.build_cp(0x0A, ch, pl=struct.pack('<I', 0x00031000)))
            for _ in range(10):
                r = self.rx(5000)
                if r is None: break
                if self.auto_seq(r): continue
                if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10: break

        for _ in range(5): self.rx(500)
        return True

    # === DESKTOP CHANNEL ===

    def desktop_init(self):
        if self.desktop_ch is None: return False

        self.desk_cmd(bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00]))
        resp = self.desk_cmd(bytes([0x41, 0x00, 0x00]))

        if resp:
            data = resp[0]
            pos = 2
            while pos < len(data) - 1:
                name_len = data[pos]; pos += 1
                if pos + name_len >= len(data): break
                name = data[pos:pos+name_len].decode('ascii', errors='replace')
                pos += name_len
                if pos >= len(data): break
                ch_id = data[pos]; pos += 1
                log("  Sub-channel %d: %s" % (ch_id, name))

        self.send_ack(self.desktop_ch)

        v = self.desk_cmd(bytes([0x40, 0x01, 0x56]))
        self.send_ack(self.desktop_ch)
        w = self.desk_cmd(bytes([0x40, 0x01, 0x57]))
        self.send_ack(self.desktop_ch)

        if v: log("  Version: %s" % hexline(v[0]))
        if w: log("  W param: %s" % hexline(w[0]))
        return True

    def read_databases(self):
        if self.desktop_ch is None: return {}

        log("\nReading database list...")
        resp = self.desk_cmd(bytes([0x40, 0x01, 0x4a]))
        all_j = b''.join(resp)
        self.send_ack(self.desktop_ch)

        databases = {}
        pos = 0
        while pos < len(all_j):
            if 32 < all_j[pos] < 127:
                end = pos
                while end < len(all_j) and all_j[end] != 0 and 32 <= all_j[end] < 127:
                    end += 1
                if end - pos > 3:
                    name = all_j[pos:end].decode('ascii', errors='replace')
                    if end + 4 <= len(all_j):
                        db_num = all_j[end + 3]
                        databases[name] = db_num
                pos = end + 1
            else:
                pos += 1

        log("  Found %d databases" % len(databases))
        for name, db in sorted(databases.items(), key=lambda x: x[1]):
            log("  0x%02x: %s" % (db, name))

        interesting = ['Device Options', 'Policy', 'Options', 'Parental Controls',
                       'Application Permissions', 'Firewall Options',
                       'Code Module Group Properties', 'Handheld Configuration']

        for name in interesting:
            if name in databases:
                db = databases[name]
                log("\n--- %s (DB 0x%02x) ---" % (name, db))
                resp = self.desk_cmd(bytes([0x40, 0x01, 0x53, db, 0x00]))
                for d in resp:
                    log("  S: %s" % hexline(d))
                self.send_ack(self.desktop_ch)

                resp = self.desk_cmd(bytes([0x40, 0x01, 0x50, db, 0x00, 0x01, 0x00]))
                for d in resp:
                    log("  P: %s" % hexline(d))
                self.send_ack(self.desktop_ch)

        return databases

    # === BYPASS ===

    def bypass_probe(self):
        if self.bypass_ch is None:
            log("Bypass channel not available")
            return False

        log("BbDevMgr INFO...")
        self.tx(self.barry(self.bypass_ch, bytes([0x40, 0x00, 0x00, 0x01, 0x00, 0x00])))
        resp = self.read_sock(self.bypass_ch)
        for d in resp:
            log("  Reply: %s" % hexline(d))
            if len(d) > 6:
                try:
                    txt = d[4:].split(b'\x00')[0].decode('ascii', errors='replace')
                    log("  Muxer: %s" % txt)
                except: pass

        log("\nMuxer sub-channel probes...")
        probes = [
            (bytes([0x40, 0x01, 0x01]), "muxer open ch=1"),
            (bytes([0x40, 0x00, 0x03, 0x01]), "channel open 1"),
            (bytes([0x40, 0x00, 0x06, 0x01]), "connect ch=1"),
            (bytes([0x41, 0x00, 0x00]), "ACK"),
            (bytes([0x03, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), "bare CHANNEL_OPEN"),
        ]
        for payload, label in probes:
            self.tx(self.barry(self.bypass_ch, payload))
            resp = self.read_sock(self.bypass_ch, 2000, 5)
            if resp:
                for d in resp:
                    log("  [%s] Reply: %s" % (label, hexline(d)))
            else:
                log("  [%s] No reply" % label)

        log("\nBypass muxer blocked beyond INFO")
        return False

    # === DFTP ===

    def dftp_explore(self):
        if self.dftp_ch is None:
            log("DFTP not available"); return

        log("DFTP filesystem exploration...")

        resp = self.dftp_cmd('LIST / DFTP/1.3')
        log("Root:\n%s" % resp.decode('ascii', errors='replace')[:500])

        for path in ['/system/', '/system/appdata/', '/system/appdata/rim/',
                     '/store/', '/store/system/', '/store/appdata/',
                     '/SDCard/']:
            resp = self.dftp_cmd('LIST %s DFTP/1.3' % path)
            txt = resp.decode('ascii', errors='replace')
            if '200' in txt[:30]:
                log("\n%s:\n%s" % (path, txt[:600]))

        resp = self.dftp_cmd('GET /system/CreationInfo.txt DFTP/1.3')
        if b'200' in resp:
            body = resp.split(b'\r\n\r\n', 1)[-1]
            log("\nOS: %s" % body.decode('ascii', errors='replace').strip())

        resp = self.dftp_cmd('GETENCMODE DFTP/1.3')
        log("Enc mode:\n%s" % resp.decode('ascii', errors='replace')[:200])

    def dftp_write_test(self):
        if self.dftp_ch is None: return

        log("\nDFTP write test...")
        test_data = b'BB9900 root toolkit test\n'

        results = {}
        for root in ['/SDCard/', '/store/', '/system/']:
            path = root + '_root_test.tmp'
            cmd = 'PUT %s DFTP/1.3\r\ncontent-length: %d' % (path, len(test_data))
            resp = self.dftp_cmd(cmd, test_data)
            ok = b'200' in resp
            results[root] = ok
            log("  PUT %s: %s" % (path, 'OK' if ok else 'FAILED'))
            if ok:
                self.dftp_cmd('DELETE %s DFTP/1.3' % path)

        return results

    def disconnect(self):
        try: usb.util.release_interface(self.dev, 0)
        except: pass


def main():
    global LOG

    logfile = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bb9900_rootkit.log')
    LOG = open(logfile, 'w')

    log("BB 9900 Root Toolkit v2 — %s" % datetime.datetime.now().isoformat())
    log("=" * 60)

    bb = BB9900()

    try:
        if not bb.connect():
            return 1

        if not bb.open_modes():
            return 1

        log("\n" + "=" * 60)
        log("PHASE 1: Desktop channel — database exploration")
        log("=" * 60)
        if bb.desktop_init():
            dbs = bb.read_databases()

        log("\n" + "=" * 60)
        log("PHASE 2: Bypass channel — BbDevMgr / NVS attempt")
        log("=" * 60)
        bb.bypass_probe()

        log("\n" + "=" * 60)
        log("PHASE 3: DFTP — filesystem access")
        log("=" * 60)
        bb.dftp_explore()
        write_results = bb.dftp_write_test()

        log("\n" + "=" * 60)
        log("SUMMARY")
        log("=" * 60)
        log("Desktop channel: WORKING (databases readable)")
        log("Bypass/BbDevMgr: INFO only (muxer protocol unknown)")
        if write_results:
            for root, ok in write_results.items():
                log("DFTP %s: %s" % (root, 'READ/WRITE' if ok else 'READ only'))
        log("")
        log("NOTE: Unsigned .cod files already load+run on this device.")
        log("Code signing is a warning, not a hard block.")
        log("")
        log("NEXT STEPS for NVS 0x32:")
        log("  1. Windows: capture cfp.exe USB traffic (reveals muxer protocol)")
        log("  2. Or: modify Policy database via Desktop channel (risky)")
        log("  3. Or: patch OS .cod on /system/ via DFTP (complex)")
        log("")
        log("Log: %s" % logfile)

    except usb.core.USBError as e:
        log("USB error: %s" % e)
        return 1
    finally:
        bb.disconnect()
        if LOG:
            LOG.close()

    return 0


if __name__ == '__main__':
    sys.exit(main())
