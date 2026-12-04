#!/usr/bin/env python3 -Iu
"""DFTP file transfer tool for BB 9900 via USB.

Usage:
  dftp.py ls [path]           List directory (default /)
  dftp.py get <path> [local]  Download file
  dftp.py put <local> <path>  Upload file
  dftp.py rm <path>           Delete file
  dftp.py mkdir <path>        Create directory
  dftp.py info                Show partition info + encryption mode
"""
import usb.core, usb.util, struct, sys, os, time

EP_OUT = 0x02; EP_IN = 0x82

class BB9900:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev:
            sys.exit("No BB 9900 found")
        for i in range(2):
            try:
                if self.dev.is_kernel_driver_active(i):
                    self.dev.detach_kernel_driver(i)
            except: pass
        usb.util.claim_interface(self.dev, 0)
        self.seq = 0
        self.dch = None

    def _next_seq(self):
        s = self.seq; self.seq = (s + 1) & 0xFF; return s

    def _cp(self, op, ch=0xFF, fl=0, pl=b''):
        s = self._next_seq()
        return struct.pack('<BBHBBBB', 0, 0, 8 + len(pl), op, ch, fl, s) + pl

    def _bp(self, sock, data):
        return struct.pack('<HH', sock, 4 + len(data)) + data

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try: return bytes(self.dev.read(EP_IN, 0x10000, timeout=t))
        except: return None

    def _auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(self._cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            return True
        return False

    def drain(self, t=1000):
        while self.rx(t): t = 300

    def handshake(self):
        self.drain()
        self.tx(struct.pack('<HH', 0, 16) + b'\x01\xff\x00\x00' + os.urandom(8))
        self.seq = 1
        for _ in range(5):
            r = self.rx(3000)
            if r and len(r) >= 8 and r[4] == 0x02: break
        for atype, bsize in [(0x01,0x14),(0x04,0x08),(0x0C,0x02),(0x02,0x07D0),(0x03,0x07D0),(0x0F,0x0F),(0x10,0x01)]:
            self.tx(self._cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
            for _ in range(5):
                r = self.rx(3000)
                if r is None: break
                if len(r) >= 8 and r[4] == 0x06: break
        self.drain(500)
        self.tx(self._cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
        for _ in range(5):
            r = self.rx(3000)
            if r is None: break
            if len(r) >= 8 and r[4] == 0x1C: break
        self.drain(500)

    def open_dftp(self):
        self.tx(self._cp(7, 0xFF, pl=b'RIM_DFTP\x00\x00\x00\x00\x00\x00\x00\x00'))
        for _ in range(15):
            r = self.rx(5000)
            if r is None: break
            if self._auto_seq(r): continue
            if len(r) >= 8 and r[4] == 0x08:
                self.dch = r[5]; break
        self.tx(self._cp(0x0A, self.dch))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self._auto_seq(r): continue
            if len(r) >= 8 and r[4] == 0x10: break
        self.drain(2000)

    def close(self):
        if self.dch is not None:
            self.tx(self._cp(0x0B, self.dch))
            self.drain(1000)

    def dftp(self, cmd_str, body=b''):
        hdr = cmd_str.encode('ascii')
        if body:
            hdr += ('\r\ncontent-length: %d' % len(body)).encode('ascii')
        hdr += b'\r\n\r\n'
        self.tx(self._bp(self.dch, hdr + body))
        response = bytearray()
        for _ in range(200):
            r = self.rx(5000 if not response else 2000)
            if r is None: break
            if self._auto_seq(r): continue
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == self.dch:
                response.extend(r[4:])
        return bytes(response)


def parse_response(resp):
    text = resp.decode('ascii', errors='replace')
    # Find the DFTP status line (may be preceded by UPDATE echo)
    status = 0
    for line in text.split('\r\n'):
        if line.startswith('DFTP/'):
            parts = line.split()
            if len(parts) >= 2:
                try: status = int(parts[1])
                except ValueError: pass
            break
    body_start = text.find('\r\n\r\n')
    body = resp[body_start + 4:] if body_start >= 0 else b''
    return status, body


def cmd_ls(bb, path='/'):
    if not path.endswith('/'):
        path += '/'
    resp = bb.dftp('LIST %s DFTP/1.3' % path)
    status, body = parse_response(resp)
    if status != 200:
        print("Error: %d" % status)
        return
    text = body.decode('ascii', errors='replace')
    import re
    for m in re.finditer(r'<root><name>(.*?)</name><totalsize>(\d+)</totalsize><usedsize>(\d+)</usedsize><supportms>(\d+)</supportms></root>', text):
        name, total, used, ms = m.groups()
        print("  %-20s %s / %s  (mass-storage=%s)" % (name, used, total, ms))
    for m in re.finditer(r'<directory><name>(.*?)</name><lastmod>(\d+)</lastmod><attrib>(.*?)</attrib></directory>', text):
        name, mtime, attr = m.groups()
        t = time.strftime('%Y-%m-%d %H:%M', time.localtime(int(mtime)))
        print("  %-40s  <DIR>  %s  %s" % (name + '/', t, attr))
    for m in re.finditer(r'<file><name>(.*?)</name><size>(\d+)</size><lastmod>(\d+)</lastmod><attrib>(.*?)</attrib></file>', text):
        name, size, mtime, attr = m.groups()
        t = time.strftime('%Y-%m-%d %H:%M', time.localtime(int(mtime)))
        print("  %-40s  %8s  %s  %s" % (name, size, t, attr))


def cmd_get(bb, remote, local=None):
    if local is None:
        local = os.path.basename(remote)
    resp = bb.dftp('GET %s DFTP/1.3' % remote)
    status, body = parse_response(resp)
    if status != 200:
        print("Error: %d" % status)
        return
    with open(local, 'wb') as f:
        f.write(body)
    print("Downloaded %d bytes → %s" % (len(body), local))


def cmd_put(bb, local, remote):
    with open(local, 'rb') as f:
        data = f.read()
    resp = bb.dftp('PUT %s DFTP/1.3' % remote, data)
    status, _ = parse_response(resp)
    if status == 200:
        print("Uploaded %d bytes → %s" % (len(data), remote))
    else:
        print("Error: %d" % status)


def cmd_rm(bb, path):
    resp = bb.dftp('DELETE %s DFTP/1.3' % path)
    status, _ = parse_response(resp)
    print("DELETE %s: %d" % (path, status))


def cmd_mkdir(bb, path):
    if not path.endswith('/'):
        path += '/'
    resp = bb.dftp('MKDIR %s DFTP/1.3' % path)
    status, _ = parse_response(resp)
    print("MKDIR %s: %d" % (path, status))


def cmd_info(bb):
    resp = bb.dftp('LIST / DFTP/1.3')
    _, body = parse_response(resp)
    print("Partitions:")
    cmd_ls(bb, '/')
    resp = bb.dftp('GETENCMODE DFTP/1.3')
    _, body = parse_response(resp)
    print("\nEncryption: %s" % body.decode('ascii', errors='replace').strip())


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return

    cmd = sys.argv[1]
    bb = BB9900()
    bb.handshake()
    bb.open_dftp()

    try:
        if cmd == 'ls':
            path = sys.argv[2] if len(sys.argv) > 2 else '/'
            cmd_ls(bb, path)
        elif cmd == 'get':
            if len(sys.argv) < 3:
                print("Usage: dftp.py get <remote> [local]")
                return
            local = sys.argv[3] if len(sys.argv) > 3 else None
            cmd_get(bb, sys.argv[2], local)
        elif cmd == 'put':
            if len(sys.argv) < 4:
                print("Usage: dftp.py put <local> <remote>")
                return
            cmd_put(bb, sys.argv[2], sys.argv[3])
        elif cmd == 'rm':
            if len(sys.argv) < 3:
                print("Usage: dftp.py rm <path>")
                return
            cmd_rm(bb, sys.argv[2])
        elif cmd == 'mkdir':
            if len(sys.argv) < 3:
                print("Usage: dftp.py mkdir <path>")
                return
            cmd_mkdir(bb, sys.argv[2])
        elif cmd == 'info':
            cmd_info(bb)
        else:
            print("Unknown command: %s" % cmd)
            print(__doc__)
    finally:
        bb.close()

if __name__ == '__main__':
    main()
