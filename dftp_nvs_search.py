#!/usr/bin/env python3 -u
"""Search DFTP filesystem for NVS/security-related files.

DFTP has full read/write on /system/, /store/, /SDCard/.
Look for files that might control signing checks or NVS properties.

No writes. Read-only search.
"""
import usb.core, usb.util, struct, sys, time, os, re

EP_OUT = 0x02; EP_IN = 0x82

seq_ctr = [0]
def next_seq():
    s = seq_ctr[0]; seq_ctr[0] = (s + 1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    return struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, next_seq()) + pl

def barry_frame(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

class Device:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev: sys.exit("No BB device")
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except: pass
        try: self.dev.set_configuration()
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try: return bytes(self.dev.read(EP_IN, 65536, timeout=t))
        except usb.core.USBTimeoutError: return None
        except usb.core.USBError: return None

    def auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
            return True
        return False

    def drain(self, t=1000):
        while True:
            r = self.rx(t)
            if r is None: break
            self.auto_seq(r)
            t = 300


def init_desktop(d):
    print("Barry handshake...", flush=True)
    d.drain()
    d.tx(build_cp(1, 0xFF, pl=os.urandom(8)))
    for _ in range(5):
        r = d.rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02: break

    for atype, bsize in [(1, 0x14), (4, 0x08), (5, 0x04), (6, 0x04), (7, 0x04),
                         (8, 0x04), (0xA, 0x04), (0xB, 0x04), (0xC, 0x02),
                         (2, 0x7D0), (3, 0x7D0), (0xD, 0x08), (0xF, 0x0F),
                         (0x10, 0x01), (0x11, 0x04)]:
        d.tx(build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = d.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break

    d.tx(build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
    for _ in range(3): d.rx(2000)

    usb.util.release_interface(d.dev, 0)
    time.sleep(0.3)
    d.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    for iface in range(2):
        try:
            if d.dev.is_kernel_driver_active(iface): d.dev.detach_kernel_driver(iface)
        except: pass
    usb.util.claim_interface(d.dev, 0)
    try: usb.util.claim_interface(d.dev, 1)
    except: pass

    # Open Desktop
    print("Opening Desktop...", flush=True)
    seq_ctr[0] = 0
    padded = ('RIM Desktop' + '\x00' * 16)[:16].encode('ascii')
    d.tx(build_cp(7, 0xFF, pl=padded))
    desktop_ch = None
    for _ in range(20):
        r = d.rx(5000)
        if r is None: break
        if d.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 8:
            desktop_ch = r[5]
            break
    if desktop_ch is None:
        sys.exit("Desktop failed")
    d.drain(1000)
    print("  Desktop ch=%d" % desktop_ch, flush=True)

    # Open DFTP
    print("Opening DFTP...", flush=True)
    padded = ('RIM_DFTP\x00' * 2)[:16].encode('ascii')
    d.tx(build_cp(7, 0xFF, pl=padded))
    dftp_ch = None
    for _ in range(20):
        r = d.rx(5000)
        if r is None: break
        if d.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 8:
            dftp_ch = r[5]
            break
    if dftp_ch is None:
        sys.exit("DFTP failed")

    d.tx(build_cp(0x0A, dftp_ch, pl=struct.pack('<I', 0x00031000)))
    for _ in range(10):
        r = d.rx(5000)
        if r is None: break
        if d.auto_seq(r): continue
        if len(r) >= 8 and r[4] == 0x10: break
    d.drain(1000)
    print("  DFTP ch=%d" % dftp_ch, flush=True)
    return dftp_ch


def dftp_cmd(d, dftp_ch, request):
    d.tx(barry_frame(dftp_ch, request.encode('ascii')))
    response = b''
    for _ in range(200):
        r = d.rx(5000)
        if r is None: break
        if d.auto_seq(r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == dftp_ch and len(r) > 4:
            response += r[4:]
    return response


def dftp_list(d, dftp_ch, path):
    resp = dftp_cmd(d, dftp_ch, 'LIST %s DFTP/1.3\r\n\r\n' % path)
    text = resp.decode('ascii', errors='replace')
    files = []
    for m in re.finditer(r'name="([^"]+)"[^>]*type="(\w+)"[^>]*size="(\d+)"', text):
        files.append((m.group(1), m.group(2), int(m.group(3))))
    return files


def dftp_get(d, dftp_ch, path, max_size=65536):
    resp = dftp_cmd(d, dftp_ch, 'GET %s DFTP/1.3\r\n\r\n' % path)
    # Find body after \r\n\r\n
    idx = resp.find(b'\r\n\r\n')
    if idx >= 0:
        return resp[idx + 4:]
    return resp


def search_tree(d, dftp_ch, root, depth=0, max_depth=4):
    """Recursively list files, looking for security-related ones."""
    if depth > max_depth:
        return []

    results = []
    try:
        files = dftp_list(d, dftp_ch, root)
    except Exception as e:
        return []

    for name, ftype, size in files:
        path = root.rstrip('/') + '/' + name

        if ftype == 'directory':
            # Always recurse into these security-relevant directories
            should_recurse = any(kw in name.lower() for kw in [
                'config', 'security', 'cert', 'key', 'policy', 'nvs', 'nv',
                'system', 'appdata', 'settings', 'rim', 'mod', 'crypto',
                'sign', 'trust', 'store', 'prop', 'info', 'boot', 'flash',
            ])
            # Also recurse at shallow depth
            if should_recurse or depth < 2:
                results.extend(search_tree(d, dftp_ch, path, depth + 1, max_depth))
            else:
                results.append(('dir', path, 0))
        else:
            # Check if file name is security-related
            interesting = any(kw in name.lower() for kw in [
                'nvs', 'nv_', 'security', 'cert', 'key', 'policy', 'sign',
                'crypto', 'trust', 'config', 'prop', 'info', 'boot', 'flash',
                'debug', 'dev', 'lock', 'unlock', 'root', 'admin', 'perm',
                'gate', 'module', 'cod', '.xml', '.cfg', '.ini', '.conf',
                '.dat', '.bin', 'creation', 'provision', 'imei', 'meid',
            ])
            if interesting or size < 4096:
                results.append(('file', path, size))

    return results


def main():
    print("DFTP NVS/Security File Search", flush=True)
    print("=" * 60, flush=True)

    d = Device()
    dftp_ch = init_desktop(d)

    # Check filesystem roots
    for root in ['/system', '/store', '/SDCard']:
        print("\n=== Searching %s ===" % root, flush=True)
        results = search_tree(d, dftp_ch, root, max_depth=3)

        for ftype, path, size in results:
            if ftype == 'dir':
                print("  [dir] %s" % path, flush=True)
            else:
                print("  [%6d] %s" % (size, path), flush=True)

    # Read specific interesting files
    interesting_files = [
        '/system/CreationInfo.txt',
        '/system/info.mkf',
    ]

    # First, collect all interesting files from the search
    print("\n=== Reading security-relevant files ===", flush=True)

    # Get top-level listing of /system
    files = dftp_list(d, dftp_ch, '/system')
    print("\n/system/ root (%d entries):" % len(files), flush=True)
    for name, ftype, size in sorted(files):
        print("  %s %s %d" % (ftype[0], name, size), flush=True)

    # Get key subdirectories
    for subdir in ['/system/appdata', '/system/config', '/system/security',
                   '/store/appdata', '/store/home', '/store/system']:
        print("\n%s:" % subdir, flush=True)
        try:
            files = dftp_list(d, dftp_ch, subdir)
            for name, ftype, size in sorted(files):
                print("  %s %s %d" % (ftype[0], name, size), flush=True)
        except:
            print("  (not found or error)", flush=True)

    # Read CreationInfo.txt
    print("\n=== /system/CreationInfo.txt ===", flush=True)
    data = dftp_get(d, dftp_ch, '/system/CreationInfo.txt')
    if data:
        print("  %s" % data.decode('ascii', errors='replace').strip(), flush=True)

    # Look for any .xml, .cfg, .ini, .conf files in /system
    print("\n=== Config files in /system ===", flush=True)
    results = search_tree(d, dftp_ch, '/system', max_depth=4)
    config_files = [(p, s) for t, p, s in results if t == 'file' and s < 8192 and
                    any(p.lower().endswith(ext) for ext in ['.xml', '.cfg', '.ini', '.conf', '.txt', '.dat'])]
    for path, size in config_files[:20]:
        print("\n--- %s (%d bytes) ---" % (path, size), flush=True)
        if size > 0 and size < 4096:
            data = dftp_get(d, dftp_ch, path)
            if data:
                try:
                    text = data.decode('ascii', errors='replace')
                    print("  %s" % text[:500], flush=True)
                except:
                    print("  (binary: %s)" % data[:32].hex(), flush=True)

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
