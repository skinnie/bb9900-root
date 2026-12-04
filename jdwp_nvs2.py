#!/usr/bin/env python3 -Iu
"""JDWP client v2: query specific classes by signature."""

import socket, struct, sys, time, subprocess, os

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BJDWP = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs/bjdwp'

class JDWP:
    def __init__(self, host='127.0.0.1', port=8800):
        self.sock = socket.socket()
        self.sock.settimeout(10)
        self.sock.connect((host, port))
        self.next_id = 1
        self.rs = 4  # ref size

    def handshake(self):
        self.sock.sendall(b'JDWP-Handshake')
        r = self.sock.recv(14)
        assert r == b'JDWP-Handshake'

    def _cmd(self, cmdset, cmd, data=b''):
        pid = self.next_id; self.next_id += 1
        hdr = struct.pack('>IIBBB', 11 + len(data), pid, 0, cmdset, cmd)
        self.sock.sendall(hdr + data)
        return pid

    def _recv(self, timeout=10):
        self.sock.settimeout(timeout)
        hdr = b''
        while len(hdr) < 11:
            hdr += self.sock.recv(11 - len(hdr))
        length, rid, flags, err_hi = struct.unpack_from('>IIBB', hdr, 0)
        err_lo = hdr[10]
        err = (err_hi << 8) | err_lo if flags & 0x80 else 0
        data = b''
        rem = length - 11
        while len(data) < rem:
            data += self.sock.recv(rem - len(data))
        return rid, err, data

    def id_sizes(self):
        self._cmd(1, 7)
        _, err, d = self._recv()
        fs, ms, os_, rs, frs = struct.unpack_from('>iiiii', d, 0)
        self.rs = rs
        print('IDSizes: ref=%d obj=%d field=%d method=%d' % (rs, os_, fs, ms))

    def all_classes(self):
        self._cmd(1, 3)
        _, err, d = self._recv(30)
        if err: print('AllClasses err=%d' % err); return []
        off = 0
        n = struct.unpack_from('>I', d, off)[0]; off += 4
        classes = []
        for _ in range(n):
            tag = d[off]; off += 1
            rid = int.from_bytes(d[off:off+self.rs], 'big'); off += self.rs
            sl = struct.unpack_from('>I', d, off)[0]; off += 4
            sig = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
            st = struct.unpack_from('>I', d, off)[0]; off += 4
            classes.append((tag, rid, sig, st))
        return classes

    def classes_by_sig(self, signature):
        sb = signature.encode('utf-8')
        data = struct.pack('>I', len(sb)) + sb
        self._cmd(1, 2, data)
        _, err, d = self._recv()
        if err: return []
        off = 0
        n = struct.unpack_from('>I', d, off)[0]; off += 4
        r = []
        for _ in range(n):
            tag = d[off]; off += 1
            rid = int.from_bytes(d[off:off+self.rs], 'big'); off += self.rs
            st = struct.unpack_from('>I', d, off)[0]; off += 4
            r.append((tag, rid, st))
        return r

    def methods(self, rid):
        data = rid.to_bytes(self.rs, 'big')
        self._cmd(2, 5, data)
        _, err, d = self._recv(15)
        if err: return []
        off = 0
        n = struct.unpack_from('>I', d, off)[0]; off += 4
        r = []
        for _ in range(n):
            mid = int.from_bytes(d[off:off+4], 'big'); off += 4
            nl = struct.unpack_from('>I', d, off)[0]; off += 4
            nm = d[off:off+nl].decode('utf-8', errors='replace'); off += nl
            sl = struct.unpack_from('>I', d, off)[0]; off += 4
            sg = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
            mb = struct.unpack_from('>I', d, off)[0]; off += 4
            r.append((mid, nm, sg, mb))
        return r

    def fields(self, rid):
        data = rid.to_bytes(self.rs, 'big')
        self._cmd(2, 4, data)
        _, err, d = self._recv(15)
        if err: return []
        off = 0
        n = struct.unpack_from('>I', d, off)[0]; off += 4
        r = []
        for _ in range(n):
            fid = int.from_bytes(d[off:off+4], 'big'); off += 4
            nl = struct.unpack_from('>I', d, off)[0]; off += 4
            nm = d[off:off+nl].decode('utf-8', errors='replace'); off += nl
            sl = struct.unpack_from('>I', d, off)[0]; off += 4
            sg = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
            mb = struct.unpack_from('>I', d, off)[0]; off += 4
            r.append((fid, nm, sg, mb))
        return r

    def close(self):
        try: self.sock.close()
        except: pass


env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
proc = subprocess.Popen(
    [BJDWP, '-p', '2a3919d9', '127.0.0.1', '8800'],
    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
time.sleep(3)

try:
    c = JDWP()
    c.handshake()
    c.id_sizes()

    # Print all loaded classes
    classes = c.all_classes()
    print('\n=== Loaded classes (%d) ===' % len(classes))
    for tag, rid, sig, st in classes:
        print('  [%d] 0x%04X %s' % (tag, rid, sig))

    # Query specific classes by signature
    print('\n=== Query specific classes ===')
    targets = [
        'Lnet/rim/device/api/system/PersistentStore;',
        'Lnet/rim/device/api/system/PersistentObject;',
        'Lnet/rim/device/api/system/RuntimeStore;',
        'Lnet/rim/device/api/system/CodeModuleManager;',
        'Lnet/rim/device/api/system/DeviceInfo;',
        'Lnet/rim/device/api/system/Memory;',
        'Lnet/rim/device/api/system/Flash;',
        'Lnet/rim/device/api/system/NativeUtils;',
        'Lnet/rim/device/api/system/ControlledAccess;',
        'Lnet/rim/device/api/system/CodeSigningKey;',
        'Lnet/rim/device/api/applicationcontrol/ApplicationPermissionsManager;',
        'Lnet/rim/device/internal/system/NativeStore;',
        'Lnet/rim/device/internal/system/NVStore;',
        'Lnet/rim/device/api/system/NVStore;',
        'Lnet/rim/device/api/system/NonVolatileStore;',
    ]

    for sig in targets:
        r = c.classes_by_sig(sig)
        if r:
            print('  FOUND: %s → %d match(es)' % (sig, len(r)))
            for tag, rid, st in r:
                print('    [%d] 0x%04X status=%d' % (tag, rid, st))
                # Get methods
                methods = c.methods(rid)
                if methods:
                    print('    Methods (%d):' % len(methods))
                    for mid, nm, sg, mb in methods[:15]:
                        s = ' STATIC' if mb & 0x08 else ''
                        n = ' NATIVE' if mb & 0x100 else ''
                        print('      0x%04X %s%s%s%s' % (mid, nm, sg, s, n))
                    if len(methods) > 15:
                        print('      ... +%d more' % (len(methods) - 15))
        else:
            print('  not loaded: %s' % sig)

    c.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.')
