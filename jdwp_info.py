#!/usr/bin/env python3 -Iu
"""JDWP v4: get VM info, capabilities, try ClassesBySignature, probe commands."""

import socket, struct, sys, time, subprocess, os

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BJDWP = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs/bjdwp'

class JDWP:
    def __init__(self, host='127.0.0.1', port=8800):
        self.sock = socket.socket()
        self.sock.settimeout(10)
        self.sock.connect((host, port))
        self.next_id = 1
        self.rs = 4; self.os = 4; self.ms = 4; self.fs = 4

    def handshake(self):
        self.sock.sendall(b'JDWP-Handshake')
        assert self.sock.recv(14) == b'JDWP-Handshake'

    def cmd(self, cmdset, cmd_id, data=b'', timeout=5):
        pid = self.next_id; self.next_id += 1
        hdr = struct.pack('>IIBBB', 11 + len(data), pid, 0, cmdset, cmd_id)
        self.sock.sendall(hdr + data)
        self.sock.settimeout(timeout)
        try:
            rhdr = b''
            while len(rhdr) < 11:
                rhdr += self.sock.recv(11 - len(rhdr))
            length, rid, flags, err_hi = struct.unpack_from('>IIBB', rhdr, 0)
            err_lo = rhdr[10]
            err = (err_hi << 8) | err_lo if flags & 0x80 else 0
            rem = length - 11
            d = b''
            while len(d) < rem:
                d += self.sock.recv(rem - len(d))
            return rid, err, d
        except socket.timeout:
            return 0, -1, b''

    def id_sizes(self):
        _, _, d = self.cmd(1, 7)
        fs, ms, os_, rs, frs = struct.unpack_from('>iiiii', d, 0)
        self.rs = rs; self.ms = ms; self.os = os_; self.fs = fs

    def all_classes(self):
        _, err, d = self.cmd(1, 3, timeout=30)
        if err: return []
        off = 0; n = struct.unpack_from('>I', d, off)[0]; off += 4
        r = []
        for _ in range(n):
            tag = d[off]; off += 1
            rid = int.from_bytes(d[off:off+self.rs], 'big'); off += self.rs
            sl = struct.unpack_from('>I', d, off)[0]; off += 4
            sig = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
            st = struct.unpack_from('>I', d, off)[0]; off += 4
            r.append((tag, rid, sig, st))
        return r

    def threads(self):
        _, err, d = self.cmd(1, 4)
        if err: return []
        n = struct.unpack_from('>I', d, 0)[0]; off = 4
        r = []
        for _ in range(n):
            r.append(int.from_bytes(d[off:off+self.os], 'big')); off += self.os
        return r

    def methods(self, rid):
        _, err, d = self.cmd(2, 5, rid.to_bytes(self.rs, 'big'), timeout=10)
        if err: return []
        off = 0; n = struct.unpack_from('>I', d, off)[0]; off += 4
        r = []
        for _ in range(n):
            mid = int.from_bytes(d[off:off+self.ms], 'big'); off += self.ms
            nl = struct.unpack_from('>I', d, off)[0]; off += 4
            nm = d[off:off+nl].decode('utf-8', errors='replace'); off += nl
            sl = struct.unpack_from('>I', d, off)[0]; off += 4
            sg = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
            mb = struct.unpack_from('>I', d, off)[0]; off += 4
            r.append((mid, nm, sg, mb))
        return r

    def close(self):
        try: self.sock.close()
        except: pass


subprocess.run(['pkill', '-x', 'bjdwp'], capture_output=True)
time.sleep(2)

env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
proc = subprocess.Popen(
    [BJDWP, '-p', '2a3919d9', '127.0.0.1', '8800'],
    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
time.sleep(5)

try:
    c = JDWP()
    c.handshake()
    c.id_sizes()
    print('ref=%d obj=%d' % (c.rs, c.os))

    # VM.Version (1,1)
    print('\n=== VM.Version (1,1) ===')
    _, err, d = c.cmd(1, 1)
    if err == -1:
        print('  TIMEOUT')
    elif err:
        print('  err=%d' % err)
    elif d:
        off = 0
        sl = struct.unpack_from('>I', d, off)[0]; off += 4
        desc = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
        maj = struct.unpack_from('>I', d, off)[0]; off += 4
        minor = struct.unpack_from('>I', d, off)[0]; off += 4
        sl2 = struct.unpack_from('>I', d, off)[0]; off += 4
        ver = d[off:off+sl2].decode('utf-8', errors='replace')
        print('  Desc: %s' % desc)
        print('  JDWP: %d.%d' % (maj, minor))
        print('  VM: %s' % ver)

    # VM.Capabilities (1,12)
    print('\n=== VM.Capabilities (1,12) ===')
    _, err, d = c.cmd(1, 12)
    if err == -1:
        print('  TIMEOUT')
    elif err:
        print('  err=%d' % err)
    elif d:
        caps = ['canWatchFieldModification', 'canWatchFieldAccess',
                'canGetBytecodes', 'canGetSyntheticAttribute',
                'canGetOwnedMonitorInfo', 'canGetCurrentContendedMonitor',
                'canGetMonitorInfo']
        for i, name in enumerate(caps):
            if i < len(d):
                print('  %s = %s' % (name, bool(d[i])))

    # VM.CapabilitiesNew (1,17)
    print('\n=== VM.CapabilitiesNew (1,17) ===')
    _, err, d = c.cmd(1, 17)
    if err == -1:
        print('  TIMEOUT')
    elif err:
        print('  err=%d (NOT_IMPLEMENTED=%s)' % (err, err==99))
    elif d:
        print('  %d bytes: %s' % (len(d), d.hex()))

    # VM.ClassesBySignature (1,2) — try with data
    print('\n=== VM.ClassesBySignature (1,2) ===')
    for sig_str in ['Ljava/lang/Class;', 'Ljava/lang/Object;',
                     'Ljava/lang/String;',
                     'Lnet/rim/device/api/system/PersistentStore;',
                     'Lnet/rim/device/api/system/DeviceInfo;']:
        sb = sig_str.encode('utf-8')
        data = struct.pack('>I', len(sb)) + sb
        _, err, d = c.cmd(1, 2, data)
        if err == -1:
            print('  %s → TIMEOUT' % sig_str)
        elif err:
            print('  %s → err=%d' % (sig_str, err))
        elif d:
            n = struct.unpack_from('>I', d, 0)[0]
            print('  %s → %d match(es)' % (sig_str, n))
            off = 4
            for _ in range(n):
                tag = d[off]; off += 1
                rid = int.from_bytes(d[off:off+c.rs], 'big'); off += c.rs
                st = struct.unpack_from('>I', d, off)[0]; off += 4
                print('    0x%08X tag=%d status=%d' % (rid, tag, st))

    # VM.CreateString (1,14)
    print('\n=== VM.CreateString (1,14) ===')
    sb = b'test'
    _, err, d = c.cmd(1, 14, struct.pack('>I', len(sb)) + sb)
    if err == -1:
        print('  TIMEOUT')
    elif err:
        print('  err=%d' % err)
    elif d:
        oid = int.from_bytes(d[:c.os], 'big')
        print('  String obj = 0x%08X' % oid)

    # Probe ALL JDWP command sets systematically
    print('\n=== Probe all JDWP command sets ===')
    # Standard JDWP command sets:
    # 1=VM, 2=RefType, 3=ClassType, 4=ArrayType, 5=InterfaceType
    # 6=Method, 8=Field (not standard), 9=ObjectRef, 10=StringRef
    # 11=ThreadRef, 12=ThreadGroupRef, 13=ArrayRef, 14=ClassLoaderRef
    # 15=EventRequest, 16=StackFrame, 17=ClassObjectRef, 64=Event
    for cs in [1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 64]:
        # Try command 1 of each set with minimal/no data
        _, err, d = c.cmd(cs, 1, b'\x00' * 4)
        status = 'TIMEOUT' if err == -1 else 'err=%d' % err if err else 'OK(%d bytes)' % len(d)
        print('  CmdSet %2d Cmd 1: %s' % (cs, status))

    # Try the ReferenceType.Methods on the loaded classes
    classes = c.all_classes()
    print('\n=== Methods of RimSecurIDLib (first loaded class with methods) ===')
    for tag, rid, sig, st in classes:
        if 'RimSecurIDLib' in sig and not sig.endswith('Resources;'):
            meths = c.methods(rid)
            if meths:
                print('%s: %d methods' % (sig, len(meths)))
                for mid, nm, sg, mb in meths[:20]:
                    flags = []
                    if mb & 0x08: flags.append('STATIC')
                    if mb & 0x100: flags.append('NATIVE')
                    if mb & 0x01: flags.append('PUBLIC')
                    print('  0x%08X %s%s [%s]' % (mid, nm, sg, ' '.join(flags)))
            break

    c.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.')
