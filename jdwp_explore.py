#!/usr/bin/env python3 -Iu
"""JDWP v3: suspend VM, invoke Class.forName to load classes, inspect them."""

import socket, struct, sys, time, subprocess, os

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BJDWP = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs/bjdwp'

class JDWP:
    def __init__(self, host='127.0.0.1', port=8800):
        self.sock = socket.socket()
        self.sock.settimeout(10)
        self.sock.connect((host, port))
        self.next_id = 1
        self.rs = 4

    def handshake(self):
        self.sock.sendall(b'JDWP-Handshake')
        assert self.sock.recv(14) == b'JDWP-Handshake'
        print('JDWP OK')

    def cmd(self, cmdset, cmd_id, data=b'', timeout=10):
        pid = self.next_id; self.next_id += 1
        hdr = struct.pack('>IIBBB', 11 + len(data), pid, 0, cmdset, cmd_id)
        self.sock.sendall(hdr + data)
        self.sock.settimeout(timeout)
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

    def id_sizes(self):
        _, _, d = self.cmd(1, 7)
        fs, ms, os_, rs, frs = struct.unpack_from('>iiiii', d, 0)
        self.rs = rs; self.ms = ms; self.os = os_; self.fs = fs
        print('ref=%d obj=%d field=%d method=%d' % (rs, os_, fs, ms))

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

    def suspend(self):
        _, err, _ = self.cmd(1, 8)
        return err == 0

    def resume(self):
        _, err, _ = self.cmd(1, 9)
        return err == 0

    def create_string(self, s):
        sb = s.encode('utf-8')
        _, err, d = self.cmd(1, 14, struct.pack('>I', len(sb)) + sb)
        if err: print('  CreateString err=%d' % err); return 0
        return int.from_bytes(d[:self.os], 'big')

    def methods(self, rid):
        _, err, d = self.cmd(2, 5, rid.to_bytes(self.rs, 'big'), timeout=15)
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

    def fields(self, rid):
        _, err, d = self.cmd(2, 4, rid.to_bytes(self.rs, 'big'), timeout=15)
        if err: return []
        off = 0; n = struct.unpack_from('>I', d, off)[0]; off += 4
        r = []
        for _ in range(n):
            fid = int.from_bytes(d[off:off+self.fs], 'big'); off += self.fs
            nl = struct.unpack_from('>I', d, off)[0]; off += 4
            nm = d[off:off+nl].decode('utf-8', errors='replace'); off += nl
            sl = struct.unpack_from('>I', d, off)[0]; off += 4
            sg = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
            mb = struct.unpack_from('>I', d, off)[0]; off += 4
            r.append((fid, nm, sg, mb))
        return r

    def invoke_static(self, class_id, thread_id, method_id, args, options=0):
        """ClassType.InvokeMethod (3,3)
        args = list of (tag_byte, value_bytes) pairs"""
        data = class_id.to_bytes(self.rs, 'big')
        data += thread_id.to_bytes(self.os, 'big')
        data += method_id.to_bytes(self.ms, 'big')
        data += struct.pack('>I', len(args))
        for tag, val in args:
            data += bytes([tag]) + val
        data += struct.pack('>I', options)
        _, err, d = self.cmd(3, 3, data, timeout=15)
        return err, d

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

    # Step 1: Get all loaded classes
    classes = c.all_classes()
    print('Loaded: %d classes' % len(classes))
    class_map = {}
    for tag, rid, sig, st in classes:
        class_map[sig] = rid
        print('  0x%08X %s' % (rid, sig))

    # Step 2: Get threads (IDs only, no names — names time out)
    tids = c.threads()
    print('\nThreads: %d' % len(tids))
    # Print first few thread IDs
    for t in tids[:5]:
        print('  0x%08X' % t)

    # Step 3: Suspend VM
    print('\n=== SUSPEND VM ===')
    ok = c.suspend()
    print('Suspend: %s' % ok)

    # Step 4: After suspend, get classes again (more may be loaded now)
    classes2 = c.all_classes()
    print('Classes after suspend: %d' % len(classes2))
    new = [(t, r, s, st) for t, r, s, st in classes2 if s not in class_map]
    if new:
        print('NEW classes:')
        for tag, rid, sig, st in new:
            print('  0x%08X %s' % (rid, sig))
    for tag, rid, sig, st in classes2:
        class_map[sig] = rid

    # Step 5: Check if java.lang.Class is loaded
    jlc = class_map.get('Ljava/lang/Class;')
    if jlc:
        print('\njava.lang.Class = 0x%08X' % jlc)
        meths = c.methods(jlc)
        print('  Methods: %d' % len(meths))
        forName_mid = None
        for mid, nm, sg, mb in meths:
            if nm == 'forName' and 'String' in sg:
                print('  ** 0x%04X %s%s STATIC=%s' % (mid, nm, sg, bool(mb & 8)))
                if mb & 8:
                    forName_mid = mid
        if forName_mid and tids:
            print('\n=== Try Class.forName("net.rim.device.api.system.PersistentStore") ===')
            str_id = c.create_string('net.rim.device.api.system.PersistentStore')
            print('String obj = 0x%08X' % str_id)
            if str_id:
                # Tag 'L' (76) = object reference, 4 bytes
                args = [(76, str_id.to_bytes(c.os, 'big'))]
                err, d = c.invoke_static(jlc, tids[0], forName_mid, args)
                print('InvokeMethod err=%d data=%s' % (err, d.hex() if d else ''))
                if not err and d:
                    # Return value: tag(1) + objectID(os) + exception tag(1) + objectID(os)
                    ret_tag = d[0]
                    ret_id = int.from_bytes(d[1:1+c.os], 'big')
                    exc_tag = d[1+c.os]
                    exc_id = int.from_bytes(d[2+c.os:2+2*c.os], 'big')
                    print('Return: tag=%d id=0x%08X exc_tag=%d exc_id=0x%08X' %
                          (ret_tag, ret_id, exc_tag, exc_id))
    else:
        print('\njava.lang.Class NOT loaded')
        print('Trying VM.ClassesBySignature for Class...')
        # Try sending ClassesBySignature with data
        sig = b'Ljava/lang/Class;'
        data = struct.pack('>I', len(sig)) + sig
        _, err, d = c.cmd(1, 2, data, timeout=5)
        print('ClassesBySignature err=%d data=%d bytes' % (err, len(d)))
        if not err and d:
            n = struct.unpack_from('>I', d, 0)[0]
            print('  Matches: %d' % n)
            off = 4
            for _ in range(n):
                tag = d[off]; off += 1
                rid = int.from_bytes(d[off:off+c.rs], 'big'); off += c.rs
                st = struct.unpack_from('>I', d, off)[0]; off += 4
                print('  0x%08X tag=%d status=%d' % (rid, tag, st))

    # Step 6: Try some JDWP commands that BB might support for raw access
    # VM.Version (1,1)
    print('\n=== VM.Version ===')
    _, err, d = c.cmd(1, 1, timeout=5)
    if not err and d:
        off = 0
        sl = struct.unpack_from('>I', d, off)[0]; off += 4
        desc = d[off:off+sl].decode('utf-8', errors='replace'); off += sl
        maj = struct.unpack_from('>I', d, off)[0]; off += 4
        minor = struct.unpack_from('>I', d, off)[0]; off += 4
        sl2 = struct.unpack_from('>I', d, off)[0]; off += 4
        ver = d[off:off+sl2].decode('utf-8', errors='replace')
        print('  Description: %s' % desc)
        print('  JDWP: %d.%d' % (maj, minor))
        print('  VM Version: %s' % ver)
    else:
        print('  err=%d' % err)

    # VM.Capabilities (1,12)
    print('\n=== VM.Capabilities ===')
    _, err, d = c.cmd(1, 12, timeout=5)
    if not err and d:
        caps = ['canWatchFieldModification', 'canWatchFieldAccess',
                'canGetBytecodes', 'canGetSyntheticAttribute',
                'canGetOwnedMonitorInfo', 'canGetCurrentContendedMonitor',
                'canGetMonitorInfo']
        for i, name in enumerate(caps):
            if i < len(d):
                print('  %s = %s' % (name, bool(d[i])))
    else:
        print('  err=%d' % err)

    # VM.CapabilitiesNew (1,17)
    print('\n=== VM.CapabilitiesNew ===')
    _, err, d = c.cmd(1, 17, timeout=5)
    if not err and d:
        print('  %d capability bytes: %s' % (len(d), d.hex()))
    else:
        print('  err=%d' % err)

    # Resume
    print('\n=== RESUME VM ===')
    ok = c.resume()
    print('Resume: %s' % ok)

    c.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.')
