#!/usr/bin/env python3 -Iu
"""JDWP: suspend VM, invoke Class.forName(), inspect results.
Goal: load NVS-related classes and call their methods from the debugger."""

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
        _, err, d = self.cmd(1, 7)
        fs, ms, os_, rs, frs = struct.unpack_from('>iiiii', d, 0)
        self.rs = rs
        self.fs = fs
        self.ms = ms
        self.os = os_
        print('IDSizes: ref=%d obj=%d field=%d method=%d' % (rs, os_, fs, ms))

    def all_classes(self):
        _, err, d = self.cmd(1, 3, timeout=30)
        if err: return []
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

    def threads(self):
        """VM.AllThreads (1,4)"""
        _, err, d = self.cmd(1, 4)
        if err: print('Threads err=%d' % err); return []
        n = struct.unpack_from('>I', d, 0)[0]
        off = 4
        tids = []
        for _ in range(n):
            tid = int.from_bytes(d[off:off+self.os], 'big'); off += self.os
            tids.append(tid)
        return tids

    def thread_name(self, tid):
        """ThreadReference.Name (11,1)"""
        data = tid.to_bytes(self.os, 'big')
        _, err, d = self.cmd(11, 1, data)
        if err: return '(err %d)' % err
        sl = struct.unpack_from('>I', d, 0)[0]
        return d[4:4+sl].decode('utf-8', errors='replace')

    def thread_status(self, tid):
        """ThreadReference.Status (11,4)"""
        data = tid.to_bytes(self.os, 'big')
        _, err, d = self.cmd(11, 4, data)
        if err: return -1, -1
        ts = struct.unpack_from('>II', d, 0)
        return ts  # (threadStatus, suspendStatus)

    def suspend_vm(self):
        """VM.Suspend (1,8)"""
        _, err, _ = self.cmd(1, 8)
        return err == 0

    def resume_vm(self):
        """VM.Resume (1,9)"""
        _, err, _ = self.cmd(1, 9)
        return err == 0

    def methods(self, rid):
        data = rid.to_bytes(self.rs, 'big')
        _, err, d = self.cmd(2, 5, data, timeout=15)
        if err: return []
        off = 0
        n = struct.unpack_from('>I', d, off)[0]; off += 4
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

    def invoke_static(self, class_id, thread_id, method_id, args_data=b'',
                       options=0):
        """ClassType.InvokeMethod (3,3)
        args_data: packed argument values (tag + value for each arg)"""
        data = class_id.to_bytes(self.rs, 'big')
        data += thread_id.to_bytes(self.os, 'big')
        data += method_id.to_bytes(self.ms, 'big')
        # args count
        data += struct.pack('>I', 0)  # for now, 0 args
        data += struct.pack('>I', options)  # options
        _, err, d = self.cmd(3, 3, data, timeout=15)
        return err, d

    def create_string(self, s):
        """VM.CreateString (1,14)"""
        sb = s.encode('utf-8')
        data = struct.pack('>I', len(sb)) + sb
        _, err, d = self.cmd(1, 14, data)
        if err: return 0
        return int.from_bytes(d[:self.os], 'big')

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

    # Get threads
    print('\n=== Threads ===')
    tids = c.threads()
    print('Thread count: %d' % len(tids))
    for tid in tids[:20]:
        name = c.thread_name(tid)
        ts, ss = c.thread_status(tid)
        status_names = {1:'RUNNING', 2:'SLEEPING', 3:'MONITOR', 4:'WAIT'}
        susp_names = {0:'NOT_SUSPENDED', 1:'SUSPENDED'}
        print('  0x%08X %s status=%s susp=%s' % (
            tid, name, status_names.get(ts, str(ts)), susp_names.get(ss, str(ss))))

    if not tids:
        print('No threads, cannot invoke')
        sys.exit(1)

    # Get all classes
    classes = c.all_classes()
    print('\nLoaded classes: %d' % len(classes))
    for tag, rid, sig, st in classes:
        print('  0x%08X %s' % (rid, sig))

    # Find java.lang.Class (the class of classes)
    class_class = None
    for tag, rid, sig, st in classes:
        if sig == 'Ljava/lang/Class;':
            class_class = rid
            break

    if class_class:
        print('\nFound java.lang.Class at 0x%08X' % class_class)
        methods = c.methods(class_class)
        print('Class methods:')
        for mid, nm, sg, mb in methods:
            print('  0x%04X %s%s %s%s' % (mid, nm, sg,
                ' STATIC' if mb & 0x08 else '',
                ' NATIVE' if mb & 0x100 else ''))
    else:
        print('\njava.lang.Class not in loaded list')
        print('Trying to suspend VM and find a suitable thread...')

    # Suspend VM
    print('\n=== Suspend VM ===')
    ok = c.suspend_vm()
    print('Suspend: %s' % ('OK' if ok else 'FAILED'))

    # Create a string object "net.rim.device.api.system.PersistentStore"
    print('\n=== Create string ===')
    str_id = c.create_string('net.rim.device.api.system.PersistentStore')
    print('String ID: 0x%08X' % str_id)

    # Check threads after suspend
    for tid in tids[:5]:
        name = c.thread_name(tid)
        ts, ss = c.thread_status(tid)
        print('  0x%08X %s status=%d susp=%d' % (tid, name, ts, ss))

    # Resume VM
    print('\n=== Resume VM ===')
    ok = c.resume_vm()
    print('Resume: %s' % ('OK' if ok else 'FAILED'))

    c.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.')
