#!/usr/bin/env python3 -Iu
"""JDWP client for BB 9900 NVS exploration.
Uses bjdwp bridge to access the JVM via JDWP protocol."""

import socket, struct, sys, time, subprocess, os

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BJDWP = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs/bjdwp'

class JDWPClient:
    def __init__(self, host='127.0.0.1', port=8800):
        self.sock = socket.socket()
        self.sock.settimeout(10)
        self.sock.connect((host, port))
        self.next_id = 1
        self.ref_size = 8
        self.obj_size = 8
        self.frame_size = 8
        self.method_size = 8
        self.field_size = 8

    def handshake(self):
        self.sock.sendall(b'JDWP-Handshake')
        r = self.sock.recv(14)
        assert r == b'JDWP-Handshake', 'Bad handshake: %s' % r
        print('JDWP handshake OK', flush=True)

    def send_cmd(self, cmdset, cmd, data=b''):
        pkt_id = self.next_id
        self.next_id += 1
        length = 11 + len(data)
        hdr = struct.pack('>IIBBB', length, pkt_id, 0, cmdset, cmd)
        self.sock.sendall(hdr + data)
        return pkt_id

    def recv_reply(self, expected_id=None, timeout=10):
        self.sock.settimeout(timeout)
        hdr = b''
        while len(hdr) < 11:
            chunk = self.sock.recv(11 - len(hdr))
            if not chunk: raise ConnectionError('closed')
            hdr += chunk
        length, reply_id, flags, err_code = struct.unpack_from('>IIBB', hdr, 0)
        err = (err_code << 8) if flags == 0 else struct.unpack_from('>H', hdr, 9)[0]
        if flags & 0x80:
            err = struct.unpack_from('>H', hdr, 9)[0]
        remaining = length - 11
        data = b''
        while len(data) < remaining:
            chunk = self.sock.recv(remaining - len(data))
            if not chunk: break
            data += chunk
        return reply_id, err, data

    def id_sizes(self):
        """VM.IDSizes (1,7)"""
        pid = self.send_cmd(1, 7)
        _, err, data = self.recv_reply(pid)
        if err: print('IDSizes error: %d' % err); return
        fs, ms, os_, rs, frs = struct.unpack_from('>iiiii', data, 0)
        self.field_size = fs
        self.method_size = ms
        self.obj_size = os_
        self.ref_size = rs
        self.frame_size = frs
        print('IDSizes: field=%d method=%d obj=%d ref=%d frame=%d' %
              (fs, ms, os_, rs, frs), flush=True)

    def all_classes(self):
        """VM.AllClasses (1,3) — returns list of (tag, refTypeID, signature, status)"""
        pid = self.send_cmd(1, 3)
        _, err, data = self.recv_reply(pid, timeout=30)
        if err:
            print('AllClasses error: %d' % err)
            return []
        off = 0
        count = struct.unpack_from('>I', data, off)[0]; off += 4
        classes = []
        for _ in range(count):
            tag = data[off]; off += 1
            ref_id = int.from_bytes(data[off:off+self.ref_size], 'big'); off += self.ref_size
            sig_len = struct.unpack_from('>I', data, off)[0]; off += 4
            sig = data[off:off+sig_len].decode('utf-8', errors='replace'); off += sig_len
            status = struct.unpack_from('>I', data, off)[0]; off += 4
            classes.append((tag, ref_id, sig, status))
        return classes

    def classes_by_sig(self, signature):
        """VM.ClassesBySignature (1,2)"""
        sig_bytes = signature.encode('utf-8')
        data = struct.pack('>I', len(sig_bytes)) + sig_bytes
        pid = self.send_cmd(1, 2)
        _, err, resp = self.recv_reply(pid)
        if err: return []
        off = 0
        count = struct.unpack_from('>I', resp, off)[0]; off += 4
        results = []
        for _ in range(count):
            tag = resp[off]; off += 1
            ref_id = int.from_bytes(resp[off:off+self.ref_size], 'big'); off += self.ref_size
            status = struct.unpack_from('>I', resp, off)[0]; off += 4
            results.append((tag, ref_id, status))
        return results

    def ref_methods(self, ref_id):
        """ReferenceType.Methods (2,5)"""
        data = ref_id.to_bytes(self.ref_size, 'big')
        pid = self.send_cmd(2, 5, data)
        _, err, resp = self.recv_reply(pid, timeout=15)
        if err:
            print('  Methods error: %d' % err)
            return []
        off = 0
        count = struct.unpack_from('>I', resp, off)[0]; off += 4
        methods = []
        for _ in range(count):
            mid = int.from_bytes(resp[off:off+self.method_size], 'big'); off += self.method_size
            name_len = struct.unpack_from('>I', resp, off)[0]; off += 4
            name = resp[off:off+name_len].decode('utf-8', errors='replace'); off += name_len
            sig_len = struct.unpack_from('>I', resp, off)[0]; off += 4
            sig = resp[off:off+sig_len].decode('utf-8', errors='replace'); off += sig_len
            mod_bits = struct.unpack_from('>I', resp, off)[0]; off += 4
            methods.append((mid, name, sig, mod_bits))
        return methods

    def ref_fields(self, ref_id):
        """ReferenceType.Fields (2,4)"""
        data = ref_id.to_bytes(self.ref_size, 'big')
        pid = self.send_cmd(2, 4, data)
        _, err, resp = self.recv_reply(pid, timeout=15)
        if err:
            print('  Fields error: %d' % err)
            return []
        off = 0
        count = struct.unpack_from('>I', resp, off)[0]; off += 4
        fields = []
        for _ in range(count):
            fid = int.from_bytes(resp[off:off+self.field_size], 'big'); off += self.field_size
            name_len = struct.unpack_from('>I', resp, off)[0]; off += 4
            name = resp[off:off+name_len].decode('utf-8', errors='replace'); off += name_len
            sig_len = struct.unpack_from('>I', resp, off)[0]; off += 4
            sig = resp[off:off+sig_len].decode('utf-8', errors='replace'); off += sig_len
            mod_bits = struct.unpack_from('>I', resp, off)[0]; off += 4
            fields.append((fid, name, sig, mod_bits))
        return fields

    def close(self):
        try: self.sock.close()
        except: pass


# Start bjdwp bridge
env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
proc = subprocess.Popen(
    [BJDWP, '-p', '2a3919d9', '127.0.0.1', '8800'],
    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
print('bjdwp PID=%d' % proc.pid, flush=True)
time.sleep(3)

try:
    client = JDWPClient()
    client.handshake()
    client.id_sizes()

    print('\n=== All Classes ===', flush=True)
    classes = client.all_classes()
    print('Total: %d classes' % len(classes), flush=True)

    # Find NVS/security/signing related classes
    interesting = []
    keywords = ['nvstore', 'nvstor', 'codesign', 'signing', 'trustapp',
                'persistentstore', 'persistentobject', 'runtimestore',
                'codemodule', 'controlledaccess', 'nativeutils', 'flash',
                'bootrom', 'deviceconfig', 'memory', 'applicationpermission',
                'codemodulegroupmanager', 'nativestore', 'deviceinfo',
                'systemproperties', 'nonvolatile']
    for tag, ref_id, sig, status in classes:
        sig_lower = sig.lower()
        for kw in keywords:
            if kw in sig_lower:
                interesting.append((tag, ref_id, sig, status))
                break

    print('\n=== Interesting classes (%d) ===' % len(interesting), flush=True)
    for tag, ref_id, sig, status in interesting:
        print('  [%d] 0x%X %s (status=%d)' % (tag, ref_id, sig, status), flush=True)

    # Get methods and fields for the most interesting ones
    for tag, ref_id, sig, status in interesting[:10]:
        if any(x in sig.lower() for x in ['nvstore', 'nativestore', 'persistentstore',
                                            'codemodule', 'deviceinfo', 'nonvolatile']):
            print('\n--- Methods of %s ---' % sig, flush=True)
            methods = client.ref_methods(ref_id)
            for mid, name, msig, mod in methods:
                static = ' STATIC' if mod & 0x08 else ''
                print('  0x%X %s%s %s' % (mid, name, msig, static), flush=True)

            print('--- Fields of %s ---' % sig, flush=True)
            fields = client.ref_fields(ref_id)
            for fid, name, fsig, mod in fields:
                static = ' STATIC' if mod & 0x08 else ''
                print('  0x%X %s %s%s' % (fid, name, fsig, static), flush=True)

    client.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.', flush=True)
