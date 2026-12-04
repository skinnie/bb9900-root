#!/usr/bin/env python3 -Iu
"""JDWP v5: probe with valid IDs, EventRequest, and RIM extensions."""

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

    classes = c.all_classes()
    print('Loaded: %d classes' % len(classes))
    # Use first real class as test subject
    test_rid = classes[1][1] if len(classes) > 1 else 0
    test_sig = classes[1][2] if len(classes) > 1 else ''
    print('Test class: 0x%08X %s' % (test_rid, test_sig))

    # Test RefType commands with VALID class ID
    print('\n=== ReferenceType commands with valid ID ===')
    ref_cmds = [
        (1, 'Signature'), (2, 'ClassLoader'), (3, 'Modifiers'),
        (4, 'Fields'), (5, 'Methods'), (6, 'GetValues'),
        (7, 'SourceFile'), (8, 'NestedTypes'), (9, 'Status'),
        (10, 'Interfaces'), (11, 'ClassObject'),
    ]
    rid_bytes = test_rid.to_bytes(c.rs, 'big')
    for cmd_id, name in ref_cmds:
        _, err, d = c.cmd(2, cmd_id, rid_bytes)
        if err == -1:
            status = 'TIMEOUT'
        elif err:
            status = 'err=%d' % err
        else:
            status = 'OK(%d bytes)' % len(d)
            if cmd_id == 1 and d:  # Signature
                sl = struct.unpack_from('>I', d, 0)[0]
                status += ' → %s' % d[4:4+sl].decode('utf-8', errors='replace')
            elif cmd_id == 3 and d:  # Modifiers
                status += ' → 0x%08X' % struct.unpack_from('>I', d, 0)[0]
            elif cmd_id == 5 and d:  # Methods
                n = struct.unpack_from('>I', d, 0)[0]
                status += ' → %d methods' % n
            elif cmd_id == 4 and d:  # Fields
                n = struct.unpack_from('>I', d, 0)[0]
                status += ' → %d fields' % n
            elif cmd_id == 9 and d:  # Status
                status += ' → %d' % struct.unpack_from('>I', d, 0)[0]
        print('  Cmd %2d %-15s: %s' % (cmd_id, name, status))

    # EventRequest.Set — try CLASS_PREPARE event (kind=8)
    print('\n=== EventRequest.Set — CLASS_PREPARE ===')
    # EventRequest.Set: eventKind(1) suspendPolicy(1) modifiers(4) [modifier data...]
    # eventKind 8 = CLASS_PREPARE
    # suspendPolicy 0 = NONE, 1 = EVENT_THREAD, 2 = ALL
    # modifiers 0 = no filter
    data = struct.pack('>BBI', 8, 0, 0)  # CLASS_PREPARE, no suspend, no modifiers
    _, err, d = c.cmd(15, 1, data)
    if err == -1:
        print('  TIMEOUT')
    elif err:
        print('  err=%d' % err)
    elif d:
        req_id = struct.unpack_from('>I', d, 0)[0]
        print('  Request ID = %d' % req_id)

    # Try METHOD_ENTRY (kind=40)
    print('\n=== EventRequest.Set — METHOD_ENTRY ===')
    data = struct.pack('>BBI', 40, 0, 0)
    _, err, d = c.cmd(15, 1, data)
    if err == -1:
        print('  TIMEOUT')
    elif err:
        print('  err=%d' % err)
    elif d:
        req_id = struct.unpack_from('>I', d, 0)[0]
        print('  Request ID = %d' % req_id)

    # Try VM_DEATH (kind=99)
    print('\n=== EventRequest.Set — VM_DEATH ===')
    data = struct.pack('>BBI', 99, 0, 0)
    _, err, d = c.cmd(15, 1, data)
    if err == -1:
        print('  TIMEOUT')
    elif err:
        print('  err=%d' % err)
    elif d:
        req_id = struct.unpack_from('>I', d, 0)[0]
        print('  Request ID = %d' % req_id)

    # Probe RIM-specific command sets (128-255)
    print('\n=== Probe RIM-specific command sets (128-200) ===')
    for cs in range(128, 201):
        _, err, d = c.cmd(cs, 1, b'', timeout=3)
        if err == -1:
            continue  # timeout = not supported
        status = 'err=%d' % err if err else 'OK(%d bytes): %s' % (len(d), d[:20].hex() if d else '')
        print('  CmdSet %3d Cmd 1: %s' % (cs, status))

    # Also probe VM commands we haven't tried
    print('\n=== Probe VM commands 1-20 ===')
    vm_cmds = {1:'Version', 2:'ClassesBySig', 3:'AllClasses', 4:'AllThreads',
               5:'TopLevelThreadGroups', 6:'Dispose', 7:'IDSizes', 8:'Suspend',
               9:'Resume', 10:'Exit', 11:'CreateString', 12:'Capabilities',
               13:'ClassPaths', 14:'DisposeObjects', 15:'HoldEvents',
               16:'ReleaseEvents', 17:'CapabilitiesNew', 18:'RedefineClasses',
               19:'SetDefaultStratum', 20:'AllClassesWithGeneric'}
    for cmd_id in range(1, 21):
        if cmd_id in [1, 3, 4, 7]:
            continue  # Already known to work
        _, err, d = c.cmd(1, cmd_id, b'', timeout=3)
        name = vm_cmds.get(cmd_id, '?')
        if err == -1:
            status = 'TIMEOUT'
        elif err:
            status = 'err=%d' % err
        else:
            status = 'OK(%d bytes)' % len(d)
        print('  VM Cmd %2d %-20s: %s' % (cmd_id, name, status))

    c.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.')
