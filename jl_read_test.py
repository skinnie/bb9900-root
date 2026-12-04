#!/usr/bin/env python3 -Iu
"""Read-only JL channel test: HELLO + DeviceInfo + diagnostic read (0x93)."""

import struct, sys, time, socket, subprocess, os

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BARRY_TOOLS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs'
BRAWCHANNEL = os.path.join(BARRY_TOOLS, 'brawchannel')
PORT = 4920

env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
proc = subprocess.Popen(
    [BRAWCHANNEL, '-p', '2a3919d9', '-l', str(PORT), 'RIM_JavaLoader'],
    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
print('brawchannel JL PID=%d' % proc.pid, flush=True)
time.sleep(3)

if proc.poll() is not None:
    err = proc.stderr.read().decode(errors='replace')[:500]
    print('exited %d: %s' % (proc.returncode, err), flush=True)
    sys.exit(1)

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(('127.0.0.1', PORT))
    print('Connected\n', flush=True)

    def tx(data, label=''):
        s.sendall(data)
        print('TX[%s] %s (%d)' % (label, data.hex(), len(data)), flush=True)

    def rx_all(label='', timeout=5.0):
        s.settimeout(timeout)
        chunks = []
        try:
            while True:
                data = s.recv(65536)
                if not data: break
                chunks.append(data)
                print('RX[%s] %s (%d)' % (label, data.hex()[:120], len(data)), flush=True)
                s.settimeout(0.5)
        except socket.timeout: pass
        except Exception as e:
            print('RX[%s] ERR: %s' % (label, e), flush=True)
        return b''.join(chunks)

    def jl_cmd(cmd, data=b'', label=''):
        hdr = struct.pack('<BBH', cmd, 0, len(data))
        tx(hdr, label)
        if data:
            tx(data, label + '_d')

    # HELLO
    print('=== HELLO ===', flush=True)
    jl_cmd(0x64, label='hello')
    r = rx_all('hello', 5.0)
    if r and len(r) >= 4:
        rc, ru, rs = struct.unpack_from('<BBH', r, 0)
        print('  cmd=0x%02X size=%d' % (rc, rs), flush=True)
        if rc == 0x64:
            print('  Device sent HELLO, responding with ACK...', flush=True)
            jl_cmd(0x65, label='ack')
            r2 = rx_all('ack', 3.0)
    elif r:
        print('  Short: %s' % r.hex(), flush=True)
    else:
        print('  No response', flush=True)

    # SetUnknown1
    print('\n=== SetUnknown1 ===', flush=True)
    jl_cmd(0x70, bytes([0x00]), label='set70')
    r = rx_all('set70', 3.0)
    if r and len(r) >= 4:
        rc, ru, rs = struct.unpack_from('<BBH', r, 0)
        print('  cmd=0x%02X size=%d' % (rc, rs), flush=True)

    # DeviceInfo (0x6C) — known working
    print('\n=== DeviceInfo (0x6C) ===', flush=True)
    jl_cmd(0x6C, label='info')
    r = rx_all('info', 5.0)
    if r and len(r) >= 4:
        rc, ru, rs = struct.unpack_from('<BBH', r, 0)
        print('  cmd=0x%02X size=%d' % (rc, rs), flush=True)
        if len(r) > 4:
            print('  data: %s' % r[4:].hex()[:80], flush=True)

    # Diagnostic dump read (0x93) — read-only NVS diagnostic
    print('\n=== Diagnostic read (0x93) ===', flush=True)
    jl_cmd(0x93, label='diag')
    r = rx_all('diag', 5.0)
    if r and len(r) >= 4:
        rc, ru, rs = struct.unpack_from('<BBH', r, 0)
        resp_names = {0x64:'ACK', 0x6F:'NOT_SUPPORTED'}
        print('  cmd=0x%02X (%s) size=%d' % (rc, resp_names.get(rc, '?'), rs), flush=True)
    elif r:
        print('  data: %s' % r.hex()[:80], flush=True)
    else:
        print('  TIMEOUT', flush=True)

    # Also try 0x92 (NvStoreDump — gated read)
    print('\n=== NVS read (0x92) ===', flush=True)
    jl_cmd(0x92, label='nvs')
    r = rx_all('nvs', 5.0)
    if r and len(r) >= 4:
        rc, ru, rs = struct.unpack_from('<BBH', r, 0)
        resp_names = {0x64:'ACK', 0x6F:'NOT_SUPPORTED'}
        print('  cmd=0x%02X (%s) size=%d' % (rc, resp_names.get(rc, '?'), rs), flush=True)
    elif r:
        print('  data: %s' % r.hex()[:80], flush=True)
    else:
        print('  TIMEOUT', flush=True)

    s.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.', flush=True)
