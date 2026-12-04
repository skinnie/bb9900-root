#!/usr/bin/env python3 -Iu
"""Try loader opcodes on the JL channel with CORRECT packet format.

JL two-packet exchange via brawchannel (Barry strips socket framing):
  Packet 1 (cmd): [cmd u8][unk=0][data_size u16 LE]  — 4 bytes
  Packet 2 (data): [data_size bytes]                   — only if data_size > 0
  Response: same format back
"""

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
    print('brawchannel exited %d: %s' % (proc.returncode, err), flush=True)
    sys.exit(1)

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(('127.0.0.1', PORT))
    print('Connected\n', flush=True)

    def tx(data, label=''):
        s.sendall(data)
        print('TX[%s] %s (%d)' % (label, data.hex(), len(data)), flush=True)

    def rx_all(label='', timeout=5.0, maxbytes=65536):
        s.settimeout(timeout)
        chunks = []
        try:
            while True:
                data = s.recv(maxbytes)
                if not data:
                    print('RX[%s] CLOSED' % label, flush=True)
                    break
                chunks.append(data)
                print('RX[%s] %s (%d)' % (label, data.hex()[:120], len(data)), flush=True)
                s.settimeout(0.5)
        except socket.timeout:
            pass
        except Exception as e:
            print('RX[%s] ERR: %s' % (label, e), flush=True)
        return b''.join(chunks)

    def jl_cmd(cmd, data=b'', label=''):
        """Send JL command (4-byte header + optional data packet)."""
        hdr = struct.pack('<BBH', cmd, 0, len(data))
        tx(hdr, label + '_hdr')
        if data:
            tx(data, label + '_data')

    # JL HELLO
    print('=== JL HELLO (4-byte) ===', flush=True)
    jl_cmd(0x64, label='hello')
    r = rx_all('hello', 5.0)
    if r:
        if len(r) >= 4:
            resp_cmd, resp_unk, resp_sz = struct.unpack_from('<BBH', r, 0)
            print('  Resp: cmd=0x%02X unk=0x%02X data_size=%d' % (resp_cmd, resp_unk, resp_sz), flush=True)
            if resp_cmd == 0x65:
                print('  HELLO_ACK!', flush=True)
            elif resp_cmd == 0x64:
                print('  HELLO (device repeats hello)', flush=True)
                jl_cmd(0x65, label='hello_ack')
                r2 = rx_all('hello2', 3.0)
        else:
            print('  Short resp: %s' % r.hex(), flush=True)

    # SetUnknown1
    print('\n=== SetUnknown1 (0x70) ===', flush=True)
    jl_cmd(0x70, bytes([0x00]), label='setunk1')
    r = rx_all('setunk1', 3.0)
    if r and len(r) >= 4:
        rc, ru, rs = struct.unpack_from('<BBH', r, 0)
        print('  Resp: cmd=0x%02X data_size=%d' % (rc, rs), flush=True)

    # Try loader opcodes
    for opcode, name in [(0x93, 'JAVADIAG_DUMP'), (0x92, 'NvStoreDump'),
                          (0x89, 'RECOVER_FLASH'), (0x7E, 'SAVE_MODULE'),
                          (0x7B, 'FORCE_ERASE'), (0x91, 'RESET_TO_FACTORY'),
                          (0x9A, 'BORK_COMMAND')]:
        print('\n=== 0x%02X (%s) ===' % (opcode, name), flush=True)
        jl_cmd(opcode, label=name)
        r = rx_all(name, 3.0)
        if r:
            if len(r) >= 4:
                rc, ru, rs = struct.unpack_from('<BBH', r, 0)
                resp_names = {0x64: 'ACK', 0x65: 'HELLO_ACK', 0x6F: 'NOT_SUPPORTED',
                              0x00: 'RESET_REPLY'}
                print('  → cmd=0x%02X (%s) data_size=%d' %
                      (rc, resp_names.get(rc, '?'), rs), flush=True)
            if len(r) > 4:
                print('  Extra data: %s' % r[4:].hex()[:80], flush=True)
        else:
            print('  TIMEOUT', flush=True)

    # Also try DeviceInfo (0x6C) to verify protocol works
    print('\n=== DeviceInfo (0x6C) — should work ===', flush=True)
    jl_cmd(0x6C, label='devinfo')
    r = rx_all('devinfo', 5.0)
    if r:
        if len(r) >= 4:
            rc, ru, rs = struct.unpack_from('<BBH', r, 0)
            print('  Resp: cmd=0x%02X data_size=%d' % (rc, rs), flush=True)
            if len(r) > 4:
                info = r[4:]
                print('  Data: %s' % info.hex()[:80], flush=True)
                if len(info) >= 20:
                    hw = struct.unpack_from('>I', info, 12)[0]
                    print('  HW: 0x%08X' % hw, flush=True)

    s.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.', flush=True)
