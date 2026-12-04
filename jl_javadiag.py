#!/usr/bin/env python3 -Iu
"""Try JAVADIAG_DUMP (0x93) on the JavaLoader channel.
0x92 (NvStoreDump) returned 0x6F on JL.
0x93 is different: it bypasses the gatekeeper. Worth a shot."""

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
        print('TX[%s] %s (%d)' % (label, data.hex()[:80], len(data)), flush=True)

    def rx(label='', timeout=5.0):
        s.settimeout(timeout)
        try:
            data = s.recv(65536)
            if not data:
                print('RX[%s] CLOSED' % label, flush=True)
                return None
            print('RX[%s] %s (%d)' % (label, data.hex()[:120], len(data)), flush=True)
            return data
        except socket.timeout:
            print('RX[%s] TIMEOUT' % label, flush=True)
            return None

    # JL HELLO handshake
    print('=== JL HELLO ===', flush=True)
    tx(bytes([0x64]), 'hello')
    r = rx('hello_ack', 5.0)
    if r and len(r) >= 1:
        print('  Response: 0x%02X (%s)' % (r[0], {0x65:'HELLO_ACK', 0x64:'HELLO'}.get(r[0], '?')), flush=True)
    else:
        print('  No HELLO response', flush=True)
        sys.exit(1)

    # SetUnknown1 (0x70, data=0x00)
    print('\n=== SetUnknown1 ===', flush=True)
    tx(bytes([0x70, 0x00, 0x00, 0x01]), 'setunk1')
    r = rx('setunk1_ack', 3.0)

    # Try opcodes
    for opcode in [0x93, 0x92, 0x89, 0x7E, 0x7B]:
        names = {0x93:'JAVADIAG_DUMP', 0x92:'NvStoreDump', 0x89:'RECOVER_FLASH',
                 0x7E:'SAVE_MODULE', 0x7B:'FORCE_ERASE'}
        name = names.get(opcode, '0x%02X' % opcode)
        print('\n=== Opcode 0x%02X (%s) ===' % (opcode, name), flush=True)

        # JL two-packet format: packet 1 = [cmd u8][unk=0][data_size u16 LE]
        pkt1 = struct.pack('<BBHH', opcode, 0, 4, 0)
        tx(pkt1[:4], '%s_cmd' % name)
        r = rx('%s_r1' % name, 3.0)
        if r:
            if len(r) >= 1:
                resp_code = r[0]
                resp_names = {0x64:'ACK', 0x65:'HELLO_ACK', 0x6F:'NOT_SUPPORTED',
                              0x00:'RESET', 0x02:'INFO_REPLY'}
                print('  → 0x%02X (%s)' % (resp_code, resp_names.get(resp_code, '?')), flush=True)
            # Read more
            r2 = rx('%s_r2' % name, 2.0)
        else:
            print('  No response', flush=True)

    s.close()

finally:
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.', flush=True)
