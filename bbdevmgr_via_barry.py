#!/usr/bin/env python3 -Iu
"""
BB 9900 BbDevMgr auth + NVS root tool — using brawchannel as USB transport.

brawchannel opens a RawChannel through Barry's proven USB stack.
We connect via TCP and send/receive BbDevMgr channel protocol packets.

brawchannel handles: USB init, endpoint probing, ClearHalt, Intro,
SelectMode, OpenSocket — all the stuff that fails with PyUSB.

We handle: BbDevMgr CHANNEL_OPEN, auth (RC4 with e=1 nonce), JAVADIAG.
"""
import struct, sys, time, socket, subprocess, os, signal

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BARRY_TOOLS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs'
BRAWCHANNEL = os.path.join(BARRY_TOOLS, 'brawchannel')
PORT = 4919

class RC4:
    def __init__(self, key):
        self.S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.S[i] + key[i % len(key)]) & 0xFF
            self.S[i], self.S[j] = self.S[j], self.S[i]
        self.i = self.j = 0
    def encrypt(self, data):
        out = bytearray(len(data))
        for k in range(len(data)):
            self.i = (self.i + 1) & 0xFF
            self.j = (self.j + self.S[self.i]) & 0xFF
            self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]
            out[k] = data[k] ^ self.S[(self.S[self.i] + self.S[self.j]) & 0xFF]
        return bytes(out)
    decrypt = encrypt


# BbDevMgr channel protocol opcodes
CH_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQ', 0x02: 'INFO_REPLY',
    0x03: 'OPEN_REQ', 0x04: 'OPEN_ACK', 0x05: 'OPEN_NAK', 0x06: 'OPEN_READY',
    0x0A: 'AUTH_CHAL', 0x0B: 'AUTH_RESP', 0x0C: 'AUTH_OK', 0x0D: 'AUTH_FAIL',
    0x11: 'AUTH_RESP_NOUI', 0x12: 'QINFO_REQ', 0x13: 'QINFO_REPLY',
    0x14: 'LARGE_MSG', 0x15: 'AUTH_CHAL2', 0x1C: 'AUTH_RESP2',
}


def read_varint(data, offset):
    val = 0; shift = 0
    while offset < len(data) and shift < 32:
        b = data[offset]; offset += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80): return val, offset
        shift += 7
    return None, offset


def find_tlv(data, target_type):
    offset = 0
    while offset < len(data):
        data_len, offset = read_varint(data, offset)
        if data_len is None: return None
        type_id, offset = read_varint(data, offset)
        if type_id is None: return None
        if type_id == target_type:
            if offset + data_len <= len(data):
                return data[offset:offset + data_len]
            return None
        offset += data_len
    return None


def dump_tlv(data):
    offset = 0
    while offset < len(data):
        data_len, offset = read_varint(data, offset)
        if data_len is None: break
        type_id, offset = read_varint(data, offset)
        if type_id is None: break
        value = data[offset:offset + data_len]
        offset += data_len
        print('  TLV type=%d len=%d val=%s' % (type_id, data_len, value.hex()), flush=True)


def bbdevmgr_pkt(cmd, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total, cmd, channel_id, flags, seq) + payload


def tx(sock, data, label=''):
    sock.sendall(data)
    print('TX[%s] %s (%d)' % (label, data.hex(), len(data)), flush=True)


def rx(sock, label='', timeout=5.0):
    sock.settimeout(timeout)
    try:
        data = sock.recv(65536)
        if not data:
            print('RX[%s] CONNECTION_CLOSED' % label, flush=True)
            return None
        print('RX[%s] %s (%d)' % (label, data.hex(), len(data)), flush=True)
        return data
    except socket.timeout:
        print('RX[%s] TIMEOUT' % label, flush=True)
        return None
    except Exception as e:
        print('RX[%s] ERROR: %s' % (label, e), flush=True)
        return None


def rx_multi(sock, label='', timeout=5.0, n=10):
    res = []
    for i in range(n):
        r = rx(sock, '%s-%d' % (label, i), timeout if i == 0 else 1.0)
        if r is None: break
        res.append(r)
    return res


# =========================================================================
# Start brawchannel as TCP server
# =========================================================================

print('Starting brawchannel on port %d...' % PORT, flush=True)
env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
proc = subprocess.Popen(
    [BRAWCHANNEL, '-v', '-p', '2a3919d9', '-l', str(PORT), 'RIM Bypass'],
    env=env,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
# Save PID for cleanup
print('brawchannel PID=%d' % proc.pid, flush=True)

# Wait for it to start listening
time.sleep(3)

# Check if it's still running
if proc.poll() is not None:
    out = proc.stdout.read()
    err = proc.stderr.read()
    print('brawchannel exited %d' % proc.returncode, flush=True)
    print('stdout: %s' % out.decode(errors='replace')[:500], flush=True)
    print('stderr: %s' % err.decode(errors='replace')[:500], flush=True)
    sys.exit(1)

try:
    # Connect to brawchannel
    print('Connecting to localhost:%d...' % PORT, flush=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(('127.0.0.1', PORT))
    print('Connected!\n', flush=True)

    # At this point, brawchannel has already done:
    # - Barry probe (USB init, endpoint detection, ClearHalt)
    # - SelectMode "RIM Bypass"
    # - OpenSocket
    # We're on the data socket. Send BbDevMgr channel protocol directly.

    seq = 0

    # Step 1: CHANNEL_OPEN (cmd=0x03, channel_id=0xFF, no payload)
    print('=== CHANNEL_OPEN ===', flush=True)
    tx(s, bbdevmgr_pkt(0x03, channel_id=0xFF, flags=0, seq=seq), 'ch_open')
    seq += 1
    responses = rx_multi(s, 'ch_open', 5.0)

    if not responses:
        print('No response to CHANNEL_OPEN', flush=True)
        sys.exit(1)

    # Parse responses - look for AUTH_CHALLENGE (0x0A) or OPEN_ACK (0x04)
    nonce = None
    auth_channel = 0xFF
    for resp in responses:
        if len(resp) < 8: continue
        cmd = resp[4]
        ch_id = resp[5]
        name = CH_NAMES.get(cmd, '0x%02X' % cmd)
        print('  Response: %s ch=%d' % (name, ch_id), flush=True)

        if cmd == 0x04:  # OPEN_ACK
            auth_channel = ch_id
            print('  Channel opened: %d' % ch_id, flush=True)

        if cmd == 0x0A:  # AUTH_CHALLENGE
            challenge_data = resp[8:]
            print('  AUTH_CHALLENGE data: %s' % challenge_data.hex(), flush=True)
            dump_tlv(challenge_data)
            nonce = find_tlv(challenge_data, 2)
            if nonce:
                print('\n  RC4 nonce (TLV type=2): %s' % nonce.hex(), flush=True)

    if nonce is None:
        print('\nNo nonce found in challenge. Trying INFO_REQUEST instead...', flush=True)
        # Maybe we need to send INFO_REQUEST first
        tx(s, bbdevmgr_pkt(0x01, channel_id=0xFF, flags=0, seq=seq), 'info')
        seq += 1
        info_resp = rx_multi(s, 'info', 5.0)
        for r in info_resp:
            if len(r) >= 8:
                print('  INFO resp: cmd=0x%02X %s' % (r[4], r.hex()), flush=True)
        sys.exit(1)

    # Step 2: AUTH_RESPONSE
    # RC4 key = nonce (RSA e=1 is a no-op)
    print('\n=== AUTH_RESPONSE ===', flush=True)
    send_cipher = RC4(nonce)
    recv_cipher = RC4(nonce)

    # Build auth response with encrypted nonce
    encrypted = send_cipher.encrypt(nonce)
    # TLV: [data_len varint][type varint][data]
    # Type 2, length = len(encrypted)
    auth_payload = bytes([len(encrypted), 0x02]) + encrypted
    tx(s, bbdevmgr_pkt(0x0B, channel_id=auth_channel, flags=0, seq=seq, payload=auth_payload), 'auth_resp')
    seq += 1
    auth_result = rx_multi(s, 'auth', 10.0)

    authenticated = False
    for resp in auth_result:
        if len(resp) < 5: continue
        cmd = resp[4]
        name = CH_NAMES.get(cmd, '0x%02X' % cmd)
        print('  Auth result: %s = %s' % (name, resp.hex()), flush=True)
        if cmd == 0x0C:  # AUTH_SUCCESS
            authenticated = True
            print('\n*** AUTHENTICATED! ***\n', flush=True)
        elif cmd == 0x0D:  # AUTH_FAILURE
            print('\n*** AUTH FAILED ***', flush=True)

    if not authenticated:
        # Try AUTH_RESP_NO_UI (0x11) variant
        print('Trying AUTH_RESP_NO_UI...', flush=True)
        send_cipher2 = RC4(nonce)
        encrypted2 = send_cipher2.encrypt(nonce)
        auth_payload2 = bytes([len(encrypted2), 0x02]) + encrypted2
        tx(s, bbdevmgr_pkt(0x11, channel_id=auth_channel, flags=0, seq=seq, payload=auth_payload2), 'auth_noui')
        seq += 1
        auth_result2 = rx_multi(s, 'auth2', 10.0)
        for resp in auth_result2:
            if len(resp) >= 5:
                cmd = resp[4]
                name = CH_NAMES.get(cmd, '0x%02X' % cmd)
                print('  Auth2 result: %s = %s' % (name, resp.hex()), flush=True)
                if cmd == 0x0C:
                    authenticated = True
                    print('\n*** AUTHENTICATED via NO_UI! ***\n', flush=True)

    if not authenticated:
        print('Authentication failed. Dumping all received data.', flush=True)
        sys.exit(1)

    # Step 3: JAVADIAG_DUMP (0x93) - ungated NVS access
    print('=== JAVADIAG_DUMP 0x93 ===', flush=True)
    # Send JAVADIAG init: command 0x93
    jd_pkt = struct.pack('<BBHBBBB', 0, 0, 9, 0x14, auth_channel, 0, seq) + bytes([0x93])
    tx(s, jd_pkt, 'jd_init')
    seq += 1
    jd_resp = rx_multi(s, 'jd', 10.0)

    for resp in jd_resp:
        print('  JD resp: %s' % resp.hex(), flush=True)

    # Sub-command 0x00 = NVS READ
    print('\n=== NVS READ (sub-cmd 0x00) ===', flush=True)
    nvs_read_pkt = struct.pack('<BBHBBBB', 0, 0, 9, 0x14, auth_channel, 0, seq) + bytes([0x00])
    tx(s, nvs_read_pkt, 'nvs_read')
    seq += 1

    # Collect NVS dump chunks
    nvs_data = bytearray()
    for i in range(1000):
        chunk = rx(s, 'nvs_%d' % i, 10.0)
        if chunk is None: break
        nvs_data.extend(chunk)
        # Check for sub-cmd 0x7A (done)
        if b'\x7a' in chunk[-4:]:
            print('NVS dump complete signal received', flush=True)
            break

    if nvs_data:
        with open('nvs_dump.bin', 'wb') as f:
            f.write(nvs_data)
        print('\nSaved %d bytes to nvs_dump.bin' % len(nvs_data), flush=True)

        # Scan for property 0x32
        for i in range(len(nvs_data) - 1):
            if nvs_data[i] == 0x32 and i > 0:
                ctx = nvs_data[max(0, i-8):i+8]
                print('  Prop 0x32 candidate at offset %d: %s' % (i, ctx.hex()), flush=True)

    s.close()

finally:
    # Clean up brawchannel
    try:
        proc.terminate()
        proc.wait(5)
    except:
        try: proc.kill()
        except: pass

print('\nDone.', flush=True)
