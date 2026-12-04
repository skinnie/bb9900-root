#!/usr/bin/env python3 -Iu
"""
BB 9900 BbDevMgr via brawchannel — tries CHANNEL_OPEN on the DATA socket.

CRITICAL DISCOVERY: opcode 0x03 on Barry socket 0 = SB_COMMAND_RESET.
Previous "CHANNEL_OPEN" attempts crashed the device because they hit socket 0.
brawchannel opens a named channel and bridges the DATA socket to TCP.
So our BbDevMgr packets go on the data socket, not socket 0.

This script tries BbDevMgr CHANNEL_OPEN via brawchannel on multiple channel modes.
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
        print('  TLV type=%d len=%d val=%s' % (type_id, data_len, value.hex()[:80]), flush=True)


def tx(sock, data, label=''):
    sock.sendall(data)
    print('TX[%s] %s (%d)' % (label, data.hex()[:120], len(data)), flush=True)

def rx(sock, label='', timeout=5.0):
    sock.settimeout(timeout)
    try:
        data = sock.recv(65536)
        if not data:
            print('RX[%s] CLOSED' % label, flush=True)
            return None
        print('RX[%s] %s (%d)' % (label, data.hex()[:120], len(data)), flush=True)
        return data
    except socket.timeout:
        print('RX[%s] TIMEOUT' % label, flush=True)
        return None
    except Exception as e:
        print('RX[%s] ERR: %s' % (label, e), flush=True)
        return None

def rx_multi(sock, label='', timeout=5.0, n=10):
    res = []
    for i in range(n):
        r = rx(sock, '%s-%d' % (label, i), timeout if i == 0 else 1.5)
        if r is None: break
        res.append(r)
    return res


def bbdevmgr_pkt(cmd, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total, cmd, channel_id, flags, seq) + payload


def try_mode(mode_name, log_path=None):
    """Open brawchannel with given mode, send BbDevMgr packets on data socket."""
    print('\n' + '='*60, flush=True)
    print('MODE: %s' % mode_name, flush=True)
    print('='*60, flush=True)

    env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
    stderr_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/braw_stderr_%s.log' % mode_name.replace(' ', '_')
    stderr_f = open(stderr_path, 'w')

    proc = subprocess.Popen(
        [BRAWCHANNEL, '-v', '-p', '2a3919d9', '-l', str(PORT), mode_name],
        env=env, stdout=subprocess.PIPE, stderr=stderr_f,
    )
    print('brawchannel PID=%d stderr→%s' % (proc.pid, stderr_path), flush=True)
    time.sleep(3)

    if proc.poll() is not None:
        stderr_f.close()
        with open(stderr_path) as f:
            err = f.read()[:800]
        print('brawchannel exited %d: %s' % (proc.returncode, err), flush=True)
        return False

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(('127.0.0.1', PORT))
        print('Connected to brawchannel TCP', flush=True)

        seq = 0

        # Test 1: Send raw BbDevMgr INFO_REQUEST (0x01) — should return INFO_REPLY
        print('\n--- INFO_REQUEST ---', flush=True)
        tx(s, bbdevmgr_pkt(0x01, channel_id=0, flags=0, seq=seq), 'info')
        seq += 1
        responses = rx_multi(s, 'info', 5.0, 3)
        got_info = False
        for r in responses:
            if len(r) >= 5 and r[3] == 0x02:  # INFO_REPLY at byte 3 (cmd in header)
                print('  INFO_REPLY received!', flush=True)
                got_info = True

        # Test 2: Send raw BbDevMgr CHANNEL_OPEN (0x03) — the critical test
        # On socket 0 this was SB_COMMAND_RESET (crash).
        # On the data socket it should be BbDevMgr CHANNEL_OPEN.
        print('\n--- CHANNEL_OPEN (ch=0xFF) ---', flush=True)
        tx(s, bbdevmgr_pkt(0x03, channel_id=0xFF, flags=0, seq=seq), 'ch_open')
        seq += 1
        responses = rx_multi(s, 'ch_open', 5.0, 5)

        auth_found = False
        for r in responses:
            if len(r) < 8: continue
            # Parse BbDevMgr channel packet header
            _, _, total, cmd, ch_id, fl, sq = struct.unpack_from('<BBHBBBB', r)
            name = CH_NAMES.get(cmd, '0x%02X' % cmd)
            payload = r[8:]
            print('  CH: %s ch=%d payload=%dB' % (name, ch_id, len(payload)), flush=True)

            if cmd == 0x0A:  # AUTH_CHALLENGE
                print('\n*** AUTH CHALLENGE! ***', flush=True)
                print('  Data: %s' % payload.hex(), flush=True)
                if len(payload) >= 4:
                    l1 = struct.unpack_from('<H', payload, 0)[0]
                    l2 = struct.unpack_from('<H', payload, 2)[0]
                    print('  Challenge len1=%d len2=%d' % (l1, l2), flush=True)
                    section1 = payload[4:4+l1]
                    print('  Section1 TLV:', flush=True)
                    dump_tlv(section1)
                    nonce = find_tlv(section1, 2)
                else:
                    dump_tlv(payload)
                    nonce = find_tlv(payload, 2)
                if nonce:
                    print('  RC4 nonce: %s' % nonce.hex(), flush=True)
                    auth_found = True
                    return do_auth(s, nonce, ch_id, seq, log_path, payload)
            elif cmd == 0x15:  # AUTH_CHALLENGE2
                print('\n*** AUTH CHALLENGE 2! ***', flush=True)
                auth_found = True
            elif cmd == 0x06:  # OPEN_READY
                print('\n*** NO AUTH REQUIRED! ***', flush=True)
                auth_found = True
                return do_javadiag(s, ch_id, seq, None, None, log_path)
            elif cmd == 0x04:  # OPEN_ACK
                print('  Open ACK (waiting for challenge...)', flush=True)
            elif cmd == 0x05:  # OPEN_NAK
                print('  Open NAK', flush=True)

        if not auth_found:
            # Try alternate channel IDs
            for alt in [0, 1, 2, 3]:
                print('\n--- CHANNEL_OPEN (ch=%d) ---' % alt, flush=True)
                tx(s, bbdevmgr_pkt(0x03, channel_id=alt, flags=0, seq=seq), 'ch%d' % alt)
                seq += 1
                responses = rx_multi(s, 'ch%d' % alt, 3.0, 3)
                for r in responses:
                    if len(r) >= 8:
                        cmd = r[3 + 1]  # cmd at offset 4 in BbDevMgr header
                        if cmd in (0x0A, 0x15, 0x06):
                            print('  GOT AUTH/READY on ch=%d!' % alt, flush=True)
                            auth_found = True

        # Test 3: Also try sending without BbDevMgr header — raw opcode bytes
        # (how it worked on socket 0 previously)
        if not auth_found:
            print('\n--- Raw opcode test (bare bytes) ---', flush=True)
            tx(s, bytes([0x01]), 'raw_info')
            r = rx(s, 'raw_info', 3.0)
            if r:
                print('  Raw INFO response: %s' % r.hex(), flush=True)
            tx(s, bytes([0x03, 0xFF]), 'raw_open')
            r = rx(s, 'raw_open', 3.0)
            if r:
                print('  Raw OPEN response: %s' % r.hex(), flush=True)

        s.close()
        return auth_found

    finally:
        try:
            proc.terminate()
            proc.wait(5)
        except:
            try: proc.kill()
            except: pass
        stderr_f.close()
        try:
            with open(stderr_path) as f:
                err = f.read()
            if err.strip():
                print('\nbrawchannel stderr:\n%s' % err[:1000], flush=True)
        except: pass


def do_auth(sock, nonce, ch_id, seq, log_path, challenge_payload=None):
    """Complete BbDevMgr auth using the documented response format.

    Auth response format (from BbDevMgr.exe RE):
      [0:2] = u16 LE: len1 + len2 + 4 (total)
      [2:4] = u16 LE: len1 (from challenge)
      [4:6] = u16 LE: len2 (from challenge)
      [6:6+len1+len2] = RC4_encrypt(challenge_data)

    Challenge payload format:
      [0:2] = u16 LE: len1
      [2:4] = u16 LE: len2
      [4:4+len1] = section 1 (TLV, contains nonce at type=2)
      [4+len1:4+len1+len2] = section 2
    """
    print('\n--- AUTH RESPONSE ---', flush=True)

    cipher_tx = RC4(nonce)
    cipher_rx = RC4(nonce)

    if challenge_payload and len(challenge_payload) >= 4:
        len1 = struct.unpack_from('<H', challenge_payload, 0)[0]
        len2 = struct.unpack_from('<H', challenge_payload, 2)[0]
        challenge_data = challenge_payload[4:4+len1+len2]
        print('  Challenge: len1=%d len2=%d data=%dB' % (len1, len2, len(challenge_data)), flush=True)
        encrypted = cipher_tx.encrypt(challenge_data)
        total = len1 + len2 + 4
        auth_payload = struct.pack('<HHH', total, len1, len2) + encrypted
    else:
        print('  No structured challenge, sending nonce-only fallback', flush=True)
        encrypted = cipher_tx.encrypt(nonce)
        auth_payload = bytes([len(encrypted), 0x02]) + encrypted

    tx(sock, bbdevmgr_pkt(0x0B, channel_id=ch_id, flags=0, seq=seq, payload=auth_payload), 'auth')
    seq += 1

    for i in range(5):
        r = rx(sock, 'auth_%d' % i, 5.0)
        if r is None: break
        if len(r) >= 8:
            _, _, total, cmd, ch2, fl, sq = struct.unpack_from('<BBHBBBB', r)
            name = CH_NAMES.get(cmd, '0x%02X' % cmd)
            print('  Auth: %s' % name, flush=True)
            if cmd == 0x0C:
                print('\n*** AUTH SUCCESS! ***', flush=True)
                return do_javadiag(sock, ch_id, seq, cipher_tx, cipher_rx, log_path)
            elif cmd == 0x0D:
                print('\n*** AUTH FAILED ***', flush=True)
                cipher_tx2 = RC4(nonce)
                cipher_rx2 = RC4(nonce)
                if challenge_payload and len(challenge_payload) >= 4:
                    encrypted2 = cipher_tx2.encrypt(challenge_data)
                    auth_payload2 = struct.pack('<HHH', total, len1, len2) + encrypted2
                else:
                    encrypted2 = cipher_tx2.encrypt(nonce)
                    auth_payload2 = bytes([len(encrypted2), 0x02]) + encrypted2
                tx(sock, bbdevmgr_pkt(0x11, channel_id=ch_id, flags=0, seq=seq, payload=auth_payload2), 'noui')
                seq += 1
                r2 = rx(sock, 'noui', 5.0)
                if r2 and len(r2) >= 8 and r2[4] == 0x0C:
                    print('*** AUTH SUCCESS via NO_UI! ***', flush=True)
                    return do_javadiag(sock, ch_id, seq, cipher_tx2, cipher_rx2, log_path)
                return False
    return False


def do_javadiag(sock, ch_id, seq, cipher_tx, cipher_rx, log_path):
    """Send JAVADIAG_DUMP 0x93 (ungated) and attempt NVS read/write."""
    print('\n--- JAVADIAG_DUMP 0x93 (bypasses gatekeeper) ---', flush=True)

    jd_cmd = bytes([0x93])
    if cipher_tx:
        jd_cmd = cipher_tx.encrypt(jd_cmd)
    tx(sock, bbdevmgr_pkt(0x14, channel_id=ch_id, flags=0, seq=seq, payload=jd_cmd), 'jd93')
    seq += 1

    r = rx(sock, 'jd_ack', 5.0)
    if r is None:
        print('No response to JAVADIAG', flush=True)
        return False

    if cipher_rx and len(r) > 8:
        dec = cipher_rx.decrypt(r[8:])
        print('  JD dec: %s' % dec.hex(), flush=True)
    elif len(r) > 8:
        print('  JD raw: %s' % r[8:].hex(), flush=True)

    # Sub-command 0x00 = NVS READ
    print('\n--- NVS READ (sub-cmd 0x00) ---', flush=True)
    rd_cmd = bytes([0x00])
    if cipher_tx:
        rd_cmd = cipher_tx.encrypt(rd_cmd)
    tx(sock, bbdevmgr_pkt(0x14, channel_id=ch_id, flags=0, seq=seq, payload=rd_cmd), 'nvs_rd')
    seq += 1

    nvs_data = bytearray()
    for j in range(500):
        r = rx(sock, 'nvs_%d' % j, 10.0)
        if r is None: break
        chunk = r[8:] if len(r) > 8 else r
        if cipher_rx:
            chunk = cipher_rx.decrypt(chunk)
        nvs_data.extend(chunk)
        print('  chunk%d (%dB): %s%s' % (j, len(chunk), chunk[:32].hex(), '...' if len(chunk) > 32 else ''), flush=True)
        if chunk and chunk[0] == 0x7A:
            print('  Done signal', flush=True)
            break

    if nvs_data:
        dp = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_braw_dump.bin'
        with open(dp, 'wb') as f:
            f.write(nvs_data)
        print('Saved %dB to nvs_braw_dump.bin' % len(nvs_data), flush=True)

        for off in range(len(nvs_data) - 4):
            if nvs_data[off] == 0x32 and nvs_data[off+1] == 0x00:
                print('  PROP 0x32 at %d: %s' % (off, nvs_data[off:off+16].hex()), flush=True)

    # Sub-command 0x7A = DONE
    done_cmd = bytes([0x7A])
    if cipher_tx:
        done_cmd = cipher_tx.encrypt(done_cmd)
    tx(sock, bbdevmgr_pkt(0x14, channel_id=ch_id, flags=0, seq=seq, payload=done_cmd), 'done')
    rx(sock, 'done', 3.0)
    return True


if __name__ == '__main__':
    modes = sys.argv[1:] if len(sys.argv) > 1 else ['RIM Bypass']
    if modes == ['all']:
        modes = ['RIM Bypass', 'RIM_JavaLoader', 'RIM Desktop', 'RIM_JVMDebug']

    for mode in modes:
        log = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/braw_%s.log' % mode.replace(' ', '_')
        try:
            result = try_mode(mode, log)
            if result:
                print('\n*** SUCCESS on mode "%s"! ***' % mode, flush=True)
                break
        except Exception as e:
            print('Exception on mode "%s": %s' % (mode, e), flush=True)
        time.sleep(2)

    print('\nDone.', flush=True)
