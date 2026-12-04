#!/usr/bin/env python3 -Iu
"""
Two-phase approach:
  Phase 1: ctypes libusb control transfers ONLY (no bulk, no claim)
  Phase 2: brawchannel for bulk I/O (Barry handles USB correctly)

The key insight: PyUSB's set_configuration + claim_interface crashes the device.
Barry doesn't do that — it uses a different init sequence that works.
So we do control transfers via raw libusb (no claim needed for EP0),
then let Barry handle the bulk I/O.
"""

import ctypes, ctypes.util, struct, sys, time, socket, subprocess, os

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BARRY_TOOLS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs'
BRAWCHANNEL = os.path.join(BARRY_TOOLS, 'brawchannel')
PORT = 4919
skip_ctrl = '--no-ctrl' in sys.argv

# ===== Phase 1: Control transfers via ctypes libusb =====

lib = ctypes.CDLL(ctypes.util.find_library('usb-1.0'))

class libusb_device_handle(ctypes.Structure): pass
handle_p = ctypes.POINTER(libusb_device_handle)

lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
lib.libusb_init.restype = ctypes.c_int
lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
lib.libusb_open_device_with_vid_pid.restype = ctypes.POINTER(libusb_device_handle)
lib.libusb_control_transfer.argtypes = [
    ctypes.POINTER(libusb_device_handle), ctypes.c_uint8, ctypes.c_uint8,
    ctypes.c_uint16, ctypes.c_uint16, ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint
]
lib.libusb_control_transfer.restype = ctypes.c_int
lib.libusb_close.argtypes = [ctypes.POINTER(libusb_device_handle)]
lib.libusb_close.restype = None
lib.libusb_exit.argtypes = [ctypes.c_void_p]
lib.libusb_exit.restype = None

def ctrl_in(h, bRequest, wValue=0, wIndex=0, length=2):
    buf = ctypes.create_string_buffer(length)
    r = lib.libusb_control_transfer(h, 0xA1, bRequest, wValue, wIndex, buf, length, 3000)
    if r >= 0:
        data = bytes(buf[:r])
        print('  CTRL_IN 0x%02X wV=%d wI=%d → %s' % (bRequest, wValue, wIndex, data.hex()), flush=True)
        return data
    else:
        print('  CTRL_IN 0x%02X FAILED: %d' % (bRequest, r), flush=True)
        return None

def ctrl_out(h, bRequest, wValue=0, wIndex=0):
    r = lib.libusb_control_transfer(h, 0x21, bRequest, wValue, wIndex, None, 0, 3000)
    if r >= 0:
        print('  CTRL_OUT 0x%02X wV=%d → OK' % (bRequest, wValue), flush=True)
    else:
        print('  CTRL_OUT 0x%02X wV=%d → FAIL(%d)' % (bRequest, wValue, r), flush=True)

if not skip_ctrl:
    print('=== Phase 1: USB Control Transfers (no bulk, no claim) ===', flush=True)
    ctx = ctypes.c_void_p()
    lib.libusb_init(ctypes.byref(ctx))
    h = lib.libusb_open_device_with_vid_pid(ctx, 0x0FCA, 0x8004)
    if not h:
        print('No device at 0fca:8004')
        sys.exit(1)
    print('Device opened (control only)\n', flush=True)

    ctrl_in(h, 0xA5, wIndex=1, length=2)
    ctrl_in(h, 0xA8, length=17)
    ctrl_in(h, 0xA9, length=2)

    print('\n--- Configure pipe 0 (\\MAIN) ---', flush=True)
    ctrl_out(h, 0xA2, wValue=1)
    ctrl_out(h, 0xA4, wValue=1)
    ctrl_in(h, 0xA9, length=2)
    ctrl_in(h, 0xB1, wValue=0, length=8)

    lib.libusb_close(h)
    lib.libusb_exit(ctx)
    print('\nControl transfers done. Device NOT crashed.\n', flush=True)
    time.sleep(1)
else:
    print('=== Skipping Phase 1 (--no-ctrl) ===\n', flush=True)

# ===== Phase 2: brawchannel for BbDevMgr =====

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


def try_braw_mode(mode_name):
    """Open brawchannel, send BbDevMgr CHANNEL_OPEN on data socket."""
    print('\n' + '='*60, flush=True)
    print('BRAWCHANNEL MODE: %s' % mode_name, flush=True)
    print('='*60, flush=True)

    env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
    proc = subprocess.Popen(
        [BRAWCHANNEL, '-v', '-p', '2a3919d9', '-l', str(PORT), mode_name],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    print('brawchannel PID=%d' % proc.pid, flush=True)
    time.sleep(3)

    if proc.poll() is not None:
        err = proc.stderr.read().decode(errors='replace')[:500]
        print('brawchannel exited %d: %s' % (proc.returncode, err), flush=True)
        return False

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(('127.0.0.1', PORT))
        print('Connected\n', flush=True)

        seq = 0

        # Test A: Bare opcode INFO (worked on socket 0 previously)
        print('--- Test A: Bare INFO opcode ---', flush=True)
        tx(s, bytes([0x01]), 'bare_info')
        responses = rx_multi(s, 'bare_info', 5.0, 3)
        for r in responses:
            if r and len(r) >= 1:
                print('  Resp byte[0]=0x%02X (INFO_REPLY=0x02)' % r[0], flush=True)

        # Test B: Full BbDevMgr header INFO
        print('\n--- Test B: Full BbDevMgr INFO ---', flush=True)
        tx(s, bbdevmgr_pkt(0x01, channel_id=0, seq=seq), 'hdr_info')
        seq += 1
        responses = rx_multi(s, 'hdr_info', 5.0, 3)

        # Test C: Full BbDevMgr CHANNEL_OPEN (ch=0xFF, NO payload per RE)
        print('\n--- Test C: CHANNEL_OPEN ch=0xFF ---', flush=True)
        tx(s, bbdevmgr_pkt(0x03, channel_id=0xFF, seq=seq), 'ch_open')
        seq += 1
        responses = rx_multi(s, 'ch_open', 5.0, 5)

        for r in responses:
            if r and len(r) >= 8:
                _, _, total, cmd, ch_id, fl, sq = struct.unpack_from('<BBHBBBB', r)
                name = CH_NAMES.get(cmd, '0x%02X' % cmd)
                payload = r[8:]
                print('  CH: %s ch=%d payload=%dB' % (name, ch_id, len(payload)), flush=True)
                if cmd == 0x0A:  # AUTH_CHALLENGE
                    print('\n*** AUTH CHALLENGE! ***', flush=True)
                    if len(payload) >= 4:
                        l1 = struct.unpack_from('<H', payload, 0)[0]
                        l2 = struct.unpack_from('<H', payload, 2)[0]
                        print('  len1=%d len2=%d' % (l1, l2), flush=True)
                        dump_tlv(payload[4:4+l1])
                    else:
                        dump_tlv(payload)
                    nonce = find_tlv(payload[4:4+l1] if len(payload) >= 4 else payload, 2)
                    if nonce:
                        print('RC4 nonce: %s' % nonce.hex(), flush=True)
                    return True
                elif cmd == 0x06:  # OPEN_READY
                    print('\n*** NO AUTH REQUIRED! ***', flush=True)
                    return True
            elif r and len(r) >= 1:
                print('  Raw resp: %s' % r.hex()[:60], flush=True)

        # Test D: Alternate channel IDs
        for alt in [0, 1, 2, 3]:
            print('\n--- Test D: CHANNEL_OPEN ch=%d ---' % alt, flush=True)
            tx(s, bbdevmgr_pkt(0x03, channel_id=alt, seq=seq), 'ch%d' % alt)
            seq += 1
            resps = rx_multi(s, 'ch%d' % alt, 3.0, 3)
            for r in resps:
                if r and len(r) >= 1:
                    print('  Resp: %s' % r.hex()[:60], flush=True)

        s.close()
        return False

    finally:
        try:
            proc.terminate()
            proc.wait(5)
        except:
            try: proc.kill()
            except: pass


print('=== Phase 2: BbDevMgr via brawchannel ===', flush=True)

skip_ctrl = '--no-ctrl' in sys.argv
modes = [a for a in sys.argv[1:] if not a.startswith('-')]
if not modes:
    modes = ['RIM Bypass', 'RIM_JavaLoader', 'RIM Desktop']
for mode in modes:
    try:
        result = try_braw_mode(mode)
        if result:
            print('\n*** SUCCESS on "%s"! ***' % mode, flush=True)
            break
    except Exception as e:
        print('Exception on "%s": %s' % (mode, e), flush=True)
    time.sleep(2)

print('\nDone.', flush=True)
