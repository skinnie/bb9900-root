#!/usr/bin/env python3 -u
"""
BB 9900 BbDevMgr auth + NVS root tool.

CRITICAL DISCOVERY: opcode 0x03 on Barry socket 0 = SB_COMMAND_RESET (device reset),
NOT BbDevMgr CHANNEL_OPEN. All previous CHANNEL_OPEN attempts crashed the device
because they were sending RESET on the control channel!

Correct protocol stack:
  1. Barry init: Intro + FETCH_ATTRIBUTE on socket 0
  2. Barry SELECT_MODE "RIM Bypass" (cmd 0x07) on socket 0 -> get data socket number
  3. Barry OPEN_SOCKET (cmd 0x0A) on socket 0 -> open the data socket
  4. Send BbDevMgr channel protocol packets as DATA on the opened socket
     BbDevMgr opcodes: INFO_REQUEST(1), CHANNEL_OPEN(3), AUTH stuff(10-13), etc.

Auth (from BbDevMgr.exe static RE):
  - RSA is a no-op (e=1) -> RC4 session key IS the challenge nonce (TLV type=2)
  - CHANNEL_OPEN: channel_id=0xFF, NO payload
"""

import struct, sys, time
import usb.core, usb.util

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

EP_OUT = 0x02
EP_IN  = 0x82
TIMEOUT = 5000

# Barry protocol commands (socket 0 control channel)
SB_CMD_ECHO           = 0x01
SB_CMD_ECHO_REPLY     = 0x02
SB_CMD_RESET          = 0x03  # <-- this is what crashed our device!
SB_CMD_RESET_REPLY    = 0x04
SB_CMD_FETCH_ATTR     = 0x05
SB_CMD_FETCHED_ATTR   = 0x06
SB_CMD_SELECT_MODE    = 0x07
SB_CMD_MODE_SELECTED  = 0x08
SB_CMD_MODE_NOT_SEL   = 0x09
SB_CMD_OPEN_SOCKET    = 0x0A
SB_CMD_CLOSE_SOCKET   = 0x0B
SB_CMD_CLOSED_SOCKET  = 0x0C
SB_CMD_OPENED_SOCKET  = 0x10
SB_CMD_SEQUENCE       = 0x13

# BbDevMgr channel protocol opcodes (data channel, NOT socket 0)
CH_RESET_REPLY      = 0x00
CH_INFO_REQUEST     = 0x01
CH_INFO_REPLY       = 0x02
CH_OPEN_REQUEST     = 0x03
CH_OPEN_ACK         = 0x04
CH_OPEN_NAK         = 0x05
CH_OPEN_READY       = 0x06
CH_AUTH_CHALLENGE   = 0x0A
CH_AUTH_RESPONSE    = 0x0B
CH_AUTH_SUCCESS     = 0x0C
CH_AUTH_FAILURE     = 0x0D
CH_AUTH_RESP_NO_UI  = 0x11
CH_QUERY_INFO_REQ   = 0x12
CH_QUERY_INFO_REPLY = 0x13
CH_LARGE_MSG        = 0x14
CH_AUTH_CHALLENGE2  = 0x15
CH_AUTH_RESPONSE2   = 0x1C

CH_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQ', 0x02: 'INFO_REPLY',
    0x03: 'OPEN_REQ', 0x04: 'OPEN_ACK', 0x05: 'OPEN_NAK', 0x06: 'OPEN_READY',
    0x0A: 'AUTH_CHAL', 0x0B: 'AUTH_RESP', 0x0C: 'AUTH_OK', 0x0D: 'AUTH_FAIL',
    0x11: 'AUTH_RESP_NOUI', 0x12: 'QINFO_REQ', 0x13: 'QINFO_REPLY',
    0x14: 'LARGE_MSG', 0x15: 'AUTH_CHAL2', 0x1C: 'AUTH_RESP2',
}


def find_device():
    global EP_OUT, EP_IN
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 0fca:8004'); sys.exit(1)

    # Find the vendor-specific interface (class 0xFF) like Barry does
    cfg = d.get_active_configuration()
    db_iface = None
    ep_pairs = []
    for intf in cfg:
        print('  Interface %d class=0x%02X endpoints=%d' %
              (intf.bInterfaceNumber, intf.bInterfaceClass, intf.bNumEndpoints), flush=True)
        if intf.bInterfaceClass == 0xFF and intf.bNumEndpoints >= 2:
            db_iface = intf.bInterfaceNumber
            ins = []; outs = []
            for ep in intf:
                d_in = usb.util.endpoint_direction(ep.bEndpointAddress) == usb.util.ENDPOINT_IN
                (ins if d_in else outs).append(ep.bEndpointAddress)
                print('    EP 0x%02X %s' % (ep.bEndpointAddress, 'IN' if d_in else 'OUT'), flush=True)
            for i in range(min(len(ins), len(outs))):
                ep_pairs.append((outs[i], ins[i]))

    if db_iface is None:
        print('No vendor-specific interface found'); sys.exit(1)
    print('EP pairs: %s' % ['(0x%02X,0x%02X)' % p for p in ep_pairs], flush=True)

    # Detach kernel drivers
    for i in range(cfg.bNumInterfaces):
        try:
            if d.is_kernel_driver_active(i):
                d.detach_kernel_driver(i)
                print('Detached kernel driver from interface %d' % i, flush=True)
        except: pass

    try: d.set_configuration()
    except: pass
    usb.util.claim_interface(d, db_iface)
    print('Claimed interface %d' % db_iface, flush=True)

    # Probe endpoint pairs like Barry: start from pair 1, try BulkDrain + Intro + ClearHalt
    # Barry: "Start with second pair, since evidence indicates the later pairs are the ones we need"
    intro = struct.pack('<HH', 0, 5) + b'\x00'
    order = list(range(1, len(ep_pairs))) + [0] if len(ep_pairs) > 1 else [0]
    for idx in order:
        ep_o, ep_i = ep_pairs[idx]
        print('Probing pair %d: OUT=0x%02X IN=0x%02X' % (idx, ep_o, ep_i), flush=True)

        # BulkDrain: read any stale data with short timeout
        for _ in range(5):
            try:
                d.read(ep_i, 4096, timeout=100)
            except: break

        # Try intro
        try:
            d.write(ep_o, intro, timeout=3000)
            r = bytes(d.read(ep_i, 0x10000, timeout=1000))
            EP_OUT, EP_IN = ep_o, ep_i
            print('Pair %d OK: %s (%dB)' % (idx, r.hex()[:60], len(r)), flush=True)
            return d
        except usb.core.USBError as e:
            print('Pair %d attempt 1 failed: %s' % (idx, e), flush=True)

        # ClearHalt + retry (like Barry's fallback)
        try:
            d.clear_halt(ep_i)
            d.clear_halt(ep_o)
        except: pass

        # BulkDrain again
        for _ in range(5):
            try:
                d.read(ep_i, 4096, timeout=100)
            except: break

        try:
            d.write(ep_o, intro, timeout=3000)
            r = bytes(d.read(ep_i, 0x10000, timeout=1000))
            EP_OUT, EP_IN = ep_o, ep_i
            print('Pair %d OK after ClearHalt: %s (%dB)' % (idx, r.hex()[:60], len(r)), flush=True)
            return d
        except usb.core.USBError as e:
            print('Pair %d attempt 2 (post-ClearHalt) failed: %s' % (idx, e), flush=True)

    # Last resort: try SetAltInterface then all pairs again
    print('All pairs failed, trying SetAltInterface...', flush=True)
    try:
        d.set_interface_altsetting(db_iface, 0)
    except: pass
    for idx in order:
        ep_o, ep_i = ep_pairs[idx]
        for _ in range(5):
            try: d.read(ep_i, 4096, timeout=100)
            except: break
        try:
            d.write(ep_o, intro, timeout=3000)
            r = bytes(d.read(ep_i, 0x10000, timeout=1000))
            EP_OUT, EP_IN = ep_o, ep_i
            print('Pair %d OK after SetAltIface: %s (%dB)' % (idx, r.hex()[:60], len(r)), flush=True)
            return d
        except usb.core.USBError as e:
            print('Pair %d attempt 3 failed: %s' % (idx, e), flush=True)

    print('All endpoint probes failed'); sys.exit(1)


def tx(d, data, label=''):
    d.write(EP_OUT, data, timeout=TIMEOUT)
    print('TX[%s] %s (%d)' % (label, data.hex(), len(data)), flush=True)


def rx(d, label='', timeout=TIMEOUT):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        print('RX[%s] %s (%d)' % (label, r.hex(), len(r)), flush=True)
        return r
    except usb.core.USBTimeoutError:
        print('RX[%s] TIMEOUT' % label, flush=True)
        return None
    except usb.core.USBError as e:
        print('RX[%s] USB_ERR: %s' % (label, e), flush=True)
        return None


def drain(d, label, timeout=1000, n=10):
    res = []
    for i in range(n):
        r = rx(d, '%s-%d' % (label, i), timeout)
        if r is None: break
        res.append(r)
    return res


def barry_pkt(sock, cmd, data=b''):
    """Build a Barry socket packet: [sock:u16LE][size:u16LE][cmd:u8][data...]"""
    payload = bytes([cmd]) + data
    return struct.pack('<HH', sock, 4 + len(payload)) + payload


# --- TLV parsing (protobuf-style varints, from BbDevMgr.exe 0x40E841) ---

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


# ===========================================================================

d = find_device()
print('=== Device found ===\n', flush=True)

# Step 1: Barry init - Intro was consumed by find_device probe, do FETCH_ATTRIBUTE
print('--- Barry FETCH_ATTRIBUTE ---', flush=True)
for attr in [0x04, 0x08, 0x0A, 0x0C, 0x10, 0x14, 0x20]:
    tx(d, barry_pkt(0, SB_CMD_FETCH_ATTR, bytes([attr])), 'a%02X' % attr)
    rx(d, 'a%02X' % attr, 2000)

# Step 2: SELECT_MODE "RIM Bypass"
print('\n--- SelectMode "RIM Bypass" ---', flush=True)
mode_name = b'RIM Bypass\x00'
padded = mode_name + b'\x00' * (16 - len(mode_name))
# Full mode packet: [sock=0][size][cmd=0x07][socket_field=0x00FF][seq=0x00][mode_name[16]][response_flag=0x01]
mode_data = struct.pack('<HB', 0x00FF, 0x00) + padded + b'\x01'
tx(d, barry_pkt(0, SB_CMD_SELECT_MODE, mode_data), 'mode')
r = rx(d, 'mode')

data_socket = None
if r and len(r) >= 5:
    resp_cmd = r[4]
    if resp_cmd == SB_CMD_MODE_SELECTED:
        if len(r) >= 7:
            data_socket = struct.unpack_from('<H', r, 5)[0]
            print('Mode selected! Data socket = %d (0x%04X)' % (data_socket, data_socket), flush=True)
    elif resp_cmd == SB_CMD_MODE_NOT_SEL:
        print('Mode NOT selected (device may be locked)', flush=True)
    else:
        print('Unexpected mode response: 0x%02X' % resp_cmd, flush=True)
drain(d, 'mode_drain', 2000, 3)

if data_socket is None:
    print('FAILED: Could not select RIM Bypass mode')
    sys.exit(1)

# Step 3: OPEN_SOCKET
print('\n--- OpenSocket %d ---' % data_socket, flush=True)
open_data = struct.pack('<HB', data_socket, 0x00)
tx(d, barry_pkt(0, SB_CMD_OPEN_SOCKET, open_data), 'open')

opened = False
for i in range(5):
    r = rx(d, 'open_%d' % i, 3000)
    if r is None: break
    if len(r) >= 5:
        resp_cmd = r[4]
        if resp_cmd == SB_CMD_OPENED_SOCKET:
            opened = True
            print('Socket OPENED!', flush=True)
            break
        elif resp_cmd == SB_CMD_SEQUENCE:
            print('Got SEQUENCE_HANDSHAKE (expected)', flush=True)
        elif resp_cmd == 0x0E:  # PASSWORD_CHALLENGE
            print('PASSWORD_CHALLENGE - device is password-locked', flush=True)
            break

if not opened:
    print('FAILED: Could not open socket %d' % data_socket)
    sys.exit(1)

# Step 4: BbDevMgr channel protocol on the data socket
seq = 0

def ch_pkt(cmd, channel_id=0, flags=0, payload=b''):
    """Build BbDevMgr channel packet: [00][00][total_len:u16LE][cmd][ch_id][flags][seq]"""
    global seq
    total = 8 + len(payload)
    hdr = struct.pack('<BBHBBBB', 0, 0, total, cmd, channel_id, flags, seq)
    seq += 1
    return hdr + payload

def send_ch(cmd, channel_id=0, flags=0, payload=b'', label=''):
    inner = ch_pkt(cmd, channel_id, flags, payload)
    pkt = struct.pack('<HH', data_socket, 4 + len(inner)) + inner
    tx(d, pkt, label)

def recv_ch(label='', timeout=TIMEOUT):
    r = rx(d, label, timeout)
    if r is None: return None, None
    if len(r) < 4: return r, None
    sock, size = struct.unpack_from('<HH', r)
    if sock == 0:
        # Control channel response (sequence, close, etc)
        cmd = r[4] if len(r) >= 5 else -1
        print('  [ctrl sock=0 cmd=0x%02X]' % cmd, flush=True)
        return r, None
    inner = r[4:]
    if len(inner) < 8:
        print('  Inner too short: %dB' % len(inner), flush=True)
        return r, None
    _, _, total, cmd, ch_id, flags, s = struct.unpack_from('<BBHBBBB', inner)
    payload = inner[8:]
    name = CH_NAMES.get(cmd, '0x%02X' % cmd)
    print('  CH: %s ch=%d flags=0x%02X seq=%d payload=%dB' %
          (name, ch_id, flags, s, len(payload)), flush=True)
    return r, (cmd, ch_id, flags, s, payload)

# 4a: INFO_REQUEST
print('\n--- BbDevMgr INFO_REQUEST on data socket ---', flush=True)
send_ch(CH_INFO_REQUEST, channel_id=0, label='ch_info')
r, parsed = recv_ch('ch_info')

# 4b: CHANNEL_OPEN_REQUEST (ch=0xFF, no payload - from BbDevMgr.exe RE)
print('\n--- BbDevMgr CHANNEL_OPEN_REQUEST (ch=0xFF, no payload) ---', flush=True)
send_ch(CH_OPEN_REQUEST, channel_id=0xFF, label='ch_open')

auth_challenge = None
for i in range(10):
    r, parsed = recv_ch('ch_open_%d' % i, 5000)
    if parsed is None:
        break
    cmd, ch_id, flags, s, payload = parsed
    if cmd == CH_AUTH_CHALLENGE or cmd == CH_AUTH_CHALLENGE2:
        print('\n*** AUTH CHALLENGE RECEIVED! ***', flush=True)
        auth_challenge = (cmd, ch_id, flags, s, payload)
        break
    elif cmd == CH_OPEN_ACK:
        print('  Channel open ACK (waiting for auth challenge...)', flush=True)
    elif cmd == CH_OPEN_READY:
        print('\n*** CHANNEL_OPEN_READY (no auth required!) ***', flush=True)
        auth_challenge = 'NOAUTH'
        break
    elif cmd == CH_OPEN_NAK:
        print('Channel open REJECTED', flush=True)
        break
    elif cmd == CH_AUTH_FAILURE:
        print('AUTH_FAILURE before we even sent a response', flush=True)
        break

if auth_challenge is None:
    print('\nNo auth challenge from ch=0xFF. Trying alternatives...', flush=True)
    for alt_ch in [0, 1, 2]:
        print('\nTrying channel_id=%d...' % alt_ch, flush=True)
        send_ch(CH_OPEN_REQUEST, channel_id=alt_ch, label='alt_%d' % alt_ch)
        for j in range(3):
            r, parsed = recv_ch('alt_%d_%d' % (alt_ch, j), 3000)
            if parsed is None: break
            cmd = parsed[0]
            if cmd in (CH_AUTH_CHALLENGE, CH_AUTH_CHALLENGE2, CH_OPEN_READY):
                auth_challenge = parsed if cmd != CH_OPEN_READY else 'NOAUTH'
                break
        if auth_challenge: break

if auth_challenge == 'NOAUTH':
    print('\nChannel opened without auth!', flush=True)
    send_ch(CH_LARGE_MSG, channel_id=0xFF,
            payload=bytes([0x93]), label='javadiag')
    for i in range(5):
        r, parsed = recv_ch('jd_%d' % i, 5000)
        if parsed is None: break

elif auth_challenge and auth_challenge != 'NOAUTH':
    cmd, ch_id, flags, s, payload = auth_challenge
    print('\nAuth challenge: %d bytes' % len(payload), flush=True)
    print('Raw: %s' % payload.hex(), flush=True)

    if len(payload) >= 4:
        len1, len2 = struct.unpack_from('<HH', payload)
        print('Challenge sections: len1=%d len2=%d' % (len1, len2), flush=True)
        section1 = payload[4:4+len1]
        section2 = payload[4+len1:4+len1+len2]
        print('Section1 (%dB): %s' % (len(section1), section1.hex()), flush=True)
        print('Section2 (%dB): %s' % (len(section2), section2.hex()), flush=True)
        print('\nTLV entries in section1:', flush=True)
        dump_tlv(section1)

        nonce = find_tlv(section1, 2)
        if nonce:
            print('\nRC4 nonce (TLV type=2): %s' % nonce.hex(), flush=True)
            challenge_data = payload[4:4+len1+len2]
            send_cipher = RC4(nonce)
            encrypted = send_cipher.encrypt(challenge_data)
            response = struct.pack('<HHH', len1 + len2 + 4, len1, len2) + encrypted
            resp_opcode = CH_AUTH_RESPONSE if cmd == CH_AUTH_CHALLENGE else CH_AUTH_RESPONSE2
            print('\nSending AUTH_RESPONSE (opcode 0x%02X)...' % resp_opcode, flush=True)
            send_ch(resp_opcode, channel_id=ch_id, payload=response, label='auth_resp')
            recv_cipher = RC4(nonce)
            send_cipher2 = RC4(nonce)
            send_cipher2.encrypt(challenge_data)

            for i in range(5):
                r, parsed = recv_ch('auth_%d' % i, 5000)
                if parsed is None: break
                res_cmd = parsed[0]
                if res_cmd == CH_AUTH_SUCCESS:
                    print('\n*** AUTH SUCCESS! ***', flush=True)
                    auth_ch = parsed[1] if parsed[1] else ch_id

                    # JAVADIAG_DUMP 0x93 — UNGATED NVS read+write
                    # Sub-protocol: 0x00=READ, 0x68=WRITE(0x7F8 chunks), 0x7A=done
                    print('\n[A] JAVADIAG_DUMP 0x93...', flush=True)
                    jd = send_cipher2.encrypt(bytes([0x93]))
                    send_ch(CH_LARGE_MSG, channel_id=auth_ch, payload=jd, label='jd')

                    r, parsed2 = recv_ch('jd_ack', 5000)
                    if parsed2 and parsed2[4]:
                        jd_dec = recv_cipher.decrypt(parsed2[4])
                        print('  JD: %s' % jd_dec.hex(), flush=True)
                        if jd_dec and jd_dec[0] == 0x64:
                            print('  0x64 ACK! Sub-cmd 0x00 (NVS READ)...', flush=True)
                            rd = send_cipher2.encrypt(bytes([0x00]))
                            send_ch(CH_LARGE_MSG, channel_id=auth_ch, payload=rd, label='rd')
                            nvs_data = bytearray()
                            for j in range(100):
                                r, p = recv_ch('nvs_%d' % j, 5000)
                                if p is None: break
                                if p[4]:
                                    dec = recv_cipher.decrypt(p[4])
                                    nvs_data.extend(dec)
                                    print('  pkt%d (%dB): %s%s' % (j, len(dec), dec[:32].hex(), '...' if len(dec)>32 else ''), flush=True)
                                    if not dec or dec[0] == 0x7A: break
                            if nvs_data:
                                dp = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_dump.bin'
                                with open(dp, 'wb') as f: f.write(nvs_data)
                                print('  Saved %dB to nvs_dump.bin' % len(nvs_data), flush=True)
                                for off in range(len(nvs_data)-4):
                                    if nvs_data[off] == 0x32 and nvs_data[off+1] == 0x00:
                                        print('  PROP 0x32 at %d: %s' % (off, nvs_data[off:off+16].hex()), flush=True)
                            done = send_cipher2.encrypt(bytes([0x7A]))
                            send_ch(CH_LARGE_MSG, channel_id=auth_ch, payload=done, label='done')
                            recv_ch('done', 3000)

                    # Also try 0x92 (gated)
                    print('\n[B] NvStoreDump 0x92...', flush=True)
                    nvs_cmd = struct.pack('<BBI', 0x92, 0x01, 0x32)
                    nvs_enc = send_cipher2.encrypt(nvs_cmd)
                    send_ch(CH_LARGE_MSG, channel_id=auth_ch, payload=nvs_enc, label='nvs92')
                    for j in range(5):
                        r, parsed2 = recv_ch('nvs92_%d' % j, 5000)
                        if parsed2 and parsed2[4]:
                            dec = recv_cipher.decrypt(parsed2[4])
                            print('  NVS92: %s' % dec.hex(), flush=True)
                        if parsed2 is None: break
                    break
                elif res_cmd == CH_AUTH_FAILURE:
                    print('AUTH FAILURE', flush=True)
                    if parsed[4]:
                        print('  Data: %s' % parsed[4].hex(), flush=True)
                    break
        else:
            print('No TLV type=2 found in section1', flush=True)
            print('Trying raw payload as key...', flush=True)
            nonce = payload
            cipher = RC4(nonce)
            encrypted = cipher.encrypt(payload)
            resp_opcode = CH_AUTH_RESPONSE if cmd == CH_AUTH_CHALLENGE else CH_AUTH_RESPONSE2
            send_ch(resp_opcode, channel_id=ch_id, payload=encrypted, label='auth_raw')
            for i in range(3):
                r, parsed = recv_ch('raw_%d' % i, 5000)
                if parsed is None: break
    else:
        print('Challenge too short (%d bytes)' % len(payload), flush=True)
        resp_opcode = CH_AUTH_RESPONSE if cmd == CH_AUTH_CHALLENGE else CH_AUTH_RESPONSE2
        send_ch(resp_opcode, channel_id=ch_id, payload=payload, label='auth_echo')
        for i in range(3):
            r, parsed = recv_ch('echo_%d' % i, 5000)
            if parsed is None: break
else:
    print('\nNo auth challenge from any channel. Device state may be wrong.', flush=True)

try: usb.util.release_interface(d, 0)
except: pass
print('\nDONE', flush=True)
