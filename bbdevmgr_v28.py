#!/usr/bin/env python3 -Iu
"""BbDevMgr v28 — Bypass data socket with CORRECT framing.

Key insight: bbypass C++ tool tried socks 0-3 on the data socket but NOT
the actual data socket number. bbdevmgr_root.py had the right idea but its
find_device() sent an invalid intro that crashed USB.

This script:
  1. Uses the PROVEN v23 handshake pattern (EP2/82, INFO + attrs)
  2. SELECT_MODE "RIM Bypass" (SPACE, not underscore!) → data socket
  3. OPEN_SOCKET on data socket
  4. Send BbDevMgr ChannelPackets wrapped in Barry framing on data_socket
  5. If AUTH_CHALLENGE: RC4 auth (e=1 → nonce IS the key)
  6. JAVADIAG_DUMP 0x93 → NVS read/write
"""

import struct, time, os, sys
import usb.core, usb.util

EP = 0x02
EPI = 0x82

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

seq_counter = [0]
def next_seq():
    s = seq_counter[0]
    seq_counter[0] = (s + 1) & 0xFF
    return s

def barry(socket, data):
    total = 4 + len(data)
    return struct.pack('<HH', socket, total) + data

def build_sock0(cmd, payload=b''):
    """Socket 0 Barry command: [sock=0][size][cmd][payload]"""
    data = bytes([cmd]) + payload
    return barry(0, data)

def tx(dev, data, label=""):
    dev.write(EP, data, timeout=5000)
    sys.stdout.write("  -> %s: %s\n" % (label, data[:64].hex()))
    sys.stdout.flush()

def rx(dev, timeout=3000):
    try:
        return bytes(dev.read(EPI, 65536, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        sys.stdout.write("  <- ERR: %s\n" % e)
        return None

def parse(raw):
    if not raw or len(raw) < 4:
        return None
    sock = struct.unpack_from('<H', raw, 0)[0]
    total = struct.unpack_from('<H', raw, 2)[0]
    data = raw[4:total] if total > 4 else raw[4:]
    return (sock, data)

def show_rx(raw, prefix="  <- "):
    if raw is None:
        sys.stdout.write("%sTIMEOUT\n" % prefix)
        return
    p = parse(raw)
    if p:
        sock, data = p
        sys.stdout.write("%ssock=%d [%dB] %s\n" % (prefix, sock, len(data), data[:48].hex() if data else ''))
    else:
        sys.stdout.write("%sraw [%dB] %s\n" % (prefix, len(raw), raw[:48].hex()))
    sys.stdout.flush()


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
            return data[offset:offset + data_len] if offset + data_len <= len(data) else None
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
        print('    TLV type=%d len=%d val=%s' % (type_id, data_len, value.hex()))


def main():
    print("BbDevMgr v28 — Bypass data socket + BbDevMgr auth")
    print("=" * 60)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost after reset"); return
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        # Phase 1: Standard Barry init (proven in v23-v27)
        print("\n--- Barry ECHO (INFO) ---")
        host_id = os.urandom(8)
        # Socket 0, cmd=0x01 (ECHO), payload=host_id
        tx(dev, build_sock0(0x01, host_id), "ECHO")
        r = rx(dev, 3000)
        show_rx(r)
        if r is None:
            print("No ECHO reply"); return

        # Fetch attributes (like Desktop Manager does)
        print("\n--- FETCH_ATTRIBUTE ---")
        for atype, bsize in [(1,0x14),(4,0x08),(7,0x04),(8,0x04),(0x0C,0x02)]:
            payload = struct.pack('<HH', bsize, atype)
            tx(dev, build_sock0(0x05, payload), "attr %d" % atype)
            for _ in range(5):
                r = rx(dev, 2000)
                if r is None: break
                p = parse(r)
                if p and p[0] == 0 and len(p[1]) > 0 and p[1][0] == 0x06:
                    show_rx(r, "  <- ")
                    break

        # Phase 2: SELECT_MODE "RIM Bypass" (SPACE not underscore!)
        print("\n--- SELECT_MODE 'RIM Bypass' ---")
        # Barry mode select format: cmd=0x07, then mode data
        # From pcap: the mode name is padded, with socket and sequence fields
        mode_name = b'RIM Bypass\x00'
        # Pad to 16 bytes (like channel names in TERM_REQ)
        padded = mode_name + b'\x00' * (16 - len(mode_name))
        tx(dev, build_sock0(0x07, padded), "SELECT RIM Bypass")

        data_socket = None
        for _ in range(5):
            r = rx(dev, 5000)
            show_rx(r)
            if r is None: break
            p = parse(r)
            if p and p[0] == 0 and len(p[1]) > 0:
                cmd = p[1][0]
                if cmd == 0x08:  # MODE_SELECTED
                    if len(p[1]) >= 3:
                        data_socket = struct.unpack_from('<H', p[1], 1)[0]
                    elif len(p[1]) >= 2:
                        data_socket = p[1][1]
                    print("  *** MODE SELECTED! data_socket=%s ***" % data_socket)
                    break
                elif cmd == 0x09:  # MODE_NOT_SELECTED
                    print("  Mode NOT selected (rejected)")
                    break

        if data_socket is None:
            # Try alternate format: include socket field like bbdevmgr_root.py
            print("\n  Retrying with socket+seq fields...")
            mode_data = struct.pack('<HB', 0x00FF, 0x00) + padded + b'\x01'
            tx(dev, build_sock0(0x07, mode_data), "SELECT v2")
            for _ in range(5):
                r = rx(dev, 5000)
                show_rx(r)
                if r is None: break
                p = parse(r)
                if p and p[0] == 0 and len(p[1]) > 0:
                    cmd = p[1][0]
                    if cmd == 0x08:
                        if len(p[1]) >= 3:
                            data_socket = struct.unpack_from('<H', p[1], 1)[0]
                        elif len(p[1]) >= 2:
                            data_socket = p[1][1]
                        print("  *** MODE SELECTED! data_socket=%s ***" % data_socket)
                        break
                    elif cmd == 0x09:
                        print("  Mode NOT selected (rejected)")
                        break

        if data_socket is None:
            print("\n  FAILED: Cannot select RIM Bypass mode")
            print("  Trying with TERM_REQ format (op 7, ch=0xFF)...")
            # Maybe it uses the same ChannelPacket format as JavaLoader
            cp = struct.pack('<BBHBBBB', 0, 0, 24, 7, 0xFF, 0, next_seq()) + padded
            tx(dev, cp, "TERM_REQ Bypass")
            for _ in range(5):
                r = rx(dev, 3000)
                show_rx(r)
                if r is None: break
                p = parse(r)
                if p and p[0] == 0 and len(p[1]) >= 5:
                    # Check for ChannelPacket format
                    if p[1][0] == 0 and p[1][1] == 0:
                        op = p[1][4]
                        if op == 0x08:  # TERM_ACK
                            data_socket = p[1][5]
                            print("  *** TERM_ACK! ch=%d ***" % data_socket)
                            break
            if data_socket is None:
                print("\n  ALL SELECT attempts failed")
                return

        # Phase 3: OPEN_SOCKET
        print("\n--- OPEN_SOCKET %d ---" % data_socket)
        open_payload = struct.pack('<HB', data_socket, 0x00)
        tx(dev, build_sock0(0x0A, open_payload), "OPEN sock=%d" % data_socket)

        opened = False
        for _ in range(10):
            r = rx(dev, 5000)
            show_rx(r)
            if r is None: break
            p = parse(r)
            if p and p[0] == 0 and len(p[1]) > 0:
                cmd = p[1][0]
                if cmd == 0x10:  # OPENED_SOCKET
                    opened = True
                    print("  *** SOCKET OPENED! ***")
                    break
                elif cmd == 0x13:  # SEQUENCE_HANDSHAKE
                    print("  [sequence handshake]")
                elif cmd == 0x0E:  # PASSWORD_CHALLENGE
                    print("  [password challenge]")
                    break

        if not opened:
            print("  FAILED: Socket not opened")
            return

        # Phase 4: BbDevMgr channel protocol on the DATA socket
        print("\n--- BbDevMgr on data_socket=%d ---" % data_socket)

        ch_seq = [0]
        def ch_next_seq():
            s = ch_seq[0]; ch_seq[0] = (s+1) & 0xFF; return s

        def send_ch(cmd, channel_id=0xFF, flags=0, payload=b'', label=''):
            """Send BbDevMgr ChannelPacket on the data socket."""
            total = 8 + len(payload)
            inner = struct.pack('<BBHBBBB', 0, 0, total, cmd, channel_id, flags, ch_next_seq()) + payload
            tx(dev, barry(data_socket, inner), label)

        def recv_ch(timeout=5000):
            r = rx(dev, timeout)
            if r is None: return None, None
            p = parse(r)
            if p is None: return r, None
            sock, data = p
            if sock == 0:
                print("    [ctrl sock=0 cmd=0x%02x]" % (data[0] if data else -1))
                return r, None
            if sock != data_socket:
                print("    [unexpected sock=%d]" % sock)
            if len(data) >= 8 and data[0] == 0 and data[1] == 0:
                total = struct.unpack_from('<H', data, 2)[0]
                cmd = data[4]; ch_id = data[5]; fl = data[6]; sq = data[7]
                pl = data[8:]
                CH = {0:'RESET_RPL', 1:'INFO_REQ', 2:'INFO_RPL', 3:'OPEN_REQ', 4:'OPEN_ACK',
                      5:'OPEN_NAK', 6:'OPEN_RDY', 0x0A:'AUTH_CHAL', 0x0B:'AUTH_RSP',
                      0x0C:'AUTH_OK', 0x0D:'AUTH_FAIL', 0x13:'QINFO'}
                name = CH.get(cmd, '0x%02x' % cmd)
                print("    CH: %s ch=%d fl=0x%02x sq=%d pl=%dB %s" %
                      (name, ch_id, fl, sq, len(pl), pl[:32].hex() if pl else ''))
                return r, (cmd, ch_id, fl, sq, pl)
            else:
                print("    data_sock raw: %s" % data[:48].hex())
                return r, ('RAW', data)

        # 4a: Try INFO_REQUEST first (verify data socket responds)
        print("\n  [INFO_REQUEST on data socket]")
        send_ch(0x01, channel_id=0, label='CH_INFO')
        r, parsed = recv_ch(5000)
        if parsed is None:
            print("  No response to INFO on data socket")
            # Try without ChannelPacket framing — raw BbDevMgr byte
            print("\n  [Try raw INFO byte on data socket]")
            tx(dev, barry(data_socket, b'\x01'), "raw INFO")
            r, parsed = recv_ch(5000)
            if parsed is None:
                print("  Still no response. Data socket is silent from Linux.")
                # Try on a few other possible internal socket values
                print("\n  [Trying data on other internal sockets]")
                for try_sock in [0, 1, 2, 3, 7, 8, 9, 10, 11, 12]:
                    if try_sock == data_socket: continue
                    tx(dev, barry(try_sock, struct.pack('<BBHBBBB', 0, 0, 8, 1, 0, 0, 0)), "sock=%d INFO" % try_sock)
                    r = rx(dev, 1000)
                    if r:
                        show_rx(r, "  !! ")
                        p = parse(r)
                        if p and p[0] != 0:  # Got response from non-control
                            print("  *** RESPONSE from sock=%d! ***" % try_sock)
                return

        # 4b: CHANNEL_OPEN_REQUEST (ch=0xFF, no payload — from BbDevMgr.exe RE)
        print("\n  [CHANNEL_OPEN_REQUEST ch=0xFF]")
        send_ch(0x03, channel_id=0xFF, label='CH_OPEN')

        auth_challenge = None
        for _ in range(10):
            r, parsed = recv_ch(5000)
            if parsed is None: break
            if isinstance(parsed, tuple) and len(parsed) == 5:
                cmd, ch_id, fl, sq, pl = parsed
                if cmd == 0x0A:  # AUTH_CHALLENGE
                    print("\n  *** AUTH_CHALLENGE! ***")
                    auth_challenge = parsed
                    break
                elif cmd == 0x04:  # OPEN_ACK
                    print("  [open ack, waiting for auth...]")
                elif cmd == 0x06:  # OPEN_READY (no auth needed!)
                    print("\n  *** OPEN_READY — NO AUTH! ***")
                    auth_challenge = 'NOAUTH'
                    break
                elif cmd == 0x05:  # OPEN_NAK
                    print("  Channel open REJECTED")
                    break

        if auth_challenge is None:
            print("  No auth challenge. Trying ch=0,1,2...")
            for alt in [0, 1, 2]:
                send_ch(0x03, channel_id=alt, label='CH_OPEN ch=%d' % alt)
                for _ in range(3):
                    r, parsed = recv_ch(3000)
                    if parsed is None: break
                    if isinstance(parsed, tuple) and len(parsed) == 5:
                        if parsed[0] in (0x0A, 0x06):
                            auth_challenge = parsed if parsed[0] == 0x0A else 'NOAUTH'
                            break
                if auth_challenge: break

        if auth_challenge == 'NOAUTH':
            print("\n  Channel open without auth! Sending JAVADIAG_DUMP...")
            send_ch(0x14, channel_id=0xFF, payload=b'\x93', label='JD_NOAUTH')
            for _ in range(5):
                r, parsed = recv_ch(5000)
                if parsed is None: break

        elif auth_challenge and isinstance(auth_challenge, tuple):
            cmd, ch_id, fl, sq, pl = auth_challenge
            print("\n  Auth challenge: %dB" % len(pl))
            print("  Raw: %s" % pl.hex())
            dump_tlv(pl)

            # Extract RC4 nonce from TLV type=2
            # Challenge format: [len1:2LE][len2:2LE][section1][section2]
            if len(pl) >= 4:
                len1, len2 = struct.unpack_from('<HH', pl)
                s1 = pl[4:4+len1]
                s2 = pl[4+len1:4+len1+len2]
                print("  Sections: len1=%d len2=%d" % (len1, len2))
                print("  Section1: %s" % s1.hex())
                print("  TLVs in section1:")
                dump_tlv(s1)

                nonce = find_tlv(s1, 2)
                if nonce:
                    print("\n  *** RC4 nonce (TLV type=2): %s ***" % nonce.hex())
                    challenge_data = pl[4:4+len1+len2]
                    cipher_send = RC4(nonce)
                    encrypted = cipher_send.encrypt(challenge_data)
                    response = struct.pack('<HHH', len1 + len2 + 4, len1, len2) + encrypted

                    print("  Sending AUTH_RESPONSE...")
                    send_ch(0x0B, channel_id=ch_id, payload=response, label='AUTH_RSP')

                    cipher_recv = RC4(nonce)
                    cipher_send2 = RC4(nonce)
                    cipher_send2.encrypt(challenge_data)  # advance state

                    for _ in range(5):
                        r, parsed = recv_ch(5000)
                        if parsed is None: break
                        if isinstance(parsed, tuple) and len(parsed) == 5:
                            rcmd = parsed[0]
                            if rcmd == 0x0C:  # AUTH_SUCCESS
                                print("\n  *** AUTH SUCCESS! ***")
                                auth_ch = parsed[1] or ch_id

                                # JAVADIAG_DUMP 0x93
                                print("\n  === JAVADIAG_DUMP 0x93 ===")
                                jd = cipher_send2.encrypt(b'\x93')
                                send_ch(0x14, channel_id=auth_ch, payload=jd, label='JD93')

                                for j in range(10):
                                    r, p2 = recv_ch(5000)
                                    if p2 is None: break
                                    if isinstance(p2, tuple) and len(p2) == 5 and p2[4]:
                                        dec = cipher_recv.decrypt(p2[4])
                                        print("    JD dec: %s" % dec.hex())
                                        if dec and dec[0] == 0x64:
                                            print("    0x64 ACK! Sending NVS READ (0x00)...")
                                            rd = cipher_send2.encrypt(b'\x00')
                                            send_ch(0x14, channel_id=auth_ch, payload=rd, label='NVS_RD')
                                            nvs = bytearray()
                                            for k in range(100):
                                                r, p3 = recv_ch(5000)
                                                if p3 is None: break
                                                if isinstance(p3, tuple) and len(p3) == 5 and p3[4]:
                                                    d = cipher_recv.decrypt(p3[4])
                                                    nvs.extend(d)
                                                    print("    nvs[%d] %dB: %s" % (k, len(d), d[:32].hex()))
                                                    if not d or d[0] == 0x7A: break
                                            if nvs:
                                                path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_dump.bin'
                                                with open(path, 'wb') as f: f.write(nvs)
                                                print("    Saved %dB to nvs_dump.bin" % len(nvs))
                                                for off in range(len(nvs)-1):
                                                    if nvs[off] == 0x32:
                                                        print("    PROP 0x32 at %d: %s" % (off, nvs[off:off+8].hex()))
                                break
                            elif rcmd == 0x0D:  # AUTH_FAILURE
                                print("  AUTH FAILURE")
                                if parsed[4]:
                                    print("  Data: %s" % parsed[4].hex())
                                break
                else:
                    print("  No TLV type=2 found")
        else:
            print("\n  No auth challenge from any channel")

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] USB Error: %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
