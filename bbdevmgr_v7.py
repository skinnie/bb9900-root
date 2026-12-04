#!/usr/bin/env python3 -Iu
"""BbDevMgr v7 - Read AUTH_CHALLENGE after CHANNEL_OPEN.

KEY INSIGHT from auth decode:
- After CHANNEL_OPEN, device should send AUTH_CHALLENGE (opcode 0x0A)
- USB crash happens on next SEND, not READ
- So: send CHANNEL_OPEN, then keep READING (no sends) to get AUTH_CHALLENGE

If AUTH_CHALLENGE comes:
- Parse TLV: extract type=2 value = RC4 nonce
- RC4(nonce) encrypt the challenge data
- Send AUTH_RESPONSE (opcode 0x0B)
- After AUTH_SUCCESS: JAVADIAG_DUMP 0x93 via LARGE_MSG (0x14)

BbDevMgr packet format (from RE at 0x41217C):
  [00][00][total_len:2LE][cmd][channel_id][flags][seq][payload...]
"""

import struct, time, random, hashlib
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def pkt(sock, data):
    return struct.pack('<HH', sock, len(data) + 4) + data

def send_raw(dev, data):
    dev.write(EP_OUT, data, timeout=3000)

def recv_raw(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        return raw
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        return b'ERR:' + str(e).encode()

def parse_barry(raw):
    if raw is None or len(raw) < 4:
        return -1, raw
    sock = struct.unpack_from('<H', raw, 0)[0]
    return sock, raw[4:]

def fmt(data, limit=64):
    if data is None: return "(none)"
    h = ' '.join('%02x' % b for b in data[:limit])
    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:min(len(data), limit)])
    return "%s\n     ascii: %s" % (h, a) if len(data) > 0 else "(empty)"

def establish(dev):
    for _ in range(3):
        if recv_raw(dev, timeout=200) is None: break

    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send_raw(dev, pkt(0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00'))
    r = recv_raw(dev)
    if r is None: return False

    send_raw(dev, pkt(0, b'\x07\xff\x00\x01' + b'RIM Bypass\x00\x00\x00\x00\x00\x00'))
    for _ in range(5):
        r = recv_raw(dev, timeout=3000)
        if r is None: break
        s, d = parse_barry(r)
        if s == 0 and len(d) >= 2 and d[0] == 0x08:
            break

    for _ in range(3):
        if recv_raw(dev, timeout=200) is None: break

    send_raw(dev, pkt(0, b'\x0a\x09\x00\x02\x10\x03\x00\x00'))
    for _ in range(3):
        if recv_raw(dev, timeout=200) is None: break

    send_raw(dev, pkt(7, b'\x40\x00\x00\x01\x00\x00'))
    for _ in range(3):
        if recv_raw(dev, timeout=500) is None: break

    return True

def parse_tlv(data):
    """Parse TLV pairs from BbDevMgr challenge data.
    Format: [varint: data_length][varint: type_id][data_length bytes: value]"""
    pairs = []
    pos = 0
    while pos < len(data):
        # Read varint for length
        val = 0; shift = 0
        while pos < len(data):
            b = data[pos]; pos += 1
            val |= (b & 0x7F) << shift; shift += 7
            if not (b & 0x80): break
        data_len = val

        # Read varint for type
        val = 0; shift = 0
        while pos < len(data):
            b = data[pos]; pos += 1
            val |= (b & 0x7F) << shift; shift += 7
            if not (b & 0x80): break
        type_id = val

        if pos + data_len > len(data):
            break

        value = data[pos:pos + data_len]
        pos += data_len
        pairs.append((type_id, value))

    return pairs

def rc4_crypt(key, data):
    """RC4 encryption/decryption."""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    out = bytearray(len(data))
    i = j = 0
    for k in range(len(data)):
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out[k] = data[k] ^ S[(S[i] + S[j]) % 256]

    return bytes(out)

def main():
    print("BbDevMgr v7 — AUTH_CHALLENGE + RC4 auth")
    print("=" * 50)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost device"); return

    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        if not establish(dev):
            print("Failed to establish"); return

        # --- Approach A: Send CHANNEL_OPEN, then READ multiple times ---
        print("\n=== Approach A: CHANNEL_OPEN then read-only ===")
        send_raw(dev, pkt(0, b'\x03'))
        print("  -> CHANNEL_OPEN (bare 0x03)")

        auth_challenge = None
        for i in range(10):
            r = recv_raw(dev, timeout=3000)
            if r is None:
                print("  <- [%d] timeout" % i)
                break
            if r[:4] == b'ERR:':
                print("  <- [%d] ERROR: %s" % (i, r[4:].decode()))
                break
            s, d = parse_barry(r)
            print("  <- [%d] sock=%d (%d B): %s" % (i, s, len(d), fmt(d)))

            # Check for AUTH_CHALLENGE (0x0A) or CHANNEL_OPEN_READY (0x06)
            if len(d) >= 1:
                if d[0] == 0x04:
                    print("     >>> CHANNEL_OPEN_ACK")
                elif d[0] == 0x05:
                    print("     >>> CHANNEL_OPEN_NAK!")
                elif d[0] == 0x06:
                    print("     >>> CHANNEL_OPEN_READY")
                elif d[0] == 0x0A:
                    print("     >>> AUTH_CHALLENGE!")
                    auth_challenge = d
                elif d[0] == 0x15:
                    print("     >>> AUTH_CHALLENGE2!")
                    auth_challenge = d
                elif d[0] == 0x00:
                    print("     >>> RESET_REPLY")

        if auth_challenge:
            print("\n[+] Got AUTH_CHALLENGE! Processing...")
            print("  Raw: %s" % fmt(auth_challenge))

            # The auth challenge might be in BbDevMgr packet format:
            # [00][00][len:2LE][cmd=0x0A][ch_id][flags][seq][payload...]
            # Or it might just be [0x0A][payload...]

            # Try to parse payload
            if len(auth_challenge) > 8 and auth_challenge[0] == 0x00 and auth_challenge[1] == 0x00:
                # BbDevMgr framed: skip 8-byte header
                payload = auth_challenge[8:]
            elif len(auth_challenge) > 1:
                # Simple: skip cmd byte
                payload = auth_challenge[1:]
            else:
                payload = b''

            print("  Payload (%d B): %s" % (len(payload), fmt(payload)))

            # Parse challenge format: [len1:2LE][len2:2LE][data1][data2]
            if len(payload) >= 4:
                len1, len2 = struct.unpack_from('<HH', payload, 0)
                print("  len1=%d, len2=%d" % (len1, len2))

                if 4 + len1 + len2 <= len(payload):
                    section1 = payload[4:4+len1]
                    section2 = payload[4+len1:4+len1+len2]

                    print("  Section 1 (%d B): %s" % (len(section1), fmt(section1)))
                    print("  Section 2 (%d B): %s" % (len(section2), fmt(section2)))

                    # Parse TLV from section 1
                    tlvs = parse_tlv(section1)
                    print("  TLVs: %d pairs" % len(tlvs))
                    for tid, tval in tlvs:
                        print("    type=%d, len=%d: %s" % (tid, len(tval), ' '.join('%02x' % b for b in tval[:32])))

                    # Find type=2 = RC4 nonce
                    nonce = None
                    for tid, tval in tlvs:
                        if tid == 2:
                            nonce = tval
                            break

                    if nonce:
                        print("\n[+] RC4 nonce (%d B): %s" % (len(nonce), ' '.join('%02x' % b for b in nonce)))

                        # Encrypt the challenge data with RC4(nonce)
                        # The auth response = RC4_encrypt(section1 + section2, nonce)
                        challenge_data = section1 + section2
                        encrypted = rc4_crypt(nonce, challenge_data)

                        # Build AUTH_RESPONSE
                        # Format: [len1+len2+4:2LE][len1:2LE][len2:2LE][encrypted_data]
                        total = len1 + len2 + 4
                        auth_resp_payload = struct.pack('<HHH', total, len1, len2) + encrypted

                        # Send as opcode 0x0B (AUTH_RESPONSE)
                        # In control channel format or BbDevMgr format?
                        # Try control channel format first (just command + data)
                        auth_resp = bytes([0x0B]) + auth_resp_payload

                        print("[*] Sending AUTH_RESPONSE (%d B)..." % len(auth_resp))
                        send_raw(dev, pkt(0, auth_resp))

                        for i in range(5):
                            r = recv_raw(dev, timeout=3000)
                            if r is None: break
                            if r[:4] == b'ERR:':
                                print("  [%d] ERROR: %s" % (i, r[4:].decode()))
                                break
                            s, d = parse_barry(r)
                            print("  [%d] sock=%d (%d B): %s" % (i, s, len(d), fmt(d)))
                            if len(d) >= 1:
                                if d[0] == 0x0C:
                                    print("  >>> AUTH_SUCCESS!")
                                elif d[0] == 0x0D:
                                    print("  >>> AUTH_FAILURE!")
                    else:
                        print("[-] No type=2 TLV found in challenge")
            else:
                # Try parsing TLV directly on payload
                tlvs = parse_tlv(payload)
                print("  Direct TLVs: %d pairs" % len(tlvs))
                for tid, tval in tlvs:
                    print("    type=%d, len=%d: %s" % (tid, len(tval), ' '.join('%02x' % b for b in tval[:32])))

        else:
            print("\n[-] No AUTH_CHALLENGE received")

            # --- Approach B: Try BbDevMgr framed CHANNEL_OPEN ---
            # The correct format might be: [00][00][08 00][03][FF][00][seq]
            print("\n=== Approach B: BbDevMgr-framed CHANNEL_OPEN ===")

            # Reset connection
            dev.reset(); time.sleep(2)
            dev = usb.core.find(idVendor=0x0fca)
            if not dev:
                print("Lost device"); return
            try:
                if dev.is_kernel_driver_active(0):
                    dev.detach_kernel_driver(0)
            except: pass
            usb.util.claim_interface(dev, 0)

            if not establish(dev):
                print("Failed to re-establish"); return

            # Send BbDevMgr-framed CHANNEL_OPEN:
            # [00 00][08 00][03 FF 00 01]
            bbdm_pkt = b'\x00\x00\x08\x00\x03\xff\x00\x01'
            print("  -> BbDevMgr CHANNEL_OPEN: %s" % ' '.join('%02x' % b for b in bbdm_pkt))
            send_raw(dev, pkt(0, bbdm_pkt))

            for i in range(10):
                r = recv_raw(dev, timeout=3000)
                if r is None:
                    print("  <- [%d] timeout" % i)
                    break
                if r[:4] == b'ERR:':
                    print("  <- [%d] ERROR: %s" % (i, r[4:].decode()))
                    break
                s, d = parse_barry(r)
                print("  <- [%d] sock=%d (%d B): %s" % (i, s, len(d), fmt(d)))
                if len(d) >= 5 and d[0] == 0x00 and d[1] == 0x00:
                    # BbDevMgr framed response
                    pkt_len = struct.unpack_from('<H', d, 2)[0]
                    cmd = d[4]
                    print("     >>> BbDevMgr cmd=0x%02x, len=%d" % (cmd, pkt_len))
                    if cmd == 0x0A:
                        print("     >>> AUTH_CHALLENGE!")
                        auth_challenge = d

        # --- Approach C: Rapid-fire with the BbDevMgr format ---
        if not auth_challenge:
            print("\n=== Approach C: Rapid-fire BbDevMgr CHANNEL_OPEN ===")

            dev.reset(); time.sleep(2)
            dev = usb.core.find(idVendor=0x0fca)
            if not dev:
                print("Lost device"); return
            try:
                if dev.is_kernel_driver_active(0):
                    dev.detach_kernel_driver(0)
            except: pass
            usb.util.claim_interface(dev, 0)

            if not establish(dev):
                print("Failed to re-establish"); return

            # Rapid-fire: BbDevMgr CHANNEL_OPEN + INFO_REQ
            bbdm_open = b'\x00\x00\x08\x00\x03\xff\x00\x01'
            info_req = b'\x01\x00\x00\x00'

            send_raw(dev, pkt(0, bbdm_open))
            send_raw(dev, pkt(0, info_req))
            print("  -> BbDevMgr CHANNEL_OPEN + INFO_REQ (rapid-fire)")

            for i in range(10):
                r = recv_raw(dev, timeout=3000)
                if r is None:
                    print("  <- [%d] timeout" % i)
                    break
                if r[:4] == b'ERR:':
                    print("  <- [%d] ERROR: %s" % (i, r[4:].decode()))
                    break
                s, d = parse_barry(r)
                print("  <- [%d] sock=%d (%d B): %s" % (i, s, len(d), fmt(d)))

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except: pass

if __name__ == '__main__':
    main()
