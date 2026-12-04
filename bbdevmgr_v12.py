#!/usr/bin/env python3 -Iu
"""BbDevMgr v12 — Corrected channel open + CFP persistent data read.

From the analysis:
  - v9/bbypass: CHANNEL_OPEN with name "DesktopMgr" caused USB DISCONNECT
  - Decoded BbDevMgr.exe: sends CHANNEL_OPEN with NO payload, ch_id=0xFF
  - The crash was caused by the name payload, not the opcode

This version:
  1. Open BbDevMgr with bare CHANNEL_OPEN (no name, ch_id=0xFF)
  2. If successful, attempt handshake
  3. Try to read persistent data (RTAS public key should be there)
  4. Try NVRAM-related commands (GET_NVSIG_RTAS_CHALLENGE)

Also from tool analysis:
  CFP protocol commands (after BbDevMgr channel established):
    CMD_PING, GET_PERSIST_DATA, STORE_NVRAM_RECORD,
    GET_NVSIG_RTAS_CHALLENGE, STORE_NVSIG_RTAS, VERIFY_NVSIG_RTAS

BbDevMgr protocol frame (from bbdevmgr_auth_decoded.md):
  [sub_ch:1][ch_id:1][size:2LE][opcode:1][flags:1][seq:2LE][data...]
"""

import struct, time, random, sys
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def pkt(sock, data):
    return struct.pack('<HH', sock, len(data) + 4) + data

def send(dev, sock, data, label=""):
    dev.write(EP_OUT, pkt(sock, data), timeout=3000)
    h = ' '.join('%02x' % b for b in data[:64])
    print("  -> %s: %s" % (label, h))

def recv(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        if len(raw) < 4:
            return -1, raw
        sock = struct.unpack_from('<H', raw, 0)[0]
        data = raw[4:]
        h = ' '.join('%02x' % b for b in data[:80])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:64])
        print("  <- sock=%d (%d B): %s" % (sock, len(data), h))
        if any(32 <= b < 127 for b in data[:64]):
            print("     ascii: %s" % a)
        return sock, data
    except usb.core.USBTimeoutError:
        return -1, None
    except usb.core.USBError as e:
        print("  <- USB ERROR: %s" % e)
        return -2, None

def recv_all(dev, timeout=2000, max_reads=5):
    results = []
    for _ in range(max_reads):
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break
        results.append((s, d))
    return results

def drain(dev, timeout=300):
    while True:
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break

def connect():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return None
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost device after reset"); return None
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)
    drain(dev)
    return dev

def barry_init(dev):
    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "ECHO")
    s, d = recv(dev)
    if d is None or d[0] != 0x02:
        print("ECHO failed"); return False
    return True

def select_mode(dev, mode_name):
    padded = mode_name.encode() + b'\x00' * (16 - len(mode_name))
    send(dev, 0, b'\x07\xff\x00\x01' + padded, "SELECT_MODE '%s'" % mode_name)
    for _ in range(5):
        s, d = recv(dev, timeout=3000)
        if d is None:
            break
        if s == 0 and len(d) >= 2:
            if d[0] == 0x08:
                data_socket = struct.unpack_from('<H', d, 1)[0]
                print("[+] MODE_SELECTED '%s', data socket=%d" % (mode_name, data_socket))
                return data_socket
            elif d[0] == 0x09:
                print("[-] MODE_NOT_SELECTED '%s'" % mode_name)
                return None
    return None

def open_socket(dev, sock_num):
    send(dev, 0, b'\x0a' + struct.pack('<HB', sock_num, 0x02) + b'\x10\x03\x00\x00',
         "OPEN_SOCKET %d" % sock_num)
    for _ in range(5):
        s, d = recv(dev, timeout=3000)
        if d is None:
            break
        if s == 0 and len(d) >= 1:
            if d[0] == 0x10:
                print("[+] OPENED_SOCKET %d" % sock_num)
                return True
            elif d[0] == 0x13:
                continue
    return False

def bbdevmgr_cmd(dev, opcode, ch_id=0xFF, flags=0, seq=0, data=b'', label=""):
    """Build and send a BbDevMgr protocol frame on socket 0.
    Format: [sub_ch=0][ch_id][size:2LE][opcode][flags][seq:2LE][data]
    """
    payload_len = 6 + len(data)  # opcode(1)+flags(1)+seq(2)+data
    frame = struct.pack('<BBH', 0x00, ch_id, payload_len)
    frame += struct.pack('<BBH', opcode, flags, seq)
    frame += data
    send(dev, 0, frame, label or "BbDevMgr op=0x%02x" % opcode)
    return recv_all(dev, timeout=3000, max_reads=5)

def main():
    print("BbDevMgr v12 — Corrected channel open + CFP data read")
    print("=" * 60)

    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        # === Part 1: Try bare CHANNEL_OPEN on socket 0 (before mode select) ===
        # From decoded BbDevMgr: CHANNEL_OPEN = opcode 0x03, ch_id=0xFF, no payload
        # Previous crash was caused by sending a name string as payload
        print("\n=== Part 1: Bare CHANNEL_OPEN on socket 0 ===")
        print("WARNING: Previous channel open with name payload caused USB disconnect.")
        print("This version sends NO payload (just the 8-byte header).")

        # BbDevMgr frame: [sub_ch=0][ch_id=0xFF][size:2LE=6][opcode=3][flags=0][seq:2LE=0]
        # Size = 6 because: opcode(1) + flags(1) + seq(2) + 0 data = 4 bytes
        # But sub_ch + ch_id + size = already 4 bytes, so total frame size = 4 + 4 = 8
        # Actually the size field includes the opcode/flags/seq but not the header
        # Let me check: from decoded protocol:
        #   [sub_ch:1][ch_id:1][total_size:2LE][opcode:1][flags:1][seq:2LE][data...]
        #   total_size = everything after sub_ch+ch_id+size, i.e. from opcode onward

        # Attempt 1: BbDevMgr format from bbdevmgr_auth_decoded.md
        # Frame = sub_ch(0x00) + ch_id(0xFF) + size(4=opcode+flags+seq) + opcode(0x03) + flags(0x00) + seq(0x0000)
        frame = struct.pack('<BBHBBH', 0x00, 0xFF, 4, 0x03, 0x00, 0x0000)
        print("  Frame bytes: %s" % ' '.join('%02x' % b for b in frame))
        send(dev, 0, frame, "CHANNEL_OPEN bare (sub=0 ch=0xFF op=3)")

        got_response = False
        for _ in range(5):
            s, d = recv(dev, timeout=3000)
            if d is None:
                break
            got_response = True
            if s == 0 and len(d) >= 1:
                if d[0] == 0x13:
                    print("[i] SEQUENCE_HANDSHAKE (expected)")
                    continue
                elif len(d) >= 4:
                    sub_ch = d[0] if len(d) > 0 else -1
                    ch_id = d[1] if len(d) > 1 else -1
                    opcode = d[4] if len(d) > 4 else -1
                    print("[i] Response: sub_ch=%d ch_id=0x%02x opcode=0x%02x" % (sub_ch, ch_id, opcode))
                    if opcode == 0x04:
                        print("[+] CHANNEL_OPEN_ACK!")
                    elif opcode == 0x00:
                        print("[i] RESET/ERROR reply")

        if not got_response:
            print("[-] No response to bare CHANNEL_OPEN")

        drain(dev)

        # Check if device is still alive
        print("\n--- Verify device alive ---")
        token2 = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        send(dev, 0, b'\x01\xff\x00\x00' + token2 + b'\x05\x00\x00\x00', "ECHO")
        s, d = recv(dev, timeout=3000)
        if d and d[0] == 0x02:
            print("[+] Device still alive!")
        else:
            print("[!] Device may have disconnected!")
            return

        # === Part 2: Try CHANNEL_OPEN with different ch_id values ===
        print("\n=== Part 2: CHANNEL_OPEN variants ===")
        for ch_id in [0x00, 0x01, 0x02]:
            frame = struct.pack('<BBHBBH', 0x00, ch_id, 4, 0x03, 0x00, 0x0000)
            send(dev, 0, frame, "CHANNEL_OPEN ch_id=0x%02x" % ch_id)
            results = recv_all(dev, timeout=2000, max_reads=3)
            for s2, d2 in results:
                if s2 == 0 and len(d2) >= 5:
                    opcode = d2[4]
                    if opcode == 0x04:
                        print("[+] OPEN_ACK for ch_id=0x%02x!" % ch_id)
                    elif opcode == 0x05:
                        print("[!] OPEN_NACK for ch_id=0x%02x" % ch_id)

            # Quick alive check
            token3 = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
            send(dev, 0, b'\x01\xff\x00\x00' + token3 + b'\x05\x00\x00\x00', "ECHO")
            s3, d3 = recv(dev, timeout=2000)
            if not (d3 and d3[0] == 0x02):
                print("[!] Device disconnected after ch_id=0x%02x!" % ch_id)
                return
            drain(dev, timeout=300)

        # === Part 3: Try the ACTUAL Barry CHANNEL_OPEN format ===
        # Maybe we're confusing BbDevMgr framing with Barry framing
        # Barry: socket 0 commands use: [cmd:1][ff][seq:2LE][data]
        # We already know:
        #   0x01=ECHO, 0x02=REPLY, 0x03=RESET, 0x05=FETCH, 0x07=SELECT_MODE
        #   0x0A=OPEN_SOCKET, 0x10=OPENED_SOCKET
        # Maybe there's a BbDevMgr-specific command on socket 0 we haven't tried
        print("\n=== Part 3: Barry-level command scan (0x0B-0x20) ===")
        for cmd in range(0x0B, 0x21):
            if cmd in [0x0E, 0x10, 0x13]:  # skip known (PASSWORD, OPENED_SOCKET, SEQ_HANDSHAKE)
                continue
            payload = struct.pack('<BBH', cmd, 0xFF, 0)
            send(dev, 0, payload, "Barry cmd=0x%02x" % cmd)
            results = recv_all(dev, timeout=1500, max_reads=3)
            for s4, d4 in results:
                if s4 == 0 and len(d4) >= 1:
                    resp_cmd = d4[0]
                    if resp_cmd not in [0x03, 0x13]:  # skip RESET and SEQ_HANDSHAKE
                        print("  [!] cmd 0x%02x → response 0x%02x (%d bytes)" % (cmd, resp_cmd, len(d4)))

        drain(dev)

        # === Part 4: Read FETCH_ATTRIBUTE type 2 (NVS table) with full dump ===
        print("\n=== Part 4: Full NVS table dump ===")
        payload = struct.pack('<BBH', 0x05, 0xFF, 0) + struct.pack('<HH', 0x14, 2)
        send(dev, 0, payload, "FETCH NVS (type=2)")
        results = recv_all(dev, timeout=3000, max_reads=5)
        for s5, d5 in results:
            if len(d5) >= 5 and d5[0] == 0x06:
                print("  NVS data: %d bytes total" % len(d5))
                # Dump the full content to find the RTAS key info
                for i in range(0, min(len(d5), 768), 16):
                    h = ' '.join('%02x' % b for b in d5[i:i+16])
                    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d5[i:i+16])
                    print("  %04x: %-48s %s" % (i, h, a))

        drain(dev)

        # === Part 5: FETCH_ATTRIBUTE for all types with full dump ===
        print("\n=== Part 5: All FETCH_ATTRIBUTE types ===")
        for attr_type in range(1, 20):
            payload = struct.pack('<BBH', 0x05, 0xFF, 0) + struct.pack('<HH', 0x14, attr_type)
            send(dev, 0, payload, "FETCH attr_type=%d" % attr_type)
            results = recv_all(dev, timeout=2000, max_reads=3)
            for s6, d6 in results:
                if len(d6) >= 5 and d6[0] == 0x06:
                    data_part = d6[4:]  # skip FETCHED header
                    print("  [+] type %d: %d bytes" % (attr_type, len(data_part)))
                    # Show first 64 bytes
                    for i in range(0, min(len(data_part), 64), 16):
                        h = ' '.join('%02x' % b for b in data_part[i:i+16])
                        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data_part[i:i+16])
                        print("    %04x: %-48s %s" % (i, h, a))
                    if len(data_part) > 64:
                        print("    ... (%d more bytes)" % (len(data_part) - 64))

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

if __name__ == '__main__':
    main()
