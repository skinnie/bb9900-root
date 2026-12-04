#!/usr/bin/env python3 -Iu
"""BbDevMgr v9 — Send BbDevMgr protocol on the MUXER DATA SOCKET.

KEY INSIGHT from pcap re-analysis:
  1. All previous versions sent commands on socket 0 = Barry control channel
  2. Those "BbDevMgr" responses were actually Barry ECHO/RESET/SEQUENCE
  3. The muxer runs on the data socket from MODE_SELECTED (7 in pcap, varies)
  4. BbDevMgr is a sub-channel through the muxer
  5. Previous versions also hardcoded socket 7 for muxer — WRONG when
     MODE_SELECTED returns a different socket number

Protocol stack:
  USB EP2 → Barry framing [sock:2LE][size:2LE][data]
    socket 0: Barry commands (ECHO, MODE_SELECT, OPEN_SOCKET, etc.)
    socket N: Muxer (after OPEN_SOCKET for the mode's data socket)
      Muxer sub-channels → BbDevMgr protocol
        BbDevMgr channels → JAVADIAG_DUMP

Pcap sequence:
  ECHO(sock=0) → SELECT_MODE "RIM Bypass"(sock=0) → OPEN_SOCKET N(sock=0)
  → Muxer register(sock=N): 40 00 00 01 00 00
  → Muxer ACK: 40 00 00 02 00 03
  → Muxer identity: 40 00 05 00 "muxer" 08 01 "GME Data"
  → (Desktop Manager never went further — no sub-channel opened)

This version: proper muxer register + sub-channel open attempts on data socket.
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def pkt(sock, data):
    return struct.pack('<HH', sock, len(data) + 4) + data

def send(dev, sock, data, label=""):
    p = pkt(sock, data)
    dev.write(EP_OUT, p, timeout=3000)
    h = ' '.join('%02x' % b for b in data[:40])
    print("  -> sock=%d %s: %s" % (sock, label, h))

def recv(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        if len(raw) < 4:
            return -1, raw
        sock = struct.unpack_from('<H', raw, 0)[0]
        data = raw[4:]
        h = ' '.join('%02x' % b for b in data[:64])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:48])
        print("  <- sock=%d (%d B): %s" % (sock, len(data), h))
        if any(32 <= b < 127 for b in data[:48]):
            print("     ascii: %s" % a)
        return sock, data
    except usb.core.USBTimeoutError:
        return -1, None
    except usb.core.USBError as e:
        print("  <- ERROR: %s" % e)
        return -2, None

def drain(dev, timeout=500):
    while True:
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break

def rc4(key, data):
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
    print("BbDevMgr v9 — Correct socket targeting (muxer on data socket)")
    print("=" * 60)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No BB 9900 found on USB")
        return

    dev.reset()
    time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost device after reset")
        return

    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)

    try:
        drain(dev, timeout=500)

        # Step 1: INIT (Barry ECHO 0x01 -> ECHO_REPLY 0x02)
        print("\n--- Step 1: INIT ---")
        token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        send(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "ECHO/INIT")
        s, d = recv(dev)
        if d is None or d[0] != 0x02:
            print("INIT failed")
            return
        print("[+] INIT OK")

        # Step 2: SELECT_MODE "RIM Bypass" (0x07 -> 0x08)
        print("\n--- Step 2: SELECT_MODE ---")
        mode_name = b'RIM Bypass\x00\x00\x00\x00\x00\x00'
        send(dev, 0, b'\x07\xff\x00\x01' + mode_name, "SELECT_MODE")

        data_socket = None
        for _ in range(5):
            s, d = recv(dev, timeout=3000)
            if d is None:
                break
            if s == 0 and len(d) >= 4 and d[0] == 0x08:
                data_socket = struct.unpack_from('<H', d, 1)[0]
                print("[+] MODE_SELECTED, data socket = %d" % data_socket)
                break

        if data_socket is None:
            print("Mode select failed")
            return

        drain(dev, timeout=500)

        # Step 3: OPEN_SOCKET for data socket (0x0A -> 0x10 OPENED_SOCKET)
        # Matching pcap exactly: 0a [sock:2LE] [seq:1] [extra: 10 03 00 00]
        print("\n--- Step 3: OPEN_SOCKET %d ---" % data_socket)
        open_cmd = b'\x0a' + struct.pack('<HB', data_socket, 0x02) + b'\x10\x03\x00\x00'
        send(dev, 0, open_cmd, "OPEN_SOCKET %d" % data_socket)

        socket_opened = False
        for _ in range(5):
            s, d = recv(dev, timeout=3000)
            if d is None:
                break
            if s == 0 and len(d) >= 1:
                if d[0] == 0x10:
                    print("[+] OPENED_SOCKET!")
                    socket_opened = True
                elif d[0] == 0x13:
                    print("[i] SEQUENCE_HANDSHAKE")
                    continue
                elif d[0] == 0x0E:
                    print("[!] PASSWORD_CHALLENGE")
                break

        if not socket_opened:
            print("Socket open failed")
            return

        drain(dev, timeout=500)

        # Step 4: Muxer register on data_socket (matching pcap)
        # Pcap: OUT sock=7: 40 00 00 01 00 00
        print("\n--- Step 4: Muxer register on socket %d ---" % data_socket)
        send(dev, data_socket, b'\x40\x00\x00\x01\x00\x00', "Muxer REGISTER")

        muxer_ok = False
        for _ in range(10):
            s, d = recv(dev, timeout=3000)
            if d is None:
                break
            if s == 0 and len(d) >= 1 and d[0] == 0x13:
                print("[i] SEQUENCE_HANDSHAKE (expected)")
                continue
            if s == data_socket:
                if len(d) >= 2 and d[0] == 0x40:
                    sub = d[1] if len(d) > 1 else -1
                    if sub == 0x00 and len(d) >= 5 and d[2] == 0x05:
                        name_end = d[4:].find(b'\x00')
                        name = d[4:4 + name_end].decode(errors='replace') if name_end > 0 else d[4:20].decode(errors='replace')
                        print("[+] Muxer identity: '%s'" % name)
                        muxer_ok = True
                    elif sub == 0x00:
                        print("[+] Muxer ACK: %s" % ' '.join('%02x' % b for b in d[:16]))
                        muxer_ok = True
                    else:
                        print("[i] Muxer cmd 0x%02x: %s" % (sub, ' '.join('%02x' % b for b in d[:16])))
                else:
                    print("[i] Data on sock %d: %s" % (data_socket, ' '.join('%02x' % b for b in d[:32])))

        if not muxer_ok:
            print("[-] Muxer did not respond")

        drain(dev, timeout=500)

        # Step 5: Try muxer sub-channel open commands
        # The muxer format starts with 0x40. Desktop Manager never opened
        # a sub-channel in the pcap. We need to try different muxer commands.
        print("\n--- Step 5: Muxer sub-channel open attempts ---")

        probes = [
            # Muxer sub-command variants to open a named channel
            (b'\x41\x00\x00\x01BbDevMgr\x00', "mux OPEN 0x41 BbDevMgr"),
            (b'\x41\x01\x00\x01BbDevMgr\x00', "mux OPEN 0x41 v2"),
            (b'\x42\x00\x00\x01BbDevMgr\x00', "mux CMD 0x42 BbDevMgr"),
            (b'\x43\x00\x00\x01BbDevMgr\x00', "mux CMD 0x43 BbDevMgr"),
            # Try channel open with numeric IDs
            (b'\x41\xff\x00\x01\x00\x00', "mux OPEN ch=0xFF"),
            (b'\x41\x00\x01\x00\x00\x00', "mux OPEN ch=0 type=1"),
            # Try BbDevMgr protocol directly on the muxer socket
            # (maybe no sub-channel needed, BbDevMgr IS the muxer)
            (b'\x01\x00\x00\x00', "BbDevMgr INFO_REQ direct"),
            (b'\x03\xff\x00\x01', "BbDevMgr CHANNEL_OPEN direct"),
            # Full BbDevMgr packet format: [00][00][len:2LE][cmd][ch_id][flags][seq]
            (b'\x00\x00\x08\x00\x01\x00\x00\x00', "BbDevMgr framed INFO_REQ"),
            (b'\x00\x00\x08\x00\x03\xff\x00\x01', "BbDevMgr framed CHANNEL_OPEN"),
            # Muxer-prefixed BbDevMgr: [40][ch=1][BbDevMgr packet]
            (b'\x40\x01\x00\x00\x08\x00\x01\x00\x00\x00', "mux ch1 + BbDevMgr INFO_REQ"),
            (b'\x40\x01\x00\x00\x08\x00\x03\xff\x00\x01', "mux ch1 + BbDevMgr CHANNEL_OPEN"),
            (b'\x40\x02\x00\x00\x08\x00\x01\x00\x00\x00', "mux ch2 + BbDevMgr INFO_REQ"),
        ]

        for probe_data, label in probes:
            print("\n  [%s]:" % label)
            try:
                send(dev, data_socket, probe_data, label)
                got_response = False
                for _ in range(3):
                    s, d = recv(dev, timeout=2000)
                    if d is None:
                        break
                    got_response = True
                    if s == data_socket:
                        print("  [!] RESPONSE on data socket: %s" % ' '.join('%02x' % b for b in d[:32]))
                        if len(d) >= 1:
                            cmd = d[0]
                            if cmd == 0x02:
                                print("  >>> Looks like INFO_REPLY!")
                            elif cmd == 0x04:
                                print("  >>> Looks like CHANNEL_OPEN_ACK!")
                            elif cmd == 0x0A:
                                print("  >>> Looks like AUTH_CHALLENGE!")
                    elif s == 0:
                        # Barry response on socket 0 = wrong layer
                        print("  [i] Barry response (wrong layer): cmd=0x%02x" % (d[0] if d else -1))
                    else:
                        print("  [i] Response on sock %d: %s" % (s, ' '.join('%02x' % b for b in d[:16])))
                if not got_response:
                    print("  (no response)")
            except usb.core.USBError as e:
                print("  USB Error: %s — stopping probes" % e)
                break

        # Step 6: Try JAVADIAG_DUMP (0x93) directly on data socket
        # Maybe the muxer passes it through without a sub-channel
        print("\n--- Step 6: Direct JAVADIAG on socket %d ---" % data_socket)
        send(dev, data_socket, b'\x93', "JAVADIAG bare")
        for _ in range(3):
            s, d = recv(dev, timeout=2000)
            if d is None:
                break
            print("  Response sock=%d: %s" % (s, ' '.join('%02x' % b for b in d[:32])))

        # Step 7: Verify socket 0 still works (Barry ECHO)
        print("\n--- Step 7: Verify Barry still alive ---")
        token2 = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        send(dev, 0, b'\x01\xff\x00\x00' + token2 + b'\x05\x00\x00\x00', "Barry ECHO")
        s, d = recv(dev, timeout=2000)
        if d and d[0] == 0x02:
            print("[+] Barry alive")
        else:
            print("[-] Barry dead")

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
