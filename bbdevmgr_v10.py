#!/usr/bin/env python3 -Iu
"""BbDevMgr v10 — Muxer command word discovery.

From bbypass v1 output:
  Register: 40 00 [00 01] 00 00  → cmd at bytes 2-3 LE = 0x0001
  ACK:      40 00 [00 02] 00 03  → cmd = 0x0002
  Identity: 40 00 [05 00] ...    → cmd = 0x0005

Hypothesis: bytes 2-3 are LE uint16 command.
  0x0001 = REGISTER
  0x0002 = ACK
  0x0005 = IDENTITY
  0x0003 = CHANNEL_OPEN?

Also tries: "RIM Desktop" mode (maybe BbDevMgr runs there, not Bypass).
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def pkt(sock, data):
    return struct.pack('<HH', sock, len(data) + 4) + data

def send(dev, sock, data, label=""):
    dev.write(EP_OUT, pkt(sock, data), timeout=3000)
    h = ' '.join('%02x' % b for b in data[:48])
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
        print("  <- USB ERROR: %s" % e)
        return -2, None

def drain(dev, timeout=500):
    while True:
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break

def recv_all(dev, timeout=2000, max_reads=5):
    """Read all available responses, return list of (sock, data)."""
    results = []
    for _ in range(max_reads):
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break
        results.append((s, d))
    return results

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
                # Print capabilities
                # After mode name (24 bytes) comes capability list
                if len(d) > 28:
                    caps = d[28:]
                    print("    caps: %s" % ' '.join('%02x' % b for b in caps))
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

def muxer_register(dev, data_socket):
    send(dev, data_socket, b'\x40\x00\x00\x01\x00\x00', "Muxer REGISTER")
    results = recv_all(dev, timeout=3000, max_reads=10)
    muxer_ok = False
    for s, d in results:
        if s == data_socket and len(d) >= 2 and d[0] == 0x40:
            muxer_ok = True
    return muxer_ok

def muxer_probe(dev, data_socket, payload, label, timeout=2000):
    """Send a muxer command on data_socket, return responses on that socket."""
    send(dev, data_socket, payload, label)
    muxer_responses = []
    for _ in range(5):
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break
        if s == data_socket:
            muxer_responses.append(d)
            print("  [!] MUXER RESPONSE: %s" % ' '.join('%02x' % b for b in d[:32]))
    return muxer_responses

def main():
    print("BbDevMgr v10 — Muxer command word discovery")
    print("=" * 60)

    # === Part 1: Muxer cmd word scan in Bypass mode ===
    print("\n=== Part 1: Muxer LE command word scan (Bypass mode) ===")
    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        ds = select_mode(dev, "RIM Bypass")
        if ds is None:
            return
        drain(dev)

        if not open_socket(dev, ds):
            print("Socket open failed"); return
        drain(dev)

        if not muxer_register(dev, ds):
            print("Muxer register failed"); return
        drain(dev)

        # Test muxer commands with LE uint16 at bytes 2-3
        # Known: 0x0001=REGISTER, 0x0002=ACK, 0x0005=IDENTITY
        # Try 0x0003, 0x0004, 0x0006-0x0010
        print("\n--- LE command word scan ---")
        for cmd in [3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]:
            cmd_bytes = struct.pack('<H', cmd)
            # On control channel (ch=0), with channel number 1 as payload
            payload = b'\x40\x00' + cmd_bytes + b'\x01'
            resp = muxer_probe(dev, ds, payload,
                             "mux ch=0 cmd=0x%04x +ch1" % cmd, timeout=1500)
            if resp:
                print("  >>> GOT MUXER RESPONSE for cmd 0x%04x!" % cmd)

        # Also try with different payloads
        print("\n--- cmd 0x0003 with different payloads ---")
        for payload_data in [
            b'\x01',                    # just channel number
            b'\x01\x00',               # channel + flags
            b'\x01\x00\x00\x00',       # channel + padding
            b'',                        # empty
            b'\x00\x01',               # reversed
            b'\x01\x00\x00',           # 3 bytes
            b'BbDevMgr\x00',           # name
            b'\x01BbDevMgr\x00',       # ch + name
        ]:
            payload = b'\x40\x00\x03\x00' + payload_data
            h = ' '.join('%02x' % b for b in payload_data[:20]) if payload_data else "(empty)"
            resp = muxer_probe(dev, ds, payload,
                             "cmd=3 payload=%s" % h, timeout=1500)
            if resp:
                print("  >>> RESPONSE!")

        # Try on channel 1 directly (maybe data goes to ch1 after register)
        print("\n--- Data on channel 1 ---")
        for payload_data in [
            b'\x40\x01\x00\x01\x00\x00',   # ch1 register?
            b'\x40\x01\x03\x00\x01',         # ch1 cmd=3
            b'\x40\x01\x01\x00\x00\x00',   # ch1 cmd=1 (register on ch1)
        ]:
            resp = muxer_probe(dev, ds, payload_data,
                             "ch1: %s" % ' '.join('%02x' % b for b in payload_data[:20]),
                             timeout=1500)
            if resp:
                print("  >>> RESPONSE on ch1!")

        # Try wider command scan (0x0000-0x00FF)
        print("\n--- Wide scan: cmd 0x0000-0x003F ---")
        for cmd in range(0x40):
            if cmd in [1, 2, 5]:  # skip known
                continue
            cmd_bytes = struct.pack('<H', cmd)
            payload = b'\x40\x00' + cmd_bytes + b'\x01'
            resp = muxer_probe(dev, ds, payload,
                             "cmd=0x%04x" % cmd, timeout=1000)
            if resp:
                print("  >>> GOT RESPONSE for cmd 0x%04x!" % cmd)

    except usb.core.USBError as e:
        print("\n[!] Fatal USB: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

    # === Part 2: Try different Barry modes ===
    print("\n\n=== Part 2: Mode discovery ===")
    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        modes = [
            "RIM Desktop",
            "RIM_DevMgr",
            "BbDevMgr",
            "RIM_Tunnel",
            "RIM_BBDM",
            "RIM_UsbSerData",
            "RIM_UsbSerCtrl",
            "IpModem",
            "RIM_UsbSerDiag",
        ]

        for mode in modes:
            ds = select_mode(dev, mode)
            if ds is not None:
                drain(dev)
                if open_socket(dev, ds):
                    drain(dev, timeout=1000)
                    # Try muxer register on this socket
                    send(dev, ds, b'\x40\x00\x00\x01\x00\x00', "Muxer REG (%s)" % mode)
                    for _ in range(5):
                        s, d = recv(dev, timeout=2000)
                        if d is None:
                            break
                        if s == ds:
                            print("[+] Muxer response in '%s' mode!" % mode)
                    # Try BbDevMgr directly
                    send(dev, ds, b'\x00\x00\x08\x00\x01\x00\x00\x00',
                         "BbDevMgr INFO (%s)" % mode)
                    for _ in range(3):
                        s, d = recv(dev, timeout=2000)
                        if d is None:
                            break
                        if s == ds:
                            print("[+] BbDevMgr response in '%s' mode!" % mode)
                drain(dev)

    except usb.core.USBError as e:
        print("\n[!] Fatal USB: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

    # === Part 3: Try FETCH_ATTRIBUTE for NVS write ===
    print("\n\n=== Part 3: STORE_ATTRIBUTE attempt ===")
    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        # Maybe there's a STORE_ATTRIBUTE (hypothetical opcode)
        # FETCH = 0x05, FETCHED = 0x06
        # Try 0x0D, 0x0E, 0x0F, 0x14-0x1A as potential write commands
        # Format like FETCH: [cmd][ff][seq:2LE][attr_data]

        # First, re-read the NVS via FETCH_ATTRIBUTE to confirm format
        print("--- FETCH_ATTRIBUTE for NVS (attr type 0x02) ---")
        send(dev, 0, b'\x05\xff\x00\x00\x14\x00\x01\x00', "FETCH attr type=1")
        recv_all(dev, timeout=2000)
        drain(dev)

        # Try hypothetical STORE commands
        # We want to write NVS property 0x32 = 0x00
        # NVS table format from FETCHED_ATTRIBUTE: pairs of [prop_id][value]
        nvs_write = b'\x32\x00'  # property 0x32, value 0x00

        for cmd in [0x0D, 0x0E, 0x0F, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A]:
            payload = bytes([cmd, 0xFF, 0x00, 0x00]) + b'\x14\x00\x01\x00' + nvs_write
            send(dev, 0, payload, "STORE? cmd=0x%02x" % cmd)
            results = recv_all(dev, timeout=1500)
            for s, d in results:
                if s == 0 and len(d) >= 1 and d[0] not in [0x03, 0x13]:
                    print("  [!] Non-RESET response to cmd 0x%02x: 0x%02x" % (cmd, d[0]))

    except usb.core.USBError as e:
        print("\n[!] Fatal USB: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

    print("\n=== All done ===")

if __name__ == '__main__':
    main()
