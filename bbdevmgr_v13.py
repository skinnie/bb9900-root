#!/usr/bin/env python3 -Iu
"""BbDevMgr v13 — Channel open on the DATA socket + FETCH_ATTRIBUTE full dump.

v12 FAILURE: Sent BbDevMgr frame on socket 0 (Barry control) → crash.
Socket 0 speaks Barry protocol only. BbDevMgr runs on the DATA socket.

From bbypass.cc: CHANNEL_OPEN was sent on the OPENED data socket (after
RIM Bypass mode + OPEN_SOCKET). The original test that got OPEN_ACK (0x04)
before crashing was:
  bytes: 00 00 08 00 03 FF 00 01
  Sent on data socket 9 via Barry SocketBase::RawSend

This version:
  Part 1: Full FETCH_ATTRIBUTE dump (types 1-19) on socket 0 — safe, proven
  Part 2: RIM Bypass → open data socket → muxer register → channel open
  Part 3: Try BbDevMgr channel open directly on data socket (no muxer prefix)
  Part 4: Try RIM Desktop mode instead (maybe BbDevMgr needs Desktop mode)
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
    print("  -> sock=%d %s: %s" % (sock, label, h))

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
    print("[+] ECHO OK")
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

def alive_check(dev):
    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "ECHO")
    s, d = recv(dev, timeout=2000)
    if d and d[0] == 0x02:
        return True
    return False

def main():
    print("BbDevMgr v13 — Channel open on DATA socket + full attribute dump")
    print("=" * 60)

    # ========================================
    # Part 1: FETCH_ATTRIBUTE full dump (safe)
    # ========================================
    print("\n=== Part 1: FETCH_ATTRIBUTE full dump ===")
    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        for attr_type in range(1, 20):
            payload = struct.pack('<BBH', 0x05, 0xFF, 0) + struct.pack('<HH', 0x14, attr_type)
            send(dev, 0, payload, "FETCH attr_type=%d" % attr_type)
            results = recv_all(dev, timeout=2000, max_reads=3)
            for s, d in results:
                if len(d) >= 5 and d[0] == 0x06:
                    data_part = d[4:]
                    print("  [+] type %d: %d bytes" % (attr_type, len(data_part)))
                    # Full hex dump
                    for i in range(0, len(data_part), 16):
                        h = ' '.join('%02x' % b for b in data_part[i:i+16])
                        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data_part[i:i+16])
                        print("    %04x: %-48s %s" % (i, h, a))

        # Also try higher types (20-50) in case there are more
        print("\n--- Extended attribute types 20-50 ---")
        for attr_type in range(20, 51):
            payload = struct.pack('<BBH', 0x05, 0xFF, 0) + struct.pack('<HH', 0x14, attr_type)
            send(dev, 0, payload, "FETCH attr_type=%d" % attr_type)
            results = recv_all(dev, timeout=1000, max_reads=2)
            for s, d in results:
                if len(d) >= 5 and d[0] == 0x06:
                    data_part = d[4:]
                    print("  [+] type %d: %d bytes!" % (attr_type, len(data_part)))
                    for i in range(0, min(len(data_part), 128), 16):
                        h = ' '.join('%02x' % b for b in data_part[i:i+16])
                        print("    %04x: %s" % (i, h))

        drain(dev)

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

    # ========================================
    # Part 2: RIM Bypass → data socket → channel open
    # ========================================
    print("\n\n=== Part 2: RIM Bypass + channel open on DATA socket ===")
    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        ds = select_mode(dev, "RIM Bypass")
        if ds is None:
            print("Mode select failed"); return
        drain(dev)

        if not open_socket(dev, ds):
            print("Socket open failed"); return
        drain(dev)

        # Muxer register
        send(dev, ds, b'\x40\x00\x00\x01\x00\x00', "Muxer REGISTER")
        muxer_ok = False
        for _ in range(10):
            s, d = recv(dev, timeout=3000)
            if d is None:
                break
            if s == 0 and d[0] == 0x13:
                continue  # SEQ_HANDSHAKE
            if s == ds and len(d) >= 2 and d[0] == 0x40:
                muxer_ok = True
                print("[+] Muxer response")
        drain(dev)

        if not muxer_ok:
            print("[-] Muxer register failed")
        else:
            print("[+] Muxer registered")

        # Try BbDevMgr CHANNEL_OPEN on the data socket
        # Format from the original bbypass test that got OPEN_ACK:
        #   00 00 08 00 03 FF 00 01
        # This is: [sub_ch=0][ch_id=0][total_size:2LE=8][opcode=3][ch_id_arg=0xFF][flags=0][seq=1]
        print("\n--- BbDevMgr CHANNEL_OPEN on data socket %d ---" % ds)
        print("CAUTION: original test got OPEN_ACK then crash. Trying bare (no name).")

        # Exact bytes from bbypass (minus the name that wasn't in the corrected version)
        chopen = bytes([0x00, 0x00, 0x08, 0x00, 0x03, 0xFF, 0x00, 0x00])
        send(dev, ds, chopen, "CHANNEL_OPEN bare on data socket")
        results = recv_all(dev, timeout=3000, max_reads=5)
        for s, d in results:
            if s == ds:
                print("  [!] Data socket response: %s" % ' '.join('%02x' % b for b in d[:32]))
                if len(d) >= 5 and d[4] == 0x04:
                    print("  [+] OPEN_ACK received!")

        # Alive check
        if not alive_check(dev):
            print("[!] Device disconnected after CHANNEL_OPEN on data socket")
        else:
            print("[+] Device still alive after CHANNEL_OPEN")

        drain(dev)

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

    # ========================================
    # Part 3: RIM Desktop mode + channel open
    # ========================================
    print("\n\n=== Part 3: RIM Desktop mode + BbDevMgr ===")
    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        ds = select_mode(dev, "RIM Desktop")
        if ds is None:
            print("Mode select failed"); return
        drain(dev)

        if not open_socket(dev, ds):
            print("Socket open failed"); return
        drain(dev)

        # In Desktop mode, try BbDevMgr commands directly on the data socket
        # (maybe the muxer isn't needed in Desktop mode)
        print("--- Direct BbDevMgr on Desktop data socket %d ---" % ds)

        # Try a simple INFO-like command first (not CHANNEL_OPEN to avoid crash)
        # BbDevMgr opcodes from decoded doc:
        # 0x00=ERROR, 0x01=INFO_REQ, 0x02=INFO_REPLY, 0x03=CHANNEL_OPEN
        # 0x04=OPEN_ACK, 0x05=CLOSE, 0x06=DATA, 0x07=FLOW
        # 0x0A=AUTH_CHALLENGE, 0x0B=AUTH_RESPONSE
        # 0x12=QUERY_INFO, 0x13=QUERY_REPLY

        # Try BbDevMgr INFO_REQUEST on data socket
        info_req = bytes([0x00, 0x00, 0x06, 0x00, 0x01, 0x00])
        send(dev, ds, info_req, "BbDevMgr INFO_REQ on Desktop data socket")
        results = recv_all(dev, timeout=3000, max_reads=5)
        for s, d in results:
            if s == ds:
                print("  [!] Desktop data response: %s" % ' '.join('%02x' % b for b in d[:48]))

        if not alive_check(dev):
            print("[!] Device disconnected")
            return
        drain(dev)

        # Try QUERY_INFO on data socket
        query_req = bytes([0x00, 0x00, 0x06, 0x00, 0x12, 0x00])
        send(dev, ds, query_req, "BbDevMgr QUERY_INFO on Desktop data socket")
        results = recv_all(dev, timeout=3000, max_reads=5)
        for s, d in results:
            if s == ds:
                print("  [!] QUERY response: %s" % ' '.join('%02x' % b for b in d[:48]))

        if not alive_check(dev):
            print("[!] Device disconnected")
            return
        drain(dev)

        # Try the muxer register (maybe Desktop mode also has a muxer)
        send(dev, ds, b'\x40\x00\x00\x01\x00\x00', "Muxer REGISTER on Desktop")
        results = recv_all(dev, timeout=3000, max_reads=5)
        for s, d in results:
            if s == ds:
                print("  [!] Muxer on Desktop: %s" % ' '.join('%02x' % b for b in d[:32]))

        if not alive_check(dev):
            print("[!] Device disconnected")
            return

        # Also try Barry FETCH_ATTRIBUTE from the data socket
        # (probably won't work since FETCH is a socket-0 command)
        payload = struct.pack('<BBH', 0x05, 0xFF, 0) + struct.pack('<HH', 0x14, 2)
        send(dev, ds, payload, "FETCH_ATTR on Desktop data socket")
        results = recv_all(dev, timeout=2000, max_reads=3)
        for s, d in results:
            if s == ds:
                print("  [!] FETCH on data: %s" % ' '.join('%02x' % b for b in d[:48]))

        drain(dev)

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

    # ========================================
    # Part 4: Barry cmd scan 0x0B-0x20 on socket 0 (before mode select)
    # ========================================
    print("\n\n=== Part 4: Barry command scan (0x0B-0x20) on socket 0 ===")
    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        # We know: 0x01=ECHO, 0x05=FETCH, 0x07=SELECT, 0x0A=OPEN_SOCKET
        # 0x16/0x17=Extended Property, 0x1B/0x1C=Extended Property UTF-16
        # Try everything else
        for cmd in range(0x0B, 0x30):
            if cmd in [0x0E, 0x10, 0x13, 0x16, 0x17, 0x1B, 0x1C]:
                continue  # skip known
            # Send with minimal data
            payload = struct.pack('<BBH', cmd, 0xFF, 0) + b'\x00\x00'
            send(dev, 0, payload, "Barry cmd=0x%02x" % cmd)
            results = recv_all(dev, timeout=1000, max_reads=2)
            for s, d in results:
                if s == 0 and len(d) >= 1:
                    resp_cmd = d[0]
                    if resp_cmd not in [0x03, 0x13]:
                        print("  [!] cmd 0x%02x → response 0x%02x (%d B)" % (cmd, resp_cmd, len(d)))
                        if len(d) > 4:
                            h = ' '.join('%02x' % b for b in d[:32])
                            print("       data: %s" % h)

            if not alive_check(dev):
                print("[!] Device disconnected at cmd 0x%02x!" % cmd)
                break
            drain(dev, timeout=200)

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
