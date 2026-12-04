#!/usr/bin/env python3 -Iu
"""
BbDevMgr JAVADIAG_DUMP attempt from Linux.

After establishing a RIM Bypass connection (proven working), this script
attempts to open a BbDevMgr channel and send JAVADIAG_DUMP 0x93 to read/write NVS.

The muxer protocol on socket 7 uses:
  0x40 = channel management (open/close)
  Sub-commands within the muxer frame need to be decoded.

From the BbDevMgr RE (bbdevmgr_auth_decoded.md):
  - CHANNEL_OPEN: cmd=3, channel=0xFF, flags=0, NO payload
  - Auth challenge-response (RC4 with e=1 = trivial)
  - Then JAVADIAG_DUMP on the \MAIN channel

However, the BbDevMgr protocol might not be on the muxer socket.
It might be on a separate socket opened via the control channel.
Let's try multiple approaches.
"""

import struct
import sys
import time
import random

import usb.core
import usb.util

EP_OUT = 0x02
EP_IN = 0x82
TIMEOUT = 3000

def send_pkt(dev, socket_id, data):
    pkt = struct.pack('<HH', socket_id, len(data) + 4) + data
    dev.write(EP_OUT, pkt, timeout=TIMEOUT)
    return pkt

def recv_pkt(dev, timeout=TIMEOUT):
    try:
        raw = dev.read(EP_IN, 65536, timeout=timeout)
        data = bytes(raw)
        if len(data) < 4:
            return None, None, data
        sock = struct.unpack_from('<H', data, 0)[0]
        return sock, data[4:], data
    except usb.core.USBTimeoutError:
        return None, None, None

def recv_all(dev, timeout=1000, max_pkts=10):
    results = []
    for _ in range(max_pkts):
        sock, data, raw = recv_pkt(dev, timeout=timeout)
        if raw is None:
            break
        results.append((sock, data, raw))
    return results

def hexdump_short(data, limit=48):
    h = ' '.join('%02x' % b for b in data[:limit])
    a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:limit])
    return "%s | %s" % (h, a)

def establish_bypass(dev):
    """Establish RIM Bypass mode connection. Returns True on success."""
    # Drain initial data
    recv_all(dev, timeout=500)

    # INIT
    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send_pkt(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00')
    sock, data, _ = recv_pkt(dev)
    if data is None or len(data) < 1 or data[0] != 0x02:
        print("INIT failed")
        return False
    print("[+] INIT OK")

    # Quick PIN probe
    send_pkt(dev, 0, b'\x05\xff\x00\x01\x08\x00\x04\x00')
    sock, data, _ = recv_pkt(dev)
    if data and len(data) >= 16:
        pin = struct.unpack_from('<I', data, 12)[0]
        print("[+] PIN: %08x" % pin)

    # Select RIM Bypass
    mode_data = b'\x07\xff\x00\x02' + b'RIM Bypass\x00\x00\x00\x00\x00\x00'
    send_pkt(dev, 0, mode_data)

    # Read responses: MODE_RESP, SOCKET_OPENED, ACK
    mode_ok = False
    for _ in range(10):
        sock, data, _ = recv_pkt(dev, timeout=3000)
        if data is None:
            break
        if sock == 0 and len(data) >= 1:
            cmd = data[0]
            if cmd == 0x08:
                mode_ok = True
                print("[+] RIM Bypass mode accepted")
            elif cmd == 0x13:
                print("[+] Socket opened: %s" % hexdump_short(data))
            elif cmd == 0x10:
                print("[+] ACK")
            else:
                print("[?] ctrl 0x%02x: %s" % (cmd, hexdump_short(data)))
        elif sock == 7:
            print("[+] Muxer (pre): %s" % hexdump_short(data))
        if mode_ok:
            break

    if not mode_ok:
        print("[-] Mode selection failed")
        return False

    # Drain remaining notifications
    recv_all(dev, timeout=1000)

    # MODE_SELECTED confirmation
    send_pkt(dev, 0, b'\x0a\x07\x00\x03\x10\x03\x00\x00')
    recv_all(dev, timeout=1000)  # ACK + possible more

    # Open muxer on socket 7
    send_pkt(dev, 7, b'\x40\x00\x00\x01\x00\x00')

    for _ in range(5):
        sock, data, _ = recv_pkt(dev)
        if data is None:
            break
        if sock == 7 and b'muxer' in data:
            print("[+] Muxer established: %s" % hexdump_short(data))
            return True

    return True

def try_bbdevmgr_on_muxer(dev):
    """Try to open BbDevMgr channel via the muxer on socket 7."""
    print("\n=== Approach 1: BbDevMgr on muxer (socket 7) ===")

    # The muxer "GME Data" might be a multiplexer for sub-channels.
    # From BbDevMgr RE: CHANNEL_OPEN = cmd 3, channel_id=0xFF
    # Try sending on socket 7

    # BbDevMgr CHANNEL_OPEN: [cmd:1=3][channel:1=0xFF][flags:2=0][data_len:4=0]
    channel_open = b'\x03\xff\x00\x00\x00\x00\x00\x00'
    print("[*] Sending CHANNEL_OPEN on socket 7")
    send_pkt(dev, 7, channel_open)

    responses = recv_all(dev, timeout=2000)
    for sock, data, raw in responses:
        print("  sock=%d: %s" % (sock, hexdump_short(data)))

    return responses

def try_bbdevmgr_on_sock0(dev):
    """Try BbDevMgr protocol directly on socket 0 (control channel)."""
    print("\n=== Approach 2: BbDevMgr on control (socket 0) ===")

    # From earlier experiments: sending CHANNEL_OPEN on sock 0 with payload crashes
    # But bare CHANNEL_OPEN (no payload) might work

    # Minimal CHANNEL_OPEN: cmd=3, channel=0xFF, no extra data
    channel_open = b'\x03\xff\x00\x00\x00\x00\x00\x00'
    print("[*] Sending bare CHANNEL_OPEN on socket 0")
    send_pkt(dev, 0, channel_open)

    responses = recv_all(dev, timeout=2000)
    for sock, data, raw in responses:
        print("  sock=%d: %s" % (sock, hexdump_short(data)))

    return responses

def try_javadiag_direct(dev):
    """Try sending JAVADIAG_DUMP directly on different sockets."""
    print("\n=== Approach 3: JAVADIAG_DUMP direct ===")

    # JAVADIAG_DUMP 0x93 format from NOTES.md:
    # On BbDevMgr channel: [0x93][sub_cmd][data...]
    # Sub-commands: 0x01 = NVS read, 0x02 = NVS write

    # Try on the muxer socket (7)
    # NVS read: 0x93 0x01 [property_id:1] [??:1=0x00]
    javadiag_read = b'\x93\x01\x32\x00'  # Read property 0x32

    print("[*] Sending JAVADIAG_DUMP NVS read (prop 0x32) on socket 7")
    send_pkt(dev, 7, javadiag_read)

    responses = recv_all(dev, timeout=2000)
    for sock, data, raw in responses:
        print("  sock=%d: %s" % (sock, hexdump_short(data)))

    # Try on socket 0
    print("[*] Sending JAVADIAG_DUMP NVS read (prop 0x32) on socket 0")
    send_pkt(dev, 0, javadiag_read)

    responses = recv_all(dev, timeout=2000)
    for sock, data, raw in responses:
        print("  sock=%d: %s" % (sock, hexdump_short(data)))

    return responses

def try_open_new_socket(dev):
    """Try opening a new socket for BbDevMgr via the control channel."""
    print("\n=== Approach 4: Open new socket via OPEN_SOCKET (0x40) ===")

    # From the pcap, socket 0 cmd 0x40 opens a socket. After mode select,
    # the host opens socket 7 for the muxer. What if we open another socket?

    # OPEN_SOCKET: cmd=0x40, then socket-specific params
    # Try opening socket 9 (which was the BbDevMgr socket from Barry)
    open_sock = b'\x40\x09\x00\x01\x00\x00'  # Open socket 9
    print("[*] Sending OPEN_SOCKET for socket 9")
    send_pkt(dev, 0, open_sock)

    responses = recv_all(dev, timeout=2000)
    for sock, data, raw in responses:
        print("  sock=%d: %s" % (sock, hexdump_short(data)))

    # Also try asking the muxer to open a "BbDevMgr" channel
    # Muxer cmd 0x40 with sub-command to open named channel
    mux_open = b'\x40\x00\x01\x03\x00\x00'  # channel 3 (arbitrary)
    print("[*] Sending muxer channel open")
    send_pkt(dev, 7, mux_open)

    responses = recv_all(dev, timeout=2000)
    for sock, data, raw in responses:
        print("  sock=%d: %s" % (sock, hexdump_short(data)))

    return responses

def try_bbdevmgr_via_mode(dev):
    """Try selecting RIM_Desktop mode instead of RIM_Bypass."""
    print("\n=== Approach 5: Try mode switch to RIM Desktop ===")

    # Maybe BbDevMgr is only available in a specific mode
    # Try switching to "RIM Desktop" mode
    # But we can't re-select mode without disconnecting...
    # Actually, from the pcap, Desktop Manager re-selects mode multiple times!

    # Re-init for mode change
    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send_pkt(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00')
    sock, data, _ = recv_pkt(dev)
    if data and len(data) >= 1 and data[0] == 0x02:
        print("[+] Re-init OK")

    # From Barry source, known modes: RIM_JavaLoader, RIM_JVMDebug, RIM_Desktop, RIM Bypass
    # "RIM Desktop" might give us database access but not BbDevMgr
    # Let's try "RIM_Desktop" (underscore)
    mode_data = b'\x07\xff\x00\x10' + b'RIM_Desktop\x00\x00\x00\x00\x00'
    send_pkt(dev, 0, mode_data)

    responses = recv_all(dev, timeout=2000)
    for sock, data, raw in responses:
        if sock == 0 and data and len(data) >= 1:
            if data[0] == 0x08:
                print("[+] RIM_Desktop mode accepted!")
            elif data[0] == 0x09:
                print("[-] RIM_Desktop mode NOT SUPPORTED")
            else:
                print("  ctrl: %s" % hexdump_short(data))

    return responses

def main():
    dev = usb.core.find(idVendor=0x0fca)
    if dev is None:
        print("No BB device found")
        return

    print("BB 9900 BbDevMgr JAVADIAG_DUMP Attempt")
    print("Device: %04x:%04x %s" % (dev.idVendor, dev.idProduct, dev.product or ""))
    print("=" * 50)

    # Reset USB device to clear any stale state
    print("[*] Resetting USB device...")
    try:
        dev.reset()
        time.sleep(2)
    except:
        pass

    # Re-find after reset
    dev = usb.core.find(idVendor=0x0fca)
    if dev is None:
        print("Device gone after reset")
        return

    # Claim interface 0
    cfg = dev.get_active_configuration()
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except:
        pass
    usb.util.claim_interface(dev, 0)

    try:
        # Establish bypass
        if not establish_bypass(dev):
            print("Failed to establish bypass")
            return

        # Try different approaches
        try_bbdevmgr_on_muxer(dev)
        time.sleep(0.5)

        try_javadiag_direct(dev)
        time.sleep(0.5)

        try_open_new_socket(dev)
        time.sleep(0.5)

        try_bbdevmgr_on_sock0(dev)
        time.sleep(0.5)

        try_bbdevmgr_via_mode(dev)

    finally:
        try:
            usb.util.release_interface(dev, 0)
        except:
            pass

if __name__ == '__main__':
    main()
