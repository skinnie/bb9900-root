#!/usr/bin/env python3 -Iu
"""Open the "GME Data" muxer sub-channel on RIM Bypass and try BbDevMgr auth.

Muxer INFO returned: 40 00 05 00 "muxer" 08 01 "GME Data"
Need to figure out the OPEN command format.
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82

seq = [0]
def next_seq():
    s = seq[0]; seq[0] = (s + 1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    s = next_seq()
    return struct.pack('<BBHBBBB', 0, 0, 8 + len(pl), op, ch, fl, s) + pl

def barry_frame(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def find_dev():
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev: sys.exit('No BB device')
    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface): dev.detach_kernel_driver(iface)
        except: pass
    try: dev.set_configuration()
    except: pass
    usb.util.claim_interface(dev, 0)
    return dev

def tx(dev, data, label=""):
    if label: print("  -> [%dB] %s" % (len(data), label), flush=True)
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, timeout=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
    except usb.core.USBTimeoutError: return None
    except usb.core.USBError: return None

def drain(dev, timeout=1000):
    while rx(dev, timeout): timeout = 300

def auto_seq(dev, r):
    if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
        tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
        return True
    return False

def recv_bypass(dev, bypass_ch, timeout=5000, max_reads=15):
    """Receive data from the bypass socket."""
    results = []
    for _ in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        if auto_seq(dev, r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == bypass_ch and len(r) > 4:
            data = r[4:]
            results.append(data)
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:32])
            print("    bypass(%dB): %s |%s|" % (len(data), data.hex()[:80], asc), flush=True)
        elif sock == 0 and len(r) >= 8:
            print("    ctrl: op=%d ch=%d" % (r[4], r[5]), flush=True)
            if r[4] == 0x0B:
                print("    *** SOCKET CLOSE! ch=%d ***" % r[5], flush=True)
        else:
            print("    other(%dB): %s" % (len(r), r.hex()[:60]), flush=True)
        timeout = 2000
    return results


def barry_handshake(dev):
    drain(dev)
    tx(dev, struct.pack('<HH', 0, 16) + struct.pack('BBBB', 1, 0xFF, 0, 0) + os.urandom(8), "ECHO")
    seq[0] = 1
    for _ in range(5):
        r = rx(dev, 3000)
        if r and len(r) >= 8 and r[4] == 0x02: break
    for atype, bsize in [(0x01,0x14),(0x04,0x08),(0x02,0x08),(0x05,0x04),(0x06,0x04),(0x07,0x04),(0x08,0x04)]:
        tx(dev, build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = rx(dev, 3000)
            if r is None: break
            if len(r) >= 8 and r[4] == 0x06: break
    drain(dev, 500)


def open_bypass(dev):
    """Open Desktop then Bypass, return bypass channel number."""
    tx(dev, build_cp(7, 0xFF, pl=b'RIM Desktop\x00\x00\x00\x00\x00'), "Desktop")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if auto_seq(dev, r): continue
        if len(r) >= 8 and r[4] == 0x08: break
    drain(dev, 2000)

    tx(dev, build_cp(7, 0xFF, pl=b'RIM Bypass\x00\x00\x00\x00\x00\x00'), "Bypass")
    bypass_ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if auto_seq(dev, r): continue
        if len(r) >= 8 and r[4] == 0x08:
            bypass_ch = r[5]
            break
    if bypass_ch is None: return None

    tx(dev, build_cp(0x0A, bypass_ch), "OPEN_SOCKET")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if auto_seq(dev, r): continue
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)
    return bypass_ch


def main():
    print("GME Data Muxer Sub-channel Opener", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)
    bypass_ch = open_bypass(dev)
    if bypass_ch is None:
        print("Failed to open Bypass", flush=True); return
    print("Bypass ch=%d\n" % bypass_ch, flush=True)

    # Step 1: Muxer INFO
    print("=== Muxer INFO ===", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x40\x00\x00\x01\x00\x00'), "INFO")
    info_data = recv_bypass(dev, bypass_ch)

    # Step 2: Try different OPEN formats for "GME Data"
    print("\n=== Muxer OPEN attempts ===", flush=True)

    attempts = [
        # Format: 40 [sub-cmd] [params...]
        # sub-cmd 0x01 = OPEN (hypothesis)
        (b'\x40\x01\x01\x00\x00\x00', "open ch=1"),
        (b'\x40\x01\x00\x00\x00\x00', "open ch=0"),
        (b'\x40\x01\x08\x00\x00\x00', "open ch=8"),
        # With name
        (b'\x40\x01\x00\x08\x00GME Data', "open name len8"),
        (b'\x40\x01\x08\x00GME Data\x00', "open name+nul"),
        (b'\x40\x01GME Data\x00', "open bare name"),
        # Try sub-cmd 0x02 = OPEN?
        (b'\x40\x02\x01\x00\x00\x00', "sub=2 ch=1"),
        (b'\x40\x02\x00\x08\x00GME Data', "sub=2 name"),
        # Try sub-cmd 0x03 = CONNECT?
        (b'\x40\x03\x01\x00\x00\x00', "sub=3 ch=1"),
        # Try sub-cmd 0x04
        (b'\x40\x04\x01\x00\x00\x00', "sub=4 ch=1"),
        # Mimick the INFO format: 40 01 05 00 "muxer" 08 01 "GME Data"
        (b'\x40\x01\x05\x00muxer\x08\x01GME Data', "open mirror"),
        # Just the sub-channel portion: 40 01 08 01 "GME Data"
        (b'\x40\x01\x08\x01GME Data', "open with 0801"),
        # Try minimal
        (b'\x40\x01', "open minimal"),
        (b'\x40\x01\x01', "open+1byte"),
    ]

    for cmd, label in attempts:
        print("\n--- %s ---" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        results = recv_bypass(dev, bypass_ch, 3000, 5)
        for data in results:
            if len(data) > 0:
                first = data[0]
                if first == 0x40:
                    sub = data[1] if len(data) > 1 else -1
                    print("    muxer response: sub=0x%02x" % sub, flush=True)
                elif first == 0x0A or first == 0x04:
                    print("    *** AUTH_CHALLENGE or OPEN_ACK! ***", flush=True)
                elif first == 0x0B:
                    print("    *** SOCKET CLOSE ***", flush=True)
                    # Reopen
                    tx(dev, build_cp(0x0A, bypass_ch), "REOPEN_SOCKET")
                    drain(dev, 2000)

    # Step 3: Try sending BbDevMgr ChannelPacket directly (not wrapped in muxer)
    print("\n=== Direct ChannelPacket on Bypass ===", flush=True)
    # INFO_REQUEST
    print("--- INFO_REQUEST ---", flush=True)
    info_pkt = struct.pack('BBBB', 1, 0, 0, next_seq())
    tx(dev, barry_frame(bypass_ch, info_pkt), "INFO_REQ direct")
    recv_bypass(dev, bypass_ch, 3000, 5)

    # CHANNEL_OPEN with GME Data name
    print("--- OPEN with name ---", flush=True)
    name = b'GME Data\x00'
    open_pkt = struct.pack('BBBB', 3, 0xFF, 0, next_seq()) + name
    tx(dev, barry_frame(bypass_ch, open_pkt), "OPEN+name")
    recv_bypass(dev, bypass_ch, 3000, 5)

    # CHANNEL_OPEN no name (original BbDevMgr RE)
    print("--- OPEN no name ---", flush=True)
    open_pkt2 = struct.pack('BBBB', 3, 0xFF, 0, next_seq())
    tx(dev, barry_frame(bypass_ch, open_pkt2), "OPEN")
    recv_bypass(dev, bypass_ch, 3000, 5)

    # Step 4: Try raw 0x92/0x93 on Bypass (not in muxer, not in ChannelPkt)
    print("\n=== Raw commands on Bypass ===", flush=True)
    for cmd, label in [
        (b'\x92\x01\x32\x00\x00\x00', "0x92 read prop 0x32"),
        (b'\x93', "0x93 bare"),
        (b'\x93\x00\x00\x00', "0x93 4byte"),
    ]:
        print("--- %s ---" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_bypass(dev, bypass_ch, 3000, 5)

    # Cleanup
    tx(dev, build_cp(0x0B, bypass_ch), "CLOSE")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
