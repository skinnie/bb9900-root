#!/usr/bin/env python3
"""Muxer sub-channel with ACK protocol.

Desktop channel requires 41 00 00 ACK exchange after each command/response.
Hypothesis: Bypass muxer also requires ACK before sub-channel data flows.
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
    if label: print("  -> %s (%s)" % (label, data.hex()[:40]), flush=True)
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

def recv_all(dev, bypass_ch, timeout=5000, max_reads=20):
    results = []
    for _ in range(max_reads):
        r = rx(dev, timeout)
        if r is None: break
        if auto_seq(dev, r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == bypass_ch and len(r) > 4:
            data = r[4:]
            results.append(data)
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:40])
            print("    [%dB] %s |%s|" % (len(data), data.hex()[:80], asc), flush=True)
        elif sock == 0 and len(r) >= 8:
            if r[4] == 0x0B:
                print("    *** SOCKET CLOSE ch=%d ***" % r[5], flush=True)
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
    print("Muxer ACK Protocol Test", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)
    bypass_ch = open_bypass(dev)
    if bypass_ch is None:
        print("Failed to open Bypass"); return
    print("Bypass ch=%d\n" % bypass_ch, flush=True)

    # Phase 1: Muxer INFO with ACK
    print("=== Phase 1: Muxer INFO + ACK ===", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x40\x00\x00\x01\x00\x00'), "INFO")
    info = recv_all(dev, bypass_ch, 5000, 10)

    # Send ACK after INFO response (like Desktop channel)
    print("\n  Sending ACK (41 00 00)...", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x41\x00\x00'), "ACK")
    ack_resp = recv_all(dev, bypass_ch, 5000, 10)

    # Phase 2: Muxer OPEN with ACK
    print("\n=== Phase 2: Muxer OPEN + ACK ===", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x40\x01\x00\x08\x00GME Data'), "OPEN")
    open_resp = recv_all(dev, bypass_ch, 5000, 10)

    # Send ACK after OPEN response
    print("\n  Sending ACK (41 00 00)...", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x41\x00\x00'), "ACK post-OPEN")
    ack_resp2 = recv_all(dev, bypass_ch, 5000, 10)

    # Try double-ACK (Desktop channel needs two)
    print("\n  Sending second ACK...", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x41\x00\x00'), "ACK #2")
    ack_resp3 = recv_all(dev, bypass_ch, 5000, 10)

    # Phase 3: Try data on sub-channel AFTER ACK
    print("\n=== Phase 3: Data after ACK ===", flush=True)

    # BbDevMgr INFO via muxer data frame
    print("--- Muxer DATA (40 02 01) + BbDevMgr INFO ---", flush=True)
    info_req = bytes([0x01, 0x00, 0x00, 0x00])
    tx(dev, barry_frame(bypass_ch, b'\x40\x02\x01' + info_req), "mux-data+INFO")
    recv_all(dev, bypass_ch, 5000, 10)

    # Bare BbDevMgr INFO
    print("\n--- Bare INFO on bypass ---", flush=True)
    tx(dev, barry_frame(bypass_ch, info_req), "bare INFO")
    recv_all(dev, bypass_ch, 5000, 10)

    # Try the Desktop-channel GET pattern (40 01 V)
    print("\n--- Desktop-style GET commands ---", flush=True)
    for cmd_chr, label in [(b'V', "version"), (b'I', "info"), (b'J', "databases")]:
        tx(dev, barry_frame(bypass_ch, b'\x40\x01' + cmd_chr), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Phase 4: Try the EXACT Desktop channel init sequence on Bypass
    # Desktop: INFO 40 00 00 01 00 00 → ACK 41 00 00 → ACK 41 00 00
    print("\n=== Phase 4: Full Desktop-style init on Bypass ===", flush=True)

    # Close and reopen
    tx(dev, build_cp(0x0D, bypass_ch), "CLOSE_SOCKET")
    drain(dev, 2000)
    tx(dev, build_cp(7, 0xFF, pl=b'RIM Bypass\x00\x00\x00\x00\x00\x00'), "Bypass2")
    bypass_ch2 = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if auto_seq(dev, r): continue
        if len(r) >= 8 and r[4] == 0x08:
            bypass_ch2 = r[5]
            break
    if bypass_ch2:
        tx(dev, build_cp(0x0A, bypass_ch2), "OPEN_SOCKET")
        for _ in range(10):
            r = rx(dev, 5000)
            if r is None: break
            if auto_seq(dev, r): continue
            if len(r) >= 8 and r[4] == 0x10: break
        drain(dev, 2000)

        # Desktop-style: INFO → ACK → ACK → then commands
        print("  INFO...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x40\x00\x00\x01\x00\x00'), "INFO")
        recv_all(dev, bypass_ch2, 5000, 10)
        print("  ACK #1...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x41\x00\x00'), "ACK1")
        recv_all(dev, bypass_ch2, 5000, 10)
        print("  ACK #2...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x41\x00\x00'), "ACK2")
        recv_all(dev, bypass_ch2, 5000, 10)

        # Now OPEN
        print("  OPEN GME Data...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x40\x01\x00\x08\x00GME Data'), "OPEN")
        open2 = recv_all(dev, bypass_ch2, 5000, 10)
        print("  ACK post-OPEN...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x41\x00\x00'), "ACK")
        ack2 = recv_all(dev, bypass_ch2, 5000, 10)
        print("  ACK #2 post-OPEN...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x41\x00\x00'), "ACK2")
        ack3 = recv_all(dev, bypass_ch2, 5000, 10)

        # Now try data
        print("  DATA: BbDevMgr INFO...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x40\x02\x01' + info_req), "data+INFO")
        recv_all(dev, bypass_ch2, 5000, 10)
        print("  DATA: bare INFO...", flush=True)
        tx(dev, barry_frame(bypass_ch2, info_req), "bare INFO")
        recv_all(dev, bypass_ch2, 5000, 10)

        # Also try 0x93/0x92 directly after the muxer init
        print("  DATA: 0x93 on bypass...", flush=True)
        tx(dev, barry_frame(bypass_ch2, b'\x93\x00\x00\x00'), "0x93")
        recv_all(dev, bypass_ch2, 5000, 10)
        print("  DATA: 0x92 read prop 0x32...", flush=True)
        tx(dev, barry_frame(bypass_ch2, struct.pack('<BBI', 0x92, 0x01, 0x32)), "0x92")
        recv_all(dev, bypass_ch2, 5000, 10)

        # Try GET_PERSIST_DATA (from cfp.exe RE — to extract RTAS public key)
        print("\n  DATA: cfp GET_PERSIST_DATA...", flush=True)
        for tag in [b'nVs?', b'nVsC', b'nVSc', b'tNVSP']:
            tx(dev, barry_frame(bypass_ch2, tag), tag.decode())
            recv_all(dev, bypass_ch2, 3000, 5)

    # Cleanup
    if bypass_ch2:
        tx(dev, build_cp(0x0D, bypass_ch2), "CLOSE")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
