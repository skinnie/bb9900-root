#!/usr/bin/env python3
"""GME Data sub-channel auth — open the muxer, then BbDevMgr auth.

Muxer OPEN format: 40 01 00 08 00 "GME Data"
Response: 40 01 01 04 00 00 00 0a 49 00 00 00 00 49 00 00 00 08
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
            elif r[4] == 0x00:
                pass  # RESET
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


def parse_muxer_open_response(data):
    """Parse: 40 01 01 04 00 00 00 0a 49 00 00 00 00 49 00 00 00 08"""
    if len(data) < 3 or data[0] != 0x40 or data[1] != 0x01:
        return None
    sub_ch = data[2]
    print("    Muxer opened: sub-channel ID = %d" % sub_ch, flush=True)
    print("    Remaining bytes: %s" % data[3:].hex(), flush=True)
    return sub_ch


def main():
    print("GME Data Auth — NVS Write via BbDevMgr", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)
    bypass_ch = open_bypass(dev)
    if bypass_ch is None:
        print("Failed to open Bypass"); return
    print("Bypass ch=%d\n" % bypass_ch, flush=True)

    # Open GME Data sub-channel
    print("=== Opening GME Data sub-channel ===", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x40\x01\x00\x08\x00GME Data'), "MUXER OPEN")
    results = recv_all(dev, bypass_ch, 5000, 10)

    sub_ch_id = None
    for data in results:
        if data[0] == 0x40 and data[1] == 0x01:
            sub_ch_id = parse_muxer_open_response(data)

    if sub_ch_id is None:
        print("No muxer open response!", flush=True)
        return

    # Now try sending BbDevMgr protocol on the opened sub-channel
    # The sub-channel data might be framed as: 40 02 <subchannel_id> <data>
    # Or directly within the bypass socket after the sub-channel is opened

    # Try multiple framing approaches for sending on the sub-channel:
    print("\n=== Sending BbDevMgr AUTH on sub-channel ===", flush=True)

    # BbDevMgr INFO_REQUEST packet (ChannelPacket format)
    info_req = struct.pack('BBBB', 0x01, 0x00, 0x00, 0x00)
    # BbDevMgr CHANNEL_OPEN_REQUEST (cmd=3, ch=0xFF)
    chan_open = struct.pack('BBBB', 0x03, 0xFF, 0x00, 0x00)

    # Approach 1: Muxer DATA frame wrapping (40 02 <sub_ch> <data>)
    print("\n--- Approach 1: Muxer DATA (40 02 subchannel) ---", flush=True)
    for cmd, label in [
        (b'\x40\x02' + bytes([sub_ch_id]) + info_req, "data+INFO_REQ"),
        (b'\x40\x02' + bytes([sub_ch_id]) + chan_open, "data+CHAN_OPEN"),
    ]:
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Approach 2: Muxer DATA with length prefix
    print("\n--- Approach 2: Muxer DATA + length ---", flush=True)
    for cmd, label in [
        (b'\x40\x02' + bytes([sub_ch_id]) + struct.pack('<H', len(info_req)) + info_req, "data+len+INFO"),
        (b'\x40\x02' + bytes([sub_ch_id]) + struct.pack('<H', len(chan_open)) + chan_open, "data+len+OPEN"),
    ]:
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Approach 3: Direct BbDevMgr packet (no muxer framing — sub-channel routes by default)
    print("\n--- Approach 3: Direct BbDevMgr ---", flush=True)
    for cmd, label in [
        (info_req, "bare INFO_REQ"),
        (chan_open, "bare CHAN_OPEN"),
        # With full 8-byte ChannelPacket header
        (struct.pack('<BBHBBBB', 0, 0, 8+len(b''), 0x01, 0x00, 0x00, 0x00), "cp INFO"),
        (struct.pack('<BBHBBBB', 0, 0, 8+len(b''), 0x03, 0xFF, 0x00, 0x00), "cp OPEN"),
    ]:
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Approach 4: Muxer sub-cmd 0x03 (might be "send data to opened channel")
    print("\n--- Approach 4: Muxer sub=0x03 ---", flush=True)
    for cmd, label in [
        (b'\x40\x03' + bytes([sub_ch_id]) + info_req, "sub3+INFO"),
        (b'\x40\x03' + bytes([sub_ch_id]) + chan_open, "sub3+OPEN"),
    ]:
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Approach 5: Muxer sub-cmd 0x04/0x05
    print("\n--- Approach 5: Muxer sub=0x04/0x05 ---", flush=True)
    for sub in [0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A]:
        cmd = bytes([0x40, sub, sub_ch_id]) + info_req
        label = "sub=%d" % sub
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Approach 6: Try NVS commands directly now that sub-channel is open
    print("\n--- Approach 6: Direct NVS on muxer ---", flush=True)
    for cmd, label in [
        (b'\x40\x02' + bytes([sub_ch_id]) + b'\x92\x01\x32\x00\x00\x00', "mux+0x92 read"),
        (b'\x40\x02' + bytes([sub_ch_id]) + b'\x93\x00\x00\x00', "mux+0x93"),
        (b'\x92\x01\x32\x00\x00\x00', "raw 0x92 read"),
        (b'\x93\x00\x00\x00', "raw 0x93"),
    ]:
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Cleanup
    tx(dev, build_cp(0x0B, bypass_ch), "CLOSE")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
