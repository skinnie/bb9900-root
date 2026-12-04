#!/usr/bin/env python3 -Iu
"""Read the full GME Data muxer open response — may contain truncated AUTH_CHALLENGE.

Response: 40 01 01 04 00 00 00 0a 49 00 00 00 00 49 00 00 00 08
Hypothesis: 0a = AUTH_CHALLENGE, 49 00 = u16 LE payload length = 73,
but only 6 bytes received. Rest comes in follow-up packets or needs ACK.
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
    if label: print("  -> %s [%dB]" % (label, len(data)), flush=True)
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

def recv_verbose(dev, bypass_ch, timeout=5000, max_reads=50, label=""):
    results = []
    for i in range(max_reads):
        r = rx(dev, timeout)
        if r is None:
            if i == 0 and label: print("    %s: timeout" % label, flush=True)
            break
        if auto_seq(dev, r): continue
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == bypass_ch and len(r) > 4:
            data = r[4:]
            results.append(data)
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:48])
            print("    [%dB] %s |%s|" % (len(data), data.hex(), asc), flush=True)
        elif sock == 0 and len(r) >= 8:
            print("    ctrl: op=0x%02x ch=%d seq=%d" % (r[4], r[5], r[7] if len(r)>7 else 0), flush=True)
        else:
            print("    raw[%dB]: %s" % (len(r), r.hex()[:60]), flush=True)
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
    print("GME Data Full Read", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)
    bypass_ch = open_bypass(dev)
    if bypass_ch is None:
        print("Failed to open Bypass"); return
    print("Bypass ch=%d\n" % bypass_ch, flush=True)

    # Phase 1: Open GME Data and read ALL data with long timeout
    print("=== Phase 1: Open GME Data + extended read ===", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x40\x01\x00\x08\x00GME Data'), "MUXER OPEN")
    results = recv_verbose(dev, bypass_ch, 5000, 30, "open")

    # Analyze the muxer open response
    if results:
        resp = results[0]
        print("\n  Response decode:", flush=True)
        # After 40 01 01 header (3 bytes), remaining = channel params
        if len(resp) > 3 and resp[0] == 0x40 and resp[1] == 0x01:
            inner = resp[3:]
            print("  Inner (%dB): %s" % (len(inner), inner.hex()), flush=True)
            # Try decode as: [4-byte param] [BbDevMgr channel packet stream]
            if len(inner) >= 4:
                param = struct.unpack_from('<I', inner, 0)[0]
                print("  Param (u32 LE): 0x%08x (%d)" % (param, param), flush=True)
                stream = inner[4:]
                print("  Channel stream (%dB): %s" % (len(stream), stream.hex()), flush=True)
                # Try to parse as [cmd][payload...]
                if stream:
                    cmd = stream[0]
                    print("  First cmd byte: 0x%02x (%s)" % (cmd, {
                        0x00: 'RESET_REPLY', 0x01: 'INFO_REQ', 0x02: 'INFO_REPLY',
                        0x03: 'OPEN_REQ', 0x04: 'OPEN_ACK', 0x05: 'OPEN_NAK',
                        0x06: 'OPEN_READY', 0x0a: 'AUTH_CHALLENGE', 0x0b: 'AUTH_RESPONSE',
                        0x0c: 'AUTH_SUCCESS', 0x0d: 'AUTH_FAILURE', 0x15: 'AUTH_CHALLENGE2'
                    }.get(cmd, 'UNKNOWN')), flush=True)

    # Phase 2: Wait for async data for 15 seconds
    print("\n=== Phase 2: Wait 15s for async data ===", flush=True)
    async_data = recv_verbose(dev, bypass_ch, 15000, 50, "async")

    # Phase 3: Try different ACK formats to trigger more data
    print("\n=== Phase 3: ACK formats ===", flush=True)

    ack_attempts = [
        # Muxer ACK (from Desktop channel pattern)
        (b'\x41\x00\x00', "muxer ACK 41 00 00"),
        # Muxer data ACK: 40 02 01 (sub-channel 1 data frame, empty)
        (b'\x40\x02\x01', "muxer DATA empty"),
        # Echo back the sub-channel open:  40 01 01 00 00 00 00
        (b'\x40\x01\x01\x00\x00\x00\x00', "echo open"),
        # BbDevMgr OPEN_ACK on muxer: 40 02 01 04 00 00 00
        (b'\x40\x02\x01\x04\x00\x00\x00', "data+OPEN_ACK"),
        # BbDevMgr AUTH_RESPONSE on muxer (placeholder)
        (b'\x40\x02\x01\x0b\x00\x00\x00', "data+AUTH_RSP"),
        # Full 8-byte BbDevMgr INFO_REQUEST via muxer data
        (b'\x40\x02\x01\x00\x00\x08\x00\x01\x00\x00\x00', "data+CP_INFO"),
        # Full 8-byte BbDevMgr CHANNEL_OPEN_REQUEST via muxer data
        (b'\x40\x02\x01\x00\x00\x08\x00\x03\xff\x00\x00', "data+CP_OPEN"),
    ]

    for cmd, label in ack_attempts:
        print("\n--- %s ---" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_verbose(dev, bypass_ch, 3000, 10, label)

    # Phase 4: Try the BbDevMgr channel packet format directly on bypass (no muxer wrapper)
    print("\n=== Phase 4: Direct BbDevMgr ChannelPacket on bypass ===", flush=True)
    # Format: [reserved 00][reserved 00][total_len u16 LE][cmd][ch][flags][seq]
    for label, pkt in [
        ("CP_INFO",  struct.pack('<BBHBBBB', 0, 0, 8, 0x01, 0x00, 0x00, 0x00)),
        ("CP_OPEN",  struct.pack('<BBHBBBB', 0, 0, 8, 0x03, 0xFF, 0x00, 0x00)),
        ("CP_QUERY", struct.pack('<BBHBBBB', 0, 0, 8, 0x12, 0x00, 0x00, 0x00)),
    ]:
        print("\n--- %s ---" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, pkt), label)
        recv_verbose(dev, bypass_ch, 3000, 10, label)

    # Cleanup
    tx(dev, build_cp(0x0B, bypass_ch), "CLOSE")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
