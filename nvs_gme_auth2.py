#!/usr/bin/env python3
"""GME Data auth v2 — deeper analysis of the muxer sub-channel protocol.

Key insight from v1: muxer OPEN works, response is 18B.
Hypothesis: response bytes after 40 01 01 might contain protocol params.

Response: 40 01 01 04 00 00 00 0a 49 00 00 00 00 49 00 00 00 08

Possible decode:
  40 01 = muxer OPEN ACK
  01 = sub-channel assigned
  04 00 00 00 = max frame? (4 LE = 4?)
  0a = new socket ID? or opcode telling us what the sub-ch speaks?
  49 00 00 00 = rx window? (73 LE)
  00 = separator
  49 00 00 00 = tx window?
  08 = ??

OR: TLV pairs within the muxer response:
  type=04, value=00 00 00
  type=0a, value=49 00 00 00
  type=00, value=49 00 00 00
  type=08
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
    print("GME Data Auth v2", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    barry_handshake(dev)
    bypass_ch = open_bypass(dev)
    if bypass_ch is None:
        print("Failed to open Bypass"); return
    print("Bypass ch=%d\n" % bypass_ch, flush=True)

    # Open GME Data
    print("=== Opening GME Data ===", flush=True)
    tx(dev, barry_frame(bypass_ch, b'\x40\x01\x00\x08\x00GME Data'), "MUXER OPEN")
    results = recv_all(dev, bypass_ch, 5000, 10)
    if not results:
        print("No response!"); return

    # Parse response
    resp = results[0]
    print("\n  Response analysis:", flush=True)
    print("  Full: %s" % resp.hex(), flush=True)
    for i, b in enumerate(resp):
        print("    [%2d] 0x%02x = %3d  '%s'" % (i, b, b, chr(b) if 32 <= b < 127 else '.'), flush=True)

    # Long wait for async auth challenge
    print("\n=== Waiting 10s for async data ===", flush=True)
    async_data = recv_all(dev, bypass_ch, 10000, 30)
    if async_data:
        print("  Got %d async packets!" % len(async_data), flush=True)
    else:
        print("  Nothing arrived async", flush=True)

    # Try using the sub-channel with JUST the sub-channel ID as prefix
    # (like a multiplexer: <1-byte channel id><payload>)
    print("\n=== Sub-channel framing: 1-byte ID prefix ===", flush=True)
    sub_ch = 0x01
    for cmd, label in [
        (bytes([sub_ch, 0x01, 0x00, 0x00, 0x00]), "ch1+INFO_REQ"),
        (bytes([sub_ch, 0x03, 0xFF, 0x00, 0x00]), "ch1+CHAN_OPEN"),
        (bytes([sub_ch]) + b'\x92\x01\x32\x00\x00\x00', "ch1+0x92"),
        (bytes([sub_ch]) + b'\x93\x00\x00\x00', "ch1+0x93"),
    ]:
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Maybe 2-byte sub-channel ID (LE u16)
    print("\n=== Sub-channel framing: 2-byte ID prefix ===", flush=True)
    for cmd, label in [
        (struct.pack('<H', sub_ch) + b'\x01\x00\x00\x00', "ch1_16+INFO"),
        (struct.pack('<H', sub_ch) + b'\x03\xFF\x00\x00', "ch1_16+OPEN"),
    ]:
        print("  [%s]" % label, flush=True)
        tx(dev, barry_frame(bypass_ch, cmd), label)
        recv_all(dev, bypass_ch, 3000, 5)

    # Try opening a SECOND Barry socket and linking it
    # The muxer might map sub-channel 1 to a separate socket
    print("\n=== Opening socket 10 (the 0x0a from response) ===", flush=True)
    tx(dev, build_cp(0x0A, 0x0A), "OPEN_SOCKET ch=10")
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if auto_seq(dev, r): continue
        if len(r) >= 8:
            print("  cp: op=0x%02x ch=%d" % (r[4], r[5]), flush=True)
            if r[4] == 0x10:
                print("  Socket 10 opened!", flush=True)
                # Try sending on this socket
                for cmd, label in [
                    (b'\x01\x00\x00\x00', "INFO_REQ"),
                    (b'\x03\xFF\x00\x00', "CHAN_OPEN"),
                    (b'\x92\x01\x32\x00\x00\x00', "0x92 read"),
                    (b'\x93\x00\x00\x00', "0x93"),
                ]:
                    print("  [sock10 %s]" % label, flush=True)
                    tx(dev, barry_frame(0x0A, cmd), label)
                    recv_all(dev, 0x0A, 3000, 5)
                break
            elif r[4] == 0x05:
                print("  Socket 10 REJECTED", flush=True)
                break

    # Also try other USB endpoints
    print("\n=== Probing other USB endpoints ===", flush=True)
    for ep_addr in [0x81, 0x83, 0x84, 0x85, 0x86]:
        try:
            data = bytes(dev.read(ep_addr, 0x10000, timeout=1000))
            print("  EP 0x%02x: %dB %s" % (ep_addr, len(data), data.hex()[:40]), flush=True)
        except usb.core.USBTimeoutError:
            print("  EP 0x%02x: timeout" % ep_addr, flush=True)
        except usb.core.USBError as e:
            print("  EP 0x%02x: %s" % (ep_addr, e), flush=True)

    # Try USB control transfers for BbDevMgr
    print("\n=== USB control transfers ===", flush=True)
    for req_type, req, val, idx in [
        (0xC0, 0x01, 0, 0),  # vendor device-to-host
        (0xC0, 0x02, 0, 0),
        (0xC0, 0x0A, 0, 0),
        (0xC0, 0x92, 0, 0),
        (0xC0, 0x93, 0, 0),
        (0xC1, 0x01, 0, 0),  # vendor interface-to-host
        (0xC1, 0x01, 0, 1),
    ]:
        try:
            data = bytes(dev.ctrl_transfer(req_type, req, val, idx, 256, timeout=2000))
            print("  ctrl(0x%02x,0x%02x,%d,%d): %dB %s" % (req_type, req, val, idx, len(data), data.hex()[:40]), flush=True)
        except usb.core.USBError as e:
            if 'pipe' in str(e).lower() or 'stall' in str(e).lower():
                pass  # STALL = not supported
            else:
                print("  ctrl(0x%02x,0x%02x,%d,%d): %s" % (req_type, req, val, idx, e), flush=True)

    # List all USB interfaces and endpoints
    print("\n=== USB descriptor ===", flush=True)
    cfg = dev.get_active_configuration()
    for intf in cfg:
        print("  Interface %d: class=0x%02x subclass=0x%02x proto=0x%02x" %
              (intf.bInterfaceNumber, intf.bInterfaceClass,
               intf.bInterfaceSubClass, intf.bInterfaceProtocol), flush=True)
        for ep in intf:
            print("    EP 0x%02x: %s, maxPacket=%d" %
                  (ep.bEndpointAddress,
                   'IN' if ep.bEndpointAddress & 0x80 else 'OUT',
                   ep.wMaxPacketSize), flush=True)

    # Cleanup
    tx(dev, build_cp(0x0B, bypass_ch), "CLOSE")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
