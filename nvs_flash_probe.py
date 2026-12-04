#!/usr/bin/env python3
"""Probe the flash layout via 0x93+0x68 and JL flash opcodes.

0x68 within 0x93 reads flash pages (confirmed: returns 0x6E data entries).
0x87 returns flash geometry.
0x73 returns segment count (5).
Goal: find NVS flash address, then try JL flash write opcodes.

Flash address from 0x78: 0x479FFFFC (NVS flash region base?)
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82

seq = [0]
def build_cp(op, ch=0xFF, fl=0, pl=b''):
    pkt = struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, seq[0]) + pl
    seq[0] = (seq[0] + 1) & 0xFF
    return pkt

def jl_frame(ch, data):
    return struct.pack('<HH', ch, 4 + len(data)) + data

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
    if label: print("  -> %s" % label, flush=True)
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, timeout=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
    except usb.core.USBTimeoutError: return None
    except usb.core.USBError: return None

def drain(dev, timeout=1000):
    while rx(dev, timeout): timeout = 300

def jl_recv(dev, ch, timeout=5000, max_pkts=50):
    pkts = []
    for _ in range(max_pkts):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == 0 and len(r) >= 8 and r[4] == 0x13:
            tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            continue
        if sock == ch and len(r) > 4:
            pkt = r[4:]
            pkts.append(pkt)
        timeout = 2000
    return pkts

def jl_recv_data(dev, ch, timeout=5000):
    all_data = b''
    for _ in range(100):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == 0 and len(r) >= 8 and r[4] == 0x13:
            tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            continue
        if sock == ch and len(r) > 4:
            pkt = r[4:]
            if pkt[0] == 0x6E and len(pkt) > 4:
                all_data += pkt[4:]
            elif pkt[0] == 0x64:
                pass
            elif pkt[0] == 0x00 and pkt == b'\x00\x04\x00\x00':
                break
            elif pkt[0] not in (0x64, 0x00):
                all_data += pkt
        timeout = 2000
    return all_data


def open_jl(dev):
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
    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'), "JL mode")
    ch = None
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x08: ch = r[5]; break
    if ch is None: sys.exit("JL mode failed")
    tx(dev, build_cp(0x0A, ch))
    for _ in range(10):
        r = rx(dev, 5000)
        if r is None: break
        if len(r) >= 8 and r[4] == 0x10: break
    drain(dev, 2000)
    tx(dev, jl_frame(ch, b'\x64\x00\x00\x00'), "HELLO")
    drain(dev, 3000)
    return ch


def main():
    print("Flash Layout Probe + NVS Flash Write Attempt", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    ch = open_jl(dev)
    print("JL ch=%d\n" % ch, flush=True)

    # Phase 1: Collect flash geometry
    print("=== Flash geometry (0x87) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x87\x00\x00\x00'), "0x87")
    data87 = jl_recv_data(dev, ch, 5000)
    if data87:
        print("  %d bytes: %s" % (len(data87), data87.hex()), flush=True)
        for i in range(0, len(data87) - 3, 4):
            val = struct.unpack_from('<I', data87, i)[0]
            print("  offset %d: 0x%08x (%d)" % (i, val, val), flush=True)

    # Phase 2: Flash segments (0x73)
    print("\n=== Flash segments (0x73) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x73\x00\x00\x00'), "0x73")
    data73 = jl_recv_data(dev, ch, 5000)
    if data73:
        print("  %d bytes: %s" % (len(data73), data73.hex()), flush=True)

    # Phase 3: Bootrom info dumps
    print("\n=== Bootrom info (0x78, 460B) ===", flush=True)
    tx(dev, jl_frame(ch, b'\x78\x00\x00\x00\x00\x00\x00\x00'), "0x78")
    data78 = jl_recv_data(dev, ch, 5000)
    if data78:
        print("  %d bytes" % len(data78), flush=True)
        # Look for addresses near the end
        for i in range(max(0, len(data78) - 32), len(data78) - 3, 4):
            val = struct.unpack_from('<I', data78, i)[0]
            if val > 0x40000000:
                print("  offset %d: 0x%08x" % (i, val), flush=True)
        # Look for NVS base address
        for i in range(len(data78) - 3):
            val = struct.unpack_from('<I', data78, i)[0]
            if val == 0x479FFFFC:
                print("  NVS base 0x479FFFFC at offset %d" % i, flush=True)

    # Phase 4: Enter 0x93 and read flash pages with 0x68
    print("\n=== Enter 0x93 sub-protocol ===", flush=True)
    tx(dev, jl_frame(ch, b'\x93\x00\x00\x00'), "0x93")
    pkts = jl_recv(dev, ch, 5000, 10)
    if not any(p[0] == 0x64 for p in pkts):
        print("  0x93 failed!", flush=True)
        return

    # 0x68 reads flash pages. Try different page numbers / addresses
    print("\n=== Flash page read (0x68) with various params ===", flush=True)
    for param, label in [
        (b'\x68\x00\x00\x00', "page 0"),
        (b'\x68\x01\x00\x00', "page 1"),
        (b'\x68\x02\x00\x00', "page 2"),
        (b'\x68\xff\x00\x00', "page 255"),
        (b'\x68\x00\x01\x00', "param 0x0100"),
        (b'\x68\x00\x00\x01', "param 0x010000"),
        # Try NVS-related addresses
        (b'\x68' + struct.pack('<I', 0x479FFFFC)[:3], "addr 0x479FFF"),
        (b'\x68' + struct.pack('<I', 0x47A00000)[:3], "addr 0x47A000"),
    ]:
        print("  [%s] %s" % (label, param.hex()), flush=True)
        tx(dev, jl_frame(ch, param), label)
        sub_pkts = jl_recv(dev, ch, 3000, 15)
        total_data = 0
        for p in sub_pkts:
            if p[0] == 0x6E and len(p) > 4:
                total_data += len(p) - 4
            elif p[0] == 0x00 and p == b'\x00\x04\x00\x00':
                print("    ERROR response", flush=True)
        if total_data > 0:
            print("    Got %d bytes of data" % total_data, flush=True)
            # Show first bytes
            for p in sub_pkts:
                if p[0] == 0x6E and len(p) > 4:
                    print("    first: %s" % p[4:min(20,len(p))].hex(), flush=True)
                    break

    # Exit 0x93
    print("\n=== Exit 0x93 ===", flush=True)
    tx(dev, jl_frame(ch, b'\x7a\x00\x00\x00'), "DONE")
    drain(dev, 2000)

    # Phase 5: Try JL flash opcodes with NVS flash address
    # 0x7B = FORCE_ERASE, 0x7C/0x7D/0x7E = flash ops, 0x89 = RECOVER_FLASH
    # These return error 0x00 normally (need parameters), but maybe with the right params...
    print("\n=== JL flash opcodes with NVS address ===", flush=True)
    nvs_addr = 0x479FFFFC
    for opcode, label in [
        (0x7B, "FORCE_ERASE"),
        (0x7C, "flash_7C"),
        (0x7D, "flash_7D"),
        (0x7E, "SAVE_MODULE"),
        (0x7F, "flash_7F"),
        (0x74, "flash_74"),
        (0x89, "RECOVER_FLASH"),
    ]:
        # Try with address as parameter
        payload = bytes([opcode]) + struct.pack('<I', nvs_addr) + b'\x00' * 4
        tx(dev, jl_frame(ch, payload), "%s(0x%08x)" % (label, nvs_addr))
        sub_pkts = jl_recv(dev, ch, 3000, 10)
        for p in sub_pkts:
            tag = "0x%02x" % p[0] if p else "empty"
            if p[0] == 0x64:
                print("    ** ACK for %s! **" % label, flush=True)
                # Show full response
                print("    response: %s" % p.hex()[:40], flush=True)
            elif p[0] == 0x00 and len(p) >= 4:
                errcode = struct.unpack_from('<I', p)[0]
                if errcode != 0x00040000:
                    print("    %s: error 0x%08x" % (label, errcode), flush=True)
            elif p[0] != 0x00:
                print("    %s: unexpected 0x%02x %s" % (label, p[0], p.hex()[:20]), flush=True)

    # Cleanup
    tx(dev, jl_frame(ch, b'\x8d\x00\x00\x00'), "CLOSE")
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, ch), "CLOSE_CH")
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
