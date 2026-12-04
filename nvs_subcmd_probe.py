#!/usr/bin/env python3 -Iu
"""Probe all sub-commands within the 0x93 JAVADIAG sub-protocol.

Maps the full 0x00-0xFF sub-command space to find the write command.
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82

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
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, timeout=5000):
    try: return bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
    except usb.core.USBTimeoutError: return None
    except usb.core.USBError: return None

def drain(dev, timeout=1000):
    while rx(dev, timeout): timeout = 300

seq = [0]
def build_cp(op, ch=0xFF, fl=0, pl=b''):
    pkt = struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, seq[0]) + pl
    seq[0] = (seq[0] + 1) & 0xFF
    return pkt

def jl_frame(ch, data):
    return struct.pack('<HH', ch, 4 + len(data)) + data

def jl_recv_pkts(dev, ch, timeout=2000, max_pkts=20):
    pkts = []
    for _ in range(max_pkts):
        r = rx(dev, timeout)
        if r is None: break
        sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
        if sock == 0 and len(r) >= 8 and r[4] == 0x13:
            tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            continue
        if sock == 0 and len(r) >= 8 and r[4] == 0x00:
            continue
        if sock == ch and len(r) > 4:
            pkts.append(r[4:])
        timeout = 1000
    return pkts


def open_jl(dev):
    drain(dev)
    tx(dev, struct.pack('<HH', 0, 16) + struct.pack('BBBB', 1, 0xFF, 0, 0) + os.urandom(8))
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

    tx(dev, build_cp(7, 0xFF, pl=b'RIM_JavaLoader\x00\x00'))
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

    tx(dev, jl_frame(ch, b'\x64\x00\x00\x00'))
    drain(dev, 3000)
    return ch


def classify_response(pkts):
    if not pkts: return "SILENT"
    tags = []
    for p in pkts:
        if p[0] == 0x64: tags.append("ACK(0x64)")
        elif p[0] == 0x65: tags.append("HELLO_ACK")
        elif p[0] == 0x6E:
            dlen = (p[2] | (p[3] << 8)) if len(p) >= 4 else 0
            if len(p) > 4:
                tags.append("DATA(0x6E,%dB,hdr=%s)" % (dlen, p[4:8].hex() if len(p) >= 8 else p[4:].hex()))
            else:
                tags.append("DATA_HDR(0x6E,%dB)" % dlen)
        elif p[0] == 0x00 and p == b'\x00\x04\x00\x00':
            tags.append("ERR(00040000)")
        elif p[0] == 0x00:
            tags.append("STATUS(%s)" % p.hex()[:20])
        else:
            tags.append("UNK(0x%02x,%dB,%s)" % (p[0], len(p), p.hex()[:20]))
    return " + ".join(tags)


def main():
    print("JAVADIAG 0x93 Sub-command Probe", flush=True)
    print("=" * 60, flush=True)

    dev = find_dev()
    ch = open_jl(dev)
    print("JL ch=%d" % ch, flush=True)

    # Enter 0x93
    tx(dev, jl_frame(ch, b'\x93\x00\x00\x00'))
    pkts = jl_recv_pkts(dev, ch, 5000, 10)
    if not any(p[0] == 0x64 for p in pkts):
        print("0x93 failed!", flush=True)
        return
    print("0x93 active\n", flush=True)

    # Probe all sub-commands with minimal 4-byte payload
    results = {}
    skip = set()
    for subcmd in range(0x00, 0x100):
        if subcmd == 0x7A:
            skip.add(subcmd)
            continue  # skip DONE
        if subcmd == 0x93:
            skip.add(subcmd)
            continue  # skip re-entry
        if subcmd == 0x8D:
            skip.add(subcmd)
            continue  # skip CLOSE
        if subcmd == 0x78:
            skip.add(subcmd)
            continue  # skip DEVICE_RESET

        payload = bytes([subcmd, 0x00, 0x00, 0x00])
        tx(dev, jl_frame(ch, payload))
        pkts = jl_recv_pkts(dev, ch, 2000, 10)
        result = classify_response(pkts)
        results[subcmd] = result
        if result != "SILENT" and result != "ERR(00040000)":
            print("  0x%02x: %s  ***" % (subcmd, result), flush=True)
        else:
            # Print less verbose for common responses
            pass

    # Summary: show interesting commands
    print("\n=== RESULTS ===", flush=True)
    categories = {}
    for subcmd, result in sorted(results.items()):
        categories.setdefault(result, []).append(subcmd)

    for cat, cmds in sorted(categories.items(), key=lambda x: -len(x[1]) if x[0] in ("SILENT","ERR(00040000)") else 0):
        if cat in ("SILENT", "ERR(00040000)"):
            ranges = []
            start = cmds[0]
            end = cmds[0]
            for c in cmds[1:]:
                if c == end + 1:
                    end = c
                else:
                    ranges.append("0x%02x-0x%02x" % (start, end) if start != end else "0x%02x" % start)
                    start = end = c
            ranges.append("0x%02x-0x%02x" % (start, end) if start != end else "0x%02x" % start)
            print("  %s: %s" % (cat, ", ".join(ranges)), flush=True)
        else:
            for c in cmds:
                print("  0x%02x: %s" % (c, cat), flush=True)
    print("  SKIPPED: %s" % ", ".join("0x%02x" % s for s in sorted(skip)), flush=True)

    # Also try write-specific sub-cmds with larger payloads
    print("\n=== Write-candidate tests ===", flush=True)
    # Try sub-cmds that returned DATA with a data payload (maybe they switch to write mode)
    write_candidates = [c for c, r in results.items() if "DATA" in r or "ACK" in r]
    print("  Candidates: %s" % [hex(c) for c in write_candidates], flush=True)

    # Exit
    tx(dev, jl_frame(ch, b'\x7a\x00\x00\x00'))
    drain(dev, 2000)
    tx(dev, jl_frame(ch, b'\x8d\x00\x00\x00'))
    drain(dev, 1000)
    tx(dev, build_cp(0x0B, ch))
    drain(dev, 1000)
    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
