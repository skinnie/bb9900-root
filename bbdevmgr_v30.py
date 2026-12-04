#!/usr/bin/env python3 -Iu
"""BbDevMgr v30 — Test untested JL flash opcodes + muxer exploration.

CONFIRMED: Bypass mode is rejected from Linux (v29 exhaustive test).
All Linux BbDevMgr paths are dead.

Remaining on JL channel (which WORKS from Linux):
  - 0x7B: FORCE_ERASE (auto-mode blocked before)
  - 0x7C, 0x7D: adjacent unknowns
  - 0x7E: SAVE_MODULE (auto-mode blocked)
  - 0x7F: adjacent unknown
  - 0x89: RECOVER_FLASH (auto-mode blocked)
  - 0x9A: untested (between known and unknown range)
  - Full 0xA0-0xFF scan (never tested above 0x9F)

Also: re-read NVS from 0x78/0x79, extract flash addresses,
then try targeted writes if any write opcode responds.

SAFETY:
  - 0x6A causes reboot — SKIP
  - 0x93 enters COD-load state — SKIP
  - 0x8D wipes apps — SKIP
  - 0x91 is FLAG_TO_LOCK — SKIP (already locked, but skip anyway)
"""

import struct, time, os, sys
import usb.core, usb.util

EP = 0x02
EPI = 0x82

seq_counter = [0]
def next_seq():
    s = seq_counter[0]
    seq_counter[0] = (s + 1) & 0xFF
    return s

def build_cp(opcode, channel_id=0xFF, flags=0, seq=0, payload=b''):
    total_len = 8 + len(payload)
    return struct.pack('<BBHBBBB', 0, 0, total_len, opcode, channel_id, flags, seq) + payload

def barry(socket, data):
    total = 4 + len(data)
    return struct.pack('<HH', socket, total) + data

def tx(dev, data, label=""):
    dev.write(EP, data, timeout=5000)
    sys.stdout.write("  -> %s: %s\n" % (label, data[:64].hex()))
    sys.stdout.flush()

def rx(dev, timeout=3000):
    try:
        return bytes(dev.read(EPI, 65536, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError:
        return None

def classify(raw):
    if not raw: return None
    if len(raw) >= 8 and raw[0] == 0 and raw[1] == 0:
        tlen = struct.unpack_from('<H', raw, 2)[0]
        op = raw[4]; ch = raw[5]; sq = raw[7]
        pl = raw[8:max(8,tlen)] if tlen > 8 else b''
        return ('CP', op, ch, sq, pl)
    elif len(raw) >= 4:
        sock = struct.unpack_from('<H', raw, 0)[0]
        total = struct.unpack_from('<H', raw, 2)[0]
        data = raw[4:total] if total > 4 else raw[4:]
        return ('BARRY', sock, total, data)
    return ('RAW', raw)


def handshake(dev):
    """Proven v23 handshake -> returns (dev, ch) with HELLO_ACK."""
    host_id = os.urandom(8)
    tx(dev, build_cp(1, 0xFF, seq=next_seq(), payload=host_id), "ECHO")
    for _ in range(3):
        r = rx(dev, 3000)
        if r is None: break
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 2: break

    for atype, bsize in [(1,0x14),(4,0x08),(2,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04)]:
        pl = struct.pack('<HH', bsize, atype)
        tx(dev, build_cp(5, 0xFF, seq=next_seq(), payload=pl), "a%d" % atype)
        for _ in range(5):
            r = rx(dev, 2000)
            if r is None: break
            c = classify(r)
            if c and c[0] == 'CP' and c[1] == 6: break

    usb.util.release_interface(dev, 0)
    time.sleep(0.3)
    dev = usb.core.find(idVendor=0x0fca)
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    tx(dev, build_cp(7, 0xFF, seq=next_seq(), payload=b'RIM_JavaLoader\x00\x00'), "TERM JL")
    ch = 6
    for _ in range(5):
        r = rx(dev, 3000)
        if r is None: break
        c = classify(r)
        if c and c[0] == 'CP' and c[1] == 8:
            ch = c[2]; break

    tx(dev, build_cp(10, ch, seq=next_seq()), "AUTH")
    hello_sent = False
    for _ in range(20):
        r = rx(dev, 2000)
        if r is None:
            if hello_sent: break
            continue
        c = classify(r)
        if c and c[0] == 'BARRY' and not hello_sent:
            tx(dev, barry(ch, b'\x64\x00\x00\x00'), "HELLO")
            hello_sent = True
        elif c and c[0] == 'BARRY' and hello_sent and c[3] and c[3][0] == 0x65:
            break

    return dev, ch


def jl_cmd(dev, ch, cmd, payload=b'', label=""):
    """Send JL command, return list of Barry responses."""
    header = struct.pack('<BBH', cmd, 0x00, len(payload))
    tx(dev, barry(ch, header + payload), label or ("0x%02x" % cmd))
    responses = []
    for _ in range(8):
        r = rx(dev, 5000)
        if r is None: break
        c = classify(r)
        if c and c[0] == 'BARRY':
            responses.append(c[3])
            resp = c[3][0] if c[3] else -1
            dlen = len(c[3])
            sys.stdout.write("    resp: 0x%02x [%dB] %s\n" % (resp, dlen, c[3][:48].hex() if c[3] else ''))
            sys.stdout.flush()
            # If we got an ACK (0x64) with data_size > 0, read the data
            if resp == 0x64 and dlen >= 4:
                dsz = struct.unpack_from('<H', c[3], 2)[0]
                if dsz > 0:
                    r2 = rx(dev, 5000)
                    if r2:
                        c2 = classify(r2)
                        if c2 and c2[0] == 'BARRY':
                            responses.append(c2[3])
                            sys.stdout.write("    data: [%dB] %s\n" % (len(c2[3]), c2[3][:64].hex()))
                            sys.stdout.flush()
            break
        elif c and c[0] == 'CP':
            sys.stdout.write("    cp: op=%d\n" % c[1])
            sys.stdout.flush()
    return responses


def main():
    print("BbDevMgr v30 — Untested JL flash opcodes")
    print("=" * 60)

    dev = usb.core.find(idVendor=0x0fca)
    if not dev: print("No device"); return
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev: return
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    try:
        print("\n--- Handshake ---")
        dev, ch = handshake(dev)
        print("  JavaLoader ch=%d, HELLO_ACK" % ch)

        # Step 1: Re-read NVS tables for flash addresses
        print("\n\n--- NVS tables (0x78 + 0x79) ---")
        for cmd in [0x79, 0x78]:
            resps = jl_cmd(dev, ch, cmd, label="NVS 0x%02x" % cmd)
            if resps and len(resps) >= 2:
                data = resps[1]
                print("  0x%02x: %dB" % (cmd, len(data)))
                # Look for NVS property table
                for off in range(len(data) - 2):
                    if data[off] == 0xFF and data[off+1] == 0xFF:
                        # Scan backwards for property table start
                        start = off
                        while start > 0 and not (data[start-1] == 0xFF and data[start-2] == 0xFF):
                            start -= 2
                        if start > 0:
                            props = data[max(0, start-22):off+2]
                            print("  NVS props near offset %d: %s" % (start, props.hex()))
                # Look for flash addresses (4-byte LE, 0x4xxxxxxx range)
                for off in range(0, len(data) - 3, 4):
                    val = struct.unpack_from('<I', data, off)[0]
                    if 0x40000000 <= val <= 0x4FFFFFFF:
                        print("  Flash addr at %d: 0x%08X" % (off, val))

        # Step 2: Untested opcodes — carefully
        print("\n\n--- Untested JL opcodes ---")

        # 0x7C, 0x7D, 0x7F — adjacent to known flash ops, never tested
        for cmd in [0x7C, 0x7D, 0x7F]:
            print("\n  [0x%02x]" % cmd)
            resps = jl_cmd(dev, ch, cmd, label="0x%02x" % cmd)
            if not resps:
                print("    TIMEOUT (no response)")

        # 0x9A — between known opcodes
        print("\n  [0x9A]")
        resps = jl_cmd(dev, ch, 0x9A, label="0x9A")

        # 0xA0-0xFF — high range never scanned
        print("\n\n--- High range 0xA0-0xFF ---")
        responded = {}
        for cmd in range(0xA0, 0x100):
            resps = jl_cmd(dev, ch, cmd, label="hi 0x%02x" % cmd)
            if resps:
                responded[cmd] = resps[0][:8].hex() if resps[0] else ''
        if responded:
            print("\n  Responded (%d):" % len(responded))
            for c, r in sorted(responded.items()):
                print("    0x%02x → %s" % (c, r))
        else:
            print("  None responded in 0xA0-0xFF range")

        # Step 3: The dangerous flash opcodes (READ-ONLY probes)
        # 0x7B = FORCE_ERASE — try with no data first to see if it returns info
        print("\n\n--- Flash opcodes (read-only probes) ---")

        # 0x89 RECOVER_FLASH — might return flash state info
        print("\n  [0x89 RECOVER_FLASH — no data]")
        resps = jl_cmd(dev, ch, 0x89, label="RECOVER no data")

        # 0x7E SAVE_MODULE — with no data, might return error with info
        print("\n  [0x7E SAVE_MODULE — no data]")
        resps = jl_cmd(dev, ch, 0x7E, label="SAVE no data")

        # 0x7B FORCE_ERASE — with no data
        print("\n  [0x7B FORCE_ERASE — no data]")
        resps = jl_cmd(dev, ch, 0x7B, label="ERASE no data")

        # Step 4: Try DEVICE_INFO to verify channel is still alive
        print("\n\n--- Alive check: DEVICE_INFO ---")
        resps = jl_cmd(dev, ch, 0x71, label="DEVINFO")

        # Step 5: 0x78 response has flash address at offset 0xE8
        # Try CMD_WRITE_RAM-style commands (0x68 = GET_DATA for uploading)
        # On JL, 0x68 is SEND_DATA (used in module upload protocol)
        # Try sending NVS data with 0x68 after specific setup commands
        print("\n\n--- Write attempts via SEND_DATA ---")

        # 0x82 returns signing key list — check if 0x83 accepts keys
        print("\n  [0x83 — PUTKEYS?]")
        resps = jl_cmd(dev, ch, 0x83, label="0x83")

        # Try 0x74 (adjacent to 0x73 which returned flash segment count)
        print("\n  [0x74 — flash segment write?]")
        resps = jl_cmd(dev, ch, 0x74, label="0x74")

        # Try 0x76 and 0x77 (adjacent to 0x78/0x79 NVS read)
        print("\n  [0x76 — NVS write?]")
        resps = jl_cmd(dev, ch, 0x76, label="0x76")
        print("\n  [0x77 — NVS write?]")
        resps = jl_cmd(dev, ch, 0x77, label="0x77")

        # 0x7A — adjacent to NVS reads (0x78/0x79) and flash ops (0x7B)
        print("\n  [0x7A — NVS/flash boundary]")
        resps = jl_cmd(dev, ch, 0x7A, label="0x7A")

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("[!] %s" % e)
    finally:
        try: usb.util.release_interface(dev, 0)
        except: pass


if __name__ == '__main__':
    main()
