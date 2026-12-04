#!/usr/bin/env python3 -u
"""Test BbDevMgr opcodes on RIM Bypass, draining 0x13 sequence ACKs.

Previous bug: we treated the 0x13 sequence handshake as the response.
Fix: skip 0x13 packets and read the actual application-layer reply.
"""
import sys, time, struct
sys.path.insert(0, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
from bb9900_root import BB9900, PID_OS, os_session_init, CMD_SEQUENCE_HANDSHAKE

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def recv_app(bb, label, timeout=3000, max_reads=5):
    """Read packets, skip 0x13 (sequence handshake), return first app-layer packet."""
    for i in range(max_reads):
        r = bb.rx(f'{label}-{i}', timeout=timeout)
        if r is None:
            return None
        # Check if this is a sequence handshake (0x13)
        if len(r) >= 5 and r[4] == CMD_SEQUENCE_HANDSHAKE:
            print(f"    (skipped 0x13 seq #{r[8] if len(r)>8 else '?'})")
            continue
        return r
    return None

def run_test():
    bb = BB9900()

    # USB reset
    print("== USB reset ==")
    if not bb.open(target_pid=PID_OS, timeout=10):
        print("Device not found")
        return 1
    bb.dev.reset()
    bb.close()
    time.sleep(3)

    if not os_session_init(bb):
        print("FAILED: device not present after reset")
        return 1

    try:
        print("\n== Select RIM Bypass ==")
        sock = bb.select_mode('RIM Bypass')
        if sock is None:
            print("RIM Bypass not available")
            return 1
        print(f"Socket: {sock}")

        if not bb.open_socket(sock):
            print("Could not open socket")
            return 1

        # 1. INFO_REQUEST (opcode 1)
        print("\n== INFO_REQUEST (opcode 0x01) ==")
        bb.tx(bb.ch_pkt(sock, bytes([0x01])), 'info')
        r = recv_app(bb, 'info')
        if r:
            print(f"  Response ({len(r)} bytes), opcode=0x{r[4]:02x}:")
            hexdump(r[:min(256, len(r))])
            # Read any continuation
            r2 = recv_app(bb, 'info-cont', timeout=1000)
            if r2:
                print(f"  Continuation ({len(r2)} bytes):")
                hexdump(r2[:min(128, len(r2))])
        else:
            print("  No response (only transport ACKs)")

        # 2. Try sending the BbDevMgr INFO_REQUEST with the FULL packet format
        # BbDevMgr protocol: the opcode is a single byte, but maybe it needs
        # a header with version/channel_id?
        print("\n== INFO_REQUEST with 4-byte header ==")
        # Try: [version=1][channel_id=0][length=0][opcode=1]
        bb.tx(bb.ch_pkt(sock, bytes([0x01, 0x00, 0x00, 0x00, 0x01])), 'info2')
        r = recv_app(bb, 'info2')
        if r:
            print(f"  Response ({len(r)} bytes):")
            hexdump(r[:min(256, len(r))])
        else:
            print("  No response")

        # 3. Try just 2 bytes
        print("\n== Various header sizes ==")
        for payload in [bytes([0x01, 0x00]), bytes([0x00, 0x01]),
                        bytes([0x01, 0x01]), bytes([0x01, 0x00, 0x01])]:
            bb.tx(bb.ch_pkt(sock, payload), 'hdr')
            r = recv_app(bb, 'hdr', timeout=1500)
            if r and len(r) >= 5 and r[4] != CMD_SEQUENCE_HANDSHAKE:
                print(f"  Payload {payload.hex()} → opcode 0x{r[4]:02x} ({len(r)} bytes)")
                hexdump(r[:min(128, len(r))])
            else:
                print(f"  Payload {payload.hex()} → transport ACK only")

        # 4. CHANNEL_OPEN_REQUEST with OPEN_READY
        print("\n== CHANNEL_OPEN_REQUEST + OPEN_READY ==")
        ch_name = b'RIMDeviceConfig\x00'
        ready_pkt = bb.ch_pkt(sock, bytes([0x06]))

        print("  Sending CHANNEL_OPEN_REQUEST (0x03)...")
        bb.tx(bb.ch_pkt(sock, bytes([0x03]) + ch_name), 'ch-open')
        r = recv_app(bb, 'ch-open')
        if r:
            opcode = r[4] if len(r) > 4 else -1
            print(f"  Response opcode=0x{opcode:02x} ({len(r)} bytes):")
            hexdump(r[:min(128, len(r))])

            if opcode == 0x04:  # CHANNEL_OPEN_ACK
                print("  ACK! Sending CHANNEL_OPEN_READY (0x06)...")
                bb.tx(ready_pkt, 'ch-ready')
                for i in range(5):
                    r2 = recv_app(bb, f'ready-{i}', timeout=2000)
                    if r2 is None:
                        print(f"  Read {i}: timeout")
                        break
                    print(f"  Read {i} opcode=0x{r2[4]:02x} ({len(r2)} bytes):")
                    hexdump(r2[:min(128, len(r2))])
            elif opcode == 0x0A:  # AUTH_CHALLENGE
                print("  AUTH_CHALLENGE! Device wants auth")
                hexdump(r)
            elif opcode == 0x05:  # NAK
                print("  NAK — channel refused")
        else:
            print("  No application response — only transport ACKs")
            print("  Device likely only does BbDevMgr via its own USB driver")

    finally:
        bb.close()
    return 0

if __name__ == '__main__':
    sys.exit(run_test())
