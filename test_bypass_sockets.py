#!/usr/bin/env python3 -u
"""Probe each RIM Bypass sub-socket for BbDevMgr response.

The MODE_SELECTED response lists sub-channels 1-5. Test each one for
application-layer responses to BbDevMgr INFO_REQUEST.
"""
import sys, time, struct
sys.path.insert(0, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
from bb9900_root import BB9900, PID_OS, os_session_init, CMD_SEQUENCE_HANDSHAKE

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def recv_app(bb, label, timeout=2000, max_reads=3):
    """Read packets, returning all (including 0x13) for diagnosis."""
    results = []
    for i in range(max_reads):
        r = bb.rx(f'{label}-{i}', timeout=timeout)
        if r is None:
            break
        results.append(r)
        if len(r) >= 5 and r[4] != CMD_SEQUENCE_HANDSHAKE:
            break  # Got an app-layer packet
    return results

def try_socket(bb, target_sock, main_sock):
    """Open a socket and send INFO_REQUEST. Returns True if app-layer response."""
    print(f"\n--- Socket {target_sock} ---")

    # Send OPEN_SOCKET
    bb.tx(bb.sock_pkt(target_sock, 0x0A), f'open:{target_sock}')

    responses = recv_app(bb, f's{target_sock}-open', timeout=2000)
    opened = False
    for r in responses:
        if len(r) >= 5:
            cmd = r[4]
            if cmd == 0x10:  # OPENED_SOCKET
                opened = True
                print(f"  OPENED")
            elif cmd == 0x0E:  # PASSWORD_CHALLENGE
                print(f"  PASSWORD_CHALLENGE — needs auth")
                return True  # Interesting!
            elif cmd == 0x0B or cmd == 0x0C:  # CLOSE_SOCKET / CLOSED_SOCKET
                print(f"  CLOSED — socket not available")
                return False
            elif cmd == CMD_SEQUENCE_HANDSHAKE:
                print(f"  (0x13 seq)")
            else:
                print(f"  Unexpected: 0x{cmd:02x} ({len(r)} bytes)")
                hexdump(r[:64])

    if not opened:
        print(f"  Did not get OPENED_SOCKET")
        return False

    # Send INFO_REQUEST (BbDevMgr opcode 1)
    print(f"  Sending INFO_REQUEST...")
    bb.tx(bb.ch_pkt(target_sock, bytes([0x01])), f's{target_sock}-info')

    responses = recv_app(bb, f's{target_sock}-info')
    got_app = False
    for r in responses:
        if len(r) >= 5:
            cmd = r[4]
            if cmd == CMD_SEQUENCE_HANDSHAKE:
                print(f"  (0x13 seq)")
            else:
                print(f"  APP RESPONSE! opcode=0x{cmd:02x} ({len(r)} bytes):")
                hexdump(r[:min(128, len(r))])
                got_app = True

    if not got_app:
        print(f"  Transport ACK only")

    # Also try sending raw 0x1B (BbDevMgr extended properties)
    print(f"  Sending extended props (0x1B)...")
    bb.tx(bb.ch_pkt(target_sock, bytes([0x1B])), f's{target_sock}-ext')
    responses = recv_app(bb, f's{target_sock}-ext', timeout=1500)
    for r in responses:
        if len(r) >= 5 and r[4] != CMD_SEQUENCE_HANDSHAKE:
            print(f"  EXT RESPONSE! opcode=0x{r[4]:02x} ({len(r)} bytes):")
            hexdump(r[:min(128, len(r))])
            got_app = True

    # Close socket
    bb.tx(bb.sock_pkt(target_sock, 0x0B), f'close:{target_sock}')
    bb.rx(f'close-ack-{target_sock}', timeout=500)

    return got_app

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
        print(f"Main socket: {sock}")

        # Try sub-sockets 0-9 and also the main socket
        interesting = []
        for target in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]:
            if target == sock:
                continue  # skip main socket, we know it doesn't work raw
            got = try_socket(bb, target, sock)
            if got:
                interesting.append(target)

        # Also try the main socket with OPEN_SOCKET
        print(f"\n--- Main socket {sock} (with OPEN_SOCKET) ---")
        bb.tx(bb.sock_pkt(sock, 0x0A), f'open:{sock}')
        responses = recv_app(bb, f'main-open')
        for r in responses:
            if len(r) >= 5:
                cmd = r[4]
                if cmd == 0x10:
                    print("  OPENED")
                    bb.tx(bb.ch_pkt(sock, bytes([0x01])), 'main-info')
                    for r2 in recv_app(bb, 'main-info'):
                        if len(r2) >= 5 and r2[4] != CMD_SEQUENCE_HANDSHAKE:
                            print(f"  APP: 0x{r2[4]:02x}")
                            hexdump(r2[:64])
                elif cmd == CMD_SEQUENCE_HANDSHAKE:
                    pass
                else:
                    print(f"  Response: 0x{cmd:02x}")

        print("\n== Summary ==")
        if interesting:
            print(f"Sockets with app-layer responses: {interesting}")
        else:
            print("No sub-sockets returned application-layer responses")
            print("BbDevMgr protocol may use a different USB endpoint")

    finally:
        bb.close()
    return 0

if __name__ == '__main__':
    sys.exit(run_test())
