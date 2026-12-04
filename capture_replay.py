#!/usr/bin/env python3 -u
"""Parse a USBPcap/Wireshark capture of a BB Desktop Manager session and
replay the host→device BbDevMgr packets from Linux to reach the loader channel.

Usage:
  # 1. On Windows with BB Desktop Manager + USBPcap/Wireshark:
  #    - Start USBPcap capture filtering on the BB device
  #    - Open Desktop Manager, let it connect
  #    - Wait for it to reach the "connected" state
  #    - Stop capture, save as .pcapng
  #
  # 2. Copy the .pcapng to this machine
  #
  # 3. Parse:  python3 capture_replay.py parse <file.pcapng>
  #    Shows the full packet exchange and identifies the BbDevMgr init sequence
  #
  # 4. Replay: python3 capture_replay.py replay <file.pcapng>
  #    Replays the host→device packets on the live 9900 to establish the channel,
  #    then sends RECOVER_FLASH or other ungated loader opcodes

After replay, the script sends DEVICE_INFO (0x71) as a proof-of-life test.
If that works, we have full loader access.
"""
import sys, struct, time

def parse_pcapng(path):
    """Extract USB bulk transfers from a pcapng file.
    Returns list of (direction, endpoint, data) tuples.
    direction: 'H2D' (host to device) or 'D2H' (device to host).
    """
    with open(path, 'rb') as f:
        raw = f.read()

    transfers = []
    pos = 0
    while pos < len(raw) - 12:
        block_type = struct.unpack_from('<I', raw, pos)[0]
        block_len = struct.unpack_from('<I', raw, pos + 4)[0]
        if block_len < 12 or block_len > len(raw) - pos:
            pos += 4
            continue

        if block_type == 6:  # Enhanced Packet Block
            epb_data = raw[pos + 28:pos + block_len - 4]
            iface_id = struct.unpack_from('<I', raw, pos + 8)[0]
            cap_len = struct.unpack_from('<I', raw, pos + 20)[0]
            pkt_data = raw[pos + 28:pos + 28 + cap_len]

            if len(pkt_data) >= 27:
                # USBPcap header: 27 bytes minimum
                # Offset 0: headerLen (u16)
                # Offset 2: irpId (u64)
                # Offset 10: status (u32)
                # Offset 14: function (u16)
                # Offset 16: info (u8) - 0=FDO, 1=PDO
                # Offset 17: bus (u16)
                # Offset 19: device (u16)
                # Offset 21: endpoint (u8) - with direction bit
                # Offset 22: transfer (u8) - 0=iso, 1=intr, 2=ctrl, 3=bulk
                # Offset 23: dataLength (u32)
                hdr_len = struct.unpack_from('<H', pkt_data, 0)[0]
                if hdr_len >= 27 and hdr_len <= len(pkt_data):
                    endpoint = pkt_data[21]
                    transfer_type = pkt_data[22]
                    data_len = struct.unpack_from('<I', pkt_data, 23)[0]

                    if transfer_type == 3 and data_len > 0:  # bulk
                        payload = pkt_data[hdr_len:hdr_len + data_len]
                        if len(payload) > 0:
                            direction = 'D2H' if (endpoint & 0x80) else 'H2D'
                            transfers.append((direction, endpoint, payload))

            pos += block_len
        else:
            if block_len >= 12:
                pos += block_len
            else:
                pos += 4

    return transfers


def decode_channel_packet(data):
    """Decode a Barry ChannelPacket: [socket u16 LE][size u16 LE][payload]."""
    if len(data) < 4:
        return None
    socket, size = struct.unpack_from('<HH', data, 0)
    payload = data[4:]
    return {'socket': socket, 'size': size, 'payload': payload}


def analyze_transfers(transfers):
    """Identify the BbDevMgr init sequence in captured transfers."""
    print(f'Total transfers: {len(transfers)}')
    print()

    h2d_packets = []
    for i, (direction, endpoint, data) in enumerate(transfers):
        cp = decode_channel_packet(data)
        socket = cp['socket'] if cp else '?'
        payload_hex = data[:40].hex()
        if len(data) > 40:
            payload_hex += '...'

        marker = ''
        if cp and len(cp['payload']) >= 1:
            opcode = cp['payload'][0]
            if opcode == 0x07:
                marker = ' [SELECT_MODE]'
            elif opcode == 0x08:
                marker = ' [MODE_SELECTED]'
            elif opcode == 0x09:
                marker = ' [MODE_NOT_SELECTED]'
            elif opcode == 0x0A:
                marker = ' [OPEN_SOCKET]'
            elif opcode == 0x10:
                marker = ' [OPENED_SOCKET]'
            elif opcode == 0x13:
                marker = ' [SEQUENCE_HANDSHAKE]'
            elif opcode == 0x64 and direction == 'H2D':
                marker = ' [HELLO]'
            elif opcode == 0x65:
                marker = ' [HELLO_ACK]'
            elif opcode == 0x92:
                marker = ' [NVSTORE_DUMP]'
            elif opcode == 0x71:
                marker = ' [DEVICE_INFO]'

        print(f'  [{i:4d}] {direction} ep=0x{endpoint:02X} sock={socket} '
              f'len={len(data):5d}  {payload_hex}{marker}')

        if direction == 'H2D':
            h2d_packets.append((i, endpoint, data))

    print(f'\nHost→Device packets: {len(h2d_packets)}')

    # Find the transition from channel 0 (control) to channel 8 (bypass)
    bypass_start = None
    for idx, (i, ep, data) in enumerate(h2d_packets):
        cp = decode_channel_packet(data)
        if cp and cp['socket'] == 8:
            bypass_start = idx
            print(f'\nFirst packet on socket 8 at H2D index {idx} (transfer #{i})')
            break

    return h2d_packets


def cmd_parse(argv):
    """Parse and display a pcapng capture."""
    if len(argv) < 3:
        print('Usage: capture_replay.py parse <file.pcapng>')
        return 1
    transfers = parse_pcapng(argv[2])
    if not transfers:
        print('No USB bulk transfers found. Check the capture format.')
        print('Expected: USBPcap .pcapng with bulk endpoint data.')
        return 1
    analyze_transfers(transfers)
    return 0


def cmd_replay(argv):
    """Replay host→device packets from a capture to establish the loader channel."""
    if len(argv) < 3:
        print('Usage: capture_replay.py replay <file.pcapng>')
        return 1

    import usb.core, usb.util

    EP_IN = 0x82
    EP_OUT = 0x02

    transfers = parse_pcapng(argv[2])
    if not transfers:
        print('No transfers found')
        return 1

    h2d_packets = [(i, ep, data) for i, (d, ep, data) in enumerate(transfers) if d == 'H2D']
    print(f'Loaded {len(h2d_packets)} host→device packets')

    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 0FCA:8004')
        return 1
    d.reset()
    time.sleep(4)
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('Lost after reset')
        return 1
    try:
        if d.is_kernel_driver_active(0):
            d.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(d, 0)
    print('Claimed device')

    # Replay each H2D packet, reading responses
    for idx, (orig_idx, ep, data) in enumerate(h2d_packets):
        cp = decode_channel_packet(data)
        sock = cp['socket'] if cp else '?'
        print(f'\n--- Replay [{idx}/{len(h2d_packets)}] orig#{orig_idx} '
              f'sock={sock} len={len(data)} ---')
        print(f'  TX: {data[:40].hex()}{"..." if len(data) > 40 else ""}')

        try:
            d.write(EP_OUT, data, timeout=3000)
        except Exception as e:
            print(f'  TX ERROR: {e}')
            continue

        # Read responses (up to 5, 2s timeout each)
        for i in range(5):
            try:
                r = bytes(d.read(EP_IN, 0x10000, timeout=2000))
                rcp = decode_channel_packet(r)
                rsock = rcp['socket'] if rcp else '?'
                print(f'  RX[{i}]: sock={rsock} len={len(r)} {r[:40].hex()}'
                      f'{"..." if len(r) > 40 else ""}')

                # Check for interesting responses
                if rcp and len(rcp['payload']) >= 1:
                    op = rcp['payload'][0]
                    if op == 0x65:
                        print('  >>> HELLO_ACK received! Channel may be ready.')
                    elif op == 0x08:
                        print('  >>> MODE_SELECTED')
                    elif op == 0x10:
                        print('  >>> SOCKET_OPENED')
            except Exception:
                break

        time.sleep(0.1)

    # Test: send DEVICE_INFO (0x71) on socket 8
    print('\n=== TEST: DEVICE_INFO (0x71) on socket 8 ===')
    test_pkt = struct.pack('<HH', 8, 5) + bytes([0x71])
    print(f'  TX: {test_pkt.hex()}')
    try:
        d.write(EP_OUT, test_pkt, timeout=3000)
        for i in range(5):
            try:
                r = bytes(d.read(EP_IN, 0x10000, timeout=3000))
                print(f'  RX[{i}]: {r[:60].hex()}{"..." if len(r) > 60 else ""}')
                if len(r) > 8:
                    print('  >>> GOT DATA! Loader channel is active!')
            except Exception:
                break
    except Exception as e:
        print(f'  TX ERROR: {e}')

    try:
        usb.util.release_interface(d, 0)
    except Exception:
        pass
    print('\nDONE')
    return 0


def cmd_extract(argv):
    """Extract just the BbDevMgr init packets (socket 0 + socket 8 before first
    loader opcode) for manual analysis."""
    if len(argv) < 3:
        print('Usage: capture_replay.py extract <file.pcapng>')
        return 1
    transfers = parse_pcapng(argv[2])
    if not transfers:
        print('No transfers found')
        return 1

    print('=== BbDevMgr Init Sequence (H2D) ===')
    for i, (direction, ep, data) in enumerate(transfers):
        if direction != 'H2D':
            continue
        cp = decode_channel_packet(data)
        if not cp:
            continue
        # Print all socket 0 (control) and early socket 8 (bypass) packets
        if cp['socket'] in (0, 7, 8):
            print(f'  [{i:4d}] sock={cp["socket"]} size={cp["size"]} '
                  f'payload={cp["payload"].hex()}')
    return 0


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 0

    cmd = argv[1]
    if cmd == 'parse':
        return cmd_parse(argv)
    elif cmd == 'replay':
        return cmd_replay(argv)
    elif cmd == 'extract':
        return cmd_extract(argv)
    else:
        print(f'Unknown command: {cmd}')
        print('Commands: parse, replay, extract')
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
