#!/usr/bin/env python3 -u
"""CHANNEL_OPEN with aggressive read from ALL endpoints.

Previous test: CHANNEL_OPEN → OPEN_ACK → USB crash.
Hypothesis: device sends AUTH_CHALLENGE on a different EP or socket,
and when we don't read it, the USB stack crashes.

Strategy: send CHANNEL_OPEN then immediately read from ALL 4 EP pairs.
"""
import usb.core, struct, sys, time, threading

EP_PAIRS = [(0x01, 0x81), (0x02, 0x82), (0x03, 0x83), (0x04, 0x84)]
VID = 0x0FCA
PID = 0x8004

OPCODE_NAMES = {
    0x00: 'RESET', 0x01: 'INFO_REQ', 0x02: 'INFO_REPLY',
    0x03: 'CH_OPEN_REQ', 0x04: 'CH_OPEN_ACK', 0x05: 'CH_OPEN_NAK',
    0x06: 'CH_OPEN_READY', 0x0A: 'AUTH_CHALLENGE', 0x0B: 'AUTH_RESPONSE',
    0x0C: 'AUTH_SUCCESS', 0x0D: 'AUTH_FAILURE', 0x13: 'QI_REPLY',
    0x15: 'AUTH_CHALLENGE2',
}

def reader_thread(dev, ep_in, results, duration=5):
    """Read from ep_in for duration seconds, store all responses."""
    end = time.time() + duration
    while time.time() < end:
        try:
            data = bytes(dev.read(ep_in, 0x10000, timeout=200))
            ts = time.time()
            results.append((ts, ep_in, data))
            print(f'  RX EP 0x{ep_in:02X} ({len(data)} bytes): {data.hex()}', flush=True)
        except usb.core.USBTimeoutError:
            continue
        except usb.core.USBError as e:
            results.append((time.time(), ep_in, f'ERROR: {e}'))
            print(f'  RX EP 0x{ep_in:02X} ERROR: {e}', flush=True)
            break

def main():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if not dev:
        print('No device')
        return 1

    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
        except: pass
    dev.set_configuration()

    def pkt(sock, data):
        return struct.pack('<HH', sock, 4 + len(data)) + data

    def tx(data):
        dev.write(0x02, data, timeout=2000)

    def rx(timeout=2000):
        try:
            return bytes(dev.read(0x82, 0x10000, timeout=timeout))
        except: return None

    # Warm up: INFO_REQUEST
    tx(pkt(0, bytes([0x01])))
    time.sleep(0.3)
    r = rx(1000)
    if not r or r[4] != 0x02:
        print('No INFO_REPLY — device not ready')
        return 1
    print('INFO_REPLY OK')

    # Start reader threads on ALL 4 EPs
    print('\n=== Starting readers on all 4 EPs ===')
    results = []
    threads = []
    for _, ep_in in EP_PAIRS:
        t = threading.Thread(target=reader_thread, args=(dev, ep_in, results, 8))
        t.daemon = True
        t.start()
        threads.append(t)

    time.sleep(0.5)

    # Send CHANNEL_OPEN with minimal format
    print('\n=== Sending CHANNEL_OPEN (minimal) ===')
    tx(pkt(0, bytes([0x03])))
    print('  Sent CHANNEL_OPEN')

    # Wait for readers to collect data
    time.sleep(3)

    # Try reading more
    print('\n=== Sending CHANNEL_OPEN with name ===')
    try:
        tx(pkt(0, bytes([0x03, 0x01, 0x00, 0x01, 0x00, 0x00])))
        print('  Sent CHANNEL_OPEN with ch_id=1')
    except usb.core.USBError as e:
        print(f'  Write failed: {e}')

    # Wait for all data
    for t in threads:
        t.join(timeout=10)

    # Print summary
    print('\n=== Summary ===')
    print(f'Total responses: {len(results)}')
    for ts, ep, data in sorted(results, key=lambda x: x[0]):
        if isinstance(data, str):
            print(f'  EP 0x{ep:02X}: {data}')
        else:
            sock = struct.unpack_from('<H', data, 0)[0] if len(data) >= 2 else -1
            op = data[4] if len(data) >= 5 else -1
            name = OPCODE_NAMES.get(op, f'0x{op:02X}')
            print(f'  EP 0x{ep:02X} sock={sock} {name}: {data.hex()[:80]}')

    return 0

if __name__ == '__main__':
    sys.exit(main())
