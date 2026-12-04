#!/usr/bin/env python3 -u
"""Test cross-endpoint communication.

EP1 accepts writes but times out on reads. Maybe responses come back on EP2?
Also test: write EP1, handshake via class control first, then read.
"""
import sys, time, struct, usb.core

VID = 0x0FCA
PID = 0x8004

def main():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print('Device not found')
        return 1

    print(f'Found: {dev.product}')
    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
        except Exception:
            pass
    dev.set_configuration()

    # Class control handshake first
    print('=== Class control handshake ===')
    caps = dev.ctrl_transfer(0xA1, 0xA5, 0, 1, 2, timeout=1000)
    print(f'  Caps: 0x{struct.unpack("<H", bytes(caps))[0]:04X}')

    config = dev.ctrl_transfer(0xA1, 0xA8, 0, 0, 256, timeout=1000)
    print(f'  Config ({len(bytes(config))} bytes): {bytes(config).hex()}')

    # Drain all EPs
    print('\n=== Drain all EPs ===')
    for ep_in in [0x81, 0x82, 0x83, 0x84]:
        try:
            data = bytes(dev.read(ep_in, 4096, timeout=300))
            print(f'  EP 0x{ep_in:02X}: {data.hex()}')
        except (usb.core.USBTimeoutError, usb.core.USBError):
            pass

    # ================================================================
    # Test 1: Write INFO_REQUEST on EP1, read ALL EPs
    # ================================================================
    info_req = struct.pack('<HH', 0, 5) + bytes([0x01])
    print('\n=== Write EP1, read ALL ===')
    dev.write(0x01, info_req, timeout=2000)
    print('  Wrote 5 bytes to EP1')
    time.sleep(0.5)
    for ep_in in [0x81, 0x82, 0x83, 0x84]:
        try:
            data = bytes(dev.read(ep_in, 4096, timeout=500))
            print(f'  EP 0x{ep_in:02X} response: {len(data)} bytes: {data.hex()}')
        except usb.core.USBTimeoutError:
            pass
        except usb.core.USBError as e:
            print(f'  EP 0x{ep_in:02X} error: {e}')

    # ================================================================
    # Test 2: Write QUERY_INFO on EP1, read ALL EPs
    # ================================================================
    query_req = struct.pack('<HH', 0, 5) + bytes([0x12])
    print('\n=== Write EP1 QUERY, read ALL ===')
    dev.write(0x01, query_req, timeout=2000)
    print('  Wrote 5 bytes to EP1')
    time.sleep(0.5)
    for ep_in in [0x81, 0x82, 0x83, 0x84]:
        try:
            data = bytes(dev.read(ep_in, 4096, timeout=500))
            print(f'  EP 0x{ep_in:02X} response: {len(data)} bytes: {data.hex()}')
        except usb.core.USBTimeoutError:
            pass
        except usb.core.USBError as e:
            print(f'  EP 0x{ep_in:02X} error: {e}')

    # ================================================================
    # Test 3: Write on EP1 with 0xA2 class-OUT activation first
    # ================================================================
    print('\n=== Class OUT 0xA2 → EP1 write → read ===')
    for wVal in [0x01, 0x02, 0x04, 0x08, 0x10, 0x100]:
        try:
            dev.ctrl_transfer(0x21, 0xA2, wVal, 0, b'', timeout=500)
        except usb.core.USBError:
            continue

        dev.write(0x01, info_req, timeout=1000)
        time.sleep(0.3)
        for ep_in in [0x81, 0x82]:
            try:
                data = bytes(dev.read(ep_in, 4096, timeout=300))
                print(f'  wVal=0x{wVal:04X} EP 0x{ep_in:02X}: {data.hex()}')
            except (usb.core.USBTimeoutError, usb.core.USBError):
                pass

    # ================================================================
    # Test 4: What does the 0xA8 config mean for EP mapping?
    # Config was: 11 00 01 01 04 00 01 02 01 02 02 02 03 02 03 03 02
    # Byte 4 = EP count (4), then EP descriptors?
    # Let's decode: bytes 5-16:
    # [00 01 02 01] [02 02 02 03] [02 03 03 02]
    # Could be: [mode, EP_out, EP_in, flags] × 4
    # EP1: mode=0, out=1, in=2, flags=1 → EP1→EP2?!
    # EP2: mode=2, out=2, in=2, flags=3 → EP2→EP2
    # EP3: mode=2, out=3, in=3, flags=2 → EP3→EP3
    # Wait that doesn't parse right. Let me try different grouping.
    # ================================================================
    print('\n=== Config decode ===')
    config_data = bytes(config)
    print(f'  Raw: {config_data.hex()}')
    # Try parsing as: [len=0x11][unk=0x00][unk=0x01][unk=0x01][count=4]
    # Then 3 bytes per EP pair: [out_ep, in_ep, flags]
    # Bytes 5-16: 00 01 02 01 02 02 02 03 02 03 03 02
    # 4 pairs × 3 bytes = 12, matches!
    # Pair 0: out=0x00, in=0x01, flags=0x02 → EP0/EP1 (control?)
    # Pair 1: out=0x01, in=0x02, flags=0x02 → EP1→EP2!
    # Pair 2: out=0x02, in=0x03, flags=0x02 → EP2→EP3
    # Pair 3: out=0x03, in=0x03, flags=0x02 → EP3→EP3
    # Wait — this would mean EP1 OUT responds on EP2 IN!
    if len(config_data) >= 17:
        count = config_data[4]
        print(f'  Count: {count} EP pairs')
        offset = 5
        for i in range(min(count, 4)):
            if offset + 3 <= len(config_data):
                a, b, c = config_data[offset], config_data[offset+1], config_data[offset+2]
                print(f'  Pair {i}: {a:02X} {b:02X} {c:02X}')
                offset += 3

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
