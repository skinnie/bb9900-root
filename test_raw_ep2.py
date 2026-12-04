#!/usr/bin/env python3 -u
"""Test raw BbDevMgr packets on EP2 WITHOUT Barry protocol init.

Theory: BbDevMgr.exe doesn't use Barry framing. It opens the USB device
via the RIM driver and sends/receives raw channel protocol packets
directly on the bulk endpoint.

Also try EP1 (the other candidate) with and without Barry init.
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA
PID = 0x8004

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def try_read(dev, ep_in, timeout=2000):
    try:
        data = dev.read(ep_in, 4096, timeout=timeout)
        return bytes(data)
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def run_test():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print('Device not found')
        return 1

    print(f'Found: {dev.manufacturer} {dev.product}')
    dev.reset()
    time.sleep(3)

    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if not dev:
        return 1

    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
        except Exception:
            pass

    dev.set_configuration()
    usb.util.claim_interface(dev, 0)

    # ================================================================
    # Test 1: Raw BbDevMgr on EP2 WITHOUT Barry init
    # ================================================================
    print('\n' + '='*60)
    print('Test 1: Raw channel packets on EP2 (no Barry init)')
    print('='*60)

    # Check for pending data first
    r = try_read(dev, 0x82, timeout=500)
    if r and not isinstance(r, str):
        print(f'  Pending data: {r[:32].hex()}...')

    # Send raw INFO_REQUEST (single byte opcode 1)
    print('\n  a) Raw byte [0x01]...')
    dev.write(0x02, bytes([0x01]), timeout=2000)
    r = try_read(dev, 0x82, timeout=2000)
    if r and not isinstance(r, str):
        print(f'    Response ({len(r)} bytes):')
        hexdump(r[:128])
    else:
        print(f'    {r or "Timeout"}')

    # Send BbDevMgr CHANNEL_OPEN_REQUEST with channel name
    print('\n  b) [0x03] + "RIMDeviceConfig\\0"...')
    pkt = bytes([0x03]) + b'RIMDeviceConfig\x00'
    dev.write(0x02, pkt, timeout=2000)
    r = try_read(dev, 0x82, timeout=2000)
    if r and not isinstance(r, str):
        print(f'    Response ({len(r)} bytes):')
        hexdump(r[:128])
    else:
        print(f'    {r or "Timeout"}')

    # Try with length prefix: [u16 LE total_len] [opcode] [data]
    print('\n  c) Length-prefixed: [len=17][0x03]["RIMDeviceConfig\\0"]...')
    payload = bytes([0x03]) + b'RIMDeviceConfig\x00'
    pkt = struct.pack('<H', len(payload)) + payload
    dev.write(0x02, pkt, timeout=2000)
    r = try_read(dev, 0x82, timeout=2000)
    if r and not isinstance(r, str):
        print(f'    Response ({len(r)} bytes):')
        hexdump(r[:128])
    else:
        print(f'    {r or "Timeout"}')

    # Try with 4-byte header: [u16 LE len][u16 LE channel_id][opcode][data]
    print('\n  d) 4-byte header: [len=19][ch=0][0x03]["RIMDeviceConfig\\0"]...')
    payload = bytes([0x03]) + b'RIMDeviceConfig\x00'
    pkt = struct.pack('<HH', len(payload) + 4, 0) + payload
    dev.write(0x02, pkt, timeout=2000)
    r = try_read(dev, 0x82, timeout=2000)
    if r and not isinstance(r, str):
        print(f'    Response ({len(r)} bytes):')
        hexdump(r[:128])
    else:
        print(f'    {r or "Timeout"}')

    # ================================================================
    # Test 2: Try the BbDevMgr IOCTL read pattern
    # The IOCTL 0x222044 reads up to 2044 bytes. Maybe the device
    # sends data only when polled? Send an empty packet and read.
    # ================================================================
    print('\n' + '='*60)
    print('Test 2: Empty write then read (poll pattern)')
    print('='*60)

    # Send zero-length packet
    print('\n  a) Zero-length write...')
    try:
        dev.write(0x02, b'', timeout=2000)
        r = try_read(dev, 0x82, timeout=2000)
        if r and not isinstance(r, str):
            print(f'    Response ({len(r)} bytes):')
            hexdump(r[:128])
        else:
            print(f'    {r or "Timeout"}')
    except usb.core.USBError as e:
        print(f'    Write error: {e}')

    # Just read without writing (maybe device has something buffered)
    print('\n  b) Raw read (no write)...')
    for i in range(3):
        r = try_read(dev, 0x82, timeout=1000)
        if r and not isinstance(r, str):
            print(f'    Read {i}: {len(r)} bytes')
            hexdump(r[:128])
        else:
            break

    # ================================================================
    # Test 3: Same tests on EP1
    # ================================================================
    print('\n' + '='*60)
    print('Test 3: Raw channel packets on EP1 (no Barry init)')
    print('='*60)

    print('\n  a) Raw byte [0x01]...')
    dev.write(0x01, bytes([0x01]), timeout=2000)
    r = try_read(dev, 0x81, timeout=2000)
    if r and not isinstance(r, str):
        print(f'    Response ({len(r)} bytes):')
        hexdump(r[:128])
    else:
        print(f'    {r or "Timeout"}')

    # Try with length prefix
    print('\n  b) Length-prefixed CHANNEL_OPEN on EP1...')
    payload = bytes([0x03]) + b'RIMDeviceConfig\x00'
    pkt = struct.pack('<H', len(payload)) + payload
    dev.write(0x01, pkt, timeout=2000)
    r = try_read(dev, 0x81, timeout=2000)
    if r and not isinstance(r, str):
        print(f'    Response ({len(r)} bytes):')
        hexdump(r[:128])
    else:
        print(f'    {r or "Timeout"}')

    # ================================================================
    # Test 4: Barry intro on EP1 then channel packets
    # ================================================================
    print('\n' + '='*60)
    print('Test 4: Barry init on EP1 then channel packets')
    print('='*60)

    intro = bytes.fromhex('0000100001ff0000a818da8d6c020000')
    dev.write(0x01, intro, timeout=2000)
    r = try_read(dev, 0x81, timeout=3000)
    if r and not isinstance(r, str):
        print(f'  Intro response ({len(r)} bytes): {r.hex()}')
        # If we got a Barry response, try select mode
        if len(r) == 16 and r[4] == 0x02:
            print('  Barry-style ACK! Sending SELECT_MODE "RIM Bypass"...')
            mode_name = b'RIM Bypass\x00\x00\x00\x00\x00\x00'
            pkt = struct.pack('<HHBH', 0, 24, 0x07, 0x00FF) + bytes([0x07]) + mode_name
            # Actually Barry format: sock_pkt(0xFF, SELECT_MODE, name)
            # [u16 sock=0][u16 size=24][u8 cmd=7][u16 target=0xFF][u8 seq][name]
            # Let me just use the raw hex from the working EP2 session
            pkt = bytes.fromhex('0000180007ff000752494d20427970617373000000000000')
            dev.write(0x01, pkt, timeout=2000)
            r2 = try_read(dev, 0x81, timeout=3000)
            if r2 and not isinstance(r2, str):
                print(f'  SELECT_MODE response ({len(r2)} bytes): {r2.hex()}')
    else:
        print(f'  {r or "Timeout"}')

    # ================================================================
    # Test 5: USB control transfer approach — send data via vendor OUT
    # ================================================================
    print('\n' + '='*60)
    print('Test 5: Vendor control OUT with channel data')
    print('='*60)

    payload = bytes([0x03]) + b'RIMDeviceConfig\x00'

    for bmReq, label in [(0x40, 'vendor-device'), (0x41, 'vendor-interface'),
                         (0x42, 'vendor-endpoint')]:
        for bReq in [0x00, 0x01, 0x03, 0x08, 0x0A]:
            try:
                dev.ctrl_transfer(bmReq, bReq, 0, 0, payload, timeout=500)
                print(f'  {label} bReq=0x{bReq:02x}: accepted')
                # Read back
                r = try_read(dev, 0x82, timeout=1000)
                if r and not isinstance(r, str):
                    print(f'    EP2 response: {len(r)} bytes')
                    hexdump(r[:64])
            except usb.core.USBError:
                pass

    usb.util.release_interface(dev, 0)
    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(run_test())
