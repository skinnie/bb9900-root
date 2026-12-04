#!/usr/bin/env python3 -u
"""Probe EP1, EP3, EP4 for BbDevMgr channel protocol.

Barry uses EP2 (0x02/0x82). The same USB interface has 3 more bulk pairs.
BbDevMgr.exe likely uses one of these for its channel protocol.
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA
PID = 0x8004

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def try_read(dev, ep_in, timeout=500):
    try:
        data = dev.read(ep_in, 4096, timeout=timeout)
        return bytes(data)
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def try_write(dev, ep_out, data, timeout=500):
    try:
        dev.write(ep_out, data, timeout=timeout)
        return True
    except usb.core.USBError as e:
        print(f'    Write error: {e}')
        return False

def probe_endpoint(dev, ep_out, ep_in, name):
    """Test various protocol initiations on this endpoint pair."""
    print(f'\n{"="*60}')
    print(f'=== {name}: OUT=0x{ep_out:02x} IN=0x{ep_in:02x} ===')
    print(f'{"="*60}')

    # 1. Try reading first (maybe device has pending data)
    print(f'\n  1. Passive read (pending data?)...')
    r = try_read(dev, ep_in, timeout=500)
    if r and not isinstance(r, str):
        print(f'    Got {len(r)} bytes:')
        hexdump(r[:64])
    elif isinstance(r, str):
        print(f'    {r}')
    else:
        print(f'    Timeout (no pending data)')

    # 2. Send Barry intro packet
    print(f'\n  2. Barry intro...')
    intro = bytes.fromhex('0000100001ff0000a818da8d6c020000')
    if try_write(dev, ep_out, intro):
        r = try_read(dev, ep_in, timeout=2000)
        if r and not isinstance(r, str):
            print(f'    Response ({len(r)} bytes):')
            hexdump(r[:64])
        elif isinstance(r, str):
            print(f'    {r}')
        else:
            print(f'    No response')

    # 3. Send raw BbDevMgr channel packet (no Barry framing)
    # BbDevMgr header: [u8 opcode] [payload...]
    # INFO_REQUEST = opcode 1
    print(f'\n  3. Raw BbDevMgr INFO_REQUEST (single byte 0x01)...')
    if try_write(dev, ep_out, bytes([0x01])):
        r = try_read(dev, ep_in, timeout=2000)
        if r and not isinstance(r, str):
            print(f'    Response ({len(r)} bytes):')
            hexdump(r[:128])
        elif isinstance(r, str):
            print(f'    {r}')
        else:
            print(f'    No response')

    # 4. Try a larger BbDevMgr packet with length prefix
    # Format: [u16 LE length][u8 opcode][payload]
    print(f'\n  4. BbDevMgr with length prefix [len=1][opcode=1]...')
    pkt = struct.pack('<HB', 1, 0x01)
    if try_write(dev, ep_out, pkt):
        r = try_read(dev, ep_in, timeout=2000)
        if r and not isinstance(r, str):
            print(f'    Response ({len(r)} bytes):')
            hexdump(r[:128])
        elif isinstance(r, str):
            print(f'    {r}')
        else:
            print(f'    No response')

    # 5. Try CHANNEL_OPEN_REQUEST (opcode 3) with channel name
    print(f'\n  5. Raw CHANNEL_OPEN_REQUEST...')
    ch_name = b'RIMDeviceConfig\x00'
    pkt = bytes([0x03]) + ch_name
    if try_write(dev, ep_out, pkt):
        r = try_read(dev, ep_in, timeout=2000)
        if r and not isinstance(r, str):
            print(f'    Response ({len(r)} bytes):')
            hexdump(r[:128])
        elif isinstance(r, str):
            print(f'    {r}')
        else:
            print(f'    No response')

    # 6. Try with length-prefixed CHANNEL_OPEN
    print(f'\n  6. Length-prefixed CHANNEL_OPEN_REQUEST...')
    payload = bytes([0x03]) + ch_name
    pkt = struct.pack('<H', len(payload)) + payload
    if try_write(dev, ep_out, pkt):
        r = try_read(dev, ep_in, timeout=2000)
        if r and not isinstance(r, str):
            print(f'    Response ({len(r)} bytes):')
            hexdump(r[:128])
        elif isinstance(r, str):
            print(f'    {r}')
        else:
            print(f'    No response')

def main():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print('Device not found')
        return 1

    print(f'Found: {dev.manufacturer} {dev.product}')

    # Reset device first
    print('USB reset...')
    dev.reset()
    time.sleep(3)

    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print('Device gone after reset')
        return 1

    # Detach kernel driver if attached
    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
                print(f'Detached kernel driver from interface {intf}')
        except Exception:
            pass

    dev.set_configuration()
    cfg = dev.get_active_configuration()
    intf = cfg[(0, 0)]
    print(f'Interface 0: {intf.bNumEndpoints} endpoints')

    # Claim interface 0
    usb.util.claim_interface(dev, 0)

    # First establish Barry session on EP2 to wake the device
    print('\n== Establishing Barry session on EP2 first ==')
    intro = bytes.fromhex('0000100001ff0000a818da8d6c020000')
    dev.write(0x02, intro, timeout=2000)
    r = try_read(dev, 0x82, timeout=3000)
    if r and not isinstance(r, str):
        print(f'  Barry intro response: {r.hex()}')
    else:
        print(f'  Barry: {r}')

    # Now probe the other endpoints
    for ep_out, ep_in, name in [(0x01, 0x81, 'EP1'), (0x03, 0x83, 'EP3'), (0x04, 0x84, 'EP4')]:
        probe_endpoint(dev, ep_out, ep_in, name)

    usb.util.release_interface(dev, 0)
    return 0

if __name__ == '__main__':
    sys.exit(main())
