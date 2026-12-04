#!/usr/bin/env python3 -u
"""Probe USB control transfers (EP0) for BbDevMgr channel protocol.

The RIM Windows driver likely uses DeviceIoControl → USB control transfers
(vendor-specific requests on EP0) for the BbDevMgr channel protocol.
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA
PID = 0x8004

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def ctrl_read(dev, bRequest, wValue=0, wIndex=0, length=256, timeout=2000):
    """Vendor-specific control IN transfer."""
    bmRequestType = 0xC0  # IN | Vendor | Device
    try:
        data = dev.ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, length, timeout)
        return bytes(data)
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def ctrl_write(dev, bRequest, wValue=0, wIndex=0, data=b'', timeout=2000):
    """Vendor-specific control OUT transfer."""
    bmRequestType = 0x40  # OUT | Vendor | Device
    try:
        ret = dev.ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, data, timeout)
        return ret
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def main():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print('Device not found')
        return 1

    print(f'Found: {dev.manufacturer} {dev.product}')

    # Reset first
    dev.reset()
    time.sleep(3)
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if not dev:
        print('Gone after reset')
        return 1

    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
        except Exception:
            pass

    dev.set_configuration()

    # 1. Standard device requests first (GET_DESCRIPTOR variants)
    print('\n== Standard string descriptors ==')
    for idx in range(10):
        try:
            s = usb.util.get_string(dev, idx)
            if s:
                print(f'  String {idx}: "{s}"')
        except Exception:
            pass

    # 2. Probe vendor-specific control reads
    # Try bRequest 0x00-0x20 with various wValue/wIndex
    print('\n== Vendor control IN (bmRequestType=0xC0) ==')
    for req in range(0x21):
        r = ctrl_read(dev, req, wValue=0, wIndex=0, length=256, timeout=500)
        if isinstance(r, bytes):
            print(f'  bRequest=0x{req:02x} → {len(r)} bytes:')
            hexdump(r[:64])
        elif 'pipe' not in str(r).lower() and 'stall' not in str(r).lower():
            print(f'  bRequest=0x{req:02x} → {r}')

    # 3. Try interface-directed vendor requests
    print('\n== Vendor control IN (interface-directed, bmRequestType=0xC1) ==')
    for req in [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x10, 0x20]:
        for intf_idx in [0, 1]:
            bmRequestType = 0xC1  # IN | Vendor | Interface
            try:
                data = dev.ctrl_transfer(bmRequestType, req, 0, intf_idx, 256, timeout=500)
                data = bytes(data)
                print(f'  bRequest=0x{req:02x} wIndex={intf_idx} → {len(data)} bytes:')
                hexdump(data[:64])
            except usb.core.USBError:
                pass

    # 4. Try some vendor control OUTs with BbDevMgr opcodes as payload
    print('\n== Vendor control OUT with BbDevMgr payloads ==')
    # INFO_REQUEST
    r = ctrl_write(dev, 0x01, wValue=0, wIndex=0, data=bytes([0x01]))
    print(f'  bRequest=0x01 data=[0x01] → {r}')
    # Read back
    r2 = ctrl_read(dev, 0x01, length=256, timeout=1000)
    if isinstance(r2, bytes):
        print(f'    Read back: {len(r2)} bytes')
        hexdump(r2[:64])

    # 5. Try class-specific requests (bmRequestType 0xA0-0xA1)
    print('\n== Class-specific control IN (bmRequestType=0xA1) ==')
    for req in range(0x10):
        try:
            data = dev.ctrl_transfer(0xA1, req, 0, 0, 256, timeout=500)
            data = bytes(data)
            print(f'  bRequest=0x{req:02x} → {len(data)} bytes:')
            hexdump(data[:64])
        except usb.core.USBError:
            pass

    # 6. Try the magic BbDevMgr GUID bytes from 0x458308
    # The USB interface GUID used by BbDevMgr.exe
    print('\n== Custom IOCTL-style requests ==')
    for req in [0x50, 0x51, 0x52, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0]:
        r = ctrl_read(dev, req, length=512, timeout=500)
        if isinstance(r, bytes):
            print(f'  bRequest=0x{req:02x} → {len(r)} bytes:')
            hexdump(r[:64])

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
