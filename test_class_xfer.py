#!/usr/bin/env python3 -u
"""Test USB class-specific control transfers — the RimUsb.sys protocol.

DISCOVERY: RimUsb.sys communicates via USB class control transfers on EP0,
NOT via bulk endpoints. The URB function codes are:
  URB_FUNCTION_CLASS_DEVICE (0x17) → bmRequestType 0x21 (OUT) or 0xA1 (IN)

bRequest codes found in the driver:
  0xA2 — write data (OUT)
  0xA4 — alternative write (OUT)
  0xA5 — read status/capabilities (IN, 2 bytes, wIndex=1) ← handshake
  0xA6 — device query (OUT)
  0xA9 — extended operation
  0xB1 — pipe/URB operation

The handshake sequence:
1. Class IN: bRequest=0xA5, wValue=0, wIndex=1, length=2 → capabilities
2. Based on result, device type routing occurs
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA
PID = 0x8004

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def class_in(dev, bRequest, wValue=0, wIndex=0, length=256, timeout=2000):
    """Class-specific control IN (device recipient): bmRequestType = 0xA1"""
    try:
        data = dev.ctrl_transfer(0xA1, bRequest, wValue, wIndex, length, timeout)
        return bytes(data)
    except usb.core.USBTimeoutError:
        return 'TIMEOUT'
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def class_out(dev, bRequest, wValue=0, wIndex=0, data=b'', timeout=2000):
    """Class-specific control OUT (device recipient): bmRequestType = 0x21"""
    try:
        ret = dev.ctrl_transfer(0x21, bRequest, wValue, wIndex, data, timeout)
        return ret
    except usb.core.USBTimeoutError:
        return 'TIMEOUT'
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def class_intf_in(dev, bRequest, wValue=0, wIndex=0, length=256, timeout=2000):
    """Class-specific control IN (interface recipient): bmRequestType = 0xA1"""
    try:
        data = dev.ctrl_transfer(0xA1, bRequest, wValue, wIndex, length, timeout)
        return bytes(data)
    except usb.core.USBTimeoutError:
        return 'TIMEOUT'
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def main():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print('Device not found')
        return 1

    print(f'Found: {dev.manufacturer} {dev.product}')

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

    # ================================================================
    # Test 1: THE HANDSHAKE — bRequest 0xA5 (read capabilities)
    # From the driver: Class IN, bRequest=0xA5, wValue=0, wIndex=1, len=2
    # ================================================================
    print('\n' + '='*60)
    print('Test 1: Handshake — Class IN bRequest=0xA5 wIndex=1 len=2')
    print('='*60)

    r = class_in(dev, 0xA5, wValue=0, wIndex=1, length=2)
    if isinstance(r, bytes):
        print(f'  RESPONSE: {len(r)} bytes = {r.hex()}')
        if len(r) >= 2:
            caps = struct.unpack_from('<H', r)[0]
            print(f'  Capabilities word: 0x{caps:04X}')
            print(f'    Bit 0 (device type 0x32 flag): {bool(caps & 1)}')
            print(f'    Bit 5: {bool(caps & 0x20)}')
            print(f'    Bit 6: {bool(caps & 0x40)}')
            print(f'    Bit 7: {bool(caps & 0x80)}')
    else:
        print(f'  {r}')

    # Try with wIndex=0 as well
    r = class_in(dev, 0xA5, wValue=0, wIndex=0, length=2)
    if isinstance(r, bytes):
        print(f'  wIndex=0: {len(r)} bytes = {r.hex()}')
    else:
        print(f'  wIndex=0: {r}')

    # Try with longer length
    r = class_in(dev, 0xA5, wValue=0, wIndex=1, length=256)
    if isinstance(r, bytes):
        print(f'  len=256: {len(r)} bytes')
        hexdump(r)
    else:
        print(f'  len=256: {r}')

    # ================================================================
    # Test 2: All known bRequest codes as Class IN (device)
    # ================================================================
    print('\n' + '='*60)
    print('Test 2: All known bRequests as Class IN (bmRequestType=0xA1)')
    print('='*60)

    for bReq in [0xA2, 0xA4, 0xA5, 0xA6, 0xA9, 0xB1]:
        for wIdx in [0, 1]:
            r = class_in(dev, bReq, wValue=0, wIndex=wIdx, length=256, timeout=1000)
            if isinstance(r, bytes):
                print(f'  bReq=0x{bReq:02X} wIdx={wIdx}: {len(r)} bytes')
                hexdump(r[:64])
            elif 'TIMEOUT' not in str(r):
                print(f'  bReq=0x{bReq:02X} wIdx={wIdx}: {r}')

    # ================================================================
    # Test 3: Scan more bRequest values as Class IN
    # ================================================================
    print('\n' + '='*60)
    print('Test 3: Scan bRequest 0xA0-0xBF as Class IN')
    print('='*60)

    for bReq in range(0xA0, 0xC0):
        r = class_in(dev, bReq, wValue=0, wIndex=0, length=256, timeout=500)
        if isinstance(r, bytes):
            print(f'  bReq=0x{bReq:02X}: {len(r)} bytes: {r[:32].hex()}')
        r = class_in(dev, bReq, wValue=0, wIndex=1, length=256, timeout=500)
        if isinstance(r, bytes):
            print(f'  bReq=0x{bReq:02X} wIdx=1: {len(r)} bytes: {r[:32].hex()}')

    # ================================================================
    # Test 4: Class OUT with known bRequest codes
    # ================================================================
    print('\n' + '='*60)
    print('Test 4: Class OUT (bmRequestType=0x21) — write operations')
    print('='*60)

    # Try 0xA5 as OUT with zero data (some devices echo)
    r = class_out(dev, 0xA5, wValue=0, wIndex=1, data=b'\x00\x00')
    print(f'  OUT bReq=0xA5 wIdx=1 2 zero bytes: {r}')

    # Try 0xA2 as OUT (the main write command)
    r = class_out(dev, 0xA2, wValue=0, wIndex=1, data=b'\x00\x00')
    print(f'  OUT bReq=0xA2 wIdx=1 2 zero bytes: {r}')

    # Try 0xA6 as OUT (query)
    r = class_out(dev, 0xA6, wValue=0, wIndex=0, data=b'')
    print(f'  OUT bReq=0xA6 wIdx=0 empty: {r}')

    # ================================================================
    # Test 5: Vendor-specific requests (confirmed from earlier test)
    # bRequest 0x08 and 0x0A returned data
    # ================================================================
    print('\n' + '='*60)
    print('Test 5: Vendor IN requests (reference)')
    print('='*60)

    for bReq in [0x08, 0x0A]:
        try:
            data = dev.ctrl_transfer(0xC0, bReq, 0, 0, 256, timeout=1000)
            print(f'  Vendor IN bReq=0x{bReq:02X}: {bytes(data).hex()}')
        except usb.core.USBError as e:
            print(f'  Vendor IN bReq=0x{bReq:02X}: {e}')

    # ================================================================
    # Test 6: Full scan — all bmRequestType variants with known bRequests
    # ================================================================
    print('\n' + '='*60)
    print('Test 6: Exhaustive bmRequestType scan for bReq=0xA5')
    print('='*60)

    for bmReq in [0x80, 0xA0, 0xA1, 0xA2, 0xC0, 0xC1, 0xC2]:
        label = {0x80:'std-dev', 0xA0:'cls-dev', 0xA1:'cls-intf',
                 0xA2:'cls-ep', 0xC0:'vnd-dev', 0xC1:'vnd-intf',
                 0xC2:'vnd-ep'}.get(bmReq, f'0x{bmReq:02X}')
        for wIdx in [0, 1]:
            try:
                data = dev.ctrl_transfer(bmReq, 0xA5, 0, wIdx, 256, timeout=500)
                data = bytes(data)
                print(f'  {label} wIdx={wIdx}: {len(data)} bytes = {data[:16].hex()}')
            except usb.core.USBError:
                pass

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
