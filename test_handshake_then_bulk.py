#!/usr/bin/env python3 -u
"""Test if the class control handshake enables bulk endpoint communication.

Theory: RimUsb.sys sends bRequest=0xA5 (capabilities query) as an
initialization step, and then bulk EP1/EP2 become active for data transfer.

Also test:
- Sending a Barry HELLO after the handshake
- Sending raw RIM bypass commands after the handshake
- Different sequence: 0xA5 → 0xA8 → then bulk
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA
PID = 0x8004
EP_IN = 0x82
EP_OUT = 0x02

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def class_in(dev, bRequest, wValue=0, wIndex=0, length=256, timeout=1000):
    try:
        data = dev.ctrl_transfer(0xA1, bRequest, wValue, wIndex, length, timeout)
        return bytes(data)
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def try_bulk_read(dev, ep=EP_IN, size=512, timeout=500):
    try:
        data = dev.read(ep, size, timeout=timeout)
        return bytes(data)
    except usb.core.USBTimeoutError:
        return 'TIMEOUT'
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def try_bulk_write(dev, data, ep=EP_OUT, timeout=500):
    try:
        return dev.write(ep, data, timeout=timeout)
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
        return 1

    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
        except Exception:
            pass
    dev.set_configuration()

    # ================================================================
    # Step 1: Class control handshake
    # ================================================================
    print('\n=== Step 1: Class control handshake ===')

    caps = class_in(dev, 0xA5, wValue=0, wIndex=1, length=2)
    print(f'  0xA5 capabilities: {caps if isinstance(caps, str) else caps.hex()}')

    config = class_in(dev, 0xA8, wValue=0, wIndex=0, length=256)
    print(f'  0xA8 config: {config if isinstance(config, str) else config.hex()}')

    status = class_in(dev, 0xA9, wValue=0, wIndex=0, length=2)
    print(f'  0xA9 status: {status if isinstance(status, str) else status.hex()}')

    # ================================================================
    # Step 2: Try bulk read (device may have pending data)
    # ================================================================
    print('\n=== Step 2: Bulk read after handshake ===')
    r = try_bulk_read(dev, EP_IN, 512, timeout=1000)
    print(f'  EP 0x82 read: {r if isinstance(r, str) else r.hex()}')

    # Also try EP3 IN (0x83)
    r = try_bulk_read(dev, 0x83, 512, timeout=1000)
    print(f'  EP 0x83 read: {r if isinstance(r, str) else r.hex()}')

    # ================================================================
    # Step 3: Try Barry HELLO packet on bulk EP
    # ================================================================
    print('\n=== Step 3: Barry HELLO on bulk EP after handshake ===')
    # Barry HELLO = 00 00 10 00 01 00 00 00 (8 bytes)
    barry_hello = bytes([0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00])
    r = try_bulk_write(dev, barry_hello, EP_OUT)
    print(f'  EP 0x02 write Barry HELLO: {r}')

    if not isinstance(r, str):
        r = try_bulk_read(dev, EP_IN, 512, timeout=2000)
        print(f'  EP 0x82 read response: {r if isinstance(r, str) else r.hex()}')

    # ================================================================
    # Step 4: Try RIM Bypass mode on bulk EP
    # ================================================================
    print('\n=== Step 4: RIM Bypass on bulk after handshake ===')
    # Bypass: 00 00 13 00 01 00 FF 00
    bypass = bytes([0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0xFF, 0x00])
    r = try_bulk_write(dev, bypass, EP_OUT)
    print(f'  EP 0x02 write Bypass: {r}')

    if not isinstance(r, str):
        r = try_bulk_read(dev, EP_IN, 512, timeout=2000)
        print(f'  EP 0x82 read response: {r if isinstance(r, str) else r.hex()}')

    # ================================================================
    # Step 5: Try different wValue for 0xA5 to enable features
    # ================================================================
    print('\n=== Step 5: Different wValue for 0xA5 ===')
    for wVal in range(0, 0x100, 0x10):
        r = class_in(dev, 0xA5, wValue=wVal, wIndex=0, length=16)
        if isinstance(r, bytes) and r.hex() != '2600':
            print(f'  wVal=0x{wVal:04X}: {r.hex()}')

    for wVal in [0x32, 0x100, 0x200, 0x0026, 0xA5]:
        r = class_in(dev, 0xA5, wValue=wVal, wIndex=0, length=16)
        if isinstance(r, bytes) and r.hex() != '2600':
            print(f'  wVal=0x{wVal:04X}: {r.hex()}')

    # ================================================================
    # Step 6: Try class OUT with proper setup
    # The driver sends OUT (0x21) only on 0xA2 and 0xA4
    # 0xA4: wValue=0, wIndex=0, TransferFlags=0 (OUT)
    # Let's try with various data payloads
    # ================================================================
    print('\n=== Step 6: Class OUT with payloads ===')

    # Try a single byte
    for bReq in [0xA2, 0xA4, 0xA6]:
        for payload in [b'\x00', b'\x01', b'\x32', b'\xFF']:
            try:
                ret = dev.ctrl_transfer(0x21, bReq, 0, 0, payload, timeout=500)
                print(f'  OUT 0x{bReq:02X} data={payload.hex()}: OK ret={ret}')
            except usb.core.USBError:
                pass

    # Try with wValue encoding data
    for bReq in [0xA2, 0xA4]:
        for wVal in [0x01, 0x32, 0x100, 0x200]:
            try:
                ret = dev.ctrl_transfer(0x21, bReq, wVal, 0, b'', timeout=500)
                print(f'  OUT 0x{bReq:02X} wVal=0x{wVal:04X} zero-len: OK ret={ret}')
            except usb.core.USBError:
                pass

    # ================================================================
    # Step 7: Try 0xA2 OUT then 0xA5 IN (like the driver does)
    # Maybe the read gives different data after a write attempt
    # ================================================================
    print('\n=== Step 7: Sequence OUT→IN ===')
    try:
        dev.ctrl_transfer(0x21, 0xA2, 0, 0, b'\x32', timeout=500)
        print('  OUT 0xA2 succeeded!')
    except usb.core.USBError as e:
        print(f'  OUT 0xA2: {e}')

    r = class_in(dev, 0xA5, wValue=0, wIndex=0, length=16)
    print(f'  0xA5 after OUT attempt: {r if isinstance(r, str) else r.hex()}')

    # ================================================================
    # Step 8: Check if EP state changed after handshake
    # Clear halt on EP2 and try write
    # ================================================================
    print('\n=== Step 8: Clear halt + bulk write ===')
    for ep in [EP_OUT, EP_IN, 0x83, 0x04]:
        try:
            usb.util.clear_halt(dev, ep)
            print(f'  Cleared halt on EP 0x{ep:02X}')
        except usb.core.USBError as e:
            print(f'  Clear halt EP 0x{ep:02X}: {e}')

    # Now try bulk after clearing
    r = try_bulk_write(dev, barry_hello, EP_OUT)
    print(f'  EP 0x02 write after clear: {r}')
    if not isinstance(r, str):
        r = try_bulk_read(dev, EP_IN, 512, timeout=2000)
        print(f'  EP 0x82 response: {r if isinstance(r, str) else r.hex()}')

    # Also try on Interface 1 endpoints
    r = try_bulk_write(dev, barry_hello, 0x04)
    print(f'  EP 0x04 write after clear: {r}')
    if not isinstance(r, str):
        r = try_bulk_read(dev, 0x83, 512, timeout=2000)
        print(f'  EP 0x83 response: {r if isinstance(r, str) else r.hex()}')

    # ================================================================
    # Step 9: Try alternate interface settings
    # ================================================================
    print('\n=== Step 9: Alternate interface settings ===')
    for intf in [0, 1]:
        for alt in [0, 1, 2]:
            try:
                dev.set_interface_altsetting(intf, alt)
                print(f'  Set intf {intf} alt {alt}: OK')
                # Check if bulk works now
                r = try_bulk_write(dev, barry_hello, EP_OUT, timeout=500)
                if not isinstance(r, str):
                    print(f'    EP 0x02 write: {r} bytes!')
                    r = try_bulk_read(dev, EP_IN, 512, timeout=1000)
                    print(f'    EP 0x82 read: {r}')
            except usb.core.USBError:
                pass
        try:
            dev.set_interface_altsetting(intf, 0)
        except:
            pass

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
