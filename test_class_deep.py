#!/usr/bin/env python3 -u
"""Deep probe of BB 9900 class control transfers.

CONFIRMED: Device responds to class-specific control IN (bmRequestType=0xA1):
  0xA5 → 2 bytes: 0x0026 (capabilities)
  0xA8 → 17 bytes: 11 00 01 01 04 00 01 02 01 02 02 02 03 02 03 03 02
  0xA9 → 2 bytes: 0x0000
  0xB1 → 8 bytes: all zeros

Now probe:
1. Full bRequest scan 0x00-0xFF
2. Various wValue/wIndex combinations for active bRequests
3. Decode the 0xA8 response
4. Try class OUT with proper data formats
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA
PID = 0x8004

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def class_in(dev, bRequest, wValue=0, wIndex=0, length=256, timeout=1000):
    try:
        data = dev.ctrl_transfer(0xA1, bRequest, wValue, wIndex, length, timeout)
        return bytes(data)
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError:
        return False

def class_out(dev, bRequest, wValue=0, wIndex=0, data=b'', timeout=1000):
    try:
        ret = dev.ctrl_transfer(0x21, bRequest, wValue, wIndex, data, timeout)
        return ret
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError:
        return False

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
    # 1. Full bRequest scan 0x00-0xFF (class IN device)
    # ================================================================
    print('\n=== Full bRequest scan (Class IN, bmRequestType=0xA1) ===')
    responding = []
    for bReq in range(0x100):
        r = class_in(dev, bReq, wValue=0, wIndex=0, length=512, timeout=300)
        if r is not None and r is not False:
            responding.append(bReq)
            print(f'  0x{bReq:02X}: {len(r)} bytes: {r.hex()}')

    print(f'\nResponding bRequests: {[f"0x{x:02X}" for x in responding]}')

    # ================================================================
    # 2. Deep probe of 0xA8 (17 bytes — pipe/endpoint config?)
    # ================================================================
    print('\n=== Deep probe: bRequest 0xA8 ===')
    r = class_in(dev, 0xA8, wValue=0, wIndex=0, length=512)
    if r:
        print(f'  Length: {len(r)} bytes')
        hexdump(r)
        # Decode structure
        print(f'\n  Decode attempt:')
        print(f'    Byte 0: 0x{r[0]:02X} = {r[0]} (total length?)')
        print(f'    Byte 1: 0x{r[1]:02X}')
        # Maybe it's a list of endpoint descriptors?
        # Standard USB endpoint descriptor: bLength=7, bDescriptorType=5
        # Or maybe it's the number of configured pipes
        if r[0] == len(r):
            print(f'    First byte = length → self-describing!')
        for i in range(2, len(r)):
            print(f'    Byte {i}: 0x{r[i]:02X} = {r[i]}')

    # Try different wValue/wIndex
    for wVal in range(5):
        for wIdx in range(5):
            r = class_in(dev, 0xA8, wValue=wVal, wIndex=wIdx, length=512)
            if r and len(r) > 0:
                tag = f'wVal={wVal} wIdx={wIdx}'
                if r.hex() != '1100010104000102010202020302030302':
                    print(f'  DIFFERENT! {tag}: {r.hex()}')

    # ================================================================
    # 3. Deep probe of 0xA5 (capabilities)
    # ================================================================
    print('\n=== Deep probe: bRequest 0xA5 ===')
    for wVal in range(8):
        for wIdx in range(8):
            r = class_in(dev, 0xA5, wValue=wVal, wIndex=wIdx, length=16)
            if r and r.hex() != '2600':
                print(f'  DIFFERENT! wVal={wVal} wIdx={wIdx}: {r.hex()}')

    # ================================================================
    # 4. Deep probe of 0xB1 (8 zero bytes)
    # ================================================================
    print('\n=== Deep probe: bRequest 0xB1 ===')
    for wVal in range(8):
        r = class_in(dev, 0xB1, wValue=wVal, wIndex=0, length=256)
        if r and any(b != 0 for b in r):
            print(f'  Non-zero! wVal={wVal}: {r.hex()}')

    # ================================================================
    # 5. Try Class OUT with the confirmed bRequests
    # ================================================================
    print('\n=== Class OUT attempts ===')

    # 0xA2 (write data) — try with device name "RIM Composite Device"
    name = b'RIM Composite Device'
    r = class_out(dev, 0xA2, wValue=0, wIndex=0, data=name)
    print(f'  OUT 0xA2 "RIM Composite Device": {r}')

    # 0xA2 with wValue/wIndex matching driver patterns
    r = class_out(dev, 0xA2, wValue=0, wIndex=1, data=name)
    print(f'  OUT 0xA2 wIdx=1 "RIM Composite Device": {r}')

    # Maybe OUT needs zero-length?
    for bReq in [0xA2, 0xA4, 0xA5, 0xA6]:
        r = class_out(dev, bReq, wValue=0, wIndex=0)
        if r is not False:
            print(f'  OUT 0x{bReq:02X} zero-length: {r}')
        r = class_out(dev, bReq, wValue=0, wIndex=1)
        if r is not False:
            print(f'  OUT 0x{bReq:02X} wIdx=1 zero-length: {r}')

    # ================================================================
    # 6. Try interface-directed class requests
    # ================================================================
    print('\n=== Interface-directed class IN ===')
    for bReq in responding:
        try:
            # Class IN interface: 0xA1 for device, but let's try with wIndex=interface
            data = dev.ctrl_transfer(0xA1, bReq, 0, 0, 512, timeout=500)
            data2 = dev.ctrl_transfer(0xA1, bReq, 0, 1, 512, timeout=500)
            d1 = bytes(data).hex()
            d2 = bytes(data2).hex()
            if d1 != d2:
                print(f'  0x{bReq:02X} wIdx=0: {d1}')
                print(f'  0x{bReq:02X} wIdx=1: {d2}')
        except usb.core.USBError:
            pass

    # ================================================================
    # 7. The core communication function sends data to "\DosDevices\HCD0"
    #    which is the HCD. But what does bRequest 0xA8 return?
    #    Let me interpret it as endpoint configuration:
    # ================================================================
    print('\n=== Interpreting 0xA8 response ===')
    r = class_in(dev, 0xA8, length=512)
    if r:
        # Byte 0 = 0x11 = 17 = total length
        # Byte 1 = 0x00
        # Then pairs? Or a descriptor?
        print(f'  Total length: {r[0]}')
        print(f'  Byte 1: {r[1]}')
        # Could be: [len][type][entries...]
        # 17-2 = 15 entries? 15 / 3 = 5 entries of 3 bytes?
        # Or 15 / 5 = 3 entries of 5 bytes?
        print(f'\n  As 3-byte entries:')
        for i in range(2, len(r)-2, 3):
            if i+2 < len(r):
                print(f'    Entry {(i-2)//3}: {r[i]:02X} {r[i+1]:02X} {r[i+2]:02X}')

        print(f'\n  As 2-byte entries:')
        for i in range(2, len(r)-1, 2):
            print(f'    Entry {(i-2)//2}: {r[i]:02X} {r[i+1]:02X}')

        # Maybe it's: [len][version?][num_pipes][pipe_info...]
        # Byte 2 = 0x01, Byte 3 = 0x01, Byte 4 = 0x04 (4 pipe pairs?)
        # Byte 5 = 0x00
        # Then 4+4 = 8 pairs? Or maybe each byte is an endpoint address?
        # 01 02 01 02 02 02 03 02 03 03 02
        # = EP1(type2) EP1(type2) EP2(type2) EP2(type2) EP3(type2) EP3(type3) EP3(type2)?

        # Try: [total_len][flags][bulk_in_ep_count][type][pairs...]
        print(f'\n  Maybe: pipe_count={r[4]}, entries after byte 5:')
        for i in range(6, len(r)):
            ep_num = r[i] & 0x0F
            ep_dir = 'IN' if r[i] & 0x80 else f'ep{r[i]}'
            print(f'    Byte {i}: 0x{r[i]:02X} = {r[i]}')

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
