#!/usr/bin/env python3 -u
"""Probe BB 9900 in PID 0x8001 mode.

0x8001 = initial/charging mode. Need to check:
1. What interfaces/endpoints are available
2. Can we do class control transfers here too
3. Can we trigger a mode switch to 0x8004
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def main():
    dev = usb.core.find(idVendor=VID)
    if dev is None:
        print('No RIM device found')
        return 1

    pid = dev.idProduct
    print(f'Found: PID=0x{pid:04X} {dev.manufacturer} {dev.product}')
    print(f'  bNumConfigurations: {dev.bNumConfigurations}')

    # Dump all configurations
    for cfg in dev:
        print(f'\n  Configuration {cfg.bConfigurationValue}:')
        print(f'    bNumInterfaces: {cfg.bNumInterfaces}')
        for intf in cfg:
            print(f'    Interface {intf.bInterfaceNumber} alt {intf.bAlternateSetting}:')
            print(f'      Class={intf.bInterfaceClass} Sub={intf.bInterfaceSubClass} Proto={intf.bInterfaceProtocol}')
            for ep in intf:
                d = 'IN' if ep.bEndpointAddress & 0x80 else 'OUT'
                t = {1:'Isoc', 2:'Bulk', 3:'Interrupt'}.get(ep.bmAttributes & 3, '?')
                print(f'      EP 0x{ep.bEndpointAddress:02X} {d} {t} maxpkt={ep.wMaxPacketSize}')

    if pid == 0x8004:
        print('\nAlready in OS mode!')
        return 0

    # Try to claim interface and do class transfers
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except:
        pass

    try:
        dev.set_configuration()
    except usb.core.USBError as e:
        print(f'\nset_configuration failed: {e}')
        # Try without setting config
        pass

    # Try class control transfers
    print('\n=== Class control transfers on 0x8001 ===')
    for bReq in range(0x100):
        try:
            data = dev.ctrl_transfer(0xA1, bReq, 0, 0, 256, timeout=200)
            data = bytes(data)
            print(f'  Class IN bReq=0x{bReq:02X}: {len(data)} bytes: {data[:32].hex()}')
        except usb.core.USBTimeoutError:
            pass
        except usb.core.USBError:
            pass

    # Try vendor control transfers
    print('\n=== Vendor control transfers on 0x8001 ===')
    for bReq in range(0x100):
        try:
            data = dev.ctrl_transfer(0xC0, bReq, 0, 0, 256, timeout=200)
            data = bytes(data)
            print(f'  Vendor IN bReq=0x{bReq:02X}: {len(data)} bytes: {data[:32].hex()}')
        except usb.core.USBTimeoutError:
            pass
        except usb.core.USBError:
            pass

    # Try to trigger mode switch by sending a specific vendor/class command
    print('\n=== Try mode switch commands ===')
    # Some BB devices switch from charging to desktop mode via a specific command
    # Try SET_CONFIGURATION with different values
    for cfgval in [1, 2, 3]:
        try:
            dev.set_configuration(cfgval)
            print(f'  set_configuration({cfgval}): OK')
        except usb.core.USBError as e:
            print(f'  set_configuration({cfgval}): {e}')

    # Check if PID changed after set_configuration
    time.sleep(2)
    dev2 = usb.core.find(idVendor=VID)
    if dev2:
        print(f'  New PID: 0x{dev2.idProduct:04X}')

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
