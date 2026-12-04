#!/usr/bin/env python3 -u
"""Clean test: single reset, wait for 0x8004, handshake, Bypass.

RULE: Only ONE reset. Never reset twice.
"""
import sys, time, struct, usb.core, usb.util

VID = 0x0FCA
EP_IN = 0x82
EP_OUT = 0x02

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def bulk_write(dev, data, timeout=2000):
    try:
        return dev.write(EP_OUT, data, timeout=timeout)
    except usb.core.USBTimeoutError:
        return 'TIMEOUT'
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def bulk_read(dev, size=4096, timeout=2000):
    try:
        data = dev.read(EP_IN, size, timeout=timeout)
        return bytes(data)
    except usb.core.USBTimeoutError:
        return None
    except usb.core.USBError as e:
        return f'ERROR: {e}'

def wait_for_pid(target_pid, timeout=60):
    """Wait for device with specific PID to appear."""
    start = time.time()
    while time.time() - start < timeout:
        dev = usb.core.find(idVendor=VID, idProduct=target_pid)
        if dev is not None:
            return dev
        # Also check if any RIM device exists
        any_dev = usb.core.find(idVendor=VID)
        if any_dev:
            pid = any_dev.idProduct
            if pid != target_pid:
                elapsed = time.time() - start
                if elapsed > 1 and int(elapsed) % 5 == 0:
                    print(f'  Waiting... current PID=0x{pid:04X} ({elapsed:.0f}s)')
        time.sleep(1)
    return None

def main():
    # Find any RIM device
    dev = usb.core.find(idVendor=VID)
    if dev is None:
        print('No RIM device found')
        return 1

    pid = dev.idProduct
    print(f'Found: PID=0x{pid:04X} {dev.product}')

    if pid == 0x8004:
        print('Already in OS mode — resetting once...')
        # Detach all kernel drivers first
        for intf in [0, 1]:
            try:
                if dev.is_kernel_driver_active(intf):
                    dev.detach_kernel_driver(intf)
            except:
                pass
        dev.reset()
        time.sleep(1)

        # Wait for device to come back as 0x8004
        print('Waiting for 0x8004...')
        dev = wait_for_pid(0x8004, timeout=60)
        if dev is None:
            # Try any PID
            dev = usb.core.find(idVendor=VID)
            if dev:
                print(f'Got PID=0x{dev.idProduct:04X} instead')
                if dev.idProduct == 0x8001:
                    # In 0x8001 mode — let's work with it
                    pass
            else:
                print('Device gone completely')
                return 1
        else:
            print(f'Got PID=0x{dev.idProduct:04X}')
    elif pid == 0x8001:
        print('In charging mode — working with it directly')

    # From here, don't reset again
    actual_pid = dev.idProduct

    # Detach kernel drivers
    num_intfs = 1 if actual_pid == 0x8001 else 2
    for intf in range(num_intfs):
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
                print(f'  Detached intf {intf}')
        except:
            pass

    dev.set_configuration()
    print('Configuration set')

    # ================================================================
    # Handshake
    # ================================================================
    print('\n=== Handshake ===')
    caps = dev.ctrl_transfer(0xA1, 0xA5, 0, 1, 2, timeout=1000)
    caps_val = struct.unpack('<H', bytes(caps))[0]
    print(f'  Capabilities: 0x{caps_val:04X} (bit0={bool(caps_val&1)})')

    config = dev.ctrl_transfer(0xA1, 0xA8, 0, 0, 256, timeout=1000)
    print(f'  Config: {bytes(config).hex()}')

    # ================================================================
    # Drain
    # ================================================================
    drained = 0
    while True:
        r = bulk_read(dev, timeout=200)
        if r is None:
            break
        drained += len(r)
        print(f'  Drained: {r.hex()}')
    if drained:
        print(f'  Total drained: {drained} bytes')

    # ================================================================
    # Test 1: Bypass mode (the format that worked)
    # ================================================================
    print('\n=== Test 1: Bypass mode ===')
    bypass = bytes([0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0xFF, 0x00])
    r = bulk_write(dev, bypass)
    print(f'  Write: {r}')

    time.sleep(0.5)
    for i in range(5):
        r = bulk_read(dev, timeout=1000)
        if r is None:
            break
        print(f'  Read {i}: ({len(r)} bytes) {r.hex()}')
        hexdump(r)

    # ================================================================
    # Test 2: If Bypass didn't respond, try bulk read first
    # (maybe the device sends data unprompted after reset+handshake)
    # ================================================================
    print('\n=== Test 2: Passive read ===')
    for i in range(3):
        r = bulk_read(dev, timeout=2000)
        if r is None:
            if i == 0:
                print('  No unsolicited data')
            break
        print(f'  Unsolicited {i}: {r.hex()}')
        hexdump(r)

    # ================================================================
    # Test 3: Try Barry-like communication
    # Send a small probe on each endpoint pair
    # ================================================================
    print('\n=== Test 3: All endpoint pairs ===')
    test_data = bytes([0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00])

    if actual_pid == 0x8001:
        ep_pairs = [(0x01, 0x81), (0x02, 0x82), (0x03, 0x83), (0x04, 0x84)]
    else:
        ep_pairs = [(0x02, 0x82), (0x04, 0x83)]

    for ep_out, ep_in in ep_pairs:
        try:
            w = dev.write(ep_out, test_data, timeout=1000)
            print(f'  EP 0x{ep_out:02X}→0x{ep_in:02X}: wrote {w} bytes')
            time.sleep(0.3)
            try:
                r = dev.read(ep_in, 4096, timeout=1000)
                r = bytes(r)
                print(f'    Response: {r.hex()}')
                hexdump(r)
            except usb.core.USBTimeoutError:
                print(f'    No response (timeout)')
            except usb.core.USBError as e:
                print(f'    Read error: {e}')
        except usb.core.USBError as e:
            print(f'  EP 0x{ep_out:02X}: write error: {e}')

    # ================================================================
    # Test 4: Send the proven Bypass packet on ALL endpoint pairs
    # ================================================================
    print('\n=== Test 4: Bypass on all EP pairs ===')
    for ep_out, ep_in in ep_pairs:
        try:
            w = dev.write(ep_out, bypass, timeout=1000)
            print(f'  EP 0x{ep_out:02X}→0x{ep_in:02X}: wrote {w} bytes')
            time.sleep(0.3)
            try:
                r = dev.read(ep_in, 4096, timeout=1000)
                r = bytes(r)
                print(f'    Response: {r.hex()}')
                hexdump(r)
            except usb.core.USBTimeoutError:
                print(f'    No response')
            except usb.core.USBError as e:
                print(f'    Read error: {e}')
        except usb.core.USBError as e:
            print(f'  EP 0x{ep_out:02X}: write error: {e}')

    # ================================================================
    # Test 5: Class control 0xA2 OUT with wValue (enable something?)
    # then try bulk
    # ================================================================
    print('\n=== Test 5: Class OUT 0xA2 → bulk ===')
    for wVal in [0x01, 0x32, 0x100]:
        try:
            dev.ctrl_transfer(0x21, 0xA2, wVal, 0, b'', timeout=500)
            print(f'  Class OUT 0xA2 wVal=0x{wVal:04X}: OK')
        except usb.core.USBError as e:
            print(f'  Class OUT 0xA2 wVal=0x{wVal:04X}: {e}')
            continue

        time.sleep(0.2)
        r = bulk_read(dev, timeout=500)
        if r:
            print(f'    After write: {r.hex()}')

        # Try Bypass again
        try:
            w = dev.write(EP_OUT, bypass, timeout=500)
            time.sleep(0.2)
            r = bulk_read(dev, timeout=500)
            if r:
                print(f'    Bypass after 0xA2: {r.hex()}')
        except:
            pass

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
