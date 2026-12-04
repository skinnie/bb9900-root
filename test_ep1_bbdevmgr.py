#!/usr/bin/env python3 -u
"""Test BbDevMgr protocol on EP pair 1 (0x81/0x01) instead of pair 2.

All previous probes used EP 0x82/0x02 (Barry). BbDevMgr.exe opens \\MAIN
which may map to the FIRST endpoint pair.

BbDevMgr opcodes (confirmed on EP2):
  0x01 = INFO_REQUEST → 0x02 (INFO_REPLY)
  0x12 = QUERY_INFO_REQUEST → 0x13 with 7 bytes

Test: send these on EP1 and see if we get a different/better response.
Then try CHANNEL_OPEN (0x03) which crashes on EP2 — maybe EP1 handles it.
"""
import sys, time, struct, usb.core

VID = 0x0FCA
PID = 0x8004

def hexdump(data, prefix='    '):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print(f'{prefix}{i:04x}: {h:<48s} {a}')

def try_ep(dev, ep_out, ep_in, label, data, timeout=2000):
    """Write data to ep_out, read from ep_in."""
    try:
        w = dev.write(ep_out, data, timeout=timeout)
    except usb.core.USBTimeoutError:
        print(f'  {label}: write TIMEOUT')
        return None
    except usb.core.USBError as e:
        print(f'  {label}: write ERROR: {e}')
        return None

    time.sleep(0.3)
    try:
        resp = bytes(dev.read(ep_in, 4096, timeout=timeout))
        return resp
    except usb.core.USBTimeoutError:
        print(f'  {label}: read TIMEOUT (wrote {w} bytes OK)')
        return None
    except usb.core.USBError as e:
        print(f'  {label}: read ERROR: {e}')
        return None

def main():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print('Device not found')
        return 1

    print(f'Found: {dev.product}')

    # Detach kernel drivers from interface 0
    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
                print(f'  Detached intf {intf}')
        except Exception:
            pass

    dev.set_configuration()

    # List all endpoints on interface 0
    cfg = dev.get_active_configuration()
    intf0 = cfg[(0, 0)]
    print(f'\nInterface 0: class={intf0.bInterfaceClass} sub={intf0.bInterfaceSubClass}')
    for ep in intf0:
        d = 'IN' if ep.bEndpointAddress & 0x80 else 'OUT'
        t = {1:'Isoc', 2:'Bulk', 3:'Interrupt'}.get(ep.bmAttributes & 3, '?')
        print(f'  EP 0x{ep.bEndpointAddress:02X} {d} {t} maxpkt={ep.wMaxPacketSize}')

    # ================================================================
    # Test 1: BbDevMgr INFO_REQUEST on each EP pair
    # ================================================================
    # ChannelPacket: [socket u16 LE][size u16 LE][data...]
    # BbDevMgr INFO_REQUEST: socket=0, size=5 (4+1), data=0x01
    info_req = struct.pack('<HH', 0, 5) + bytes([0x01])

    print('\n=== INFO_REQUEST (0x01) on each EP pair ===')
    ep_pairs = [(0x01, 0x81), (0x02, 0x82), (0x03, 0x83), (0x04, 0x84)]

    for ep_out, ep_in in ep_pairs:
        label = f'EP{ep_out}'
        resp = try_ep(dev, ep_out, ep_in, label, info_req)
        if resp:
            print(f'  {label}: {len(resp)} bytes: {resp.hex()}')
            if len(resp) > 32:
                hexdump(resp[:64])

    # ================================================================
    # Test 2: QUERY_INFO_REQUEST on each EP pair
    # ================================================================
    query_req = struct.pack('<HH', 0, 5) + bytes([0x12])

    print('\n=== QUERY_INFO_REQUEST (0x12) on each EP pair ===')
    for ep_out, ep_in in ep_pairs:
        label = f'EP{ep_out}'
        resp = try_ep(dev, ep_out, ep_in, label, query_req)
        if resp:
            print(f'  {label}: {len(resp)} bytes: {resp.hex()}')

    # ================================================================
    # Test 3: Try Barry HELLO on EP1 (maybe EP1 also speaks Barry?)
    # ================================================================
    import os
    challenge = os.urandom(8)
    hello = struct.pack('<HH', 0, 16) + bytes([0x01, 0xFF, 0x00, 0x00]) + challenge

    print('\n=== Barry HELLO on EP1 ===')
    resp = try_ep(dev, 0x01, 0x81, 'EP1-HELLO', hello)
    if resp:
        print(f'  EP1 HELLO response: {resp.hex()}')
        hexdump(resp)

    # ================================================================
    # Test 4: Drain EP1 (maybe device sends unsolicited data)
    # ================================================================
    print('\n=== Drain EP1 ===')
    for i in range(3):
        try:
            data = bytes(dev.read(0x81, 4096, timeout=500))
            print(f'  Drain {i}: {data.hex()}')
        except usb.core.USBTimeoutError:
            if i == 0:
                print('  Nothing pending')
            break
        except usb.core.USBError as e:
            print(f'  Drain error: {e}')
            break

    # ================================================================
    # Test 5: Raw single-byte opcodes on EP1 (no ChannelPacket framing)
    # WARNING: This may crash the endpoint! Test carefully.
    # ================================================================
    print('\n=== Raw opcodes on EP1 (CAREFUL) ===')
    for opcode in [0x01, 0x12]:
        resp = try_ep(dev, 0x01, 0x81, f'raw-0x{opcode:02X}', bytes([opcode]), timeout=1000)
        if resp:
            print(f'  raw 0x{opcode:02X}: {resp.hex()}')

    # ================================================================
    # Test 6: EP3/EP4 — are they alive?
    # ================================================================
    print('\n=== EP3/EP4 probes ===')
    for ep_out, ep_in in [(0x03, 0x83), (0x04, 0x84)]:
        # Drain first
        try:
            data = bytes(dev.read(ep_in, 4096, timeout=500))
            print(f'  EP{ep_out} unsolicited: {data.hex()}')
        except usb.core.USBTimeoutError:
            print(f'  EP{ep_out}: silent')
        except usb.core.USBError as e:
            print(f'  EP{ep_out}: error: {e}')

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
