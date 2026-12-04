#!/usr/bin/env python3 -u
"""Test Barry Bypass protocol with class control handshake — NO USB reset.

CONFIRMED: Class control handshake (0xA5) enables bulk endpoints.
Bypass mode packet + bulk read returned valid data.
This test avoids USB reset to keep the device in 0x8004 mode.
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

def main():
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        print(f'PID 0x{PID:04X} not found')
        # Check for other PIDs
        dev2 = usb.core.find(idVendor=VID)
        if dev2:
            print(f'Found PID 0x{dev2.idProduct:04X} instead')
        return 1

    print(f'Found: PID=0x{dev.idProduct:04X} {dev.product}')

    # Detach kernel drivers without resetting
    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
                print(f'  Detached kernel driver from intf {intf}')
        except Exception:
            pass

    dev.set_configuration()

    # ================================================================
    # Step 1: Class control handshake
    # ================================================================
    print('\n=== Handshake ===')
    caps = dev.ctrl_transfer(0xA1, 0xA5, 0, 1, 2, timeout=1000)
    print(f'  Caps: 0x{struct.unpack("<H", bytes(caps))[0]:04X}')

    # ================================================================
    # Step 2: Drain any pending data
    # ================================================================
    while True:
        r = bulk_read(dev, timeout=200)
        if r is None:
            break
        print(f'  Drained: {r.hex()}')

    # ================================================================
    # Step 3: Send Bypass mode request and read response
    # ================================================================
    print('\n=== Bypass mode ===')
    # This is the packet that worked before:
    bypass = bytes([0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0xFF, 0x00])
    r = bulk_write(dev, bypass)
    print(f'  Write Bypass: {r}')

    time.sleep(0.5)

    r = bulk_read(dev, timeout=2000)
    if r:
        print(f'  Response ({len(r)} bytes): {r.hex()}')
        hexdump(r)
    else:
        print('  No response')
        # Try Barry HELLO first, then Bypass
        print('\n=== Try HELLO then Bypass ===')
        hello = bytes([0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00])
        r = bulk_write(dev, hello)
        print(f'  Write HELLO: {r}')
        time.sleep(0.3)
        r = bulk_read(dev, timeout=1000)
        if r:
            print(f'  HELLO response: {r.hex()}')
            hexdump(r)

        r = bulk_write(dev, bypass)
        print(f'  Write Bypass: {r}')
        time.sleep(0.3)
        r = bulk_read(dev, timeout=1000)
        if r:
            print(f'  Bypass response: {r.hex()}')
            hexdump(r)

    # ================================================================
    # Step 4: Try Barry protocol properly
    # From Barry source: USB packet = size (LE16) + payload
    # First packet from host = password challenge response
    # ================================================================
    print('\n=== Barry protocol with proper framing ===')

    # In Barry, the connection sequence is:
    # 1. Read hello from device (may already have it)
    # 2. Send password hash
    # 3. Select mode (desktop/bypass/etc.)
    # 4. Open sockets

    # On the BB 9900, the protocol might be different from older BBs.
    # Let's try the simplest possible: just write to bulk and see what comes back

    # Send a zero-length write (some devices need this to start)
    try:
        dev.write(EP_OUT, b'', timeout=500)
        print('  Zero-length write OK')
    except:
        print('  Zero-length write failed')

    time.sleep(0.3)
    r = bulk_read(dev, timeout=1000)
    if r:
        print(f'  Unsolicited: {r.hex()}')

    # ================================================================
    # Step 5: Try different packet formats for the BbDevMgr channel
    # ================================================================
    print('\n=== BbDevMgr-style packets ===')

    # From the RE, BbDevMgr communicates via VSP (virtual serial port)
    # The data format going through RimUsb.sys WRITE_DATA IOCTL is a
    # device name string. But on the wire, the actual USB data is
    # the Barry framing.

    # Let me try sending what looks like a BbDevMgr authentication request
    # The auth flow from BbDevMgr_re:
    # 1. Query device info
    # 2. Authenticate with RSA-encrypted challenge
    # 3. Send NVS commands

    # First, let's try the simplest BbDevMgr query:
    # From channel_re.py: opcode 0x01 = VERSION query
    # Packet format: [len16=6][socket16=0][opcode8=0x01][flags8=0]
    for sock in [0x00, 0x07, 0x13]:
        for opcode in [0x00, 0x01, 0x02, 0x03, 0x05, 0x07]:
            pkt = struct.pack('<HH BB', 6, sock, opcode, 0)
            r = bulk_write(dev, pkt)
            if isinstance(r, str):
                continue
            time.sleep(0.15)
            resp = bulk_read(dev, timeout=300)
            if resp:
                print(f'  sock=0x{sock:02X} op=0x{opcode:02X}: {resp.hex()[:80]}')

    # Also try the proven format that worked earlier
    # (the Bypass response came from: 00 00 13 00 01 00 FF 00)
    print('\n=== Proven format with different sockets ===')
    for sock in [0x00, 0x01, 0x07, 0x0D, 0x13, 0x14, 0x15]:
        pkt = struct.pack('<HH BBH', 0, sock, 0x01, 0x00, 0)
        r = bulk_write(dev, pkt)
        if isinstance(r, str):
            continue
        time.sleep(0.2)
        resp = bulk_read(dev, timeout=500)
        if resp:
            print(f'  sock=0x{sock:04X}: {resp.hex()[:80]}')

    # ================================================================
    # Step 6: After Bypass is established, try NVS direct
    # ================================================================
    print('\n=== NVS via class control (0xA2 with wValue) ===')
    # In 0x8001 mode, bit 0 of caps was set (device type 0x32 flag)
    # In 0x8004 mode, bit 0 is clear
    # But 0xA2 OUT with wValue worked in 0x8004 mode

    # Read NVS property 0x32 via class control?
    # wValue might encode the property address
    for wVal in [0x00, 0x01, 0x32, 0xFF]:
        # Read via class IN 0xA2
        try:
            data = dev.ctrl_transfer(0xA1, 0xA2, wVal, 0, 256, timeout=500)
            print(f'  Class IN 0xA2 wVal=0x{wVal:04X}: {bytes(data).hex()}')
        except usb.core.USBError:
            pass

        # Also try after writing
        try:
            dev.ctrl_transfer(0x21, 0xA2, wVal, 0, b'', timeout=500)
        except:
            pass
        try:
            data = dev.ctrl_transfer(0xA1, 0xA5, 0, 0, 16, timeout=500)
            d = bytes(data)
            if d.hex() != '2600':
                print(f'  Caps after OUT 0xA2 wVal=0x{wVal:04X}: {d.hex()}')
        except:
            pass

    # ================================================================
    # Step 7: Try class control transfers that might directly read NVS
    # Try higher bRequest ranges
    # ================================================================
    print('\n=== Extended class IN scan (0x00-0xFF, long reads) ===')
    for bReq in range(0x100):
        for wVal in [0, 0x32]:
            try:
                data = dev.ctrl_transfer(0xA1, bReq, wVal, 0, 512, timeout=200)
                d = bytes(data)
                if len(d) > 0:
                    tag = f'bReq=0x{bReq:02X} wVal=0x{wVal:02X}'
                    print(f'  {tag}: {len(d)} bytes: {d[:32].hex()}')
            except:
                pass

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
