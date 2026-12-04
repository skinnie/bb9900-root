#!/usr/bin/env python3 -u
"""Full BB 9900 protocol test with class control handshake.

BREAKTHROUGH: The class control handshake (bRequest=0xA5) enables bulk
endpoint communication. Without it, bulk endpoints are dead.

Sequence:
1. Reset device, detach kernel drivers
2. Class control handshake (0xA5, 0xA8)
3. Barry protocol: HELLO → socket open → commands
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

def drain(dev, timeout=200):
    """Read all pending data."""
    chunks = []
    while True:
        r = bulk_read(dev, timeout=timeout)
        if r is None or isinstance(r, str):
            break
        chunks.append(r)
    return chunks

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
    caps = dev.ctrl_transfer(0xA1, 0xA5, 0, 1, 2, timeout=1000)
    print(f'  Capabilities: {bytes(caps).hex()}')

    config = dev.ctrl_transfer(0xA1, 0xA8, 0, 0, 256, timeout=1000)
    print(f'  Config: {bytes(config).hex()}')

    # ================================================================
    # Step 2: Barry HELLO
    # ================================================================
    print('\n=== Step 2: Barry HELLO ===')
    # Barry HELLO: socket=0, size=16, type=1
    # Format: [size_lo, size_hi, sock_lo, sock_hi, data...]
    # Actually Barry packet format varies. Let's try the standard one:
    # Packet header: 00 00 10 00 01 00 00 00
    # = size=16, unused=0, command=HELLO(1), payload_size=0

    hello = struct.pack('<HH BBBB', 0, 0x10, 0x01, 0x00, 0x00, 0x00)
    print(f'  Sending: {hello.hex()}')
    r = bulk_write(dev, hello)
    print(f'  Write result: {r}')

    time.sleep(0.5)

    # Read response(s)
    for i in range(3):
        r = bulk_read(dev, timeout=1000)
        if r is None:
            if i == 0:
                print('  No response')
            break
        print(f'  Response {i}: {r.hex()}')
        hexdump(r)

    # ================================================================
    # Step 3: Try Bypass mode directly (what worked before)
    # ================================================================
    print('\n=== Step 3: Bypass mode ===')
    bypass = bytes([0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0xFF, 0x00])
    print(f'  Sending Bypass: {bypass.hex()}')
    r = bulk_write(dev, bypass)
    print(f'  Write result: {r}')

    time.sleep(0.5)

    for i in range(3):
        r = bulk_read(dev, timeout=1000)
        if r is None:
            if i == 0:
                print('  No response')
            break
        print(f'  Response {i}: {r.hex()}')
        hexdump(r)

    # ================================================================
    # Step 4: Try socket open on Bypass (0x13)
    # In Barry, to open a socket you send a channel open request
    # ================================================================
    print('\n=== Step 4: Socket operations ===')

    # Try to read device database list (Barry GET_DATABASES)
    # Command 0x05 = GET_DATABASES on socket 7
    # First, let's try opening socket 7 (the Desktop socket)
    # Barry socket open: type=0x03 (OPEN), socket=7
    # Actually let me try the proven working pattern from bb9900_root.py

    # Open Desktop socket (0x07)
    # Barry packet: [size16][socket16][data...]
    # For mode selection: socket=0 is control
    # Let's send a mode select for Desktop mode
    mode_desktop = struct.pack('<HH BBH', 0, 7, 0x00, 0x00, 0)
    print(f'  Sending Desktop mode: {mode_desktop.hex()}')
    r = bulk_write(dev, mode_desktop)
    print(f'  Write result: {r}')

    time.sleep(0.5)
    for i in range(3):
        r = bulk_read(dev, timeout=1000)
        if r is None:
            break
        print(f'  Response {i}: {r.hex()}')
        hexdump(r)

    # ================================================================
    # Step 5: Use Barry's actual framing
    # From Barry source: USB packet = 4-byte header + payload
    # Header: [size (16)] [endpoint (8)] [type (8)]
    # size includes header
    # ================================================================
    print('\n=== Step 5: Barry framing (from Barry source code) ===')

    # Barry select mode: RIM_BYPASS
    # Barry's usb_write sends: size(16-LE) + data
    # Where the first read after connect is the endpoint pair query

    # Actually, the HELLO we sent earlier DID work (8 bytes written OK).
    # And the Bypass request got a response.
    # Let's try the full Barry handshake:

    # First, let's reset and start fresh
    print('\n  === Fresh start ===')
    dev.reset()
    time.sleep(3)
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if not dev:
        print('  Device gone!')
        return 1
    for intf in [0, 1]:
        try:
            if dev.is_kernel_driver_active(intf):
                dev.detach_kernel_driver(intf)
        except:
            pass
    dev.set_configuration()

    # Handshake
    dev.ctrl_transfer(0xA1, 0xA5, 0, 1, 2, timeout=1000)
    print('  Handshake done')

    # From Barry source code, the USB protocol:
    # 1. Write: empty packet or mode select
    # 2. Read: device sends table of endpoints

    # Try just reading first (some devices send data unprompted after connect)
    r = bulk_read(dev, timeout=1000)
    if r:
        print(f'  Unsolicited data: {r.hex()}')
        hexdump(r)

    # Send Barry's select mode packet for Desktop mode
    # From Barry: select mode sends a RIM mode packet
    # Mode 0 = bypass, Mode 1 = desktop
    # The packet is: [size16=8][socket16=0][command8=1][mode8=X][pad16=0]

    # Try Desktop mode (the proven working one from bb9900_root.py)
    # In Barry, the mode select is simply writing the mode number
    # Let me check what bb9900_root.py does...

    # Actually, the previous test showed that the Bypass packet format is:
    # 00 00 13 00 01 00 FF 00
    # Which decodes as: size=0, socket=0x13, cmd=1, sub=0, data=FF 00
    # Or: some other framing

    # And the response was:
    # 00 00 10 00 02 00 00 00 00 00 13 00 01 00 ff 00
    # = 16 bytes total

    # Let me try: send a "password" on socket 0
    # Barry sends passwords as: [len16][sock16=0][pw_data]

    # Actually, the most productive thing is to use the Bypass socket
    # (since it already works) and try BbDevMgr commands on it.

    # Step 1: Open Bypass mode
    bypass = bytes([0x00, 0x00, 0x13, 0x00, 0x01, 0x00, 0xFF, 0x00])
    r = bulk_write(dev, bypass)
    print(f'  Bypass write: {r}')

    time.sleep(0.3)
    r = bulk_read(dev, timeout=2000)
    if r:
        print(f'  Bypass response: {r.hex()}')
        hexdump(r)

    # Step 2: Try BbDevMgr opcodes on Bypass
    # From previous sessions, the BbDevMgr opcodes are:
    # 0x01=VERSION, 0x03=GET_PIN, 0x05=GET_DESC, 0x07=??
    # Sent as: [len16][sock16=0x13][opcode8][data...]

    print('\n  === BbDevMgr opcodes on Bypass ===')
    for opcode in [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x10, 0x20, 0x32]:
        # Packet: [2 bytes pad][sock=0x13 LE16][opcode][padding]
        pkt = struct.pack('<HH BB', 0, 0x13, opcode, 0x00)
        r = bulk_write(dev, pkt)
        if isinstance(r, str):
            continue
        time.sleep(0.2)
        resp = bulk_read(dev, timeout=500)
        if resp:
            tag = f'opcode 0x{opcode:02X}'
            print(f'  {tag}: {resp.hex()}')
            if len(resp) > 32:
                hexdump(resp[:64], '    ')

    # Step 3: Try the BbDevMgr CHANNEL_OPEN-style commands
    # From the RE: BbDevMgr sends data via VSP which maps to Bypass socket
    # The first byte is the command, followed by parameters

    print('\n  === Raw byte commands on Bypass ===')
    for cmd in range(0x100):
        pkt = struct.pack('<HH', 0, 0x13) + bytes([cmd])
        r = bulk_write(dev, pkt)
        if isinstance(r, str):
            continue
        time.sleep(0.1)
        resp = bulk_read(dev, timeout=200)
        if resp and len(resp) > 0:
            print(f'  cmd 0x{cmd:02X}: {resp.hex()[:64]}')

    print('\nDone.')
    return 0

if __name__ == '__main__':
    sys.exit(main())
