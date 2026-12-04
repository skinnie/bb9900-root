#!/usr/bin/env python3 -u
"""Probe all 4 USB endpoint pairs on the BB 9900.

The OS session (0x8004) has 4 bulk EP pairs on interface 0:
  EP1: 0x81/0x01 - possibly BbDevMgr/\MAIN
  EP2: 0x82/0x02 - Barry socket protocol (confirmed)
  EP3: 0x83/0x03 - possibly \SERIAL or \DEBUG
  EP4: 0x84/0x04 - possibly \LOG or \EXTRA

Previous probes only tested EP2 (0x82/0x02). BbDevMgr.exe may use a different
endpoint pair. This probe sends BbDevMgr INFO_REQUEST and ChannelPackets on
each endpoint pair.

RUN: Plug in the 9900, wait for 0FCA:8004, then:
  python3 ep_probe.py
"""
import usb.core, usb.util, struct, sys, time

EP_PAIRS = [
    (0x81, 0x01, 'EP1'),
    (0x82, 0x02, 'EP2'),
    (0x83, 0x03, 'EP3'),
    (0x84, 0x04, 'EP4'),
]

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def probe_ep(d, ep_in, ep_out, label):
    """Probe a single endpoint pair with various protocol attempts."""
    print(f'\n{"="*60}', flush=True)
    print(f'PROBING {label}: IN=0x{ep_in:02X} OUT=0x{ep_out:02X}', flush=True)
    print('='*60, flush=True)

    def tx(data, tag):
        try:
            d.write(ep_out, data, timeout=2000)
            print(f'  TX[{tag}] {data[:40].hex()} ({len(data)})', flush=True)
            return True
        except Exception as e:
            print(f'  TX[{tag}] ERROR: {e}', flush=True)
            return False

    def rx(tag, timeout=2000):
        try:
            r = bytes(d.read(ep_in, 0x10000, timeout=timeout))
            print(f'  RX[{tag}] {r[:60].hex()} ({len(r)})', flush=True)
            return r
        except Exception as e:
            print(f'  RX[{tag}] {e}', flush=True)
            return None

    # Test 1: Check if endpoint responds to anything
    print(f'\n--- {label}: Read first (unsolicited data?) ---', flush=True)
    rx('unsolicited', 1500)

    # Test 2: ChannelPacket intro (Barry socket init)
    print(f'\n--- {label}: ChannelPacket intro ---', flush=True)
    if tx(pkt(0, b'\x00'), 'intro'):
        rx('intro', 2000)

    # Test 3: BbDevMgr INFO_REQUEST in ChannelPacket
    print(f'\n--- {label}: BbDevMgr INFO_REQUEST (ChannelPacket) ---', flush=True)
    if tx(pkt(0, bytes([0x01])), 'info_cp'):
        for _ in range(3):
            r = rx('info_cp', 2000)
            if r is None: break

    # Test 4: BbDevMgr INFO_REQUEST raw
    print(f'\n--- {label}: BbDevMgr INFO_REQUEST (raw) ---', flush=True)
    if tx(bytes([0x01]), 'info_raw'):
        for _ in range(3):
            r = rx('info_raw', 2000)
            if r is None: break

    # Test 5: BbDevMgr INFO_REQUEST with 4-byte length prefix
    print(f'\n--- {label}: BbDevMgr INFO_REQUEST (u32len+opcode) ---', flush=True)
    info_pkt = struct.pack('<I', 1) + bytes([0x01])
    if tx(info_pkt, 'info_u32'):
        for _ in range(3):
            r = rx('info_u32', 2000)
            if r is None: break

    # Test 6: BbDevMgr CHANNEL_OPEN_REQUEST
    print(f'\n--- {label}: CHANNEL_OPEN (ChannelPacket) ---', flush=True)
    name = b'DesktopMgr\x00'
    open_pkt = bytes([0x03]) + struct.pack('<H', len(name)) + name
    if tx(pkt(0, open_pkt), 'open_cp'):
        for _ in range(3):
            r = rx('open_cp', 2000)
            if r is None: break

    # Test 7: Loader HELLO (0x64)
    print(f'\n--- {label}: HELLO (ChannelPacket sock=0) ---', flush=True)
    if tx(pkt(0, bytes([0x64])), 'hello0'):
        for _ in range(3):
            r = rx('hello0', 2000)
            if r is None: break
            if len(r) >= 5 and r[4] == 0x65:
                print(f'  >>> {label}: HELLO_ACK on socket 0!!! <<<', flush=True)
                return True

    print(f'\n--- {label}: probe complete ---', flush=True)
    return False


def main():
    print('Waiting for device (0FCA:8004)...', flush=True)
    t0 = time.time()
    d = None
    while time.time() - t0 < 300:
        d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if d:
            print(f'Found! ({time.time()-t0:.0f}s)', flush=True)
            break
        time.sleep(1)
    if not d:
        print('Timeout waiting for device')
        sys.exit(1)

    # Don't reset — the device just came back from a crash
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except Exception: pass
    usb.util.claim_interface(d, 0)
    print('Claimed interface 0', flush=True)

    # Probe each endpoint pair
    # Start with EP1 (0x81/0x01) since it's the untested one
    for ep_in, ep_out, label in EP_PAIRS:
        try:
            probe_ep(d, ep_in, ep_out, label)
        except Exception as e:
            print(f'  {label} FATAL: {e}', flush=True)
            # Try to recover the device
            try:
                usb.util.release_interface(d, 0)
            except: pass
            time.sleep(2)
            d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
            if not d:
                print('Device lost', flush=True)
                return
            try:
                if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
            except: pass
            usb.util.claim_interface(d, 0)

    try:
        usb.util.release_interface(d, 0)
    except: pass
    print('\nALL DONE', flush=True)


if __name__ == '__main__':
    main()
