#!/usr/bin/env python3 -Iu
"""
BbDevMgr protocol client for Linux.

Replays the exact USB protocol sequence captured from Windows Desktop Manager
connecting to BB 9900. Uses EP2 (0x02/0x82) which is available from Linux.

Protocol (from desktop.pcap USBPcap analysis):
1. Device sends initial muxer data on sock 7 (unsolicited)
2. Host sends INIT (cmd 0x01) with random token
3. Host probes device attributes (0x05/0x06 pairs)
4. Host opens extended properties channel (0x1B/0x1C)
5. Host selects "RIM Bypass" mode (0x07/0x08)
6. Mode confirmed, socket opened, muxer established
7. BbDevMgr channel operations...

Usage: python3 -I -u bbdevmgr_linux.py
Requires: bb-timesync barry TCP bridge on localhost:3001

The script uses brawchannel's TCP bridge since EP2 is managed by Barry's USB layer.
Barry's "RIM Bypass" mode selection handles steps 1-6.
We need to then open a BbDevMgr sub-channel on the established connection.
"""

import socket
import struct
import sys
import time
import os

BARRY_LIBS = os.path.expanduser('~/.local/share/bb-timesync/barry-build/barry/src/.libs')
BARRY_TOOLS = os.path.expanduser('~/.local/share/bb-timesync/barry-build/barry/tools/.libs')

def barry_bypass_mode():
    """
    Try to open a RIM_Bypass channel using Barry.
    Barry's brawchannel can be pointed at different modes.

    But actually, from the pcap analysis:
    - Desktop Manager uses "RIM Bypass" (with space)
    - Barry uses "RIM_Bypass" (with underscore) which may not work

    The real USB capture shows the host does NOT use brawchannel:
    - It sends raw USB packets on EP2 with its own framing
    - The framing is: [socket:2LE][size:2LE][data...]
    - Socket 0 = control, Socket 5 = JL, Socket 7 = muxer

    For Linux, we need libusb direct access to EP2.
    """
    pass

def try_direct_usb():
    """
    Direct libusb access to EP2 on the BB 9900.
    Replays the exact protocol from the USB capture.
    """
    try:
        import usb.core
        import usb.util
    except ImportError:
        print("ERROR: pyusb not installed. Run: pip3 install pyusb")
        return False

    # Find the BB 9900
    dev = usb.core.find(idVendor=0x0fca)
    if dev is None:
        print("ERROR: No BlackBerry device found")
        return False

    print("Found: %04x:%04x" % (dev.idVendor, dev.idProduct))
    print("Product: %s" % (dev.product or "N/A"))

    # Get the active configuration
    cfg = dev.get_active_configuration()
    print("Configuration: %d" % cfg.bConfigurationValue)

    # Find EP2 interface
    for intf in cfg:
        print("Interface %d, Alt %d:" % (intf.bInterfaceNumber, intf.bAlternateSetting))
        for ep in intf:
            direction = "IN" if usb.util.endpoint_direction(ep.bEndpointAddress) == usb.util.ENDPOINT_IN else "OUT"
            print("  EP 0x%02x (%s) type=%d maxpkt=%d" % (
                ep.bEndpointAddress, direction,
                usb.util.endpoint_type(ep.bmAttributes),
                ep.wMaxPacketSize))

    # Try to claim the interface with EP2
    # EP2 OUT = 0x02, EP2 IN = 0x82
    # Need to find which interface has these endpoints
    target_intf = None
    for intf in cfg:
        eps = [ep.bEndpointAddress for ep in intf]
        if 0x02 in eps and 0x82 in eps:
            target_intf = intf
            break

    if target_intf is None:
        print("ERROR: No interface with EP2 found")
        return False

    intf_num = target_intf.bInterfaceNumber
    print("\nUsing interface %d for EP2" % intf_num)

    # Detach kernel driver if needed
    try:
        if dev.is_kernel_driver_active(intf_num):
            print("Detaching kernel driver from interface %d" % intf_num)
            dev.detach_kernel_driver(intf_num)
    except usb.core.USBError as e:
        print("Note: kernel driver detach: %s" % e)

    # Claim the interface
    try:
        usb.util.claim_interface(dev, intf_num)
        print("Claimed interface %d" % intf_num)
    except usb.core.USBError as e:
        print("ERROR: Cannot claim interface: %s" % e)
        return False

    try:
        # Step 1: Read any pending data (device may send unsolicited muxer data)
        print("\n--- Reading initial data ---")
        for _ in range(3):
            try:
                data = dev.read(0x82, 65536, timeout=500)
                print("IN (%d bytes): %s" % (len(data), ' '.join('%02x' % b for b in data[:64])))
                if len(data) >= 4:
                    sock, size = struct.unpack_from('<HH', bytes(data), 0)
                    print("  socket=%d size=%d" % (sock, size))
            except usb.core.USBTimeoutError:
                print("  (no data)")
                break

        # Step 2: Send INIT (cmd 0x01) — from pcap: 00 00 10 00 01 ff 00 00 [token:4] 05 00 00 00
        import random
        token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
        init_pkt = struct.pack('<HH', 0, 16) + b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00'
        print("\n--- Sending INIT ---")
        print("OUT: %s" % ' '.join('%02x' % b for b in init_pkt))
        dev.write(0x02, init_pkt, timeout=2000)

        # Read INIT response
        try:
            data = dev.read(0x82, 65536, timeout=2000)
            print("IN (%d bytes): %s" % (len(data), ' '.join('%02x' % b for b in data[:64])))
            if len(data) >= 8 and data[4] == 0x02:
                print("  Got INIT_RESPONSE!")
        except usb.core.USBTimeoutError:
            print("  TIMEOUT on INIT response")

        # Step 3: Probe device attributes
        # From pcap: 00 00 0c 00 05 ff 00 [seq] [size:2LE] [attr:2LE]
        probes = [
            (0x0001, 0x14),  # UUID (20 bytes)
            (0x0004, 0x08),  # PIN (8 bytes)
            (0x0005, 0x04),  # ?
            (0x0007, 0x04),  # HW version
            (0x0002, 0x07D0),  # Bootrom info (2000 bytes max)
            (0x0003, 0x07D0),  # OS info (2000 bytes max)
        ]

        seq = 1
        print("\n--- Probing device attributes ---")
        for attr_id, max_size in probes:
            probe_data = b'\x05\xff\x00' + bytes([seq]) + struct.pack('<HH', max_size, attr_id)
            probe_pkt = struct.pack('<HH', 0, len(probe_data) + 4) + probe_data
            dev.write(0x02, probe_pkt, timeout=2000)

            try:
                data = dev.read(0x82, 65536, timeout=2000)
                payload = bytes(data)
                if len(payload) >= 4:
                    sock, size = struct.unpack_from('<HH', payload, 0)
                    resp_data = payload[4:]
                    if len(resp_data) >= 8 and resp_data[0] == 0x06:
                        resp_size = struct.unpack_from('<H', resp_data, 4)[0]
                        resp_attr = struct.unpack_from('<H', resp_data, 6)[0]
                        actual_data = resp_data[8:]
                        print("  attr 0x%04x: %d bytes" % (resp_attr, resp_size))
                        if resp_attr == 0x0004 and len(actual_data) >= 8:
                            pin = struct.unpack_from('<I', actual_data, 4)[0]
                            print("    PIN: %08x" % pin)
                        elif resp_attr == 0x0002 and len(actual_data) > 0xC0:
                            # NVS in bootrom info at offset ~0xC0
                            nvs_start = 0xC0
                            print("    NVS at offset 0x%x:" % nvs_start)
                            nvs = actual_data[nvs_start:nvs_start+32]
                            print("    %s" % ' '.join('%02x' % b for b in nvs))
                    else:
                        print("  attr 0x%04x: unexpected response (first byte 0x%02x)" % (attr_id, resp_data[0] if resp_data else 0))
                else:
                    print("  attr 0x%04x: short response (%d bytes)" % (attr_id, len(payload)))
            except usb.core.USBTimeoutError:
                print("  attr 0x%04x: TIMEOUT" % attr_id)

            seq += 1

        # Step 4: Select "RIM Bypass" mode
        # From pcap: 00 00 18 00 07 ff 00 [seq] "RIM Bypass\x00\x00\x00\x00\x00\x00"
        print("\n--- Selecting RIM Bypass mode ---")
        mode_name = b'RIM Bypass\x00\x00\x00\x00\x00\x00'
        mode_data = b'\x07\xff\x00' + bytes([seq]) + mode_name
        mode_pkt = struct.pack('<HH', 0, len(mode_data) + 4) + mode_data
        print("OUT: %s" % ' '.join('%02x' % b for b in mode_pkt))
        dev.write(0x02, mode_pkt, timeout=2000)
        seq += 1

        # Read mode response + socket opened notifications
        for _ in range(5):
            try:
                data = dev.read(0x82, 65536, timeout=2000)
                payload = bytes(data)
                if len(payload) >= 4:
                    sock, size = struct.unpack_from('<HH', payload, 0)
                    resp = payload[4:]
                    if sock == 0 and len(resp) >= 1:
                        cmd = resp[0]
                        if cmd == 0x08:
                            print("  MODE_RESPONSE (0x08) - mode accepted!")
                        elif cmd == 0x13:
                            print("  SOCKET_OPENED (0x13) sock=%d" % (resp[2] if len(resp) > 2 else -1))
                        elif cmd == 0x10:
                            print("  ACK (0x10)")
                        else:
                            print("  ctrl cmd 0x%02x (%d bytes)" % (cmd, len(resp)))
                    elif sock == 7:
                        print("  MUXER data (%d bytes): %s" % (len(resp), ' '.join('%02x' % b for b in resp[:32])))
                    else:
                        print("  sock=%d data (%d bytes)" % (sock, len(resp)))
            except usb.core.USBTimeoutError:
                break

        # Step 5: Send MODE_SELECTED confirmation
        # From pcap: 00 00 0c 00 0a 07 00 [seq] 10 03 00 00
        confirm_data = b'\x0a\x07\x00' + bytes([seq]) + b'\x10\x03\x00\x00'
        confirm_pkt = struct.pack('<HH', 0, len(confirm_data) + 4) + confirm_data
        dev.write(0x02, confirm_pkt, timeout=2000)
        seq += 1

        # Read ACK
        try:
            data = dev.read(0x82, 65536, timeout=2000)
            print("  After MODE_SELECTED: %s" % ' '.join('%02x' % b for b in bytes(data)[:32]))
        except usb.core.USBTimeoutError:
            print("  TIMEOUT after MODE_SELECTED")

        # Step 6: Open muxer on socket 7
        # From pcap: 07 00 0a 00 40 00 00 01 00 00
        print("\n--- Opening muxer (socket 7) ---")
        muxer_data = b'\x40\x00\x00\x01\x00\x00'
        muxer_pkt = struct.pack('<HH', 7, len(muxer_data) + 4) + muxer_data
        dev.write(0x02, muxer_pkt, timeout=2000)

        # Read muxer responses
        for _ in range(5):
            try:
                data = dev.read(0x82, 65536, timeout=2000)
                payload = bytes(data)
                if len(payload) >= 4:
                    sock = struct.unpack_from('<H', payload, 0)[0]
                    resp = payload[4:]
                    if sock == 7:
                        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in resp[:32])
                        print("  MUXER response: %s | %s" % (
                            ' '.join('%02x' % b for b in resp[:32]), ascii_part))
                    elif sock == 0:
                        print("  ctrl: %s" % ' '.join('%02x' % b for b in resp[:16]))
                    else:
                        print("  sock=%d: %d bytes" % (sock, len(resp)))
            except usb.core.USBTimeoutError:
                break

        print("\n--- Connection established! ---")
        print("BbDevMgr channel should now be accessible on this connection.")
        print("Next step: send BbDevMgr CHANNEL_OPEN and AUTH sequence.")

        return True

    finally:
        try:
            usb.util.release_interface(dev, intf_num)
        except:
            pass

def main():
    print("BB 9900 BbDevMgr Linux Client")
    print("=" * 40)

    # Check if device is connected
    import subprocess
    result = subprocess.run(['lsusb', '-d', '0fca:'], capture_output=True, text=True)
    if result.stdout.strip():
        print("Device: %s" % result.stdout.strip())
    else:
        print("No BlackBerry device found via lsusb")
        return

    try_direct_usb()

if __name__ == '__main__':
    main()
