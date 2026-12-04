#!/usr/bin/env python3
"""
Host-side client for nvshack v21 comm:USB server.

Tries multiple approaches to reach the BB's comm:USB endpoint:
1. Direct EP3/EP4 bulk transfer (comm port may map to separate endpoints)
2. Barry protocol with RIM_UsbSerData mode selection
3. Raw data on EP2 after handshake
"""

import os
import struct
import sys
import time
import usb.core
import usb.util

VENDOR_ID  = 0x0FCA
PRODUCT_OS = 0x8004
TIMEOUT = 5000

seq_ctr = [0]

def next_seq():
    s = seq_ctr[0]
    seq_ctr[0] = (s + 1) & 0xFF
    return s

def build_ctrl(cmd, sock_num=0x00FF, payload=b''):
    s = next_seq()
    return struct.pack('<HHBHB', 0, 8 + len(payload), cmd, sock_num, s) + payload


def try_direct_endpoints(dev):
    """Try sending PING\\n directly on EP3 and EP4."""
    for ep_out, ep_in in [(0x03, 0x83), (0x04, 0x84), (0x01, 0x81)]:
        print(f"\n--- Trying EP{ep_out}/EP{ep_in} direct ---")
        try:
            dev.write(ep_out, b"PING\n", timeout=3000)
            print(f"  Write OK on EP{ep_out:#x}")
            try:
                data = bytes(dev.read(ep_in, 1024, timeout=3000))
                print(f"  Read EP{ep_in:#x}: {data!r}")
                if b"PONG" in data:
                    print("  *** PONG received! This is the comm:USB endpoint! ***")
                    return (ep_out, ep_in)
            except usb.core.USBTimeoutError:
                print(f"  Read timeout on EP{ep_in:#x}")
            except Exception as e:
                print(f"  Read error: {e}")
        except usb.core.USBTimeoutError:
            print(f"  Write timeout on EP{ep_out:#x}")
        except Exception as e:
            print(f"  Write error on EP{ep_out:#x}: {e}")
    return None


def try_barry_serial(dev):
    """Try Barry handshake + RIM_UsbSerData mode."""
    EP_OUT, EP_IN = 0x02, 0x82

    def tx(d):
        dev.write(EP_OUT, d, timeout=TIMEOUT)
    def rx(t=TIMEOUT):
        try:
            return bytes(dev.read(EP_IN, 0x10000, timeout=t))
        except usb.core.USBTimeoutError:
            return None

    # Echo
    print("\n--- Barry handshake ---")
    tx(build_ctrl(1, 0x00FF, os.urandom(8)))
    for _ in range(5):
        r = rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02:
            print("  Echo OK")
            break

    # Attributes
    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        tx(build_ctrl(5, 0x00FF, struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6):
                break

    # ExtProp
    tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
    for _ in range(3):
        rx(2000)
    print("  Handshake done")

    # Try serial mode
    for mode_name in ['RIM_UsbSerData', 'RIM_SerData', 'RIM Serial']:
        print(f"\n  Trying mode '{mode_name}'...")
        payload = mode_name.encode('ascii')[:16].ljust(16, b'\x00')
        tx(build_ctrl(7, 0x00FF, payload))
        for _ in range(8):
            r = rx(3000)
            if r is None:
                print(f"  {mode_name}: timeout")
                break
            print(f"  Response: cmd=0x{r[4]:02x} len={len(r)} {r[:16].hex()}")
            if len(r) >= 8 and r[4] == 0x08:
                sock = r[5] | (r[6] << 8) if len(r) > 6 else r[5]
                print(f"  *** Mode '{mode_name}' accepted! sock={sock} ***")

                # Open socket
                tx(build_ctrl(0x0A, sock, struct.pack('<I', 0x00031000)))
                for _ in range(8):
                    r2 = rx(3000)
                    if r2 is None:
                        break
                    print(f"  Open reply: {r2[:16].hex()}")
                    if len(r2) >= 8 and r2[4] == 0x13:
                        tx(build_ctrl(0x13, r2[5], r2[8:12] if len(r2)>=12 else b'\x00'*4))
                        continue
                    if len(r2) >= 8 and r2[4] == 0x10:
                        print("  Socket opened!")
                        # Try sending PING
                        ping = b"PING\n"
                        frame = struct.pack('<HH', sock, len(ping) + 4) + ping
                        tx(frame)
                        for _ in range(5):
                            r3 = rx(3000)
                            if r3 is None:
                                break
                            print(f"  Data: {r3[:32].hex()} {r3[:32]!r}")
                            if b"PONG" in r3:
                                print("  *** GOT PONG! ***")
                                return (EP_OUT, EP_IN, sock)
                        break
                break
            if len(r) >= 8 and r[4] == 0x09:
                print(f"  {mode_name}: rejected")
                break
            if len(r) >= 8 and r[4] == 0x13:
                tx(build_ctrl(0x13, r[5], r[8:12] if len(r)>=12 else b'\x00'*4))
                continue

    return None


def main():
    dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_OS)
    if not dev:
        sys.exit("BB 9900 not found")

    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface):
                dev.detach_kernel_driver(iface)
        except Exception:
            pass
    try:
        dev.set_configuration()
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)

    print("BB 9900 found, trying to reach comm:USB...")

    # Method 1: Direct endpoints
    result = try_direct_endpoints(dev)
    if result:
        print(f"\nDirect connection on EP{result[0]:#x}/{result[1]:#x}!")
        return

    # Method 2: Barry serial mode
    result = try_barry_serial(dev)
    if result:
        print(f"\nBarry serial connection established!")
        return

    print("\nNo connection method worked. The comm:USB may need a different approach.")
    usb.util.release_interface(dev, 0)


if __name__ == '__main__':
    main()
