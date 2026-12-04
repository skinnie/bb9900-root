#!/usr/bin/env python3
"""
Send ExtProp (0x1B) to the BB 9900, then exec btool.
After ExtProp, the device accepts Desktop mode from btool.

Usage: ./extprop_then_btool.py [btool args...]
  e.g. ./extprop_then_btool.py -t
       ./extprop_then_btool.py -d "Application Permissions" -n
"""

import os
import struct
import sys
import time
import usb.core
import usb.util

EP_OUT = 0x02
EP_IN  = 0x82

seq_ctr = [0]

def next_seq():
    s = seq_ctr[0]
    seq_ctr[0] = (s + 1) & 0xFF
    return s

def build_ctrl(cmd, sock_num=0x00FF, payload=b''):
    s = next_seq()
    return struct.pack('<HHBHB', 0, 8 + len(payload), cmd, sock_num, s) + payload


def main():
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev:
        sys.exit('No BB device (0x8004)')

    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface):
                dev.detach_kernel_driver(iface)
        except:
            pass
    try:
        dev.set_configuration()
    except:
        pass
    usb.util.claim_interface(dev, 0)

    def tx(d):
        dev.write(EP_OUT, d, timeout=5000)
    def rx(t=5000):
        try:
            return bytes(dev.read(EP_IN, 0x10000, timeout=t))
        except:
            return None

    # Step 1: Attribute exchange (Echo)
    tx(build_ctrl(1, 0x00FF, os.urandom(8)))
    for _ in range(5):
        r = rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02:
            break

    # Negotiate attributes
    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        tx(build_ctrl(5, 0x00FF, struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6):
                break

    # Step 2: Send ExtProp (0x1B)
    tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
    for _ in range(3):
        rx(2000)
    print("ExtProp sent", file=sys.stderr)

    # Step 3: Release USB cleanly
    usb.util.release_interface(dev, 0)
    usb.util.dispose_resources(dev)
    del dev
    time.sleep(1.5)

    # Step 4: Run btool
    btool = "/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs/btool"
    lib = "/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs"
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = lib + ((":" + env.get("LD_LIBRARY_PATH", "")) if env.get("LD_LIBRARY_PATH") else "")

    args = sys.argv[1:] if len(sys.argv) > 1 else ['-t']
    os.execve(btool, [btool] + args, env)


if __name__ == '__main__':
    main()
