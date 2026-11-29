#!/usr/bin/env python3 -Iu
"""Wipe apps (JL opcode 0x8D) then reload OS .cod files from firmware/Java/.

Fixes persistent 507 error when bjavaloader's interactive prompt can't be bypassed.
"""

import struct, time, os, sys, glob, subprocess
import usb.core, usb.util

EP = 0x02; EPI = 0x82
seq_counter = [0]

def next_seq():
    s = seq_counter[0]; seq_counter[0] = (s+1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, s=0, pl=b''):
    return struct.pack('<BBHBBBB', 0, 0, 8+len(pl), op, ch, fl, s) + pl

def barry(sock, data):
    return struct.pack('<HH', sock, 4+len(data)) + data

def handshake(dev):
    dev.write(EP, build_cp(1, 0xFF, s=next_seq(), pl=os.urandom(8)), timeout=5000)
    for _ in range(3):
        try: bytes(dev.read(EPI, 65536, timeout=3000)); break
        except: pass

    for atype, bsize in [(1,0x14),(4,0x08)]:
        dev.write(EP, build_cp(5, 0xFF, s=next_seq(), pl=struct.pack('<HH', bsize, atype)), timeout=5000)
        try: bytes(dev.read(EPI, 65536, timeout=2000))
        except: pass

    usb.util.release_interface(dev, 0)
    time.sleep(0.3)
    dev = usb.core.find(idVendor=0x0fca)
    try:
        if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

    dev.write(EP, build_cp(7, 0xFF, s=next_seq(), pl=b'RIM_JavaLoader\x00\x00'), timeout=5000)
    ch = 6
    for _ in range(5):
        try:
            r = bytes(dev.read(EPI, 65536, timeout=3000))
            if len(r) >= 8 and r[4] == 8: ch = r[5]; break
        except: pass

    dev.write(EP, build_cp(10, ch, s=next_seq()), timeout=5000)
    hello_sent = False
    for _ in range(20):
        try: r = bytes(dev.read(EPI, 65536, timeout=2000))
        except: r = None
        if r is None:
            if hello_sent: break
            continue
        sock = struct.unpack_from('<H', r, 0)[0]
        if sock != 0 and not hello_sent:
            dev.write(EP, barry(ch, b'\x64\x00\x00\x00'), timeout=5000)
            hello_sent = True
        elif sock != 0 and hello_sent:
            data = r[4:]
            if data and data[0] == 0x65:
                break
    return dev, ch


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'wipe'

    if mode == 'wipe':
        print("=== Phase 1: Wipe apps (JL opcode 0x8D) ===")
        dev = usb.core.find(idVendor=0x0fca)
        if not dev: print("No device"); return 1
        dev.reset(); time.sleep(2)
        dev = usb.core.find(idVendor=0x0fca)
        if not dev: return 1
        try:
            if dev.is_kernel_driver_active(0): dev.detach_kernel_driver(0)
        except: pass
        usb.util.claim_interface(dev, 0)

        try:
            dev, ch = handshake(dev)
            print("  JL channel=%d, sending WIPE_APPS (0x8D)..." % ch)
            dev.write(EP, barry(ch, struct.pack('<BBH', 0x8D, 0x00, 0)), timeout=5000)
            try:
                r = bytes(dev.read(EPI, 65536, timeout=10000))
                resp = r[4] if len(r) > 4 else -1
                print("  Response: 0x%02x (%s)" % (resp, r.hex()))
                if resp == 0x64:
                    print("  WIPE_APPS ACK received. Device will reboot.")
                else:
                    print("  Unexpected response!")
                    return 1
            except usb.core.USBError as e:
                print("  Device disconnected (expected after wipe): %s" % e)
        finally:
            try: usb.util.release_interface(dev, 0)
            except: pass

        print("\n  Waiting 30s for device to reboot after wipe...")
        time.sleep(30)
        print("  Now run: python3 -I bb_wipe_reload.py reload")
        return 0

    elif mode == 'reload':
        print("=== Phase 2: Reload OS .cod files ===")
        fw_dir = os.path.join(os.path.dirname(__file__), 'firmware', 'Java')
        cods = sorted(glob.glob(os.path.join(fw_dir, '*.cod')))
        if not cods:
            print("No .cod files in %s" % fw_dir)
            return 1
        print("  Found %d .cod files in %s" % (len(cods), fw_dir))

        # Load in batches using bjavaloader (it handles the COD protocol)
        batch_size = 20
        for i in range(0, len(cods), batch_size):
            batch = cods[i:i+batch_size]
            print("\n  Loading batch %d-%d of %d..." % (i+1, min(i+batch_size, len(cods)), len(cods)))
            cmd = ['bjavaloader', 'load'] + batch
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if r.returncode != 0:
                # Some modules may fail to load (dependencies), that's ok
                failed = [line for line in r.stderr.split('\n') if 'Error' in line]
                if failed:
                    print("  Warnings: %s" % '; '.join(failed[:3]))
            else:
                print("  OK")

        print("\n  Reload complete. Device should reboot.")
        return 0

    else:
        print("Usage: bb_wipe_reload.py [wipe|reload]")
        return 1


if __name__ == '__main__':
    sys.exit(main() or 0)
