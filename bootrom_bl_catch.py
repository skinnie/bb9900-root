#!/usr/bin/env python3 -u
"""Catch BootROM (0x0001) during reboot and try BootLoader from there.

The RESET trick causes a full reboot that passes through BootROM for ~13s.
This script:
1. Triggers a Barry RESET on the running device
2. Catches the BootROM device (0FCA:0001)
3. Tries to negotiate and open BootLoader from BootROM state

No writes. No erases. Only protocol probing.
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82

seq = [0]
def next_seq():
    s = seq[0]; seq[0] = (s + 1) & 0xFF; return s

def build_cp(op, ch=0xFF, fl=0, pl=b''):
    return struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, next_seq()) + pl

def tx(dev, data):
    dev.write(EP_OUT, data, timeout=5000)

def rx(dev, t=5000):
    try: return bytes(dev.read(EP_IN, 65536, timeout=t))
    except usb.core.USBTimeoutError: return None
    except usb.core.USBError: return None

def auto_seq(dev, r):
    if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
        tx(dev, build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
        return True
    return False

def drain(dev, t=1000):
    while True:
        r = rx(dev, t)
        if r is None: break
        auto_seq(dev, r)
        t = 300

def claim(dev):
    for iface in range(2):
        try:
            if dev.is_kernel_driver_active(iface):
                dev.detach_kernel_driver(iface)
        except: pass
    try: dev.set_configuration()
    except: pass
    usb.util.claim_interface(dev, 0)

def negotiate(dev):
    seq[0] = 0
    tx(dev, build_cp(1, 0xFF, pl=os.urandom(8)))
    for _ in range(5):
        r = rx(dev, 3000)
        if r and len(r) >= 8 and r[4] == 0x02: break

    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        tx(dev, build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = rx(dev, 2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break
    drain(dev, 500)

def try_modes(dev, label):
    """Try opening various modes on this device."""
    modes = [
        b'RIM-BootLoader\x00\x00\x01',
        b'RIM_JavaLoader\x00\x00',
        ('RIM Desktop' + '\x00' * 5).encode('ascii'),
        ('RIM Bypass' + '\x00' * 6).encode('ascii'),
        ('RIM_DFTP\x00' * 2).encode('ascii')[:16],
        ('RIM_JVMDebug' + '\x00' * 4).encode('ascii')[:16],
    ]
    names = ['BootLoader', 'JavaLoader', 'Desktop', 'Bypass', 'DFTP', 'JVMDebug']

    for mode_data, name in zip(modes, names):
        print("  [%s] Trying %s..." % (label, name), flush=True)
        tx(dev, build_cp(7, 0xFF, pl=mode_data))
        for _ in range(10):
            r = rx(dev, 3000)
            if r is None:
                print("    timeout", flush=True)
                break
            if auto_seq(dev, r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0:
                if r[4] == 8:
                    ch = r[5]
                    print("    *** %s ACCEPTED ch=%d ***" % (name, ch), flush=True)
                    # Open socket
                    tx(dev, build_cp(0x0A, ch, pl=struct.pack('<I', 0x00031000)))
                    for _ in range(10):
                        r2 = rx(dev, 5000)
                        if r2 is None: break
                        if auto_seq(dev, r2): continue
                        if len(r2) >= 8 and r2[4] == 0x10:
                            print("    Socket opened", flush=True)
                            break
                    # Close it back
                    tx(dev, build_cp(0x0B, ch))
                    drain(dev, 1000)
                    break
                elif r[4] == 9:
                    print("    rejected", flush=True)
                    break
        drain(dev, 500)


def main():
    print("BootROM BootLoader Catch", flush=True)
    print("=" * 60, flush=True)

    # Phase 1: Trigger RESET on the running device
    print("\nPhase 1: Trigger RESET on running device...", flush=True)
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev:
        print("No running device (0x8004)", flush=True)
        return
    claim(dev)
    negotiate(dev)

    print("  Sending SB_COMMAND_RESET...", flush=True)
    tx(dev, build_cp(0x03, 0xFF))
    r = rx(dev, 3000)
    if r and len(r) >= 8 and r[4] == 0x04:
        print("  RESET_REPLY received", flush=True)

    try: usb.util.release_interface(dev, 0)
    except: pass
    del dev

    # Phase 2: Wait for BootROM device
    print("\nPhase 2: Waiting for BootROM (0x0001)...", flush=True)
    bootrom_dev = None
    for i in range(30):
        time.sleep(0.5)
        bootrom_dev = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
        if bootrom_dev:
            print("  BootROM found after %.1fs" % ((i + 1) * 0.5), flush=True)
            break

    if not bootrom_dev:
        print("  No BootROM device found", flush=True)
        return

    # Phase 3: Try to negotiate with BootROM
    print("\nPhase 3: Negotiate with BootROM...", flush=True)
    try:
        claim(bootrom_dev)

        # Check endpoints
        cfg = bootrom_dev.get_active_configuration()
        print("  Config: %s" % cfg, flush=True)
        for intf in cfg:
            print("  Interface %d:" % intf.bInterfaceNumber, flush=True)
            for ep in intf:
                print("    EP 0x%02x %s maxpkt=%d" % (
                    ep.bEndpointAddress,
                    "IN" if ep.bEndpointAddress & 0x80 else "OUT",
                    ep.wMaxPacketSize), flush=True)

        # Try Barry ECHO
        print("\n  Barry ECHO...", flush=True)
        negotiate(bootrom_dev)

        # Try all modes
        print("\n  Trying modes on BootROM device:", flush=True)
        try_modes(bootrom_dev, "BOOTROM")

    except usb.core.USBError as e:
        print("  USB error: %s" % e, flush=True)
    except Exception as e:
        print("  Error: %s" % e, flush=True)

    # Phase 4: Wait for device to come back as 0x8004
    print("\nPhase 4: Waiting for normal device (0x8004)...", flush=True)
    try: usb.util.release_interface(bootrom_dev, 0)
    except: pass
    del bootrom_dev

    for i in range(60):
        time.sleep(1)
        dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if dev:
            print("  Device back as 0x8004 after %ds" % (i + 1), flush=True)
            break

    if not dev:
        print("  Device didn't come back", flush=True)
        return

    # Phase 5: Try modes on freshly booted device
    print("\nPhase 5: Try modes on fresh 0x8004 device...", flush=True)
    claim(dev)
    negotiate(dev)
    try_modes(dev, "FRESH")

    # Phase 6: Also try RESET again immediately
    print("\nPhase 6: Second RESET...", flush=True)
    tx(dev, build_cp(0x03, 0xFF))
    r = rx(dev, 3000)
    if r and len(r) >= 8 and r[4] == 0x04:
        print("  RESET_REPLY #2 received", flush=True)

    try: usb.util.release_interface(dev, 0)
    except: pass

    # Wait for it back
    for i in range(60):
        time.sleep(1)
        dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if dev:
            print("  Device back after %ds" % (i + 1), flush=True)
            break

    if dev:
        time.sleep(2)
        dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if dev:
            claim(dev)
            negotiate(dev)
            print("\n  Try BootLoader after double-RESET:", flush=True)
            tx(dev, build_cp(7, 0xFF, pl=b'RIM-BootLoader\x00\x00\x01'))
            for _ in range(10):
                r = rx(dev, 5000)
                if r is None:
                    print("    timeout", flush=True)
                    break
                if auto_seq(dev, r): continue
                if len(r) >= 8 and r[0] == 0 and r[1] == 0:
                    if r[4] == 8:
                        print("    *** BOOTLOADER ACCEPTED after double-RESET! ch=%d ***" % r[5], flush=True)
                        break
                    elif r[4] == 9:
                        print("    Still rejected", flush=True)
                        break

    print("\nDone", flush=True)


if __name__ == '__main__':
    main()
