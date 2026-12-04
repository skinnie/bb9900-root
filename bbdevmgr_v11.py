#!/usr/bin/env python3 -Iu
"""BbDevMgr v11 — Extended property enumeration and write attempts.

DISCOVERY from v10:
  Barry cmd 0x16 → response 0x17 with "NetworkType" (ASCII)
  This is a property system on socket 0 we didn't know about.

  Also: FETCH_ATTRIBUTE 0x05 reads NVS properties.
  Maybe 0x16/0x17 or a nearby command can WRITE them.

  Barry cmd 0x1B/0x1C = Extended Properties (UTF-16LE, from flash pcap)

This version:
  1. Enumerate 0x16/0x17 properties
  2. Enumerate 0x1B/0x1C extended properties
  3. FETCH_ATTRIBUTE scan (all types)
  4. Try write variants near 0x05 and 0x16
"""

import struct, time, random
import usb.core, usb.util

EP_OUT = 0x02
EP_IN = 0x82

def pkt(sock, data):
    return struct.pack('<HH', sock, len(data) + 4) + data

def send(dev, sock, data, label=""):
    dev.write(EP_OUT, pkt(sock, data), timeout=3000)
    h = ' '.join('%02x' % b for b in data[:48])
    print("  -> %s: %s" % (label, h))

def recv(dev, timeout=2000):
    try:
        raw = bytes(dev.read(EP_IN, 65536, timeout=timeout))
        if len(raw) < 4:
            return -1, raw
        sock = struct.unpack_from('<H', raw, 0)[0]
        data = raw[4:]
        h = ' '.join('%02x' % b for b in data[:80])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:64])
        print("  <- (%d B): %s" % (len(data), h))
        if any(32 <= b < 127 for b in data[:64]):
            print("     ascii: %s" % a)
        return sock, data
    except usb.core.USBTimeoutError:
        return -1, None
    except usb.core.USBError as e:
        print("  <- USB ERROR: %s" % e)
        return -2, None

def recv_all(dev, timeout=2000, max_reads=5):
    results = []
    for _ in range(max_reads):
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break
        results.append((s, d))
    return results

def drain(dev, timeout=300):
    while True:
        s, d = recv(dev, timeout=timeout)
        if d is None:
            break

def connect():
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("No device"); return None
    dev.reset(); time.sleep(2)
    dev = usb.core.find(idVendor=0x0fca)
    if not dev:
        print("Lost device after reset"); return None
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)
    drain(dev)
    return dev

def barry_init(dev):
    token = struct.pack('<I', random.randint(0, 0xFFFFFFFF))
    send(dev, 0, b'\x01\xff\x00\x00' + token + b'\x05\x00\x00\x00', "ECHO")
    s, d = recv(dev)
    if d is None or d[0] != 0x02:
        print("ECHO failed"); return False
    return True

def main():
    print("BbDevMgr v11 — Extended property enumeration")
    print("=" * 60)

    dev = connect()
    if not dev:
        return

    try:
        if not barry_init(dev):
            return

        # === Part 1: Cmd 0x16 property enumeration ===
        # In v10, payload was: 16 ff 00 00 14 00 01 00 32 00
        # Response was: 17 ff 00 00 04 00 04 00 07 00 00 00 02 "NetworkType\0"
        # The payload after [cmd ff seq seq] was [14 00 01 00 32 00]
        # But that was my NVS write attempt, not the right format.
        # The device responded anyway! Let's try cleaner requests.

        print("\n=== Part 1: Cmd 0x16 property scan ===")
        # Try minimal payloads
        for attr_type in range(0, 16):
            payload = struct.pack('<BBHIH', 0x16, 0xFF, 0, attr_type, 0)
            send(dev, 0, payload, "0x16 attr=%d" % attr_type)
            results = recv_all(dev, timeout=1500, max_reads=3)
            for s, d in results:
                if len(d) >= 1 and d[0] == 0x17:
                    print("  [!] RESPONSE 0x17 for attr %d!" % attr_type)

        drain(dev)

        # === Part 2: Cmd 0x1B extended properties ===
        # From flash pcap: cmd 0x1B sends a request, 0x1C is the reply with UTF-16LE
        print("\n=== Part 2: Cmd 0x1B extended properties ===")
        for attr_type in range(0, 16):
            payload = struct.pack('<BBHIH', 0x1B, 0xFF, 0, attr_type, 0)
            send(dev, 0, payload, "0x1B attr=%d" % attr_type)
            results = recv_all(dev, timeout=1500, max_reads=3)
            for s, d in results:
                if len(d) >= 1 and d[0] == 0x1C:
                    print("  [!] RESPONSE 0x1C for attr %d!" % attr_type)

        drain(dev)

        # === Part 3: FETCH_ATTRIBUTE scan all types ===
        # Known: type 1 = identity, type 2 = NVS table (huge)
        # Format: [05][ff][seq:2LE][len:2LE][attr_type:2LE]
        print("\n=== Part 3: FETCH_ATTRIBUTE scan ===")
        for attr_type in range(1, 10):
            payload = struct.pack('<BBH', 0x05, 0xFF, 0) + struct.pack('<HH', 0x14, attr_type)
            send(dev, 0, payload, "FETCH attr_type=%d" % attr_type)
            results = recv_all(dev, timeout=2000, max_reads=3)
            for s, d in results:
                if len(d) >= 5 and d[0] == 0x06:
                    print("  [+] FETCHED attr_type=%d, %d bytes data" % (attr_type, len(d)-4))

        drain(dev)

        # === Part 4: NVS via FETCH_ATTRIBUTE type 2 ===
        # Read the full NVS table so we can see the property structure
        print("\n=== Part 4: Read full NVS table (attr type 2) ===")
        payload = struct.pack('<BBH', 0x05, 0xFF, 0) + struct.pack('<HH', 0x14, 2)
        send(dev, 0, payload, "FETCH NVS (type=2)")
        results = recv_all(dev, timeout=3000, max_reads=5)
        nvs_data = None
        for s, d in results:
            if len(d) >= 5 and d[0] == 0x06:
                nvs_data = d
                # Print the NVS property table (at offset 0xBC from FETCHED header)
                # The properties start after the device info block
                # From bbypass output at 0x00C0:
                # 01 13 02 a6 03 02 04 09 07 01 0b 01 3b 02 41 01 43 06 49 05 51 01
                print("  NVS data (%d bytes):" % len(d))
                # Find the NVS property pairs
                for offset in range(8, len(d) - 1):
                    if d[offset] == 0x01 and d[offset+1] == 0x13:
                        print("  NVS table at offset 0x%x:" % offset)
                        props = d[offset:]
                        i = 0
                        while i + 1 < len(props) and props[i] != 0xFF:
                            print("    prop 0x%02x = 0x%02x" % (props[i], props[i+1]))
                            i += 2
                        break

        drain(dev)

        # === Part 5: Try cmd 0x16 with the EXACT format from v10's accidental success ===
        # In v10, what I sent was: [16][ff][00 00][14 00 01 00][32 00]
        # And got: [17][ff][00 00][04 00][04 00][07 00 00 00][02][NetworkType\0]
        # The request had: [14 00][01 00][32 00] after the header
        # Let's try different values for those fields
        print("\n=== Part 5: Cmd 0x16 format exploration ===")

        # What if the format is: [16][ff][seq][attr_id:2LE][sub_id:2LE]?
        # The response had [04 00][04 00][07 00 00 00] before the string
        # Try different attr_id values
        for attr_id in range(0, 20):
            payload = struct.pack('<BBHHH', 0x16, 0xFF, 0, attr_id, 1)
            send(dev, 0, payload, "0x16 id=%d sub=1" % attr_id)
            results = recv_all(dev, timeout=1000, max_reads=3)
            got = False
            for s, d in results:
                if len(d) >= 1 and d[0] == 0x17:
                    got = True
                    print("  [!] 0x17 response for id=%d!" % attr_id)
            if not got:
                # Also check for echo-back (error)
                for s, d in results:
                    if len(d) >= 2 and d[0] == 0x00:
                        pass  # error echo, skip

        drain(dev)

        # === Part 6: Try format matching FETCH_ATTRIBUTE more closely ===
        # FETCH: [05][ff][seq:2LE][data_len:2LE][attr_type:2LE]
        # Maybe 0x16 is: [16][ff][seq:2LE][data_len:2LE][prop_id:2LE]
        print("\n=== Part 6: Cmd 0x16 matching FETCH format ===")
        for prop_id in range(0, 0x60):
            payload = struct.pack('<BBHHH', 0x16, 0xFF, 0, 4, prop_id)
            send(dev, 0, payload, "0x16 len=4 prop=0x%02x" % prop_id)
            results = recv_all(dev, timeout=800, max_reads=2)
            for s, d in results:
                if len(d) >= 1 and d[0] == 0x17:
                    # Decode the string
                    text = ''
                    for b in d[8:]:
                        if b == 0:
                            break
                        if 32 <= b < 127:
                            text += chr(b)
                    if text:
                        print("  [+] prop 0x%02x → '%s'" % (prop_id, text))

        drain(dev)

        # === Part 7: Try write command near 0x16 ===
        # If 0x16 reads, maybe 0x18, 0x19, or 0x1A writes
        # Or maybe odd-numbered variants
        print("\n=== Part 7: Write command search ===")
        # First, see what 0x16 returns for a known NVS property
        # Try prop_id = 0x32 (the one we want to write)
        for cmd in [0x16, 0x18, 0x19, 0x1A, 0x1D, 0x1E]:
            # Try as a "set property" with value
            payload = struct.pack('<BBH', cmd, 0xFF, 0) + struct.pack('<HHB', 4, 0x32, 0x00)
            send(dev, 0, payload, "cmd=0x%02x prop=0x32 val=0" % cmd)
            results = recv_all(dev, timeout=1500, max_reads=3)
            for s, d in results:
                if len(d) >= 1 and d[0] not in [0x00, 0x03, 0x13]:
                    print("  [!] Response 0x%02x for cmd 0x%02x!" % (d[0], cmd))

        print("\n=== Done ===")

    except usb.core.USBError as e:
        print("\n[!] Fatal: %s" % e)
    finally:
        try:
            usb.util.release_interface(dev, 0)
        except Exception:
            pass

if __name__ == '__main__':
    main()
