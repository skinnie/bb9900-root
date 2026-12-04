#!/usr/bin/env python3
"""BootROM CFP protocol probe for BB 9900 — proper bb-usbdl/bblink framing."""
import usb.core, usb.util, time, struct, sys

EP_IN = 0x82
EP_OUT = 0x02

print("Waiting for BootROM (0fca:0001)...")
print("Pull battery, wait 3s, reinsert (USB stays connected)")

was_present = usb.core.find(idVendor=0x0FCA) is not None
if was_present:
    print("Device present — waiting for disconnect...")
    while usb.core.find(idVendor=0x0FCA) is not None:
        time.sleep(0.2)
    print("Disconnected! Reinsert battery now...")

t0 = time.time()
while time.time() - t0 < 120:
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d:
        print('BOOTROM! (%.1fs)' % (time.time()-t0))
        break
    time.sleep(0.15)
else:
    print('Timeout')
    sys.exit(1)

try:
    if d.is_kernel_driver_active(0):
        d.detach_kernel_driver(0)
except: pass
usb.util.claim_interface(d, 0)

pkt_id = [0]

def cfp_pkt(cmd, mode, data=b''):
    """Build a CFP wire packet (LE, same as Barry ChannelPacket with socket=0):
    type(2 LE)=0x0000 | packetSize(2 LE)=len(data)+8 | command(1) | mode(1) | packetId(2 LE) | data"""
    size = len(data) + 8
    pkt = struct.pack('<HH', 0, size) + bytes([cmd, mode]) + struct.pack('<H', pkt_id[0]) + data
    pkt_id[0] += 1
    return pkt

def tx(data, label=''):
    d.write(EP_OUT, data, timeout=2000)
    print('TX[%s] %s' % (label, data.hex()))

def rx(label='', timeout=2000, count=1):
    results = []
    for i in range(count):
        try:
            r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
            print('RX[%s] %s (%d)' % (label, r.hex(), len(r)))
            results.append(r)
            if len(r) >= 5:
                cmd = r[4]
                mode = r[5] if len(r) > 5 else 0
                print('  cmd=0x%02X mode=0x%02X' % (cmd, mode))
        except Exception as e:
            print('RX[%s] %s' % (label, e))
            break
    return results

print()
print('=== Phase 1: SetMode("RIM-BootLoader") ===')
mode_name = b'RIM-BootLoader\x00\x00\x01'  # 16 chars + 0x01 (17 bytes)
pkt = cfp_pkt(0x07, 0xFF, mode_name)
tx(pkt, 'SetMode')
replies = rx('SetMode', timeout=3000, count=5)

# Check if we got SetModeSuccess (0x08) or SetModeFailure (0x09)
got_success = any(len(r) >= 5 and r[4] == 0x08 for r in replies)
got_failure = any(len(r) >= 5 and r[4] == 0x09 for r in replies)
print('SetModeSuccess: %s, SetModeFailure: %s' % (got_success, got_failure))

if not got_success:
    print('No SetModeSuccess — trying without the 0x01 suffix')
    # Try with just 16-byte name, no 0x01
    mode_name2 = b'RIM-BootLoader\x00\x00'
    pkt = cfp_pkt(0x07, 0xFF, mode_name2)
    tx(pkt, 'SetMode2')
    replies = rx('SetMode2', timeout=3000, count=3)

print()
print('=== Phase 2: GetPasswordInfo (if SetMode succeeded) ===')
try:
    pkt = cfp_pkt(0x0A, 0x01)  # GetPasswordInfo, mode=1
    tx(pkt, 'GetPwdInfo')
    rx('GetPwdInfo', timeout=3000, count=3)
except Exception as e:
    print('GetPwdInfo failed: %s' % e)

print()
print('=== Phase 3: SendPassword (empty) ===')
try:
    pkt = cfp_pkt(0x0F, 0x01, b'\x00' * 4)  # empty password
    tx(pkt, 'SendPwd')
    rx('SendPwd', timeout=3000, count=3)
except Exception as e:
    print('SendPwd failed: %s' % e)

print()
print('=== Phase 4: GetVariable ===')
try:
    pkt = cfp_pkt(0x05, 0x01)  # GetVariable
    tx(pkt, 'GetVar')
    rx('GetVar', timeout=3000, count=3)
except Exception as e:
    print('GetVar failed: %s' % e)

print()
print('=== Phase 5: Ping ===')
try:
    pkt = cfp_pkt(0x01, 0xFF)  # Ping
    tx(pkt, 'Ping')
    rx('Ping', timeout=3000, count=3)
except Exception as e:
    print('Ping failed: %s' % e)

print()
print('=== Phase 6: NvStoreDump in CFP framing ===')
try:
    # Try opcode 0x92 as a CFP command byte
    pkt = cfp_pkt(0x92, 0x01)
    tx(pkt, 'NvsDump-CFP')
    rx('NvsDump-CFP', timeout=3000, count=3)
except Exception as e:
    print('NvsDump-CFP failed: %s' % e)

usb.util.release_interface(d, 0)
print('\nDONE')
