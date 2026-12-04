#!/usr/bin/env python3 -u
"""Explore BbDevMgr extended properties and try SET commands.

From scan:
  0x05 → 0x06 reply (device info)
  0x07 → 0x09 reply (channel name)
  0x0B → 0x0C reply
  0x12 → 0x13 reply (query)
  0x16 → 0x17 reply (ext query)
  0x1A → 0x1A reply (echo/ping)
  0x1B → 0x1C reply ("Extended Properties Version")

Theory: request/reply pairs might have SET variants (0x1B=GET, 0x1C=SET?).
Also try with actual payload data to see if commands accept parameters.
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None

def find_dev():
    global dev
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev: sys.exit('No device')
    try: dev.set_configuration()
    except: pass
    try: dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

def tx(p): dev.write(EP_OUT, p, timeout=2000)
def rx_all(timeout=3000):
    packets = []
    while True:
        try:
            r = bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
            packets.append(r)
            timeout = 1000
        except: break
    return packets

def send_bbdevmgr(cmd_data, label=''):
    """Send on sock=0 and return response packets."""
    pkt = struct.pack('<HH', 0, 4 + len(cmd_data)) + cmd_data
    tx(pkt)
    pkts = rx_all(3000)
    result = []
    for p in pkts:
        if len(p) >= 5:
            ps = p[0] | (p[1] << 8)
            if ps == 0 and p[4] != 0x13:  # skip SEQUENCE
                result.append(p)
    return result

def show_reply(label, pkts):
    for p in pkts:
        payload = p[4:]
        reply_code = payload[0] if payload else None
        # Decode UTF-16LE strings if present
        text = ''
        for i in range(1, len(payload)-1):
            if payload[i] >= 0x20 and payload[i] < 0x7F and payload[i+1] == 0x00:
                text += chr(payload[i])
        if text: text = ' "' + text + '"'
        print('  %s → code=0x%02X (%d bytes)%s: %s' % (label, reply_code, len(payload), text, payload.hex()), flush=True)

find_dev()
print('Claimed', flush=True)
tx(b'\x00\x00\x10\x00\x01\xff\x00\x00\xa8\x18\xda\x8d\x6c\x02\x00\x00')
rx_all(2000)
for h in ['00000e0005000000000414000100', '00000e0005000001000408000400',
          '00000e0005000002000408000200', '00000e0005000003000404000500',
          '00000e0005000004000404000600', '00000e0005000005000404000700',
          '00000e0005000006000404000800']:
    tx(bytes.fromhex(h))
rx_all(3000)

tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM Bypass\x00\x00\x00\x00\x00\x00')
pkts = rx_all(3000)
BS = None
for p in pkts:
    if len(p) >= 7 and p[4] == 0x08:
        BS = struct.unpack_from('<H', p, 5)[0]
        break
if BS is None: sys.exit('SELECT FAILED')
tx(struct.pack('<HHBHB', 0, 8, 0x0A, BS, 1))
rx_all(3000); time.sleep(0.5); rx_all(2000)
print('RIM Bypass socket=%d\n' % BS, flush=True)

# ==================================================================
# 1. Extended Properties Version (0x1B) with parameters
# ==================================================================
print('=== Extended Properties (0x1B) ===', flush=True)
# Bare command (already tested)
r = send_bbdevmgr(bytes([0x1B]))
show_reply('0x1B bare', r)

# Try with property index/ID parameters
for prop_id in [0, 1, 2, 0x32, 0xFF]:
    r = send_bbdevmgr(bytes([0x1B, prop_id & 0xFF]))
    show_reply('0x1B(id=%d)' % prop_id, r)

# Try longer payloads
r = send_bbdevmgr(bytes([0x1B, 0x00, 0x00, 0x00, 0x01]))
show_reply('0x1B+4byte', r)

# ==================================================================
# 2. Try commands around 0x1B-0x1F with proper payloads
# ==================================================================
print('\n=== Commands 0x19-0x20 with payloads ===', flush=True)
for cmd in range(0x19, 0x21):
    if cmd == 0x1B: continue  # already tested
    # Try with property ID 0x32 (the target NVS property)
    r = send_bbdevmgr(bytes([cmd, 0x00, 0x32, 0x00]))
    show_reply('0x%02X(0,0x32,0)' % cmd, r)

# ==================================================================
# 3. Try GET/SET pattern: if 0x1B=GET_EXT_PROP, 0x1C might be SET
# ==================================================================
print('\n=== SET Extended Property? (0x1C) ===', flush=True)
# Try 0x1C with property data
# Format guess: [prop_id u16 LE] [value...]
for prop_id, value in [(0x0032, b'\x00'), (0x0032, b'\x00\x00\x00\x00')]:
    payload = bytes([0x1C]) + struct.pack('<H', prop_id) + value
    r = send_bbdevmgr(payload)
    show_reply('SET(0x%04X,val=%s)' % (prop_id, value.hex()), r)

# ==================================================================
# 4. Info with extended parameters
# ==================================================================
print('\n=== INFO (0x01) with params ===', flush=True)
# Standard INFO
r = send_bbdevmgr(bytes([0x01]))
show_reply('INFO bare', r)
# With extra bytes
r = send_bbdevmgr(bytes([0x01, 0x00, 0x00, 0x00, 0x00]))
show_reply('INFO+4byte', r)

# ==================================================================
# 5. Device query (0x12) with parameters
# ==================================================================
print('\n=== QUERY (0x12) with params ===', flush=True)
r = send_bbdevmgr(bytes([0x12]))
show_reply('QUERY bare', r)
r = send_bbdevmgr(bytes([0x12, 0x00, 0x32]))
show_reply('QUERY(0,0x32)', r)

# ==================================================================
# 6. Try CHANNEL_OPEN with different service names (NOT DesktopMgr!)
# ==================================================================
print('\n=== CHANNEL_OPEN with safe names ===', flush=True)
# 0x03 = CHANNEL_OPEN. "DesktopMgr" crashed. Try others.
safe_names = [
    b'JVMDebug',
    b'JavaLoader',
    b'Debug',
    b'NVS',
    b'Properties',
    b'SRP',
    b'Auth',
]

for name in safe_names:
    # Format: 0x03 [name_len?] [name bytes]
    payload = bytes([0x03]) + name + b'\x00'
    r = send_bbdevmgr(payload)
    if r:
        reply_code = r[0][4] if r[0] and len(r[0]) > 4 else None
        if reply_code == 0x04:
            print('  OPEN "%s" → ACK! (careful!)' % name.decode(), flush=True)
            for p in r: print('    %s' % p.hex(), flush=True)
        elif reply_code == 0x00:
            print('  OPEN "%s" → rejected (0x00)' % name.decode(), flush=True)
        else:
            print('  OPEN "%s" → code=0x%02X: %s' % (name.decode(), reply_code, r[0].hex()), flush=True)
    else:
        print('  OPEN "%s" → no response' % name.decode(), flush=True)

    # Verify device is still alive
    time.sleep(0.5)
    try:
        dev.read(EP_IN, 1, timeout=500)
    except usb.core.USBTimeoutError:
        pass
    except usb.core.USBError as e:
        if 'No such device' in str(e):
            print('  !!! DEVICE CRASHED !!!' , flush=True)
            sys.exit(1)

# ==================================================================
# 7. Enumerate commands 0x05-0x1A with longer payloads
# ==================================================================
print('\n=== Commands with payloads ===', flush=True)
interesting = [0x05, 0x06, 0x08, 0x09, 0x0B, 0x0E, 0x10, 0x11, 0x14]
for cmd in interesting:
    # Try with varying payload sizes
    for payload_data in [bytes([0x00, 0x32]), bytes([0x00, 0x00, 0x00, 0x32]),
                          bytes([0x01, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00])]:
        r = send_bbdevmgr(bytes([cmd]) + payload_data)
        if r:
            reply_payload = r[0][4:] if r[0] and len(r[0]) > 4 else b''
            if len(reply_payload) > 1 and reply_payload[0] != 0x00:
                show_reply('0x%02X(%s)' % (cmd, payload_data.hex()), r)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, 0x0B, BS, 0))
rx_all(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
