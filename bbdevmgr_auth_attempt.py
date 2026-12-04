#!/usr/bin/env python3 -u
"""BbDevMgr auth attempt — after CHANNEL_OPEN_ACK, read AUTH_CHALLENGE,
then try AUTH_RESPONSE_NO_UI (0x11) or plain AUTH_RESPONSE (0x0B).
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02

OPCODE_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQUEST', 0x02: 'INFO_REPLY',
    0x03: 'CHANNEL_OPEN_REQUEST', 0x04: 'CHANNEL_OPEN_ACK',
    0x05: 'CHANNEL_OPEN_NAK', 0x06: 'CHANNEL_OPEN_READY',
    0x07: 'CHANNEL_TERM_REQUEST', 0x08: 'CHANNEL_TERM_ACK',
    0x09: 'CHANNEL_TERM_NAK', 0x0A: 'CHANNEL_AUTH_CHALLENGE',
    0x0B: 'CHANNEL_AUTH_RESPONSE', 0x0C: 'CHANNEL_AUTH_SUCCESS',
    0x0D: 'CHANNEL_AUTH_FAILURE', 0x0E: 'CHANNEL_QOS_REQUEST',
    0x0F: 'CHANNEL_QOS_REPLY', 0x10: 'DEVICE_FAILURE',
    0x11: 'CHANNEL_AUTH_RESPONSE_NO_UI', 0x12: 'QUERY_INFO_REQUEST',
    0x13: 'QUERY_INFO_REPLY', 0x14: 'LARGE_MESSAGE',
    0x15: 'CHANNEL_AUTH_CHALLENGE2', 0x16: 'CHANNEL_TERM_ALL',
    0x17: 'INFO_EXTENDED_REQUEST', 0x18: 'INFO_EXTENDED_REPLY',
    0x19: 'INFO_EXTENDED_DYNAMIC_REQUEST', 0x1A: 'INFO_EXTENDED_DYNAMIC_REPLY',
    0x1C: 'CHANNEL_AUTH_RESPONSE2', 0x1D: 'CHANNEL_AUTH_FAILURE2',
}

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def find_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 8004')
        sys.exit(1)
    try: d.set_configuration()
    except: pass
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(d, 0)
    return d

def tx(d, data, label=''):
    d.write(EP_OUT, data, timeout=2000)
    payload = data[4:] if len(data) > 4 else data
    op = payload[0] if payload else -1
    name = OPCODE_NAMES.get(op, '0x%02X' % op)
    print('TX[%s] %s = %s (%d)' % (label, name, data.hex(), len(data)), flush=True)

def rx(d, label='', timeout=3000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        size = struct.unpack_from('<H', r, 2)[0] if len(r) >= 4 else -1
        op = r[4] if len(r) >= 5 else -1
        name = OPCODE_NAMES.get(op, '0x%02X' % op)
        print('RX[%s] sock=%d %s size=%d data=%s' %
              (label, sock, name, size, r.hex()), flush=True)
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e), flush=True)
        return None

d = find_device()
print('=== Device found ===', flush=True)

# Step 1: INFO_REQUEST
print('\n--- INFO_REQUEST ---', flush=True)
tx(d, pkt(0, bytes([0x01])), 'info')
r = rx(d, 'info', 3000)
if not r or r[4] != 0x02:
    print('FAIL: No INFO_REPLY', flush=True)
    sys.exit(1)

# Step 2: QUERY_INFO_REQUEST
print('\n--- QUERY_INFO_REQUEST ---', flush=True)
tx(d, pkt(0, bytes([0x12])), 'qinfo')
r = rx(d, 'qinfo', 3000)

# Step 3: CHANNEL_OPEN_REQUEST (minimal)
print('\n--- CHANNEL_OPEN_REQUEST (minimal) ---', flush=True)
tx(d, pkt(0, bytes([0x03])), 'co')
r = rx(d, 'co', 5000)
if not r:
    print('FAIL: No response to CHANNEL_OPEN', flush=True)
    sys.exit(1)

op = r[4] if len(r) > 4 else -1
print('Response opcode: 0x%02X (%s)' % (op, OPCODE_NAMES.get(op, '?')), flush=True)

if op == 0x04:  # CHANNEL_OPEN_ACK
    print('Got CHANNEL_OPEN_ACK! Reading more...', flush=True)
    # Try reading more — expect AUTH_CHALLENGE or CHANNEL_OPEN_READY
    for i in range(5):
        r2 = rx(d, 'post_ack_%d' % i, 5000)
        if r2 is None:
            break
        op2 = r2[4] if len(r2) > 4 else -1

        if op2 == 0x0A:  # AUTH_CHALLENGE
            print('\n*** GOT AUTH_CHALLENGE ***', flush=True)
            challenge_data = r2[5:]
            print('Challenge data (%d bytes): %s' % (len(challenge_data), challenge_data.hex()), flush=True)

            # Try AUTH_RESPONSE_NO_UI (0x11) with empty data
            print('\n--- Trying AUTH_RESPONSE_NO_UI (empty) ---', flush=True)
            try:
                tx(d, pkt(0, bytes([0x11])), 'auth_no_ui')
                r3 = rx(d, 'auth_resp', 5000)
            except Exception as e:
                print('AUTH_RESPONSE_NO_UI failed: %s' % e, flush=True)
            break

        elif op2 == 0x15:  # AUTH_CHALLENGE2
            print('\n*** GOT AUTH_CHALLENGE2 ***', flush=True)
            challenge_data = r2[5:]
            print('Challenge2 data (%d bytes): %s' % (len(challenge_data), challenge_data.hex()), flush=True)

            # Try AUTH_RESPONSE2 (0x1C) with empty data
            print('\n--- Trying AUTH_RESPONSE2 (empty) ---', flush=True)
            try:
                tx(d, pkt(0, bytes([0x1C])), 'auth_resp2')
                r3 = rx(d, 'auth_resp2', 5000)
            except Exception as e:
                print('AUTH_RESPONSE2 failed: %s' % e, flush=True)
            break

        elif op2 == 0x06:  # CHANNEL_OPEN_READY
            print('\n*** CHANNEL OPEN (no auth!) ***', flush=True)
            # Channel is open! Try sending commands
            # Try a NvStore read
            print('--- Sending test data ---', flush=True)
            break

        elif op2 == 0x0D:  # AUTH_FAILURE
            print('\n*** AUTH_FAILURE (no auth sent) ***', flush=True)
            break

elif op == 0x05:  # CHANNEL_OPEN_NAK
    print('Channel open REJECTED', flush=True)

elif op == 0x06:  # CHANNEL_OPEN_READY
    print('Channel open READY (no auth!)', flush=True)

elif op == 0x0A:  # Direct AUTH_CHALLENGE
    print('Direct AUTH_CHALLENGE in response', flush=True)
    challenge_data = r[5:]
    print('Challenge data (%d bytes): %s' % (len(challenge_data), challenge_data.hex()), flush=True)

try: usb.util.release_interface(d, 0)
except: pass
print('\nDONE', flush=True)
