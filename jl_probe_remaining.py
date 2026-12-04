#!/usr/bin/env python3 -Iu
"""Probe remaining JL opcodes to understand their protocol.

These are INFO/QUERY commands that return data about the device's flash layout.
We send empty probes (no payload) to see what the device reports.
"""

import socket
import struct
import time
import os
import subprocess

BARRY_LIBS = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs'
BRAWCHANNEL = '/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs/brawchannel'
PIN = '2a3919d9'

def hexdump(data, prefix="  "):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print('%s%04x: %-48s %s' % (prefix, i, h, a))

def jl_packet(cmd, data=b''):
    return struct.pack('<BBH', cmd, 0, len(data)) + data

def read_all(s, timeout=5):
    s.settimeout(timeout)
    chunks = []
    while True:
        try:
            chunk = s.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
            if len(chunk) < 8192:
                s.settimeout(0.5)
        except socket.timeout:
            break
    return b''.join(chunks)

def test_opcode(port, opcode, desc, payload=b''):
    env = dict(os.environ, LD_LIBRARY_PATH=BARRY_LIBS)
    proc = subprocess.Popen(
        [BRAWCHANNEL, '-p', PIN, '-l', str(port), 'RIM_JavaLoader'],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    time.sleep(3)
    try:
        s = socket.socket()
        s.settimeout(10)
        s.connect(('127.0.0.1', port))
        read_all(s, timeout=2)  # READY
        s.sendall(jl_packet(0x64))  # HELLO
        read_all(s, timeout=2)

        cmd_pkt = jl_packet(opcode, payload)
        print("\n=== 0x%02x (%s) ===" % (opcode, desc))
        s.sendall(cmd_pkt)
        resp = read_all(s, timeout=5)
        if resp:
            if len(resp) >= 4:
                cmd = resp[0]
                data_size = struct.unpack_from('<H', resp, 2)[0]
                print("cmd=0x%02x size=%d" % (cmd, data_size))
                if data_size > 0 and len(resp) > 4:
                    hexdump(resp[4:4+min(data_size, 64)])
            else:
                print("Short: %s" % resp.hex())
        else:
            print("No response")
        s.close()
    except Exception as e:
        print("Error: %s" % e)
    finally:
        proc.terminate()
        try: proc.wait(5)
        except: proc.kill()
    time.sleep(2)

# Query opcodes from the flash management range
test_opcode(4970, 0x7B, "flash info query 0x7B")
test_opcode(4971, 0x7C, "flash info query 0x7C")
test_opcode(4972, 0x7D, "flash info query 0x7D")
test_opcode(4973, 0x7E, "module info query 0x7E")
test_opcode(4974, 0x7F, "module info query 0x7F")
test_opcode(4975, 0x89, "flash recovery query 0x89")
test_opcode(4976, 0x8A, "flash info query 0x8A")

print("\nDone.")
