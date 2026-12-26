#!/usr/bin/env python3
"""Emit cave_ext for 1098 using ONLY self-contained static writers (relocatable):
  WS = invokestatic_lib 08 0a 40 12 71  -> TLSUtilities.writeIntegerTwoBytes(stream,int)  [2 bytes BE]
  WB = invokestatic_lib 08 0a 40 2c 71  -> TLSUtilities.writeIntegerThreeBytes(stream,int) [3 bytes BE]
       (confirmed: clientHello 0x1db0 writes iconst_0 via WB as the 3-byte handshake-length placeholder.)
There is NO 1-byte static writer. Odd-length byte fields are therefore PACKED into 2-/3-byte writes
(MAIN UPDATE 13). The emitter tiles an exact target byte string: one 3-byte write to fix parity (if the
run is odd), then 2-byte writes. The byte-stream simulator (ext_bytesim.py) reconstructs the exact wire
bytes from the emitted cave and a TLS extension parser validates the structure.

Extensions written (SNI-less base profile; valid on an initial ClientHello):
  renegotiation_info (empty) + supported_groups(secp256r1) + signature_algorithms(rsa_pkcs1_sha256,
  ecdsa_secp256r1_sha256) + ec_point_formats(uncompressed).
SNI (server_name) is added once the writeByteArray host-write convention (@0x2998) is confirmed with Main.
Returns to 0x1fe4.
"""
import sys, struct
from pathlib import Path
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
from coddis_1098 import decode_insns, OPNAMES

WS = bytes.fromhex('080a401271')   # writeIntegerTwoBytes(stream,int)  -> 2 bytes
WB = bytes.fromhex('080a402c71')   # writeIntegerThreeBytes(stream,int) -> 3 bytes
RET = 0x1fe4

# exact constant extension block (29 bytes): type(2) len(2) data...
EXT = bytes.fromhex(
    'ff01' '0001' '00'            # renegotiation_info: type ff01, len 0001, data 00 (empty)
    '000a' '0004' '0002' '0017'   # supported_groups: type 000a, len 4, list_len 2, secp256r1 0x0017
    '000d' '0006' '0004' '0401' '0403'  # signature_algorithms: type 000d, len 6, list_len 4, rsa_sha256, ecdsa_sha256
    '000b' '0002' '01' '00'       # ec_point_formats: type 000b, len 2, list_len 1, uncompressed 0
)


def push(v):
    if 0 <= v <= 127:
        return bytes([0x24, v])                         # bipush
    return bytes([0x26]) + struct.pack('<i', v)         # iipush (signed LE int32)


def w2(v):  # aload_1; push; writeIntegerTwoBytes
    return b'\x40' + push(v) + WS


def w3(v):  # aload_1; push; writeIntegerThreeBytes
    return b'\x40' + push(v) + WB


def tile_const(S):
    """Emit writes that produce exactly the bytes S. One 3-byte write fixes odd parity, rest 2-byte."""
    out = bytearray(); i = 0
    assert len(S) >= 2, 'run too short to tile'
    if len(S) % 2 == 1:
        out += w3(int.from_bytes(S[0:3], 'big')); i = 3
    while i < len(S):
        out += w2(int.from_bytes(S[i:i + 2], 'big')); i += 2
    return bytes(out)


def build(base):
    b = bytearray()
    b += w2(len(EXT))          # outer extensions_length (2 bytes) = 29
    b += tile_const(EXT)       # the 29-byte extension block, exactly
    disp = RET - (base + len(b) + 1)
    assert -32768 <= disp <= 32767, 'goto_w out of range'
    b += bytes([0xa2]) + struct.pack('<h', disp)
    return bytes(b)


if __name__ == '__main__':
    base = 0x3f71
    body = build(base)
    print(f"cave_ext @ {base:#x} len={len(body)}  ret {RET:#x}")
    print("bytes:", body.hex())
    # self-check: tokens are only WS/WB; trailing goto_w resolves
    n2 = n3 = 0
    for p, sz, op, nm, d in decode_insns(bytearray(body), 0, len(body)):
        raw = bytes(body[p:p + sz])
        if nm == 'invokestatic_lib':
            if raw == WS: n2 += 1
            elif raw == WB: n3 += 1
            else: print('  BAD lib token', raw.hex())
    print(f"  write2 calls={n2} write3 calls={n3}")
    ins = list(decode_insns(bytearray(body), 0, len(body)))
    last = ins[-1]
    print(f"  tail {OPNAMES[last[2]]} -> {base + last[0] + 1 + struct.unpack('<h', body[last[0]+1:last[0]+3])[0]:#x}")
