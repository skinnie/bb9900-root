#!/usr/bin/env python3
"""Verify a stock 1098 COD RSA signature against the key embedded in the 1098 SFI.

Proves what byte range the COD signature covers (used to evaluate whether editing
class-def secureIndex in the data section can keep a valid signature).

Key 0x33 blob pointer from per-key wrapper at 0x401ae294: 0x40506a35 (128 bytes).
Stock COD: crypto_orig_sibs/net_rim_crypto-10.cod
  44 header + 52996 code + 31784 data + 680 sig = 85504 bytes.
Signature record 0 at file 0x14b58: [01 00][84 00]['3\0\0\0'][128-byte sig].
"""
import hashlib

SFI = 'firmware/UMTS/rim0x07001204.sfi'
COD = 'crypto_orig_sibs/net_rim_crypto-10.cod'
HDR = 0x14

def key_at(va):
    o = va - 0x40000000 + HDR
    s = open(SFI, 'rb').read()
    return s[o:o+0x80]

d = open(COD, 'rb').read()
key = key_at(0x40506a35)
n = int.from_bytes(key, 'big')
clen = int.from_bytes(d[0x26:0x28], 'little')
dlen = int.from_bytes(d[0x28:0x2a], 'little')
sig_off = 44 + clen + dlen
rec = d[sig_off:sig_off+136]
assert rec[:2] == b'\x01\x00' and rec[2:4] == b'\x84\x00' and rec[4:8] == b'3\x00\x00\x00', rec[:8].hex()
sig = int.from_bytes(rec[8:136], 'big')
m = pow(sig, 3, n)
mb = m.to_bytes(128, 'big')
h = hashlib.sha1(d[:sig_off]).digest()
print(f'COD size={len(d)} header=44 code={clen} data={dlen} sig_record@0x{sig_off:x}')
print(f'firmware key 0x33 @VA 0x40506a35: modulus top=0x{key[0]:02x} odd={key[-1]&1}')
print('recovered RSA-1024 block (pow(sig,3,n)):')
print(f'  head 16B: {mb[:16].hex()}')
print(f'  tail 40B: {mb[-40:].hex()}')
ff = 0
assert mb[0:2] == b'\x00\x01'
i = 2
while mb[i] == 0xff:
    ff += 1; i += 1
sep = i
hash_in_block = mb[sep+1:sep+1+20]
print(f'  PKCS#1 v1.5 type-1: 00 01 + {ff} x 0xFF + 00 + 20-byte SHA1 (no DigestInfo)')
print(f'  separator at offset {sep}; hash offset {sep+1}')
print(f'  SHA1(header+code+data = file[0:0x{sig_off:x}]) == hash_in_block: {h == hash_in_block}')
print(f'  SHA1 matches: {h.hex()}')
for name, msg in [
    ('code+data only', d[44:sig_off]),
    ('code only', d[44:44+clen]),
    ('data only', d[44+clen:sig_off]),
]:
    print(f'  SHA1({name}) matches: {hashlib.sha1(msg).digest() == hash_in_block}')
