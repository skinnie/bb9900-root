#!/usr/bin/env python3
"""M2 V12 (342): V11 + TLSP_hash len==0 guard fix for GCM MAC-key derivation.

V12 change: TLSHandshakeProtocol.generateKeyMaterial calls TLSPRF.getBytes(0)
for the client/server MAC keys when the connection state is GCM (MACLength=0).
TLSPRF xorBytes delegates to TLSP_hash.xorBytes/getBytes whose length guards used
`ifle` (<=0 throws IllegalArgumentException).  Change both to `iflt` (<0 throws,
0 allowed) at logical code 0x8a31 and 0x8a92 so len==0 returns byte[0] while all
len>0 CBC paths are byte-identical.

V11 notes: M2 V11 (342): relocate callable GCM routines into EXISTING class18 static
table entries so invokestatic resolves on the device.  V8-V10 used fake code
offset headers (0x510c/0x5208/0x52c8) that are not entries in class18's
classdef static routine table, so 07 12 <offset> calls could not resolve.

V11 layout (P5 page 0x4e70..0x5e6f):
  entry 0x5130 direct (header @0x5122) = readGcmTag (314B, leading enter)
  entry 0x5367 trampoline (header @0x5359) = GHASH:
      0x526a..0x5357 body (237B, enter stripped), 0x5367: 0e a2 <to 0x526a>
  entry 0x54be trampoline (header @0x54b0) = readGcmOpen:
      0x536b..0x541c body (177B, enter stripped), 0x54be: 0e a2 <to 0x536b>
  inline write part2 0x541c..0x547d (97B)
  ccs body 0x5493..0x54ac (25B), live entry 0x548f = enter+goto_w 0x5493
  inline write part1 0x54c2..0x5606 (324B)
  read splice cave 0x50fa..0x5122 (40B)
  class18 <init> 9-byte header @0x50f1..0x50f9 preserved (body dead/reused)
  protected checkCipherSuite stackmap+header 0x547d..0x548f preserved
  protected class18 clinit 0x560a..0x5632 preserved
Tokens:
  GHASH       07 12 67 53 (class18 static entry 0x5367)
  readGcmTag  07 12 30 51 (class18 static entry 0x5130)
  readGcmOpen 07 12 be 54 (class18 static entry 0x54be)
  CTR         07 0d 90 27 (class13 static entry 0x2790, original removeCipherSuite)
"""
import sys, os, json, hashlib, struct
sys.path[:0] = ['/tmp/opencode', '/tmp/opencode/claude_m2',
                os.path.dirname(__file__)]
import m2_record as MR
import m2_splice_v3 as V3
import m2_handlers as HH
import m2_gcm_routines as R

BASE = '/tmp/opencode/code_patched_cur.bin'
OUT = '/tmp/opencode/code_candidate_v12.bin'
MAN = os.path.join(os.path.dirname(__file__), 'm2_candidate_v12_manifest.json')

base_bytes = open(BASE, 'rb').read()
CCS_BODY_ORIG = bytes(base_bytes[V3.M1_CAVE_OLD:V3.M1_CAVE_OLD+25])
code = bytearray(base_bytes)
patches = []

def put(off, b, tag):
    b = bytes(b)
    patched_slice = bytes(code[off:off+len(b)])
    code[off:off+len(b)] = b
    patches.append({
        'off': off, 'tag': tag, 'len': len(b), 'orig': patched_slice.hex(),
        'new': b.hex(), 'page_token': V3.PAGE_ORIGINS[V3.page_of(off)] if hasattr(V3,'PAGE_ORIGINS') else '',
    })

def gotow_abs(off, target, tag):
    # goto_w opcode at off; operand pos = off+1; target = operand_pos + off16
    assert code[off] in (0xa2,) or True
    off16 = target - (off + 1)
    assert -32768 <= off16 <= 32767, (hex(off), hex(target), off16)
    put(off, bytes([0xa2]) + struct.pack('<h', off16), tag)

def entry_tramp(entry, target, tag):
    # 0e (enter) + goto_w at entry+1; operand pos = entry+2
    off16 = target - (entry + 2)
    assert -32768 <= off16 <= 32767, (hex(entry), hex(target), off16)
    put(entry, bytes([0x0e, 0xa2]) + struct.pack('<h', off16), tag)

# ---------------- routing (P7) ----------------
ROUTING_CAVE = 0x6e96
comp = {}
addr = ROUTING_CAVE
b = MR.build_gcm_cipher_params(base=addr, merge_addr=0x6f9b); comp['gcm_params']=(addr,b); addr += len(b)
b = MR.build_default1_cave(addr, comp['gcm_params'][0], cbc_addr=0x6f50); comp['cave1']=(addr,b); addr += len(b)
b = MR.build_default2_cave(addr, sha_addr=0x705b, mac0_addr=0x7051); comp['cave2']=(addr,b); addr += len(b)
assert addr <= 0x6f50
for n in ('gcm_params','cave1','cave2'):
    a,bb = comp[n]; put(a, bb, f'routing:{n}')
# switch default edits computed on base image
import importlib
PI = importlib.import_module('m2_patch_image') if False else None
# reproduce default edits using coddis on base
sys.path.insert(0, '/tmp/opencode')
import coddis
def sw_default_field(sw):
    p,sz,op,nm,d = coddis.decode_insns(open(BASE,'rb').read(), sw, sw+1)[0]
    assert nm in ('lookupswitch_short','lookupswitch'), nm
    cnt = d['count']
    return sw + 3 + 4*cnt
for sw, cave in ((0x6de1,'cave1'), (0x6f9c,'cave2')):
    defpos = sw_default_field(sw)
    target = comp[cave][0]
    off16 = target - defpos
    assert -32768 <= off16 <= 32767
    put(defpos, struct.pack('<h', off16), 'switch-default')

# ---------------- conn-state caves (P2) ----------------
wc = V3.build_write_cave(V3.P2_CAVE)
rc = V3.build_read_cave(V3.P2_CAVE + len(wc))
put(V3.P2_CAVE, wc, 'connstate:write-cave')
put(V3.P2_CAVE + len(wc), rc, 'connstate:read-cave')
put(V3.WSITE, V3.build_trampoline(V3.P2_CAVE, V3.WSITE), 'connstate:write-tramp')
put(V3.RSITE, V3.build_trampoline(V3.P2_CAVE + len(wc), V3.RSITE), 'connstate:read-tramp')
put(V3.VERIFYCERT_CALLER, V3.CALLER_SKIP, 'verifyCert-caller-skip')

# ---------------- GHASH entry 0x5367 -> body 0x526a ----------------
gh = R.build_ghash_method()
assert len(gh) == 238
GH_BODY = 0x526a
GH_ENTRY = 0x5367
GH_HDR = GH_ENTRY - 14
GH_HEADER = struct.pack('<HHHH', 0x2a3f, 0x5fd7, 0x571f, len(gh)) + struct.pack('<H', 0x0019) + bytes([0x00, 12, 3, 6])
put(GH_BODY, gh[1:], 'crypto-method:GHASH-body-stripped@0x526a')
put(GH_HDR, GH_HEADER, 'crypto-header:GHASH@0x5359(3arg/void,ml12,ms6)')
entry_tramp(GH_ENTRY, GH_BODY, 'crypto-entry:GHASH-tramp@0x5367->0x526a')

# ---------------- CTR entry 0x2790 (existing) ----------------
ct = R.build_ctr_method()
assert len(ct) == 112
CTR_HEADER = struct.pack('<HHHH', 0x0e87, 0x5fd7, 0x571f, len(ct)) + struct.pack('<H', 0x0019) + bytes([0x00, 10, 3, 5])
put(0x2782, CTR_HEADER, 'removeCipherSuite-header(CTR:3arg/void,ml10,ms5)')
put(0x2790, ct, 'crypto-method:CTR@0x2790')

# ---------------- tokens targeting valid existing static entries ----------------
GH_CALL  = bytes([0x07, 0x12, GH_ENTRY & 0xff, GH_ENTRY >> 8])      # 07 12 67 53
TAG_CALL = bytes([0x07, 0x12, 0x30, 0x51])                          # 07 12 30 51 (entry 0x5130)
OPEN_CALL= bytes([0x07, 0x12, 0xbe, 0x54])                          # 07 12 be 54 (entry 0x54be)

# ---------------- write handler ----------------
WH_BASE = 0x54c2
WO_BASE = 0x541c
p1 = HH.build_write_part1(WH_BASE, WO_BASE, ghash_call=GH_CALL)
p2 = HH.build_write_part2(WO_BASE)
assert len(p1) == 324 and len(p2) == 97, (len(p1),len(p2))
assert WH_BASE + len(p1) <= 0x560a
assert WO_BASE + len(p2) == 0x547d
wh = bytearray(code[0x5d07:0x5d07+14]); wh[11]=28; wh[13]=8
put(0x5d07, bytes(wh), 'write-header(maxLocals28,maxStack8)')
put(0x5df9, bytes([0xa2]) + struct.pack('<h', WH_BASE - 0x5dfa), 'write-trampoline->0x54c2(goto_w)')
put(WO_BASE, p2, 'write-handler-output-half@0x541c')
put(WH_BASE, p1, 'write-handler-crypto-half@0x54c2')

# ---------------- readTag direct entry 0x5130 ----------------
TAG_HDR = 0x5122
TAG_BODY = 0x5130
tag = HH.build_read_gcm_tag_compact(TAG_BODY, ghash_call=GH_CALL)
assert len(tag) == 314
TAG_HEADER = struct.pack('<HHHH', 0x2d9b, 0x5fd7, 0x571f, len(tag)) + struct.pack('<H', 0x0019) + bytes([0x00, 20, 3, 8])
put(TAG_HDR, TAG_HEADER, 'readTag-header@0x5122(3arg/void,ml20,ms8)')
put(TAG_BODY, tag, 'read-handler:readGcmTag_compact@0x5130-direct')

# ---------------- readOpen entry 0x54be -> body 0x536b ----------------
OPEN_HDR = 0x54b0
OPEN_ENTRY = 0x54be
OPEN_BODY = 0x536b
core = HH.build_read_gcm_open_core(OPEN_BODY, tag_call=TAG_CALL)
assert len(core) == 178
OPEN_HEADER = struct.pack('<HHHH', 0x011e, 0x5fd7, 0x5723, len(core)) + struct.pack('<H', 0x0019) + bytes([0x00, 21, 3, 8])
put(OPEN_BODY, core[1:], 'read-handler:readGcmOpen-body-stripped@0x536b')
put(OPEN_HDR, OPEN_HEADER, 'readOpen-header@0x54b0(3arg/int,ml21,ms8)')
entry_tramp(OPEN_ENTRY, OPEN_BODY, 'readOpen-entry-tramp@0x54be->0x536b')

# ---------------- read splice cave @0x50fa + trampoline @0x596f ----------------
SPLICE_BASE = 0x50fa
spl = HH.build_read_splice_cave(SPLICE_BASE, open_call=OPEN_CALL)
assert len(spl) == 40
assert SPLICE_BASE + len(spl) == TAG_HDR
put(0x596f, bytes([0xa2]) + struct.pack('<h', SPLICE_BASE - 0x5970), 'read-trampoline->0x50fa(goto_w)')
put(SPLICE_BASE, spl, 'read-splice-test-cave@0x50fa')

# ---------------- ccs body @0x5493 + trampoline @0x548f ----------------
CCS_BODY = 0x5493
put(CCS_BODY, CCS_BODY_ORIG, 'ccs-cave-reloc@0x5493')
entry_tramp(V3.CCS_TRAMPOLINE_AT, CCS_BODY, 'ccs-trampoline@0x548f->0x5493')

# ---------------- keyex ----------------
kcave = HH.build_keyex_gcm_cave(); ktr = HH.build_keyex_trampoline()
put(HH.KEYEX_METHOD_GETSTATIC, ktr, 'keyex-trampoline->cave(goto_w)')
put(HH.KEYEX_CAVE, kcave, 'keyex-gcm-cave@0x7425(C02F/C02B->0x2f)')

# ---------------- V9/V10 encode/decrypt wrappers ----------------
ge9 = HH.build_gcm_safe_generate_encryptor(0x63a7)
put(0x63a7, ge9, 'generateEncryptor:GCM-safe(59B; MAClen==0->NullEncryptor)')
put(0x634f, bytes.fromhex('de24960d'), 'generateDecryptor:GCM-safe(MAClen==0->NullDecryptor)')

# ---------------- V12: TLSP_hash length guards allow len==0 (GCM MAC-key PRF) ----------------
put(0x8a31, bytes.fromhex('9c'), 'TLSP_hash.getBytes(byte[],off,len)@0x8a31: ifle(9e)->iflt(9c) allow len==0')
put(0x8a92, bytes.fromhex('9c'), 'TLSP_hash.xorBytes(byte[],off,len)@0x8a92: ifle(9e)->iflt(9c) allow len==0')

# ---------------- write outputs ----------------
open(OUT, 'wb').write(code)
man = {
    'base': os.path.basename(BASE),
    'base_code_sha256': hashlib.sha256(open(BASE,'rb').read()).hexdigest(),
    'note': ('V12: V11 + TLSP_hash getBytes/xorBytes len==0 guards ifle->iflt @0x8a31/0x8a92 so GCM MAC-key '
             'PRF.getBytes(0) returns byte[0] (TLSHandshakeProtocol.generateKeyMaterial); CBC len>0 unchanged. '
             'V11: relocate callable GCM routines onto EXISTING class18 static-table entries '
             '(readTag@0x5130, GHASH entry tramp@0x5367->body0x526a, readOpen entry tramp@0x54be->body0x536b); '
             'tokens 07 12 30 51 / 67 53 / be 54; CTR stays class13 entry 0x2790; '
             'write/read inline caves repacked; checkCipherSuite/clinit preserved.'),
    'patches': patches,
    'sha256': hashlib.sha256(code).hexdigest(),
    'size': len(code),
}
open(MAN,'w').write(json.dumps(man, indent=2))
print('wrote', OUT, 'patches', len(patches), 'sha', man['sha256'])
