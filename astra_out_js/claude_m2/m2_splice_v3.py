#!/usr/bin/env python3
"""
m2_splice_v3.py -- 342 AES-128-GCM conn-state splice, V3 (per Main's resolutions).

Supersedes the V2 conn-state design (withdrawn). Uses Main's exact dead regions,
slots and corrected design. All offsets verified against code_patched_cur.bin
except two discrepancies reported back to Main (see NOTES).

NOTES / corrections to the V3 handoff (verified against my M1 image):
  * WRITE trampoline site: handoff says 0x23f0 (next 0x23f3); my image has the
    triple `40 de 10` at **0x23ef** (next instr 0x23f2). 0x23f0 = `de 10 24`.
    Using 0x23ef / next 0x23f2. READ site 0x22d9 (next 0x22dc) matches exactly.
  * classdef static-table bytes (0x4b32/0x4b38/0x4b3e) are in the DATA section, not
    the code blob, so they are not read/patched here; the repurposed methods are
    invoked via the EXISTING static entries using `07 12 <lo> <hi>` (the live call
    `07 12 30 51` at 0x3573 confirms the encoding), so no data-section patch needed.

SLOTS (from handoff, confirmed at live call sites):
  getIVSize=12 (de30), getClientMode=48 on this.field0 (dec0),
  KeyMaterial: getClientCipher=3(de0c) getServerCipher=4(de10)
               getClientIV=7(de1c)   getServerIV=8(de20)
  SSLConnectionState: setIV=34(de89) setEncryptorEngine=35(de8d)
               setDecryptorEngine=36(de91) getIV=30 getEncryptorEngine=31 getDecryptorEngine=32
  AESEncryptorEngine: new_lib crypto-1(mod3) cls3 = b9 03 03 ; ctor @0x088f p2 = 06 03 8f 08 02
"""
import os, sys, struct
sys.path.insert(0, os.path.dirname(__file__))
from m2_bbvm import Asm, OP

# trampoline sites (corrected) and method returns
WSITE, WNEXT, WRET = 0x23ef, 0x23f2, 0x24c2     # write: 40 de 10 ; next ; method return
RSITE, RNEXT, RRET = 0x22d9, 0x22dc, 0x23ae     # read:  40 de 10 ; next ; method return
P2_CAVE = 0x2701                                # dead SSLCipherSuites region 0x2701..0x2879 (376B)

def _vs(a, slot, argc):      # invokevirtual_short
    a.b.append(0xde); a.b.append(((slot & 0x3f) << 2) | ((argc - 1) & 3))
def _getfield(a, fld):
    a.b.append(0x63); a.b.append(fld & 0xff)
def _new_aesenc(a):
    a.b += bytes([0xb9, 0x03, 0x03])            # new_lib crypto-1 cls3
def _ctor_aesenc(a):
    a.b += bytes([0x06, 0x03, 0x8f, 0x08, 0x02])# invokespecial_lib crypto-1 0x088f p2
def _gotow(a, target):
    a.b.append(0xa2); op = a.pc; a.b += struct.pack('<h', target - op)
def _clientmode(a):          # push this.field0.getClientMode()
    a.b.append(0x3f); _getfield(a, 0); _vs(a, 48, 1)

def _fetch_key_write(a):     # leave AESKey on stack (client vs server)
    _clientmode(a); a.ifeq('wks')               # ifeq(clientMode==0) -> server
    a.b.append(0x41); _vs(a, 3, 1); a.goto('wkd')   # client getClientCipher
    a.label('wks'); a.b.append(0x41); _vs(a, 4, 1)  # server getServerCipher
    a.label('wkd')
def _fetch_iv_write(a):
    _clientmode(a); a.ifeq('wvs')
    a.b.append(0x41); _vs(a, 7, 1); a.goto('wvd')   # client getClientIV
    a.label('wvs'); a.b.append(0x41); _vs(a, 8, 1)  # server getServerIV
    a.label('wvd')
def _fetch_key_read(a):      # read: clientMode!=0 -> server ; else client
    _clientmode(a); a.ifeq('rkc')               # ifeq(clientMode==0) -> client
    a.b.append(0x41); _vs(a, 4, 1); a.goto('rkd')   # server getServerCipher
    a.label('rkc'); a.b.append(0x41); _vs(a, 3, 1)  # client getClientCipher
    a.label('rkd')
def _fetch_iv_read(a):
    _clientmode(a); a.ifeq('rvc')
    a.b.append(0x41); _vs(a, 8, 1); a.goto('rvd')   # server getServerIV
    a.label('rvc'); a.b.append(0x41); _vs(a, 7, 1)  # client getClientIV
    a.label('rvd')


def build_write_cave(base):
    """Write conn-state GCM branch. Reached from 0x23ef (replaces 40 de 10)."""
    a = Asm(base)
    # if getIVSize(state)!=4 -> non-GCM (reproduce original, fall back)
    a.b.append(0x40); _vs(a, 12, 1); a.b += bytes([0x24, 0x04]); a.if_icmpne('non')
    # GCM: state.setEncryptorEngine(new AESEncryptorEngine(key))
    a.b.append(0x40)                       # aload_1 (state, receiver for setEncryptorEngine)
    _new_aesenc(a); a.b.append(0xcf)       # new; dup
    _fetch_key_write(a)                    # key
    _ctor_aesenc(a)                        # AESEncryptorEngine(key) -> engine
    _vs(a, 35, 2)                          # setEncryptorEngine(engine)
    # state.setIV(iv)
    a.b.append(0x40); _fetch_iv_write(a); _vs(a, 34, 2)
    _gotow(a, WRET)
    # non-GCM: original aload_1; getCipherType(slot4) ; back to 0x23f2
    a.label('non'); a.b.append(0x40); _vs(a, 4, 1); _gotow(a, WNEXT)
    return a.resolve()


def build_read_cave(base):
    """Read conn-state GCM branch. Reached from 0x22d9 (replaces 40 de 10)."""
    a = Asm(base)
    a.b.append(0x40); _vs(a, 12, 1); a.b += bytes([0x24, 0x04]); a.if_icmpne('non')
    a.b.append(0x40)                       # state
    _new_aesenc(a); a.b.append(0xcf)
    _fetch_key_read(a)
    _ctor_aesenc(a)
    _vs(a, 36, 2)                          # setDecryptorEngine(engine)
    a.b.append(0x40); _fetch_iv_read(a); _vs(a, 34, 2)   # setIV(iv)
    _gotow(a, RRET)
    a.label('non'); a.b.append(0x40); _vs(a, 4, 1); _gotow(a, RNEXT)
    return a.resolve()


def build_trampoline(cave_base, site):
    b = bytearray([0xa2]); b += struct.pack('<h', cave_base - (site + 1))
    assert len(b) == 3
    return bytes(b)


# ---- static patches (byte-exact, no execution needed) ----
VERIFYCERT_CALLER = 0x3573      # 07 12 30 51 -> cd cd cd cc (3 pop + nop)
CALLER_SKIP = bytes([0xcd, 0xcd, 0xcd, 0xcc])
M1_CAVE_OLD = 0x5140            # 25B checkCipherSuite cave to relocate
M1_CAVE_NEW = 0x52c0
CCS_TRAMPOLINE_AT = 0x548f      # 0e a2 af fc -> 0e a2 2f fe (goto 0x52c0)
CCS_TRAMPOLINE_NEW = bytes([0x0e, 0xa2, 0x2f, 0xfe])


if __name__ == '__main__':
    code = open('/tmp/opencode/code_patched_cur.bin', 'rb').read()
    # prechecks
    assert code[WSITE:WSITE+3] == bytes([0x40, 0xde, 0x10]), f"write site {code[WSITE:WSITE+3].hex()}"
    assert code[RSITE:RSITE+3] == bytes([0x40, 0xde, 0x10]), f"read site {code[RSITE:RSITE+3].hex()}"
    assert code[VERIFYCERT_CALLER:VERIFYCERT_CALLER+4] == bytes([0x07, 0x12, 0x30, 0x51])
    assert code[CCS_TRAMPOLINE_AT:CCS_TRAMPOLINE_AT+4] == bytes([0x0e, 0xa2, 0xaf, 0xfc])
    m1cave = code[M1_CAVE_OLD:M1_CAVE_OLD+25]
    wc = build_write_cave(P2_CAVE)
    rc = build_read_cave(P2_CAVE + len(wc))
    print(f"prechecks OK (write site 0x23ef, read site 0x22d9, caller 0x3573, ccs 0x548f)")
    print(f"write cave @{P2_CAVE:#06x} {len(wc)}B: {wc.hex()}")
    print(f"read  cave @{P2_CAVE+len(wc):#06x} {len(rc)}B: {rc.hex()}")
    print(f"P2 cave used = {len(wc)+len(rc)}B / 376B (0x2701..0x2879)")
    print(f"write tramp @0x23ef: {build_trampoline(P2_CAVE, WSITE).hex()}")
    print(f"read  tramp @0x22d9: {build_trampoline(P2_CAVE+len(wc), RSITE).hex()}")
    print(f"ccs cave reloc: 25B {m1cave.hex()} -> 0x52c0 ; tramp 0x548f -> {CCS_TRAMPOLINE_NEW.hex()}")
    # reach checks (same P2 page both)
    for nm, site, cv in [('write', WSITE, P2_CAVE), ('read', RSITE, P2_CAVE+len(wc))]:
        assert abs(cv-(site+1)) <= 32767
        assert 0x1e70 <= site < 0x2e70 and 0x1e70 <= cv < 0x2e70, f"{nm} not both in P2"
    print("reach + same-P2-page OK for both trampolines")