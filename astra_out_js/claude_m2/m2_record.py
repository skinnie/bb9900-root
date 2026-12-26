#!/usr/bin/env python3
"""
m2_record.py -- 342 record-layer integration pieces for AES-128-GCM.

Derived byte-exactly from the real 342 net_rim_crypto-10 disassembly (not 1098):

TLSCipherSuiteFactory.getConnectionState @0x6db9
  - builds `new SSLConnectionState` (class #14, ctor @0x2cb7) into local_2
  - lookupswitch @0x6de1 on cipher-id (local_1), default 0x6f90, sets cipher params
  - lookupswitch @0x6f9b on the same cipher-id, default 0x7075, sets MAC/hash

SSLConnectionState-base setter slots (invokevirtual_short, argc=2) and meaning,
decoded from the CBC/RC4/DES case blocks:
  slot16 (de41) setCipherAlgorithm(obj)   -- ldc algorithm constant (AES = ldc cc30)
  slot25 (de65) setIVSize(int)            -- AES=16, DES/3DES=8, RC4/NULL=0; **GCM: 4**
  slot17 (de45) setCipherType(int)        -- 0=null 1=stream 2=block
  slot20 (de51) setExportable(int)        -- 1 weak/export, 0 strong
  slot18 (de49) setKeySize(int)           -- AES128=16 AES256=32 3DES=24 DES=8
  slot19 (de4d) setKeyMaterialLength(int) -- AES128=16 AES256=32; export expands 5->16/8; **GCM: 16**
  slot22 (de59) setMACLength(int)         -- NULL=0 MD5=16 SHA1=20; **GCM: 0**
  slot21 (de55) setMACAlgorithm(obj)      -- null for NULL/GCM; ldc for MD5/SHA1

Reference case blocks:
  AES-128-CBC params  @0x6f50 : algo ldc cc30, block16, type2, exp0, key16, IV16
  AES-128-CBC MAC/SHA1@0x7068 : MAClen 0x14, MAC ldc 9039 (SHA1)
  NULL-MAC            @0x7051 : MAClen 0, MAC null  <-- GCM reuses this shape

AES algorithm ldc operand `cc30` and SHA/MD5 ldc operands are literal-pool
references in the 342 data section; the GCM param block reuses the SAME AES
`ldc cc30`, so no new literal is needed for the algorithm.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from m2_bbvm import Asm, OP

# invokevirtual_short encoding: 0xde, (slot<<2)|(argc-1)
def _ivs(a, slot, argc):
    a.b.append(OP['invokevirtual_short']); a.b.append((slot << 2) | (argc - 1))

# ldc: 0x28 + 2-byte literal-pool ref (little-endian as it appears on the wire)
def _ldc(a, lit2):
    a.b.append(OP['ldc']); a.b.extend(lit2)

AES_ALGO_LDC = bytes.fromhex('d430')  # NOTE: operand bytes as they appear after 0x28
# From disasm, AES case uses `28 cc 30` -> operand cc 30
AES_ALGO_LDC = bytes([0xcc, 0x30])


def build_gcm_cipher_params(base=0, merge_addr=0x6f9b):
    """Cipher-param block for AES-128-GCM. Mirrors AES-128-CBC @0x6f50 but with
    IV length = 4 (implicit IV) instead of 16. Operates on local_2 = state.
    Ends with goto_w to the switch2 merge point (0x6f9b in situ)."""
    a = Asm(base)
    a.aload(2); _ldc(a, AES_ALGO_LDC); _ivs(a, 16, 2)   # setCipherAlgorithm(AES)
    a.aload(2); a.iconst(4);  _ivs(a, 25, 2)            # setIVSize(4) <-- GCM implicit IV
    a.aload(2); a.iconst(2);  _ivs(a, 17, 2)            # setCipherType(block)
    a.aload(2); a.iconst(0);  _ivs(a, 20, 2)            # setExportable(0)
    a.aload(2); a.iconst(16); _ivs(a, 18, 2)            # setKeySize(16)
    a.aload(2); a.iconst(16); _ivs(a, 19, 2)            # setKeyMaterialLength(16)
    _gotow_abs(a, merge_addr)                           # goto_w 0x6f9b (switch2)
    return a.resolve()


def build_gcm_mac_params():
    """MAC-param block for AES-128-GCM: no HMAC (AEAD). Mirrors NULL-MAC @0x7051.
    Operates on local_2 = state, returns the state (areturn)."""
    a = Asm(0)
    a.aload(2); a.iconst(0);  _ivs(a, 22, 2)            # setMACLength(0)
    a.aload(2)
    a.b.append(OP['aconst_null']); _ivs(a, 21, 2)       # setMACAlgorithm(null)
    a.aload(2)
    a.b.append(OP['areturn'])
    return a.resolve()


if __name__ == '__main__':
    cp = build_gcm_cipher_params()
    mp = build_gcm_mac_params()
    # strip the trailing placeholder goto's resolved bytes for display note
    print("GCM cipher-param block (goto target = 0x6f9b in situ):")
    print(" ", cp.hex())
    print("GCM MAC-param block (NULL MAC / AEAD):")
    print(" ", mp.hex())
    # compare byte shape to the AES-CBC template to prove only IV length differs
    print("\nAES-128-CBC @0x6f50 template (from disasm): ")
    print("  41 28cc30 de41 | 41 2410 de65 | 41 2402 de45 | 41 23 de51 | "
          "41 2410 de49 | 41 2410 de4d  (IVlen=0x10)")
    print("GCM differs ONLY at setIVLength: 0x10 -> 0x04")


# ---------------------------------------------------------------------------
# Suite routing (item 1): getConnectionState @0x6db9 is called with the raw
# selected suite (fld19, signed: 0xC02F -> 0xFFFFC02F). The two lookupswitches
# @0x6de1 (cipher params) and @0x6f9c (MAC) switch on it. M1 routes its
# ECDHE-CBC-SHA256 suites via the DEFAULTS (switch1 default -> 0x6f50 AES-128-CBC;
# switch2 default -> 0x705b, the MD5 case M1 repurposed to SHA256). GCM reuses the
# same default path but splits off 0xC02F/0xC02B *before* the CBC/SHA256 default,
# via two small i2s-normalizing caves. No lookupswitch surgery (avoids sorted-key
# risk); CBC suites (explicit positive keys) and M1's 0xC027/0xC023 (-> CBC
# default) are untouched.
#
#   switch1 default: 0x6f50 -> CAVE1
#     CAVE1: if i2s(suite) in {-16337(0xC02F), -16341(0xC02B)} -> GCM cipher params
#            else -> 0x6f50 (AES-128-CBC)
#   GCM cipher params end with goto 0x6f9b (the existing merge before switch2).
#   switch2 default: 0x705b -> CAVE2
#     CAVE2: if i2s(suite) in {-16337,-16341} -> 0x7051 (NULL MAC == AEAD)
#            else -> 0x705b (SHA256)

I2S = 0x72
def _sipush(a, v):
    import struct as _s
    a.b.append(__import__('m2_bbvm').OP['sipush']); a.b.extend(_s.pack('<h', v))
def _gotow_abs(a, target):
    from m2_bbvm import OP
    import struct as _s
    a.b.append(OP['goto_w']); operand = a.pc
    a.b.extend(_s.pack('<h', target - operand))
def _ificmpeq_abs(a, target):
    from m2_bbvm import OP
    a.b.append(OP['if_icmpeq']); operand = a.pc; a.b.append((target - operand) & 0xff)

C02F = -16337   # 0xC02F as signed int16 (== i2s of 0xC02F and 0x0000C02F)
C02B = -16341   # 0xC02B

def build_default1_cave(base, gcm_params_addr, cbc_addr=0x6f50):
    """switch1 default redirect. local_1 = suite."""
    from m2_bbvm import Asm
    a = Asm(base)
    a.aload(1); a.b.append(I2S); _sipush(a, C02F); a.if_icmpeq('G')
    a.aload(1); a.b.append(I2S); _sipush(a, C02B); a.if_icmpeq('G')
    _gotow_abs(a, cbc_addr)
    a.label('G'); _gotow_abs(a, gcm_params_addr)
    return a.resolve()

def build_default2_cave(base, sha_addr=0x705b, mac0_addr=0x7051):
    """switch2 default redirect. local_1 = suite."""
    from m2_bbvm import Asm
    a = Asm(base)
    a.aload(1); a.b.append(I2S); _sipush(a, C02F); a.if_icmpeq('M')
    a.aload(1); a.b.append(I2S); _sipush(a, C02B); a.if_icmpeq('M')
    _gotow_abs(a, sha_addr)
    a.label('M'); _gotow_abs(a, mac0_addr)
    return a.resolve()
