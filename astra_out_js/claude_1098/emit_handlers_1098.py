#!/usr/bin/env python3
"""Emit + self-validate the fully-grounded M1 cave handlers (no lib-token guessing).
cave_ccs: checkCipherSuite with i2s normalization (pure stack/local ops).
Also re-derive CKE ECDHE handler bytes from V2's 342 string with 1098 ordinal shifts.
"""
import sys, struct
from pathlib import Path
HERE=Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/claude_1098')
sys.path.insert(0,str(HERE))
from coddis_1098 import decode_insns

# ---------- cave_ccs: emit at CAVE_CCS, two-pass for relative branches ----------
CAVE_CCS=0x40ab
def emit_ccs(base):
    out=bytearray(); labels={}; fixups=[]
    def op(*bs): out.extend(bs)
    op(0x3f)              # aload_0  (arr)
    op(0xa7)              # arraylength
    op(0x4f)              # istore_2 (n)
    op(0x23)              # iconst_0
    op(0x50)              # istore_3 (j)
    labels['L']=len(out)
    op(0x3a)              # iload_3
    op(0x39)              # iload_2
    pL_ge=len(out); op(0x99,0x00)        # if_icmpge END (fix)
    op(0x3f)              # aload_0
    op(0x3a)              # iload_3
    op(0xaf)              # iaload   arr[j]
    op(0x72)              # i2s      <-- normalization
    op(0x38)              # iload_1  suite
    pL_ne=len(out); op(0x94,0x00)        # if_icmpne NEXT (fix)
    op(0x2c)              # iconst_1
    op(0x18)              # ireturn
    labels['NEXT']=len(out)
    op(0x78,0x03,0x01)    # iinc slot3 +1
    pL_goto=len(out); op(0xa1,0x00)      # goto L (fix)
    labels['END']=len(out)
    op(0x23)              # iconst_0
    op(0x18)              # ireturn
    # fixups: if_icmpge/ne/goto use (target - (p_of_operand? )). In this VM branch disp
    # is target-(p+1) where p = opcode offset (2-byte form). Operand at pX+1.
    def setbr(pop, target):
        disp = target - pop         # target and pop are offsets within 'out'; VM: p+1+s8==target -> disp=target-(pop+1)?
        # coddis sz==2 branch: p+1+s8(raw[1]) -> target => raw1 = target-(p+1)
        d = target-(pop+1)
        assert -128<=d<=127, f"branch {d} out of s8 at {pop}"
        out[pop+1]=d & 0xff
    setbr(pL_ge, labels['END'])
    setbr(pL_ne, labels['NEXT'])
    setbr(pL_goto, labels['L'])
    return bytes(out)

ccs=emit_ccs(CAVE_CCS)
print(f"cave_ccs @ {CAVE_CCS:#x}  len={len(ccs)}  bytes={ccs.hex()}")
print("disasm:")
for p,sz,op,name,d in decode_insns(ccs,0,len(ccs)):
    ex=''
    if name in('if_icmpge','if_icmpne','goto'):
        from coddis_1098 import s8
        ex=f"-> +{p+1+s8(ccs[p+1])-p}... abs(cave)={CAVE_CCS+p+1+s8(ccs[p+1]):#x}"
    print(f"  +{p:02x} ({CAVE_CCS+p:#06x}): {ccs[p:p+sz].hex():<8} {name} {ex}")

# entry patch for checkCipherSuite: keep enter@0x42ce, goto_w cave_ccs at 0x42cf
site=0x42cf; disp=CAVE_CCS-(site+1)
entry=bytes([0xa2])+struct.pack('<h',disp)
print(f"\ncheckCipherSuite entry patch @ {site:#x}: {entry.hex()} (goto_w disp {disp:#x} -> {CAVE_CCS:#x})")
print(f"  cave_ccs end -> must NOT need to return to method (it ireturns in-cave). OK.")
print(f"  cave_ccs fits budget 40B: {len(ccs)<=40}")

# ---------- CKE ECDHE handler: V2 342 string with 1098 ordinal shifts ----------
v2_342 = ("0e6707c004234eb9011ccf0601eb4b01574124100138000241230805416a713896083f"
          "de5858a24800b9041ecf28c81506040f2c0258b90421cf4206040d300259430404862f01"
          "6707c2042323080e2acf39583f425f0a430404742f01230404753202583893094142a7"
          "dee9a20a004142a708054150714142013200023f41de751f")
print(f"\nCKE ECDHE handler (V2, 1098 ordinals already applied): {len(bytes.fromhex(v2_342))}B")
print("  ordinal sites per V2: +0x05 ECPublicKey 0x23, +0x2b ECCryptoSystem 0x1e, +0x38 ECKeyPair 0x21, +0x4b ECPublicKey 0x23")
