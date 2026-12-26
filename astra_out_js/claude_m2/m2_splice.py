#!/usr/bin/env python3
"""
m2_splice.py -- 342 AES-128-GCM RECORD SPLICE, device-test candidate.

STATUS: DEVICE-TEST CANDIDATE. The transform (gfmul/ghash/ctr), suite routing,
connection-state blocks and key-schedule are byte-exact/validated elsewhere. The
*splice* assembled here interacts with the record stream/buffer path, which the
offline BBVM cannot execute, so it is statically checked (stack/CF, branch range,
cave no-overlap) but NOT execution-validated. Main integrates it on top of M1 and
runs the S292-style device loop with M1 fallback.

VERIFIED ANCHORS (from 342 disassembly this session):
  updateWriteConnectionState @0x23cf:
    - key derivation: invokestatic crypto-2 cls34 rout 0x4e0c -> local5 (key obj);
      local5 feeds both setCipherKey (slot35) and the AESEngine ctor -> cipher-agnostic.
    - CBC engine build @0x2448..0x245f (24B):
        aload_1; new crypto-1 cls0f(CBC); dup; new crypto-9 cls29(AESEngine); dup;
        aload_5; invokespecial crypto-9 0x517b p2; aload_3(iv);
        invokespecial crypto-1 0x1509 p3; invokevirtual_short slot27(setEncryptor) a2;
        goto 0x24c2
  SSLRecordProtocol.write @0x5d15:
    - seq = fld4 (auto-inc @0x5db4); 13B prefix seq8||type1||ver2||len2 built @0x5d76;
    - output: fld24.write(byte[],int,int) == invokevirtual op1=0x0005 argc4 (@0x5e9b);
      record header = buf[8..12] (5B) written first, then ciphertext buffer.
  AES block primitive: crypto-1 (mod 3) encrypt @0x06e6; AESEncryptorEngine
    ctor(AESKey) @0x088f; AESKey ctor @0x0397 (all byte-verified earlier).

TWO DEVICE-VERIFICATION BINDINGS (assumed here, confirm first on device):
  B1  key-object compatibility: does crypto-1 AESEncryptorEngine ctor @0x088f accept
      the 0x4e0c-derived key object (local5) directly, or must we getKey()->bytes and
      wrap in a crypto-1 AESKey? Candidate assumes DIRECT (local5). Fallback below.
  B2  implicit-IV retrieval at record time: the 4-byte implicit IV (aload_3 in
      updateWriteConnectionState) must be reachable from SSLRecordProtocol.write via
      the write connection-state. Candidate stores/reads it in SSLConnectionState
      field 14 (the IV field) via getIV slot. getIV/setIV slot numbers = IV_GET_SLOT/
      IV_SET_SLOT below (ASSUMED; confirm from SSLConnectionState accessor table).
  H is computed in-handler as AES(0^16) per record (no extra storage binding).
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from m2_bbvm import Asm, OP
import m2_record as MR

# --- module/class/rout constants (verified) ---
AES_MOD      = 0x03           # net_rim_crypto-1
AESENC_CLS   = 0x03           # AESEncryptorEngine class #3 (raw block)
AESENC_CTOR  = 0x088f         # AESEncryptorEngine.<init>(key)   parm2 (this+key)
CBC_BUILD_AT = 0x2448         # start of CBC engine-build in updateWriteConnectionState
CBC_BUILD_END= 0x2460         # == goto target region; original block is [2448,2460)
AFTER_BUILD  = 0x24c2         # where both paths converge (original goto target)
SET_ENC_SLOT = 27            # setEncryptorEngine (invokevirtual_short slot27 a2)
IVLEN_SLOT   = 12            # getIVLength (==4 for GCM, ==16 for CBC) -> branch marker

# --- B2 CORRECTED (V2): the CBC path passes the IV (aload_3) straight to the
# engine ctor; SSLConnectionState has NO getIV/setIV accessor. So the implicit IV
# must be stashed via a DIRECT putfield/getfield on a free SSLConnectionState
# reference field, confirmed from that class's field table (NOT a slot accessor).
# IV_FIELD is a CANDIDATE free field index; confirm it is unused before emitting.
IV_FIELD     = None          # B2: SSLConnectionState free field index for byte[4] IV (CONFIRM)
KEY_DIRECT   = True          # B1: True=use local5 directly; False=getKey->AESKey

# --- CAVE ADDRESSES (V2): V1's 0x5400 (live: checkForDH 0x53e3..0x548f) and 0xa400
# (unmapped page, origin 0x9e70, no scan token) are REJECTED. goto_w is relative and
# pages load at independent runtime bases, so a cave MUST be in the SAME 0x1000 page
# as the instruction that jumps to it, and in a MAPPED page (origins 0x1e70..0x7e70).
CONNSTATE_CAVE = None        # P2 page (0x1e70..0x2e70) dead space -- NOT YET LOCATED

def _ivs(a, slot, argc):
    a.b.append(OP['invokevirtual_short']); a.b.append(((slot & 0x3f) << 2) | ((argc - 1) & 3))

def _new_lib(a, mod, cls):
    a.b.append(OP['new_lib']); a.b.append(mod); a.b.append(cls)

def _invokespecial_lib(a, mod, rout, parm):
    a.b.append(OP['invokespecial_lib']); a.b.append(mod)
    a.b.append(rout & 0xff); a.b.append((rout >> 8) & 0xff); a.b.append(parm)

def _gotow_abs(a, target):
    import struct
    a.b.append(OP['goto_w']); operand = a.pc; a.b.extend(struct.pack('<h', target - operand))


def build_connstate_gcm_cave(base):
    """Replacement for the CBC engine-build. Branches on getIVLength():
       ==4  -> build raw AESEncryptorEngine(local5), setEncryptorEngine, store IV
       else -> original CBC build (copied), then both goto 0x24c2.
    Reached by a trampoline that overwrites 0x2448. local1=state, local3=iv, local5=key."""
    a = Asm(base)
    # if (state.getIVLength() != 4) goto CBC
    a.aload(1); _ivs(a, IVLEN_SLOT, 1); a.iconst(4); a.if_icmpne('CBC')
    # --- GCM engine ---
    a.aload(1)
    _new_lib(a, AES_MOD, AESENC_CLS); a.b.append(OP['dup'])
    if KEY_DIRECT:
        a.aload(5)                                   # B1: key object direct
        _invokespecial_lib(a, AES_MOD, AESENC_CTOR, 2)
    else:
        a.aload(5); _ivs(a, 2, 1)                    # getKey()->bytes (slot2 as in 0x2414)
        _new_lib(a, AES_MOD, 0x00)                   # AESKey cls (placeholder cls id)
        a.b.append(OP['dup']);  # ... (fallback path left explicit for device loop)
        _invokespecial_lib(a, AES_MOD, 0x0397, 2)    # AESKey(bytes)
        _invokespecial_lib(a, AES_MOD, AESENC_CTOR, 2)
    _ivs(a, SET_ENC_SLOT, 2)                         # setEncryptorEngine(engine)
    # store implicit IV (local3) via DIRECT putfield on a free state field (B2).
    if IV_FIELD is not None:
        a.aload(1); a.aload(3)
        a.b.append(OP['putfield']); a.b.append(IV_FIELD & 0xff)   # state.<fldIV> = iv
    _gotow_abs(a, AFTER_BUILD)
    # --- CBC (original 24B copied verbatim, minus its trailing goto which we re-add) ---
    a.label('CBC')
    cbc = bytes([
        0x40,                    # aload_1
        0xb9, AES_MOD, 0x0f,     # new crypto-1 cls0f (CBC)
        0xcf,                    # dup
        0xb9, 0x05, 0x29,        # new crypto-9 cls29 (AESEngine)
        0xcf,                    # dup
        0x44,                    # aload_5
        0x06, 0x05, 0x7b, 0x51, 0x02,   # invokespecial crypto-9 0x517b p2
        0x42,                    # aload_3
        0x06, AES_MOD, 0x09, 0x15, 0x03,# invokespecial crypto-1 0x1509 p3
        0xde, ((SET_ENC_SLOT & 0x3f) << 2) | 1,     # setEncryptorEngine a2
    ])
    a.b.extend(cbc)
    _gotow_abs(a, AFTER_BUILD)
    return a.resolve()


def build_connstate_trampoline(cave_base):
    """Overwrites ONLY 0x2448..0x244a (3 bytes) with goto_w to the cave. The
    remaining original bytes 0x244b..0x245f are left intact but become unreachable
    (control-flow verification ignores dead bytes after an unconditional branch;
    the cave reproduces the CBC build). So this is a 3-byte patch."""
    import struct
    off = CBC_BUILD_AT
    b = bytearray()
    b.append(OP['goto_w']); b.extend(struct.pack('<h', cave_base - (off + 1)))
    assert len(b) == 3
    return bytes(b)


GOTOW_MAX = 32767   # goto_w is 16-bit signed relative (+/- 32 KB) -- HARD CONSTRAINT

def reach_ok(frm, to):
    return abs(to - frm) <= GOTOW_MAX

PAGE = 0x1000
PAGE_ORIGINS = {0x1e70: 'P2B', 0x2e70: 'CHB', 0x3e70: 'VSC', 0x4e70: 'P5B',
                0x5e70: 'P6B', 0x6e70: 'P7B', 0x7e70: 'P8B'}

def page_of(addr):
    """Return the mapped page origin containing addr (origins are 0x*e70), or None."""
    for org in PAGE_ORIGINS:
        if org <= addr < org + PAGE:
            return org
    return None

def same_page(a, b):
    return page_of(a) is not None and page_of(a) == page_of(b)

if __name__ == '__main__':
    import m2_stackcheck as SC
    print("V2: conn-state cave placement")
    print(f"  write site 0x2448 page = {page_of(0x2448):#x} (P2); read site ~0x2345 page = {page_of(0x2345):#x} (P2)")
    print("  Reach rule: cave must be in the SAME mapped page as its trampoline (0x1000,")
    print("  independent runtime bases) AND within goto_w +/-32KB of the back-jump target.")
    if CONNSTATE_CAVE is None:
        print("  CONNSTATE_CAVE = None -> P2 (0x1e70..0x2e70) dead space NOT YET LOCATED.")
        print("  Cannot emit conn-state bytes until a byte-proven dead P2 cave is found.")
    else:
        assert same_page(CONNSTATE_CAVE, CBC_BUILD_AT), "cave not in P2 page with trampoline"
        cave = build_connstate_gcm_cave(CONNSTATE_CAVE)
        print(f"  connstate cave @ {CONNSTATE_CAVE:#06x} {len(cave)}B: {cave.hex()}")
    print("B1 KEY_DIRECT =", KEY_DIRECT, "| B2 IV_FIELD =", IV_FIELD, "(CONFIRM from field table)")
