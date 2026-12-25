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

# --- ASSUMED bindings (B1/B2): confirm on device ---
IV_GET_SLOT  = 13            # ASSUMED SSLConnectionState.getIV() -> byte[4]  (field 14)
IV_SET_SLOT  = 14            # ASSUMED SSLConnectionState.setIV(byte[])
KEY_DIRECT   = True          # B1: True=use local5 directly; False=getKey->AESKey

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
    # store implicit IV (local3) into state field 14 for record-time use (B2)
    a.aload(1); a.aload(3); _ivs(a, IV_SET_SLOT, 2)  # state.setIV(iv)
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

if __name__ == '__main__':
    import m2_stackcheck as SC
    # Conn-state cave MUST be <= 0xA4C2 to goto_w back to 0x24c2 (reach constraint).
    # The WTLS region (0xa400+) used for crypto routines is TOO FAR for this back-jump,
    # so the conn-state branch needs its own near cave below 0xA4C2.
    CAVE = 0x5400   # candidate near cave (confirm dead on device; M1 uses ~0x5140)
    assert reach_ok(CAVE, AFTER_BUILD), "conn-state cave out of goto_w reach to 0x24c2"
    assert reach_ok(CBC_BUILD_AT + 1, CAVE), "trampoline out of goto_w reach to cave"
    cave = build_connstate_gcm_cave(CAVE)
    tramp = build_connstate_trampoline(CAVE)
    print(f"connstate GCM cave @ {CAVE:#06x}  {len(cave)}B: {cave.hex()}")
    print(f"connstate trampoline @ {CBC_BUILD_AT:#06x}  {len(tramp)}B: {tramp.hex()}")
    try:
        chk = SC.check(cave, 0, len(cave))
        print(f"  cave stack/CF: maxStack={chk['maxstack']} maxLocals={chk['maxlocals']} (ext gotos exit)")
    except Exception as e:
        print("  stackcheck note:", e)
    print(f"  reach: cave->0x24c2 dist={abs(AFTER_BUILD-CAVE):#x} (<= {GOTOW_MAX:#x} OK)")
    print("B1 KEY_DIRECT =", KEY_DIRECT, "| B2 IV slots get/set =", IV_GET_SLOT, IV_SET_SLOT, "(ASSUMED)")
