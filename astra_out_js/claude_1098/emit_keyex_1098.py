#!/usr/bin/env python3
"""Assemble 1098 getKeyExchangeAlgorithm normalization caves (TLS + SSL), byte-final.

MAIN UPDATE 7 approach: do NOT give the cave its own map.get/checkcast (which would need new
fixup registration). Instead the cave only NORMALIZES the lookup key for the M1 ECDHE suites
(C027/C023/003C -> key 0x2f) and then `goto_w` back to the ORIGINAL method's live
`map.get; checkcast; areturn` tail, reusing the already-registered fixup sites unchanged.

getKeyExchangeAlgorithm is tiny (TLS 0x5f14..0x5f21, SSL 0x13e0..0x13ed):
    enter_narrow ; getstatic MAP ; iload_0 ; map.get(01 ff ff 02) ; checkcast(c2 ff ff) ; areturn
Entry patch: at 0x5f15 (TLS) / 0x13e1 (SSL), right after enter_narrow, overwrite the getstatic
with `goto_w CAVE` (3 B). The cave re-does getstatic (direct, 6d.. not a fixup) + the key
normalization, leaving [MAP, key] on the stack, then `goto_w TAIL` (the original map.get).

getstatic bytes are copied verbatim from the original (direct classref-offset operand, verified
NOT in any fixup table). The normalized key 0x2f (ECDHE) and the MAP having a 0x2f->ECDHE entry
are runtime/device-dependent (KEY_EXCHANGE_MAP contents) -> listed as device-dependent.

C027/C023/003C are compared as i2s sign-extended shorts (iipush of the signed value), exactly
as the base method compares suite ids.
"""
import struct

# per-variant: (getstatic_bytes, tail_mapget_offset)
VARIANTS = {
    'tls': {'getstatic': bytes.fromhex('6d155e00'), 'tail': 0x5f1a, 'entry': 0x5f15},
    'ssl': {'getstatic': bytes.fromhex('6d072100'), 'tail': 0x13e6, 'entry': 0x13e1},
}
SUITES = [0x0000C027, 0x0000C023, 0x0000003C]   # iipush sign-extended-short values below


def _iipush_short(v):
    # iipush (0x26) + 4-byte LITTLE-ENDIAN signed operand = the suite id compared as an i2s short.
    # Verified vs v9: C027 -> 26 27 c0 ff ff (0xFFFFC027 LE), 003C -> 26 3c 00 00 00 (0x3C LE).
    s = v & 0xFFFF
    signed = s - 0x10000 if s >= 0x8000 else s
    return bytes([0x26]) + struct.pack('<i', signed)


def asm(variant, cave_base):
    V = VARIANTS[variant]
    b = bytearray()
    def e(*xs):
        for x in xs: b.append(x)

    e(*V['getstatic'])                 # getstatic MAP   (direct)
    # three suite checks: if suite==Cxxx -> key=0x2f ; goto END
    # layout mirrors the verified v9 cave but END is a goto_w back to the live tail
    # We assemble forward and patch the short gotos to END, and the final goto_w to TAIL.
    goto_fixups = []                   # (pos_of_goto_operand, 'END')
    for suite in SUITES:
        e(0x37, 0x72)                  # iload_0 ; i2s
        # iipush <suite as the base method encodes it>
        b.extend(_iipush_short(suite))
        e(0x94, 0x05)                  # if_icmpne +5  (skip bipush0x2f + goto)  -> next check
        e(0x24, 0x2f)                  # bipush 0x2f   (normalized ECDHE key)
        gp = len(b); e(0xa1, 0x00)     # goto END (s8, patched)
        goto_fixups.append(gp)
    e(0x37, 0x72)                      # default: iload_0 ; i2s   (key = suite)
    end_pos = len(b)
    # END: goto_w TAIL (original map.get)
    gw = len(b); e(0xa2, 0x00, 0x00)
    # patch short gotos to END
    for gp in goto_fixups:
        disp = end_pos - (gp + 1)
        assert -128 <= disp <= 127, disp
        b[gp + 1] = disp & 0xFF
    # patch goto_w to TAIL (absolute target, s16 disp from operand)
    operand_abs = cave_base + gw + 1
    disp = V['tail'] - operand_abs
    assert -0x8000 <= disp <= 0x7fff, (variant, disp)
    b[gw + 1] = disp & 0xFF
    b[gw + 2] = (disp >> 8) & 0xFF
    return bytes(b), {'entry_patch_at': V['entry'], 'tail': V['tail']}


if __name__ == "__main__":
    for v, base in (('tls', 0x4005), ('ssl', 0x4040)):
        code, meta = asm(v, base)
        print(f"cave_keyex_{v} @0x{base:x}: {len(code)} bytes  (entry patch @0x{meta['entry_patch_at']:x} -> goto_w cave; tail 0x{meta['tail']:x})")
        print("  hex:", code.hex())
