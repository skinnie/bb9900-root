#!/usr/bin/env python3
"""Assemble 1098 getKeyExchangeAlgorithm normalization caves (TLS + SSL), byte-final.

MAIN UPDATE 7/9 approach: do NOT give the cave its own map.get/checkcast (which would need new
fixup registration). Instead the cave only NORMALIZES the lookup key for the M1 ECDHE suites
(C027/C023/003C -> key 0x01) and then `goto_w` back to the ORIGINAL method's live
`map.get; checkcast; areturn` tail, reusing the already-registered fixup sites unchanged.

KEY CHOICE (MAIN UPDATE 9, verified): 342's stock map has MAP[0x2f]=Byte(1) so 342-M1 normalizes
to 0x2f -> keyex-id 1. 1098's stock map LACKS 0x2f (keys 0x00..0x1b only) but has MAP[0x01]=Byte(1)
(key_exchange_map_1098.md). Since the lookup RESULT (Byte(1)) is all that matters, normalizing to
0x01 yields the identical keyex-id 1 with NO map-population patch. id 1 is chosen because it has
arms in BOTH switches (SKE tableswitch id1 @0x2496, CKE lookupswitch key1); the "proper" EC ids
12/16/17 have CKE arms but NO SKE arm (SKE table only covers 0..11).

Companion CODE patches (size-neutral, NOT in this file -- see repack_codepatch_1098.md):
  SKE tableswitch @0x2477: repoint targets[1] (id1) disp -> cave_ske. (Do NOT patch arm 0x2496 in
    place: ids 3,4 also target it.) Safe: id1=RSA sends no ServerKeyExchange, so the id1 SKE arm is
    only reached by the normalized EC suites.
  CKE lookupswitch @0x6fc3: repoint key1 disp -> EC arm 0x701c (-> cave_cke).
  NOTE/device-dependent: real RSA-keyex (id1) suites also send ClientKeyExchange; repointing CKE
    key1 -> cave_cke routes their CKE to the EC handler. Device-verified acceptable on 342 (device
    negotiates the EC suites). If legacy RSA CBC must still interoperate, cave_cke needs a
    suite-discriminating branch -- flagged, not silently assumed.

getKeyExchangeAlgorithm is tiny (TLS 0x5f14..0x5f21, SSL 0x13e0..0x13ed):
    enter_narrow ; getstatic MAP ; iload_0 ; map.get(01 ff ff 02) ; checkcast(c2 ff ff) ; areturn
Entry patch: at 0x5f15 (TLS) / 0x13e1 (SSL), right after enter_narrow, overwrite the getstatic
with `goto_w CAVE` (3 B). The cave re-does getstatic (direct, 6d.. not a fixup) + the key
normalization, leaving [MAP, key] on the stack, then `goto_w TAIL` (the original map.get).

getstatic bytes are copied verbatim from the original (direct classref-offset operand, verified
NOT in any fixup table). The normalized key 0x01 maps (stock 1098) to Byte(1) = keyex-id 1; see key_exchange_map_1098.md.

C027/C023/003C are compared as i2s sign-extended shorts (iipush of the signed value), exactly
as the base method compares suite ids.
"""
import struct

# per-variant: (getstatic_bytes, tail_mapget_offset)
VARIANTS = {
    'tls': {'getstatic': bytes.fromhex('6d155e00'), 'tail': 0x5f1a, 'entry': 0x5f15},
    'ssl': {'getstatic': bytes.fromhex('6d072100'), 'tail': 0x13e6, 'entry': 0x13e1},
}
# (suite, normalized-map-key) pairs. MAIN UPDATE 15 (HIGH audit fix): 003C is TLS_RSA_WITH_AES_128_CBC_SHA256
# -- an RSA key-exchange suite -- and MUST NOT be routed through the hijacked id1 (ECDHE cave_ske/cave_cke).
#   C027 (ECDHE_RSA) -> key 0x01 -> Byte(1)=id1  [id1's SKE/CKE arms are hijacked to the EC caves]
#   C023 (ECDHE_ECDSA) -> key 0x01 -> Byte(1)=id1
#   003C (RSA)        -> key 0x03 -> Byte(2)=id2  [stock RSA arms: SKE @0x24a2, CKE key2 @0x6fe0; NOT hijacked]
# Both maps resolve 0x01->Byte(1) and 0x03->Byte(2) (key_exchange_map_1098.md: SSL30 0x01->1,0x03->2; TLS10 same).
SUITES = [(0x0000C027, 0x01), (0x0000C023, 0x01), (0x0000003C, 0x03)]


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
    # three suite checks: if suite==Cxxx -> key=0x01 ; goto END
    # layout mirrors the verified v9 cave but END is a goto_w back to the live tail
    # We assemble forward and patch the short gotos to END, and the final goto_w to TAIL.
    goto_fixups = []                   # (pos_of_goto_operand, 'END')
    for suite, key in SUITES:
        e(0x37, 0x72)                  # iload_0 ; i2s
        # iipush <suite as the base method encodes it>
        b.extend(_iipush_short(suite))
        e(0x94, 0x05)                  # if_icmpne +5  (skip bipush<key> + goto)  -> next check
        e(0x24, key)                   # bipush <map key>: 0x01->Byte(1)=id1(EC), 0x03->Byte(2)=id2(RSA)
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
