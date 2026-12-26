#!/usr/bin/env python3
"""Assemble 1098 cave_ske (ECDHE ServerKeyExchange EC handler), byte-final.

Port of the device-verified 342 ske_ec_handler (/tmp/opencode/m1_assemble.py) to 1098 tokens,
with the EC256R1 curve name built at RUNTIME (route b: new String(byte[])) instead of an ldc pool
literal -> no data patch. DataBuffer reads use the repointed dead-DH fixup form 01ffff (member 59
readUnsignedByte / member 58 readFully); the cave operand offsets are registered by the size-neutral
dead-site repoint in data_roundtrip_1098.py.

Frame: reached via goto_w from the serverKeyExchange EC switch arm -> executes in that method's frame
(aload_1 = DataBuffer; locals 2/3/4 scratch; field 7 = SKE public key, per 342 + 1098 tail@0x289d).
No `enter` at cave start (branch target inside the host method).

Tokens (all verified this session, see cave_ske_tokens_1098.json):
  new ECCryptoSystem      b9 03 1e      ECCryptoSystem.<init>(String)   06 03 82 2b 02
  new ECPublicKey         b9 03 23      ECPublicKey.<init>(cs,byte[])   06 03 d6 34 03
  new String              b9 01 4f      String.<init>(byte[])           06 01 84 ba 02
  readUnsignedByte        40 01ffff01   readFully                       40 42 01ffff02
  newarray byte a5 02   bastore b2   dup cf   pop cd   putfield7 5f 07   goto_w a2
"""
EC256R1 = bytes("EC256R1", "ascii")   # 45 43 32 35 36 52 31

def asm(cave_base, tail=0x289d):
    b = bytearray()
    br = []  # (pos_of_operand, target) for goto_w fixups

    def e(*xs):
        for x in xs: b.append(x)
    def eh(h): b.extend(bytes.fromhex(h))

    # --- skip curve_type(1) + named_curve(2): 3x readUnsignedByte; pop ---
    for _ in range(3):
        e(0x40); eh('01ffff01'); e(0xcd)         # aload_1; readUnsignedByte; pop
    # --- point_len = readUnsignedByte -> istore_2 ---
    e(0x40); eh('01ffff01'); e(0x4f)             # aload_1; readUnsignedByte; istore_2
    # --- point = new byte[point_len]; readFully ---
    e(0x39, 0xa5, 0x02, 0x58)                    # iload_2; newarray byte; astore_3
    e(0x40, 0x42); eh('01ffff02')                # aload_1; aload_3; readFully
    # --- curve = new ECCryptoSystem(new String("EC256R1" bytes)) -> astore_4 ---
    e(0xb9, 0x03, 0x1e, 0xcf)                    # new ECCryptoSystem; dup   (mod3 direct, relocatable)
    #   build String: net_rim_cldc String is instantiated via a classRef FIXUP (b9 ff ff), NOT a
    #   direct module ordinal. The ff ff site is registered under the String classref (0x5a66) by
    #   moving a dead-WTLS DataBuffer classref site to it (size-neutral, see data_roundtrip_1098.py).
    e(0xb9, 0xff, 0xff, 0xcf)                    # new String (classRef fixup -> String); dup
    e(0x24, 0x07, 0xa5, 0x02)                    # bipush 7; newarray byte  (byte[7])
    for i, ch in enumerate(EC256R1):
        e(0xcf, 0x24, i, 0x24, ch, 0xb2)         # dup; bipush i; bipush ch; bastore
    eh('0601 84ba 02'.replace(' ', ''))          # invokespecial String.<init>(byte[])
    eh('0603 822b 02'.replace(' ', ''))          # invokespecial ECCryptoSystem.<init>(String)
    e(0x59)                                       # astore_4 (curve)
    # --- this._publicKey = new ECPublicKey(curve, point); putfield 7 ---
    e(0x3f)                                       # aload_0
    e(0xb9, 0x03, 0x23, 0xcf, 0x43, 0x42)        # new ECPublicKey; dup; aload_4(curve); aload_3(point)
    eh('0603 d634 03'.replace(' ', ''))          # invokespecial ECPublicKey.<init>(cs,byte[])
    e(0x5f, 0x07)                                 # putfield field7
    # --- goto_w tail 0x289d ---  (3-byte form: a2 + s16 disp; target = p+1+disp)
    gpos = len(b)
    e(0xa2, 0x00, 0x00)
    br.append((gpos, tail))
    # resolve goto_w disp (absolute code offsets: operand at cave_base+gpos+1; target=cave_base+gpos+1+disp)
    out = bytearray(b)
    for gpos, target in br:
        operand_abs = cave_base + gpos + 1
        disp = target - operand_abs
        assert -0x8000 <= disp <= 0x7fff, disp
        out[gpos+1] = disp & 0xff
        out[gpos+2] = (disp >> 8) & 0xff
    # collect fixup-site operand offsets (for size-neutral repoints):
    #   01 ff ff XX  -> virtual routine fixup (reads): member58 readFully / member59 readUnsignedByte
    #   b9 ff ff     -> classRef fixup: new String (register under String classref 0x5a66)
    read_sites = {'readUnsignedByte': [], 'readFully': []}
    classref_sites = {'String': []}
    i = 0
    while i < len(out) - 2:
        if out[i] == 0x01 and out[i+1] == 0xff and out[i+2] == 0xff:
            argc = out[i+3]
            site_abs = cave_base + i + 1            # operand (ffff) offset
            if argc == 1: read_sites['readUnsignedByte'].append(site_abs)
            elif argc == 2: read_sites['readFully'].append(site_abs)
            i += 4
        elif out[i] == 0xb9 and out[i+1] == 0xff and out[i+2] == 0xff:
            classref_sites['String'].append(cave_base + i + 1)   # ff ff operand offset
            i += 3
        else:
            i += 1
    return bytes(out), read_sites, classref_sites


if __name__ == "__main__":
    for base in (0x3f71,):   # tentative; final after repack
        code, sites, crefs = asm(base)
        print(f"cave_ske @0x{base:x}: {len(code)} bytes")
        print("  hex:", code.hex())
        print("  readUnsignedByte sites:", [hex(x) for x in sites['readUnsignedByte']])
        print("  readFully sites:", [hex(x) for x in sites['readFully']])
        print("  String classref sites (b9 ff ff):", [hex(x) for x in crefs['String']])
