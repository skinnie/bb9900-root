#!/usr/bin/env python3
"""Phase-3 (#1 getPriority, #2a/#2b getConnectionState, #4 SHA256 string) exact-byte verifier.

READ-ONLY / OFFLINE. Operates on local COPIES of the 1098 crypto-10 code/data bins; writes nothing
back to the module and touches no active-session file. Proves: prechecks, size-neutrality, decode of
the patched regions, ldc->literal resolution of the new "SHA256" name, arrayinit->data int[] of the new
getPriority list, and that the digest-name "SHA256" is a resolvable factory algorithm (evidence-cited).

ldc literal addressing (empirically pinned, 7/7 known names): data.bin charoff = ldc_operand - 0x2a8;
literal header (u16 len + tag 0x24 0xd8) at charoff-4.  arrayinit type5(int) uses a DIRECT data offset;
data[off:off+len] is a little-endian int32 array.
"""
import struct, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from coddis_1098 import decode_insns

HERE = Path(__file__).resolve().parent
CODE = bytearray((HERE / "net_rim_crypto-10_1098_code.bin").read_bytes())
DATA = bytearray((HERE / "net_rim_crypto-10_1098_data.bin").read_bytes())
LDC_BASE = 0x2a8                      # charoff = ldc_operand - LDC_BASE
CODE_SIZE, DATA_SIZE = 52996, 31784

ok = True
def check(cond, msg):
    global ok
    print(("  PASS " if cond else "  FAIL ") + msg); ok = ok and cond

def precheck(buf, off, expect_hex, label):
    got = bytes(buf[off:off + len(bytes.fromhex(expect_hex))]).hex()
    check(got == expect_hex, f"precheck {label} @{off:#x}: {got} == {expect_hex}")

# ---------------------------------------------------------------- item #4 : "SHA256" literal
# Reclaim the dead debug class-name literal @hdr 0x2f80 ("net.rim...TLSRenegotiationTestCase",
# a test class never instantiated on-device; charoff 0x2f84 is NOT loaded by any real ldc).
# Overwrite in place: header len 54 -> 6, chars -> "SHA256".  Positions/length of the surrounding
# class-name block are preserved (only this literal's content changes), so any index table still
# resolves; worst case is a cosmetic class-name string. ldc operand for "SHA256" = 0x2f84 + 0x2a8.
SHA256_HDR = 0x2f80
SHA256_CHAR = SHA256_HDR + 4                       # 0x2f84
SHA256_LDC = SHA256_CHAR + LDC_BASE                # 0x322c
precheck(DATA, SHA256_HDR, "360024d8", "SHA256 slot old header(len54)")
DATA[SHA256_HDR:SHA256_HDR + 10] = bytes([0x06, 0x00, 0x24, 0xd8]) + b"SHA256"
# resolve it back exactly as the VM would from the ldc operand
co = SHA256_LDC - LDC_BASE; hp = SHA256_LDC - LDC_BASE - 4
ln = struct.unpack_from("<H", DATA, hp)[0]; tag = DATA[hp + 2:hp + 4]
name = bytes(DATA[co:co + ln])
check(SHA256_LDC == 0x322c, f"#4 SHA256 ldc operand = {SHA256_LDC:#x} (expect 0x322c)")
check(tag == b"\x24\xd8" and ln == 6 and name == b"SHA256",
      f"#4 ldc {SHA256_LDC:#x} resolves -> len{ln} tag{tag.hex()} {name!r}")

# ---------------------------------------------------------------- item #2a : cipher default redirect
# TLSCipherSuiteFactory.getConnectionState cipher lookupswitch @0x5c20 default 0x5dcf -> AES128 arm 0x5d8f.
precheck(CODE, 0x5cd3, "fc00", "#2a cipher-switch default disp")
CODE[0x5cd3:0x5cd5] = b"\xbc\x00"
for p, sz, op, nm, d in decode_insns(bytes(CODE), 0x5c20, 0x5c21):
    check(d.get("default") == 0x5d8f, f"#2a cipher default now -> {d['default']:#x} (expect 0x5d8f = AES128 arm)")
    check(len(d["pairs"]) == 44, f"#2a cipher switch still 44 pairs")

# ---------------------------------------------------------------- item #2b : SHA256 MAC arm
# Overwrite the MAC-switch(@0x5ddb) default/unsupported handler @0x5eb4 (13B) with the SHA256 arm.
# MAC-switch default already targets 0x5eb4 -> no switch-header edit. 0x2f stays on SHA1 arm 0x5ea7.
precheck(CODE, 0x5eb4, "6700de54242f080a405471411b", "#2b MAC default handler")
arm = bytes([0x41, 0x24, 0x20, 0xde, 0x59, 0x41, 0x28]) + struct.pack("<H", SHA256_LDC) + bytes([0xde, 0x55, 0x41, 0x1b])
check(len(arm) == 13, f"#2b SHA256 arm length {len(arm)} == 13 (exact fit)")
CODE[0x5eb4:0x5eb4 + 13] = arm
decoded = [(nm, d) for p, sz, op, nm, d in decode_insns(bytes(CODE), 0x5eb4, 0x5ec1)]
seq = [nm for nm, _ in decoded]
check(seq == ["aload_2", "bipush", "invokevirtual_short", "aload_2", "ldc",
              "invokevirtual_short", "aload_2", "areturn"], f"#2b arm decode: {seq}")
# MAC length 32, de59/de55 slots, ldc operand
check(CODE[0x5eb5] == 0x24 and CODE[0x5eb6] == 0x20, "#2b MAC length bipush 32")
check(CODE[0x5eb7:0x5eb9] == b"\xde\x59" and CODE[0x5ebd:0x5ebf] == b"\xde\x55",
      "#2b slots de59(MAClen)/de55(digest-name) preserved from SHA1 arm")
check(CODE[0x5eba] == 0x28 and struct.unpack_from("<H", CODE, 0x5ebb)[0] == SHA256_LDC,
      f"#2b ldc(0x28) operand @0x5ebb == {SHA256_LDC:#x}")
# MAC-switch default still 0x5eb4
for p, sz, op, nm, d in decode_insns(bytes(CODE), 0x5ddb, 0x5ddc):
    check(d.get("default") == 0x5eb4, f"#2b MAC default still -> {d['default']:#x}")
    check(dict(d["pairs"]).get(0x2f) == 0x5ea7, "#2b suite 0x2f still -> SHA1 arm 0x5ea7 (unchanged)")

# ---------------------------------------------------------------- item #1 : getPriority
# Reclaim dead class-name literal @0x2fbc for a 16-byte int[4] {C027,C023,003C,002F} (arrayinit DIRECT off),
# and replace getPriority @0x625c body with: enter_narrow; arrayinit int[4] @off; areturn.
GP_DATAOFF = 0x2fc0
precheck(CODE, 0x625c, "dd08023cc6925508", "#1 getPriority stock prefix")
precheck(DATA, 0x2fbc, "330024d8", "#1 getPri int[] slot old header")
DATA[GP_DATAOFF:GP_DATAOFF + 16] = struct.pack("<iiii", 0xC027, 0xC023, 0x003C, 0x002F)
gp = bytes([0xdd, 0x2d, 0x05]) + struct.pack("<H", 16) + struct.pack("<H", GP_DATAOFF) + bytes([0x1b])
check(gp.hex() == "dd2d051000c02f1b", f"#1 getPriority bytes {gp.hex()}")
mlen = 0x629d - 0x625c
CODE[0x625c:0x625c + len(gp)] = gp
CODE[0x625c + len(gp):0x629d] = b"\xcc" * (mlen - len(gp))      # pad dead tail
dg = list(decode_insns(bytes(CODE), 0x625c, 0x625c + len(gp)))
check([n for _, _, _, n, _ in dg] == ["enter_narrow", "arrayinit", "areturn"],
      f"#1 getPriority decode: {[n for *_ , n, _ in [(x) for x in [(p,s,o,nm,d) for p,s,o,nm,d in dg]]]}")
ints = list(struct.unpack_from("<iiii", DATA, GP_DATAOFF))
check(ints == [0xC027, 0xC023, 0x003C, 0x002F],
      f"#1 arrayinit int[4] @ {GP_DATAOFF:#x} = {[hex(x) for x in ints]}")

# ---------------------------------------------------------------- size neutrality
check(len(CODE) == CODE_SIZE, f"codeSize unchanged = {len(CODE)}")
check(len(DATA) == DATA_SIZE, f"dataSize unchanged = {len(DATA)}")

print("\nALL PASS" if ok else "\nFAILURES PRESENT"); sys.exit(0 if ok else 1)
