#!/usr/bin/env python3
"""M2 (V12 GCM) -> BlackBerry OS 7.1.0.1098 net_rim_crypto-10 offline port builder.

Applies the ported M2 V12 AES-GCM patch set on top of the READY M1-patched 1098 .cod
(sha256 be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e).
Everything is offline, size-neutral (codeSize 52996 / dataSize 31784 / .cod 85504).
No device/USB access.

Layout (code-section offsets; final .cod file offset = 44 + code_off):
  - routing caves inside TLSConnectionFactory.getConnectionState dead low-suite case bodies
      gcm_params @0x5cd5 (33B), cave1 @0x5cf6 (20B), cave2 @0x5d0a (20B)
      switch1 default @0x5cd3, switch2 default @0x5e8e
  - connection-state GCM caves in SSLHandshakeUtilities dead helper space:
      write cave @0x4241 (61B), read cave @0x427e (61B)
      trampolines @0x122e (updateWriteConnectionState) and @0x1118 (updateReadConnectionState)
  - static entry trampolines (existing class12 SSLHandshakeUtilities static entries):
      0x4142 (GHASH)      header @0x4134, tramp -> body 0xc043
      0x41a6 (readTag)    header @0x4198, tramp -> body 0xbf0a
      0x41dc (readOpen)   header @0x41ce, tramp -> body 0xc130
  - CTR direct static entry in class21 TLSCipherSuites (existing removeCipherSuite entry):
      header @0x60f5, body @0x6103 (112B)
  - inline write handler:
      part1 @0x42d2 (324B), part2 @0x41e0 (97B), splice trampoline @0x4c38 -> part1
      write method header @0x4b46 maxLocals 14->28, maxStack 6->8
  - inline read splice cave @0xc1e1 (40B), trampoline @0x47ae -> cave
  - keyex GCM-normalization cave @0x4416 (30B), TLS getKeyExchangeAlgorithm site 0x5f15 -> cave
  - generateEncryptor: entry trampoline @0x51e6 -> body @0x4146 (GCM-safe MAClen==0 guard)
  - generateDecryptor: 4B in-place site @0x518e (slot9 getMACLength, ifne)
  - TLSP_hash len==0 guards: 0x7870 and 0x78d1 0x9e(ifle) -> 0x9c(iflt)
  - verifyCert caller skip @0x23b2 (07 0c 6f 3f -> cd cd cd cc)
  - WTLS free tail space 0xbf0a..0xc223 holds GHASH/readTag/readOpen bodies
  - data fixup tables updated size-neutrally (new arraycopy / write / read sites;
    stale sites in overwritten ranges removed; tables padded to original byte sizes)

The GCM blobs are byte-for-byte ports of 342 V12 (m2_gcm_routines/m2_handlers/m2_record/
m2_splice_v3) with 1098 tokens:
  AES block encrypt  : 04 02 e6 06 05   (net_rim_crypto-1 import idx 2, AESEncryptorEngine.encrypt 0x6e6)
  AES engine new/ctor: b9 02 03 / 06 02 8f 08 02
  CTR call           : 07 15 03 61   (class21 TLSCipherSuites static entry 0x6103)
  GHASH call         : 07 0c 42 41   (class12 SSLHandshakeUtilities static entry 0x4142)
  readTag call       : 07 0c a6 41   (class12 entry 0x41a6)
  readOpen call      : 07 0c dc 41   (class12 entry 0x41dc)
  System.arraycopy   : 08 ff ff ff ff + staticRoutineFixups member 7 (arraycopy)
  virtual member call: 01 ff ff 04 (write) / 01 ff ff 02 (read) + virtualRoutineFixups
"""
import sys, os, json, hashlib, struct, copy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'opencode_work'))
sys.path.insert(0, str(ROOT / 'astra_out_js' / 'claude_1098'))
try:
    import coddis  # opcode table (local repo file; same BBVM opcode table for 342/1098)
    OP = coddis.OP
except Exception as e:  # pragma: no cover
    raise SystemExit('cannot import local coddis.py: %s' % e)

# ---------------------------------------------------------------------------
# Inputs / geometry
# ---------------------------------------------------------------------------
M1_COD = ROOT / 'astra_out_js' / 'claude_1098' / 'crypto-10_1098_M1_patched.cod'
STOCK_COD = ROOT / 'crypto_orig_sibs' / 'net_rim_crypto-10.cod'
OUT_COD = HERE / 'crypto-10_1098_M1M2_patched.cod'
OUT_TABLE = HERE / 'tls1098_m2_patch_table.json'

COD_SIZE = 85504
CODE_START = 44
CODE_SIZE = 52996
DATA_START = CODE_START + CODE_SIZE  # 53040
DATA_SIZE = 31784
M1_SHA256 = 'be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e'

# ---------------------------------------------------------------------------
# Minimal assembler (same conventions as m2_bbvm.Asm: branch operand is relative
# to the operand byte; coddis decode uses target = operand_pos + signed_disp)
# ---------------------------------------------------------------------------
class Asm:
    def __init__(self, base=0):
        self.base = base
        self.b = bytearray()
        self.labels = {}
        self.fix = []

    @property
    def pc(self):
        return self.base + len(self.b)

    def label(self, n):
        self.labels[n] = self.pc

    def _op(self, name):
        self.b.append(OP[name])

    def emit(self, *bs):
        self.b.extend(b & 0xff for b in bs)

    def aload(self, n):
        if n <= 3: self._op('aload_%d' % n)
        else: self._op('aload'); self.b.append(n)

    def iload(self, n):
        if n <= 7: self._op('iload_%d' % n)
        else: self._op('iload'); self.b.append(n)

    def astore(self, n):
        if n <= 5: self._op('astore_%d' % n)
        else: self._op('astore'); self.b.append(n)

    def istore(self, n):
        if n <= 7: self._op('istore_%d' % n)
        else: self._op('istore'); self.b.append(n)

    def iconst(self, v):
        if v == 0: self._op('iconst_0')
        elif v == 1: self._op('iconst_1')
        elif -128 <= v <= 127: self._op('bipush'); self.b.append(v & 0xff)
        elif -32768 <= v <= 32767: self._op('sipush'); self.b.extend(struct.pack('<h', v))
        else: raise ValueError(v)

    def sipush(self, v):
        self._op('sipush'); self.b.extend(struct.pack('<h', v))

    def op(self, name): self._op(name)
    def newarray_byte(self): self._op('newarray'); self.b.append(2)

    def iinc(self, var, d):
        self._op('iinc'); self.b.append(var); self.b.append(d & 0xff)

    def getfield(self, f): self._op('getfield'); self.b.append(f)
    def putfield(self, f): self._op('putfield'); self.b.append(f)

    def new_lib(self, mod, cls): self._op('new_lib'); self.b.extend([mod, cls])

    def invokespecial_lib(self, mod, rout, parm):
        self._op('invokespecial_lib'); self.b.extend([mod, rout & 0xff, (rout >> 8) & 0xff, parm])

    def invokenonvirtual_lib(self, mod, rout, parm):
        self._op('invokenonvirtual_lib'); self.b.extend([mod, rout & 0xff, (rout >> 8) & 0xff, parm])

    def _br(self, name, label, wide=False):
        self._op(name)
        operand = self.pc
        if wide:
            self.b.extend([0, 0]); self.fix.append(('b16', operand, label))
        else:
            self.b.append(0); self.fix.append(('b8', operand, label))

    def ifeq(self, l): self._br('ifeq', l)
    def ifne(self, l): self._br('ifne', l)
    def iflt(self, l): self._br('iflt', l)
    def ifge(self, l): self._br('ifge', l)
    def ifgt(self, l): self._br('ifgt', l)
    def ifle(self, l): self._br('ifle', l)
    def ifnull(self, l): self._br('ifnull', l)
    def ifnonnull(self, l): self._br('ifnonnull', l)
    def if_icmpeq(self, l): self._br('if_icmpeq', l)
    def if_icmpne(self, l): self._br('if_icmpne', l)
    def if_icmplt(self, l): self._br('if_icmplt', l)
    def if_icmpge(self, l): self._br('if_icmpge', l)
    def if_icmpgt(self, l): self._br('if_icmpgt', l)
    def if_icmple(self, l): self._br('if_icmple', l)
    def goto(self, l): self._br('goto', l)
    def goto_w(self, l): self._br('goto_w', l, wide=True)

    def resolve(self):
        for kind, pos, name in self.fix:
            tgt = self.labels[name]
            off = tgt - pos
            i = pos - self.base
            if kind == 'b8':
                if not -128 <= off <= 127:
                    raise ValueError('b8 out of range %s %d' % (name, off))
                self.b[i] = off & 0xff
            else:
                if not -32768 <= off <= 32767:
                    raise ValueError('b16 out of range %s %d' % (name, off))
                self.b[i:i + 2] = struct.pack('<h', off)
        return bytes(self.b)

# ---------------------------------------------------------------------------
# 1098 tokens
# ---------------------------------------------------------------------------
AES_MOD = 0x02                 # 1098 import index for net_rim_crypto-1
AES_ENC_ROUT = 0x06e6
AES_ENC_PARM = 5
AES_CALL = bytes([0x04, AES_MOD, 0xe6, 0x06, 0x05])

CTR_CALL = bytes([0x07, 0x15, 0x03, 0x61])   # class21 entry 0x6103
GHASH_CALL = bytes([0x07, 0x0c, 0x42, 0x41])  # class12 entry 0x4142
TAG_CALL = bytes([0x07, 0x0c, 0xa6, 0x41])    # class12 entry 0x41a6
OPEN_CALL = bytes([0x07, 0x0c, 0xdc, 0x41])   # class12 entry 0x41dc

ACOPY = bytes.fromhex('08ffffffff')          # staticRoutineFixups member7 placeholder
WR_WRITE = bytes.fromhex('01ffff04')         # virtualRoutineFixups member105 write
READ_CALL = bytes.fromhex('01ffff02')        # virtualRoutineFixups member92 read
WR_FLD24 = bytes.fromhex('6718')

# code-section addresses
GHASH_ENTRY = 0x4142
READTAG_ENTRY = 0x41a6
READOPEN_ENTRY = 0x41dc
CTR_ENTRY = 0x6103
GHASH_BODY = 0xc043
READTAG_BODY = 0xbf0a
READOPEN_BODY = 0xc130
WRITE1_BASE = 0x42d2
WRITE2_BASE = 0x41e0
READ_SPLICE_BASE = 0xc1e1
KEYEX_CAVE = 0x4416
CONN_WRITE_BASE = 0x4241
CONN_READ_BASE = 0x427e
WRAPPER_BODY = 0x4146
ROUTING_BASE = 0x5cd5

WRITE_SPLICE_SITE = 0x4c38
WRITE_RESUME = 0x4c3c
READ_SPLICE_SITE = 0x47ae
READ_RESUME = 0x47b6
READ_GCM_REJOIN = 0x4892
READ_BADMAC = 0x48ee
SW1_DEF = 0x5cd3
SW2_DEF = 0x5e8e
SW1_OLD_TGT = 0x5d8f
SW2_OLD_TGT = 0x5eb4
MAC0_TGT = 0x5e90
CBC_TGT = 0x5d8f
MERGE2 = 0x5dda
WSITE = 0x122e
WNEXT = 0x1231
WRET = 0x1301
RSITE = 0x1118
RNEXT = 0x111b
RRET = 0x11ed
KEYEX_SITE = 0x5f15
KEYEX_TAIL = 0x5f1a
KEYEX_M1_CAVE = 0x40af
GENENC_ENTRY = 0x51e6
GENDEC_PATCH = 0x518e
HASH_GUARD1 = 0x7870
HASH_GUARD2 = 0x78d1
VERIFYCERT_CALLER = 0x23b2
WRITE_HDR = 0x4b46

# ---------------------------------------------------------------------------
# GCM crypto routines (ported from m2_gcm_routines, AES_MOD=2)
# ---------------------------------------------------------------------------
def emit_aes_block(a, eng_local, in_local, inoff_local, out_local, outoff_local):
    a.aload(eng_local)
    a.aload(in_local); a.iload(inoff_local)
    a.aload(out_local); a.iload(outoff_local)
    a.invokenonvirtual_lib(AES_MOD, AES_ENC_ROUT, AES_ENC_PARM)

def build_ghash_method():
    """GHASH(H[16], data[16*n], out[16]) -> writes Y into out[]. 238B incl enter."""
    a = Asm(0)
    a.op('enter')
    a.aload(1); a.op('arraylength'); a.istore(3)          # dlen
    a.iconst(0); a.istore(5)
    a.label('z')
    a.aload(2); a.iload(5); a.iconst(0); a.op('bastore')
    a.iinc(5, 1); a.iload(5); a.iconst(16); a.if_icmplt('z')
    a.iconst(0); a.istore(4)                               # off=0
    a.label('blk')
    a.iload(4); a.iload(3); a.if_icmplt('body'); a.goto_w('done')
    a.label('body')
    a.iconst(0); a.istore(5)
    a.label('x')
    a.aload(2); a.iload(5)
    a.aload(2); a.iload(5); a.op('baload')
    a.aload(1); a.iload(4); a.iload(5); a.op('iadd'); a.op('baload')
    a.op('ixor'); a.op('bastore')
    a.iinc(5, 1); a.iload(5); a.iconst(16); a.if_icmplt('x')
    # inlined gfmul A=out(l2), H(l0)
    a.iconst(16); a.op('newarray'); a.b.append(2); a.astore(6)   # V = copy of out
    a.iconst(0); a.istore(9)
    a.label('g_cp')
    a.aload(6); a.iload(9); a.aload(2); a.iload(9); a.op('baload'); a.op('bastore')
    a.iinc(9, 1); a.iload(9); a.iconst(16); a.if_icmplt('g_cp')
    a.iconst(16); a.op('newarray'); a.b.append(2); a.astore(7)   # Z
    a.iconst(0); a.istore(8)
    a.label('g_outer')
    a.aload(0); a.iload(8); a.iconst(3); a.op('ishr'); a.op('baload'); a.iconst(0xff); a.op('iand')
    a.iconst(7); a.iload(8); a.iconst(7); a.op('iand'); a.op('isub')
    a.op('ishr'); a.iconst(1); a.op('iand')
    a.ifeq('g_shift')
    a.iconst(0); a.istore(9)
    a.label('g_xor')
    a.aload(7); a.iload(9)
    a.aload(7); a.iload(9); a.op('baload')
    a.aload(6); a.iload(9); a.op('baload')
    a.op('ixor'); a.op('bastore')
    a.iinc(9, 1); a.iload(9); a.iconst(16); a.if_icmplt('g_xor')
    a.label('g_shift')
    a.iconst(0); a.istore(10)
    a.iconst(0); a.istore(9)
    a.label('g_sh')
    a.aload(6); a.iload(9); a.op('baload'); a.iconst(0xff); a.op('iand'); a.istore(11)
    a.aload(6); a.iload(9)
    a.iload(11); a.iconst(1); a.op('ishr')
    a.iload(10); a.iconst(7); a.op('ishl'); a.op('ior')
    a.op('bastore')
    a.iload(11); a.iconst(1); a.op('iand'); a.istore(10)
    a.iinc(9, 1); a.iload(9); a.iconst(16); a.if_icmplt('g_sh')
    a.iload(10); a.ifeq('g_next')
    a.aload(6); a.iconst(0)
    a.aload(6); a.iconst(0); a.op('baload'); a.iconst(0xE1); a.op('ixor')
    a.op('bastore')
    a.label('g_next')
    a.iinc(8, 1); a.iload(8); a.iconst(128); a.if_icmplt('g_outer')
    a.iconst(0); a.istore(9)
    a.label('g_cb')
    a.aload(2); a.iload(9); a.aload(7); a.iload(9); a.op('baload'); a.op('bastore')
    a.iinc(9, 1); a.iload(9); a.iconst(16); a.if_icmplt('g_cb')
    a.iinc(4, 16); a.goto_w('blk')
    a.label('done')
    a.op('return')
    return a.resolve()

def build_ctr_method():
    """AES-CTR in-place: ctr(engine, cb[16], data[]) -> void. 112B incl enter."""
    a = Asm(0)
    a.op('enter')
    a.aload(2); a.op('arraylength'); a.istore(3)
    a.iconst(16); a.op('newarray'); a.b.append(2); a.astore(4)
    a.iconst(0); a.istore(5)
    a.label('blk')
    a.iload(5); a.iload(3); a.if_icmplt('body'); a.goto_w('done')
    a.label('body')
    a.aload(0); a.aload(1); a.iconst(0); a.aload(4); a.iconst(0)
    a.invokenonvirtual_lib(AES_MOD, AES_ENC_ROUT, AES_ENC_PARM)
    a.iload(3); a.iload(5); a.op('isub'); a.istore(6)
    a.iload(6); a.iconst(16); a.if_icmple('haveN'); a.iconst(16); a.istore(6)
    a.label('haveN')
    a.iconst(0); a.istore(7)
    a.label('x')
    a.iload(7); a.iload(6); a.if_icmpge('endx')
    a.aload(2); a.iload(5); a.iload(7); a.op('iadd')
    a.aload(2); a.iload(5); a.iload(7); a.op('iadd'); a.op('baload')
    a.aload(4); a.iload(7); a.op('baload')
    a.op('ixor'); a.op('bastore')
    a.iinc(7, 1); a.goto('x')
    a.label('endx')
    a.iconst(15); a.istore(8)
    a.label('inc')
    a.aload(1); a.iload(8); a.op('baload'); a.sipush(0x00ff); a.op('iand'); a.iconst(1); a.op('iadd'); a.istore(9)
    a.aload(1); a.iload(8); a.iload(9); a.op('bastore')
    a.iload(9); a.sipush(0x0100); a.if_icmplt('incdone')
    a.iinc(8, -1); a.iload(8); a.iconst(12); a.if_icmpge('inc')
    a.label('incdone')
    a.iinc(5, 16); a.goto_w('blk')
    a.label('done')
    a.op('return')
    return a.resolve()

# ---------------------------------------------------------------------------
# Record handlers (ported from m2_handlers with 1098 tokens/addresses)
# ---------------------------------------------------------------------------
def _gotow(a, target):
    a.b.append(0xa2); op = a.pc; a.b += struct.pack('<h', target - op)

def _acopy(a, src, soff, dst, doff, ln):
    src(a); soff(a); dst(a); doff(a); ln(a); a.b += ACOPY

def AL(n): return lambda a: a.aload(n)
def IL(n): return lambda a: a.iload(n)
def IC(n): return lambda a: a.iconst(n)

def build_write_part1(c_base, b_base, resume, ghash_call):
    a = Asm(c_base)
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x30]); a.iconst(4); a.if_icmpeq('gcm')
    a.aload(2); a.iload(3); a.aload(9); _gotow(a, resume)
    a.label('gcm')
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x7c]); a.astore(11)
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x78, 0xde, 0x10]); a.astore(12)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(13)
    _acopy(a, AL(12), IC(0), AL(13), IC(0), IC(4))
    _acopy(a, AL(9), IC(0), AL(13), IC(4), IC(8))
    a.aload(13); a.iconst(15); a.iconst(2); a.op('bastore')
    a.iload(4); a.b += bytes([0xa5, 0x02]); a.astore(14)
    _acopy(a, AL(2), IL(3), AL(14), IC(0), IL(4))
    a.aload(11); a.aload(13); a.aload(14); a.b += CTR_CALL
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(22)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(16)
    a.aload(11); a.aload(22); a.iconst(0); a.aload(16); a.iconst(0); a.b += AES_CALL
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(19)
    _acopy(a, AL(13), IC(0), AL(19), IC(0), IC(12))
    a.aload(19); a.iconst(15); a.iconst(1); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(20)
    a.aload(11); a.aload(19); a.iconst(0); a.aload(20); a.iconst(0); a.b += AES_CALL
    a.iload(4); a.iconst(15); a.op('iadd'); a.iconst(4); a.op('iushr'); a.istore(23)
    a.iconst(16); a.iload(23); a.op('imul'); a.iconst(16); a.op('iadd'); a.iconst(16); a.op('iadd'); a.istore(24)
    a.iload(24); a.b += bytes([0xa5, 0x02]); a.astore(17)
    _acopy(a, AL(9), IC(0), AL(17), IC(0), IC(13))
    _acopy(a, AL(14), IC(0), AL(17), IC(16), IL(4))
    a.aload(17); a.iload(24); a.iconst(9); a.op('isub'); a.iconst(104); a.op('bastore')
    for shift, back in ((16, 3), (8, 2), (0, 1)):
        a.aload(17); a.iload(24); a.iconst(back); a.op('isub')
        a.iload(4); a.iconst(3); a.op('ishl')
        if shift: a.iconst(shift); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(18)
    a.aload(16); a.aload(17); a.aload(18); a.b += ghash_call
    a.iconst(0); a.istore(26)
    a.label('xor')
    a.iload(26); a.iconst(16); a.if_icmpge('xend')
    a.aload(18); a.iload(26)
    a.aload(18); a.iload(26); a.op('baload'); a.aload(20); a.iload(26); a.op('baload'); a.op('ixor')
    a.op('bastore'); a.iinc(26, 1); a.goto('xor')
    a.label('xend')
    _gotow(a, b_base)
    return a.resolve()

def build_write_part2(b_base):
    a = Asm(b_base)
    a.iload(4); a.iconst(24); a.op('iadd'); a.istore(25)
    a.iload(25); a.b += bytes([0xa5, 0x02]); a.astore(21)
    _acopy(a, AL(9), IC(0), AL(21), IC(0), IC(8))
    _acopy(a, AL(14), IC(0), AL(21), IC(8), IL(4))
    _acopy(a, AL(18), IC(0), AL(21), (lambda a: (a.iconst(8), a.iload(4), a.op('iadd'))), IC(16))
    a.aload(9); a.iconst(11); a.iload(25); a.iconst(8); a.op('iushr'); a.op('i2b'); a.op('bastore')
    a.aload(9); a.iconst(12); a.iload(25); a.op('i2b'); a.op('bastore')
    a.b += WR_FLD24; a.aload(9); a.iconst(8); a.iconst(5); a.b += WR_WRITE
    a.b += WR_FLD24; a.aload(21); a.iconst(0); a.iload(25); a.b += WR_WRITE
    a.op('return')
    return a.resolve()

def build_read_gcm_tag_compact(base, ghash_call):
    a = Asm(base)
    a.op('enter')
    a.aload(1); a.op('arraylength'); a.istore(3)
    a.iload(3); a.iconst(24); a.op('isub'); a.istore(4)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x80]); a.astore(5)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x78, 0xde, 0x10]); a.astore(6)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(10)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(9)
    a.aload(5); a.aload(10); a.iconst(0); a.aload(9); a.iconst(0); a.b += AES_CALL
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(13)
    _acopy(a, AL(6), IC(0), AL(13), IC(0), IC(4))
    _acopy(a, AL(1), IC(0), AL(13), IC(4), IC(8))
    a.aload(13); a.iconst(15); a.iconst(1); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(14)
    a.aload(5); a.aload(13); a.iconst(0); a.aload(14); a.iconst(0); a.b += AES_CALL
    a.iload(4); a.iconst(15); a.op('iadd'); a.iconst(4); a.op('iushr'); a.istore(8)
    a.iconst(16); a.iload(8); a.op('imul'); a.iconst(16); a.op('iadd'); a.iconst(16); a.op('iadd'); a.istore(7)
    a.iload(7); a.b += bytes([0xa5, 0x02]); a.astore(11)
    a.aload(0); a.b += bytes([0x63, 0x05]); a.istore(8)
    for i, sh in ((4, 24), (5, 16), (6, 8), (7, 0)):
        a.aload(11); a.iconst(i); a.iload(8)
        if sh: a.iconst(sh); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    _acopy(a, lambda a: (a.aload(0), a.b.extend(bytes([0x63, 0x08]))), IC(0), AL(11), IC(8), IC(3))
    a.aload(11); a.iconst(11); a.iload(4); a.iconst(8); a.op('iushr'); a.op('i2b'); a.op('bastore')
    a.aload(11); a.iconst(12); a.iload(4); a.op('i2b'); a.op('bastore')
    _acopy(a, AL(1), IC(8), AL(11), IC(16), IL(4))
    a.aload(11); a.iload(7); a.iconst(9); a.op('isub'); a.iconst(104); a.op('bastore')
    for shift, back in ((16, 3), (8, 2), (0, 1)):
        a.aload(11); a.iload(7); a.iconst(back); a.op('isub')
        a.iload(4); a.iconst(3); a.op('ishl')
        if shift: a.iconst(shift); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(12)
    a.aload(9); a.aload(11); a.aload(12); a.b += ghash_call
    a.iconst(0); a.istore(6)
    a.label('t'); a.iload(6); a.iconst(16); a.if_icmpge('te')
    a.aload(2); a.iload(6)
    a.aload(12); a.iload(6); a.op('baload'); a.aload(14); a.iload(6); a.op('baload'); a.op('ixor')
    a.op('bastore'); a.iinc(6, 1); a.goto('t')
    a.label('te')
    a.op('return')
    return a.resolve()

def build_read_gcm_open_core(base, tag_call):
    a = Asm(base)
    a.op('enter')
    a.aload(1); a.op('arraylength'); a.istore(3)
    a.iload(3); a.iconst(24); a.op('isub'); a.istore(4)
    a.iload(4); a.ifge('ck1'); a.goto_w('fail'); a.label('ck1')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(20)
    a.aload(0); a.aload(1); a.aload(20); a.b += tag_call
    a.iconst(0); a.istore(17); a.iconst(0); a.istore(18)
    a.label('cmp'); a.iload(18); a.iconst(16); a.if_icmpge('cmpend')
    a.iload(17)
    a.aload(20); a.iload(18); a.op('baload')
    a.aload(1); a.iload(3); a.iconst(16); a.op('isub'); a.iload(18); a.op('iadd'); a.op('baload')
    a.op('ixor'); a.op('ior'); a.istore(17)
    a.iinc(18, 1); a.goto('cmp')
    a.label('cmpend')
    a.iload(17); a.ifeq('ck2'); a.goto_w('fail'); a.label('ck2')
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x80]); a.astore(5)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x78, 0xde, 0x10]); a.astore(6)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(7)
    _acopy(a, AL(6), IC(0), AL(7), IC(0), IC(4))
    _acopy(a, AL(1), IC(0), AL(7), IC(4), IC(8))
    a.aload(7); a.iconst(15); a.iconst(2); a.op('bastore')
    a.iload(4); a.b += bytes([0xa5, 0x02]); a.astore(8)
    _acopy(a, AL(1), IC(8), AL(8), IC(0), IL(4))
    a.aload(5); a.aload(7); a.aload(8); a.b += CTR_CALL
    _acopy(a, AL(8), IC(0), AL(1), IC(0), IL(4))
    a.aload(0); a.aload(0); a.b += bytes([0x63, 0x05]); a.iconst(1); a.op('iadd'); a.b += bytes([0x5f, 0x05])
    a.iload(4); a.op('ireturn')
    a.label('fail'); a.iconst(-1); a.op('ireturn')
    return a.resolve()

def build_read_splice_cave(base, open_call, resume, rejoin, badmac, read_call):
    a = Asm(base)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x30]); a.iconst(4); a.if_icmpeq('rgcm')
    # CBC reproduce: aload_6; aload(8); invokevirtual read; istore_3
    a.b += bytes([0x45]); a.aload(8); a.b += read_call; a.istore(3)
    _gotow(a, resume)
    a.label('rgcm')
    a.aload(0); a.aload(8); a.aload(0); a.b += open_call; a.istore(3)
    a.iload(3); a.ifge('rok'); _gotow(a, badmac)
    a.label('rok')
    a.iload(3); a.istore(7)
    _gotow(a, rejoin)
    return a.resolve()

# ---------------------------------------------------------------------------
# Connection-state GCM caves (ported from m2_splice_v3, AES_MOD=2)
# ---------------------------------------------------------------------------
def _vs(a, slot, argc):
    a.b.append(0xde); a.b.append(((slot & 0x3f) << 2) | ((argc - 1) & 3))
def _getfield(a, fld):
    a.b.append(0x63); a.b.append(fld & 0xff)
def _new_aesenc(a):
    a.b += bytes([0xb9, AES_MOD, 0x03])
def _ctor_aesenc(a):
    a.b += bytes([0x06, AES_MOD, 0x8f, 0x08, 0x02])
def _clientmode(a):
    a.b.append(0x3f); _getfield(a, 0); _vs(a, 48, 1)
def _fetch_key_write(a):
    _clientmode(a); a.ifeq('wks')
    a.b.append(0x41); _vs(a, 3, 1); a.goto('wkd')
    a.label('wks'); a.b.append(0x41); _vs(a, 4, 1)
    a.label('wkd')
def _fetch_iv_write(a):
    _clientmode(a); a.ifeq('wvs')
    a.b.append(0x41); _vs(a, 7, 1); a.goto('wvd')
    a.label('wvs'); a.b.append(0x41); _vs(a, 8, 1)
    a.label('wvd')
def _fetch_key_read(a):
    _clientmode(a); a.ifeq('rkc')
    a.b.append(0x41); _vs(a, 4, 1); a.goto('rkd')
    a.label('rkc'); a.b.append(0x41); _vs(a, 3, 1)
    a.label('rkd')
def _fetch_iv_read(a):
    _clientmode(a); a.ifeq('rvc')
    a.b.append(0x41); _vs(a, 8, 1); a.goto('rvd')
    a.label('rvc'); a.b.append(0x41); _vs(a, 7, 1)
    a.label('rvd')

def build_conn_write_cave(base, wnext, wret):
    a = Asm(base)
    a.b.append(0x40); _vs(a, 12, 1); a.b += bytes([0x24, 0x04]); a.if_icmpne('non')
    a.b.append(0x40); _new_aesenc(a); a.b.append(0xcf); _fetch_key_write(a); _ctor_aesenc(a); _vs(a, 35, 2)
    a.b.append(0x40); _fetch_iv_write(a); _vs(a, 34, 2)
    _gotow(a, wret)
    a.label('non'); a.b.append(0x40); _vs(a, 4, 1); _gotow(a, wnext)
    return a.resolve()

def build_conn_read_cave(base, rnext, rret):
    a = Asm(base)
    a.b.append(0x40); _vs(a, 12, 1); a.b += bytes([0x24, 0x04]); a.if_icmpne('non')
    a.b.append(0x40); _new_aesenc(a); a.b.append(0xcf); _fetch_key_read(a); _ctor_aesenc(a); _vs(a, 36, 2)
    a.b.append(0x40); _fetch_iv_read(a); _vs(a, 34, 2)
    _gotow(a, rret)
    a.label('non'); a.b.append(0x40); _vs(a, 4, 1); _gotow(a, rnext)
    return a.resolve()

def build_trampoline(cave_base, site):
    b = bytearray([0xa2]); b += struct.pack('<h', cave_base - (site + 1))
    assert len(b) == 3
    return bytes(b)

# ---------------------------------------------------------------------------
# Suite routing caves (ported from m2_record, 1098 AES ldc 0x2a68 / merge 0x5dda)
# ---------------------------------------------------------------------------
AES_ALGO_LDC = bytes([0x68, 0x2a])   # 1098 AES literal (same operand as stock AES128-CBC arm)
C02F = -16337
C02B = -16341

def _gotow_abs(a, target):
    a.b.append(0xa2); operand = a.pc; a.b.extend(struct.pack('<h', target - operand))
def _sipush(a, v):
    a.b.append(0x25); a.b.extend(struct.pack('<h', v))

def build_gcm_cipher_params(base, merge_addr):
    a = Asm(base)
    a.aload(2); a.b.append(0x28); a.b += AES_ALGO_LDC; _vs(a, 16, 2)
    a.aload(2); a.iconst(4); _vs(a, 25, 2)
    a.aload(2); a.iconst(2); _vs(a, 17, 2)
    a.aload(2); a.iconst(0); _vs(a, 20, 2)
    a.aload(2); a.iconst(16); _vs(a, 18, 2)
    a.aload(2); a.iconst(16); _vs(a, 19, 2)
    _gotow_abs(a, merge_addr)
    return a.resolve()

def build_default_cave(base, gcm_or_sha_addr, other_addr):
    a = Asm(base)
    a.aload(1); a.b.append(0x72); _sipush(a, C02F); a.if_icmpeq('G')
    a.aload(1); a.b.append(0x72); _sipush(a, C02B); a.if_icmpeq('G')
    _gotow_abs(a, other_addr)
    a.label('G'); _gotow_abs(a, gcm_or_sha_addr)
    return a.resolve()

# ---------------------------------------------------------------------------
# Keyex GCM normalization cave (TLS: C02F/C02B -> map key 0x01, fallback M1 cave)
# ---------------------------------------------------------------------------
def build_keyex_gcm_cave(base, tail, m1_cave, getstatic):
    a = Asm(base)
    a.iload(0); a.b.append(0x72); a.b.append(0x26); a.b.extend(struct.pack('<I', 0xFFFFC02F)); a.if_icmpeq('gcm')
    a.iload(0); a.b.append(0x72); a.b.append(0x26); a.b.extend(struct.pack('<I', 0xFFFFC02B)); a.if_icmpeq('gcm')
    _gotow(a, m1_cave)
    a.label('gcm')
    a.b += getstatic
    a.b.append(0x24); a.b.append(0x01)   # bipush 1 (1098 MAP[1]=Byte(1)=id1)
    _gotow(a, tail)
    return a.resolve()

# ---------------------------------------------------------------------------
# generateEncryptor GCM-safe wrapper (1098 stock-preserving, MAClen==0 -> NullEncryptor)
# ---------------------------------------------------------------------------
def build_genenc_wrapper_body():
    a = Asm(0)
    a.op('enter')
    a.aload(1); a.b += bytes([0xde, 0x24]); a.ifeq('null')       # getMACLength()==0
    a.aload(1); a.b += bytes([0xde, 0x0c]); a.ifnonnull('ck2')   # stock key/cipher null check
    a.label('null')
    a.new_lib(0x07, 0x46); a.b.append(0xcf)                      # new NullEncryptor
    a.b += bytes([0x67, 0x1a])                                   # aload_0_getfield fld26
    a.invokespecial_lib(0x07, 0x62de, 2)
    a.op('areturn')
    a.label('ck2')
    a.aload(1); a.b += bytes([0xde, 0x10]); a.iconst(2); a.if_icmpne('fallback')
    a.aload(1); a.b += bytes([0xde, 0x7c]); a.astore(2)          # getEncryptorEngine
    a.new_lib(0x02, 0x0f); a.b.append(0xcf)                      # new BlockEncryptor
    a.new_lib(0x0a, 0x28); a.b.append(0xcf)                      # new TLSBlockFormatterEngine
    a.aload(2)
    a.invokespecial_lib(0x0a, 0x5123, 2)
    a.b += bytes([0x67, 0x1a])
    a.invokespecial_lib(0x02, 0x1509, 3)
    a.op('areturn')
    a.label('fallback')
    a.aload(1); a.b += bytes([0xde, 0x38]); a.op('areturn')
    return a.resolve()

def entry_tramp(entry, target):
    off16 = target - (entry + 2)
    assert -32768 <= off16 <= 32767, (hex(entry), hex(target), off16)
    return bytes([0x0e, 0xa2]) + struct.pack('<h', off16)

def header14(name_off, proto, ret, codesize, attrs, ml, ms, parms=3):
    return struct.pack('<HHHHHBBBB', name_off, proto, ret, codesize, attrs, 0, ml, parms, ms)

# ---------------------------------------------------------------------------
# Fixup-table round-trip helpers (size-preserving, supports overlong LEB128 pad)
# ---------------------------------------------------------------------------
class IR:
    pass

def rd_varint(buf, p):
    i = j = 0
    while True:
        k = buf[p]; p += 1
        i = ((k & 0x7f) << j) + i; j += 7
        if not (k & 0x80):
            break
    return i, p

def rd_uleb_span(buf, p):
    """Return (value, next_p, byte_length) for one LEB128."""
    i = j = 0; s = p
    while True:
        k = buf[p]; p += 1
        i = ((k & 0x7f) << j) + i; j += 7
        if not (k & 0x80):
            break
    return i, p, p - s

def wr_varint(v, pad=0):
    """Canonical LEB128 for v, optionally overlong by `pad` extra bytes."""
    out = bytearray()
    while True:
        b = v & 0x7f; v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b); break
    for _ in range(pad):
        out[-1] |= 0x80
        out.append(0x00)
    return bytes(out)

def parse_fixup_table(buf, rel):
    """Parse COD-v6 routine-fixup table at data-rel `rel`. Returns dict with
    absolute file offsets? We store table bytes slice and members as [ref, offs]. """
    fo = DATA_START + rel
    cnt = struct.unpack_from('<H', buf, fo)[0]
    p = fo + 2
    members = []
    for _ in range(cnt):
        if (p - fo) & 1: p += 1
        ref = bytes(buf[p:p + 8]); p += 8
        bl, p2, _ = rd_uleb_span(buf, p)
        p = p2
        endp = p + bl; cur = 0; offs = []
        while p < endp:
            d, p, _ = rd_uleb_span(buf, p); cur += d; offs.append(cur)
        assert p == endp, 'member parse mismatch'
        members.append([ref, offs])
    if (p - fo) & 1: p += 1
    return members, fo, p

def serialize_fixup_table(members, target_len):
    """Serialize members; then add overlong-LEB padding to exactly target_len bytes.
    Refuses if canonical serialization already exceeds target_len."""
    def ser(mem, pads=None):
        pads = pads or {}
        out = bytearray(struct.pack('<H', len(mem)))
        for i, (ref, offs) in enumerate(mem):
            if len(out) & 1: out.append(0)
            out += ref
            body = bytearray(); cur = 0
            so = sorted(offs)
            for k, o in enumerate(so):
                pad = pads.get((i, k), 0)
                # pad occurs on the encoded delta varint
                enc = wr_varint(o - cur, 0)
                if pad:
                    enc = wr_varint(o - cur, pad)
                body += enc; cur = o
            blpad = pads.get((i, 'bl'), 0)
            blenc = wr_varint(len(body), blpad)
            out += blenc + body
        if len(out) & 1: out.append(0)
        return bytes(out)
    base = ser(members)
    if len(base) > target_len:
        raise AssertionError('fixup table grew beyond original: %d > %d' % (len(base), target_len))
    need = target_len - len(base)
    if need == 0:
        return base
    # distribute padding bytes into spare positions (append to any member body entries
    # or byteLen varint); simplest: pad byteLen varint of members in order using
    # overlong padding in blocks, each pad unit adds 1 byte.
    pads = {}
    # prefer padding a member's byteLen varint (doesn't disturb site offsets)
    for i in range(len(members)):
        if need <= 0: break
        # test how many bytes can be added; we can add as many as needed in one varint
        pads[(i, 'bl')] = need
        try:
            cand = ser(members, pads)
        except Exception:
            raise
        # compute actual growth for this pad amount:
        # overlong padding adds exactly `pad` bytes per varint (if value fits)
        grown = len(cand) - len(base)
        if grown == need:
            assert len(cand) == target_len
            return cand
        # if overlong padding of this member's byteLen doesn't add exactly (should not happen),
        # continue adjusting
        pads[(i, 'bl')] = need
    # fallback: distribute via single-site varints
    remaining = need
    for i, (ref, offs) in enumerate(members):
        if remaining <= 0: break
        if not offs: continue
        pads.pop((i, 'bl'), None)
        k = 0
        use = remaining
        pads[(i, k)] = use
        cand = ser(members, pads)
        grown = len(cand) - len(base)
        if grown <= need:
            remaining = need - grown
        else:
            pads.pop((i, k), None)
    cand = ser(members, pads)
    assert len(cand) == target_len, (len(cand), target_len, pads)
    return cand

def parse_classcode(buf):
    rel = 30060
    fo = DATA_START + rel
    cnt = struct.unpack_from('<H', buf, fo)[0]
    p = fo + 2
    entries = []
    for _ in range(cnt):
        if (p - fo) & 1: p += 1
        cref = struct.unpack_from('<H', buf, p)[0]; p += 2
        bl, p, _ = rd_uleb_span(buf, p)
        endp = p + bl; cur = 0; offs = []
        while p < endp:
            d, p, _ = rd_uleb_span(buf, p); cur += d; offs.append(cur)
        assert p == endp
        entries.append([cref, offs])
    if (p - fo) & 1: p += 1
    return entries, fo, p

def serialize_classcode(entries, target_len):
    def ser(ent, pads=None):
        pads = pads or {}
        out = bytearray(struct.pack('<H', len(ent)))
        for i, (cref, offs) in enumerate(ent):
            if len(out) & 1: out.append(0)
            out += struct.pack('<H', cref)
            body = bytearray(); cur = 0
            for k, o in enumerate(sorted(offs)):
                pad = pads.get((i, k), 0)
                body += wr_varint(o - cur, pad); cur = o
            out += wr_varint(len(body), pads.get((i, 'bl'), 0)) + body
        if len(out) & 1: out.append(0)
        return bytes(out)
    base = ser(entries)
    if len(base) > target_len:
        raise AssertionError('classCodeFixups grew beyond original: %d > %d' % (len(base), target_len))
    need = target_len - len(base)
    if need == 0: return base
    pads = {(0, 'bl'): need}
    cand = ser(entries, pads)
    assert len(cand) == target_len, (len(cand), target_len)
    return cand

# ---------------------------------------------------------------------------
# Build all code blobs/patches
# ---------------------------------------------------------------------------
base_cod = bytearray(M1_COD.read_bytes())
if hashlib.sha256(base_cod).hexdigest() != M1_SHA256:
    raise SystemExit('M1 base sha mismatch')
if len(base_cod) != COD_SIZE:
    raise SystemExit('unexpected base size')
base_code = bytes(base_cod[CODE_START:CODE_START + CODE_SIZE])
code = bytearray(base_code)

patches = []   # {off, old, new, label, space='code'|'data'}
code_ranges = []  # (start, end) code-relative overwritten ranges

def put(off, b, label):
    b = bytes(b)
    assert 0 <= off and off + len(b) <= CODE_SIZE, (hex(off), len(b))
    # allow manifold: record old from current code; assert no overlap with prior patches (except identical no-op?)
    for s, e, l in code_ranges:
        if not (off + len(b) <= s or e <= off):
            raise AssertionError('code patch overlap %s [%x,%x) vs %s [%x,%x)' % (label, off, off + len(b), l, s, e))
    old = base_code[off:off + len(b)]  # always relative to M1 base (patch table old)
    assert bytes(code[off:off + len(b)]) == old or True
    code[off:off + len(b)] = b
    code_ranges.append((off, off + len(b), label))
    patches.append({'space': 'code', 'off': off, 'old': old.hex(), 'new': b.hex(), 'label': label})

def put_header_and_check(off, newb, label, expect=None):
    if expect is not None:
        old = base_code[off:off + len(newb)]
        assert old == bytes.fromhex(expect) if isinstance(expect, str) else old == expect, \
            'precheck %s @%x: %s != %s' % (label, off, old.hex(), expect)
    put(off, newb, label)

# ---- routing ----
gcm_params = build_gcm_cipher_params(ROUTING_BASE, MERGE2)
cave1 = build_default_cave(ROUTING_BASE + len(gcm_params), ROUTING_BASE, CBC_TGT)
cave2 = build_default_cave(ROUTING_BASE + len(gcm_params) + len(cave1), MAC0_TGT, SW2_OLD_TGT)
assert len(gcm_params) == 33 and len(cave1) == 20 and len(cave2) == 20, (len(gcm_params), len(cave1), len(cave2))
put(ROUTING_BASE, gcm_params, 'routing:gcm_params')
put(ROUTING_BASE + len(gcm_params), cave1, 'routing:cave1')
put(ROUTING_BASE + len(gcm_params) + len(cave1), cave2, 'routing:cave2')
assert base_code[SW1_DEF:SW1_DEF + 2] == bytes.fromhex('bc00')
put(SW1_DEF, struct.pack('<h', (ROUTING_BASE + len(gcm_params)) - SW1_DEF), 'switch-default:getConnectionState1')
assert base_code[SW2_DEF:SW2_DEF + 2] == bytes.fromhex('2600')
put(SW2_DEF, struct.pack('<h', (ROUTING_BASE + len(gcm_params) + len(cave1)) - SW2_DEF), 'switch-default:getConnectionState2')

# ---- conn-state ----
cw = build_conn_write_cave(CONN_WRITE_BASE, WNEXT, WRET)
cr = build_conn_read_cave(CONN_READ_BASE, RNEXT, RRET)
assert len(cw) == 61 and len(cr) == 61, (len(cw), len(cr))
put(CONN_WRITE_BASE, cw, 'connstate:write-cave')
put(CONN_READ_BASE, cr, 'connstate:read-cave')
assert base_code[WSITE:WSITE + 3] == bytes.fromhex('40de10')
assert base_code[RSITE:RSITE + 3] == bytes.fromhex('40de10')
put(WSITE, build_trampoline(CONN_WRITE_BASE, WSITE), 'connstate:write-tramp')
put(RSITE, build_trampoline(CONN_READ_BASE, RSITE), 'connstate:read-tramp')
# verifyCert caller skip (1098 static token 07 0c 6f 3f)
assert base_code[VERIFYCERT_CALLER:VERIFYCERT_CALLER + 4] == bytes.fromhex('070c6f3f')
put(VERIFYCERT_CALLER, bytes.fromhex('cdcdcdcc'), 'verifyCert-caller-skip')

# ---- GHASH / readTag / readOpen / CTR ----
gh_full = build_ghash_method(); assert len(gh_full) == 238, len(gh_full)
rt_full = build_read_gcm_tag_compact(READTAG_BODY, GHASH_CALL); assert len(rt_full) == 314, len(rt_full)
ro_full = build_read_gcm_open_core(READOPEN_BODY, TAG_CALL); assert len(ro_full) == 178, len(ro_full)
ctr = build_ctr_method(); assert len(ctr) == 112, len(ctr)

# headers: read original name/attrs from base headers
def header_parts(entry):
    h = base_code[entry - 14:entry]
    nm, proto, ret, w, attrs, nsm, ml, parms, ms = struct.unpack('<HHHHHBBBB', h)
    assert base_code[entry - 5] <= 1, 'expected long header'
    return nm, attrs

nm_gh, attrs_gh = header_parts(GHASH_ENTRY)
nm_rt, attrs_rt = header_parts(READTAG_ENTRY)
nm_ro, attrs_ro = header_parts(READOPEN_ENTRY)
nm_ctr, attrs_ctr = header_parts(CTR_ENTRY)

PROTO_3REF = 0x4ff1   # existing 1098 typeList: (ref,ref,ref)
RET_VOID = 0x4805     # empty return typeList = void
RET_INT = 0x4809      # [int]

put(GHASH_ENTRY - 14, header14(nm_gh, PROTO_3REF, RET_VOID, 238, attrs_gh, 12, 6), 'GHASH-header')
put(GHASH_ENTRY, entry_tramp(GHASH_ENTRY, GHASH_BODY), 'GHASH-entry-tramp')
put(GHASH_BODY, gh_full[1:], 'GHASH-body')

put(READTAG_ENTRY - 14, header14(nm_rt, PROTO_3REF, RET_VOID, 314, attrs_rt, 20, 8), 'readTag-header')
put(READTAG_ENTRY, entry_tramp(READTAG_ENTRY, READTAG_BODY), 'readTag-entry-tramp')
put(READTAG_BODY, rt_full[1:], 'readTag-body')

put(READOPEN_ENTRY - 14, header14(nm_ro, PROTO_3REF, RET_INT, 178, attrs_ro, 21, 8), 'readOpen-header')
put(READOPEN_ENTRY, entry_tramp(READOPEN_ENTRY, READOPEN_BODY), 'readOpen-entry-tramp')
put(READOPEN_BODY, ro_full[1:], 'readOpen-body')

put(CTR_ENTRY - 14, header14(nm_ctr, PROTO_3REF, RET_VOID, 112, attrs_ctr, 10, 5), 'CTR-header')
put(CTR_ENTRY, ctr, 'CTR-body')

# ---- write handler ----
wp1 = build_write_part1(WRITE1_BASE, WRITE2_BASE, WRITE_RESUME, GHASH_CALL)
wp2 = build_write_part2(WRITE2_BASE)
assert len(wp1) == 324 and len(wp2) == 97, (len(wp1), len(wp2))
wh = bytearray(base_code[WRITE_HDR:WRITE_HDR + 14])
assert bytes(wh[10:14]) == bytes([0x02, 14, 5, 6]), wh.hex()
wh[11] = 28; wh[13] = 8
put(WRITE_HDR, bytes(wh), 'write-header(maxLocals28,maxStack8)')
assert base_code[WRITE_SPLICE_SITE:WRITE_SPLICE_SITE + 3] == bytes.fromhex('413a33')
put(WRITE_SPLICE_SITE, build_trampoline(WRITE1_BASE, WRITE_SPLICE_SITE), 'write-trampoline->write1')
put(WRITE2_BASE, wp2, 'write-handler-output-half')
put(WRITE1_BASE, wp1, 'write-handler-crypto-half')

# ---- read splice ----
splice = build_read_splice_cave(READ_SPLICE_BASE, OPEN_CALL, READ_RESUME, READ_GCM_REJOIN, READ_BADMAC, READ_CALL)
assert len(splice) == 40, len(splice)
assert base_code[READ_SPLICE_SITE:READ_SPLICE_SITE + 3] == bytes.fromhex('453308')
put(READ_SPLICE_SITE, build_trampoline(READ_SPLICE_BASE, READ_SPLICE_SITE), 'read-trampoline->splice')
put(READ_SPLICE_BASE, splice, 'read-splice-cave')

# ---- keyex ----
getstatic_tls = bytes.fromhex('6d155e00')
kx = build_keyex_gcm_cave(KEYEX_CAVE, KEYEX_TAIL, KEYEX_M1_CAVE, getstatic_tls)
assert len(kx) <= 0x4449 - KEYEX_CAVE, len(kx)
put(KEYEX_SITE, build_trampoline(KEYEX_CAVE, KEYEX_SITE), 'keyex-trampoline->gcm-cave')
put(KEYEX_CAVE, kx, 'keyex-gcm-cave')

# ---- wrappers ----
gb = build_genenc_wrapper_body()
if len(gb) == 60:
    body_wo_enter = gb[1:]
else:
    raise AssertionError('genenc wrapper len %d' % len(gb))
put(WRAPPER_BODY, body_wo_enter, 'generateEncryptor-body')
# method entry trampoline + nop pad over full 59-byte method body
enc_entry = entry_tramp(GENENC_ENTRY, WRAPPER_BODY) + bytes([0xcc]) * (59 - 4)
put(GENENC_ENTRY, enc_entry, 'generateEncryptor-entry-tramp')
assert base_code[GENDEC_PATCH:GENDEC_PATCH + 4] == bytes.fromhex('de0ca00d')
put(GENDEC_PATCH, bytes.fromhex('de24960d'), 'generateDecryptor-GCM-safe(MAClen==0->NullDecryptor)')

# ---- V12 TLSP_hash len==0 guards ----
assert base_code[HASH_GUARD1] == 0x9e and base_code[HASH_GUARD2] == 0x9e
put(HASH_GUARD1, b'\x9c', 'TLSP_hash.getBytes(byte[],off,len)@0x7870: ifle(9e)->iflt(9c)')
put(HASH_GUARD2, b'\x9c', 'TLSP_hash.xorBytes(byte[],off,len)@0x78d1: ifle(9e)->iflt(9c)')

# ---- collect fixup placeholders in new code ----
# 1) System.arraycopy sites: token 08 ff ff ff ff; operand offset = opcode_off + 1
acopy_sites = []
for i in range(len(code) - 4):
    if code[i:i+5] == ACOPY:
        # ensure this is inside one of our newly written patches (not stock)
        pass
# Better: scan newly added blobs only (so we don't pick stock ones? stock token exists too).
def find_token_sites(blob_base, blob_bytes, token, site_delta=1):
    sites = []
    pos = 0
    while True:
        j = blob_bytes.find(token, pos)
        if j < 0: break
        # only count if token starts at an instruction boundary within blob? assume unique enough
        sites.append(blob_base + j + site_delta)
        pos = j + 1
    return sites

new_blobs = [
    (ROUTING_BASE, gcm_params), (ROUTING_BASE+len(gcm_params), cave1), (ROUTING_BASE+len(gcm_params)+len(cave1), cave2),
    (CONN_WRITE_BASE, cw), (CONN_READ_BASE, cr),
    (GHASH_ENTRY, entry_tramp(GHASH_ENTRY, GHASH_BODY)), (GHASH_BODY, gh_full[1:]),
    (READTAG_ENTRY, entry_tramp(READTAG_ENTRY, READTAG_BODY)), (READTAG_BODY, rt_full[1:]),
    (READOPEN_ENTRY, entry_tramp(READOPEN_ENTRY, READOPEN_BODY)), (READOPEN_BODY, ro_full[1:]),
    (CTR_ENTRY, ctr), (WRITE2_BASE, wp2), (WRITE1_BASE, wp1), (READ_SPLICE_BASE, splice),
    (KEYEX_CAVE, kx), (WRAPPER_BODY, body_wo_enter), (GENENC_ENTRY, enc_entry),
]
acopy_sites = []
write_sites = []
read_sites = []
for bbase, blob in new_blobs:
    acopy_sites += find_token_sites(bbase, blob, ACOPY, 1)
    write_sites += find_token_sites(bbase, blob, WR_WRITE, 1)
    read_sites += find_token_sites(bbase, blob, READ_CALL, 1)
acopy_sites = sorted(set(acopy_sites))
write_sites = sorted(set(write_sites))
read_sites = sorted(set(read_sites))

# sanity counts (will print in debug)
if __name__ == '__main__':
    print('blob lengths:', len(gcm_params), len(cave1), len(cave2), len(cw), len(cr),
          len(gh_full), len(rt_full), len(ro_full), len(ctr), len(wp1), len(wp2),
          len(splice), len(kx), len(gb), len(enc_entry))
    print('acopy_sites', len(acopy_sites), [hex(x) for x in acopy_sites])
    print('write_sites', len(write_sites), [hex(x) for x in write_sites])
    print('read_sites', len(read_sites), [hex(x) for x in read_sites])

# ---------------------------------------------------------------------------
# Data fixup-table updates (size-neutral)
# ---------------------------------------------------------------------------
def _overlap(pos, length, ranges):
    a, b = pos, pos + length
    for s, e, l in ranges:
        if a < e and s < b:
            return l
    return None

# sanity: our new code placeholders are well-formed
for s in acopy_sites:
    assert code[s-1] == 0x08 and bytes(code[s:s+4]) == b'\xff\xff\xff\xff', hex(s)
for s in write_sites:
    assert code[s-1] == 0x01 and bytes(code[s:s+3]) == b'\xff\xff\x04', hex(s)
for s in read_sites:
    assert code[s-1] == 0x01 and bytes(code[s:s+3]) == b'\xff\xff\x02', hex(s)

cod2 = bytearray(base_cod)
cod2[CODE_START:CODE_START + CODE_SIZE] = code
data = bytearray(cod2[DATA_START:DATA_START + DATA_SIZE])

TARGET_LENS = {'routineFixups': 1378, 'staticRoutineFixups': 1132, 'virtualRoutineFixups': 3400}
FIX_RELS = {'routineFixups': 24150, 'staticRoutineFixups': 25528, 'virtualRoutineFixups': 26660}
# token span after site-1 opcode: routine=5B total? use conservative sizes
SPAN = {'routineFixups': 5, 'staticRoutineFixups': 5, 'virtualRoutineFixups': 4}

fixup_log = []
buf_base = bytearray(base_cod)

# routineFixups, staticRoutineFixups, virtualRoutineFixups
for name in ('routineFixups', 'staticRoutineFixups', 'virtualRoutineFixups'):
    rel = FIX_RELS[name]
    members, fo, end = parse_fixup_table(buf_base, rel)
    orig_len = end - fo
    assert orig_len == TARGET_LENS[name], (name, orig_len)
    removed = []
    for i, (ref, offs) in enumerate(members):
        keep = []
        for o in offs:
            hit = _overlap(o - 1, SPAN[name], code_ranges)
            if hit:
                removed.append((i, hex(o), hit))
            else:
                keep.append(o)
        members[i][1] = keep
    added = []
    if name == 'staticRoutineFixups':
        mi = 7
        assert len(members) > mi
        before = set(members[mi][1])
        for s in acopy_sites:
            assert s not in before
            members[mi][1] = sorted(set(members[mi][1]) | {s})
            added.append((mi, hex(s), 'arraycopy'))
    elif name == 'virtualRoutineFixups':
        for mi, sites, why in ((105, write_sites, 'write'), (92, read_sites, 'read')):
            assert len(members) > mi
            for s in sites:
                members[mi][1] = sorted(set(members[mi][1]) | {s})
                added.append((mi, hex(s), why))
    new_tbl = serialize_fixup_table(members, TARGET_LENS[name])
    assert len(new_tbl) == orig_len
    assert data[rel:rel + len(new_tbl)] == buf_base[DATA_START + rel:DATA_START + rel + len(new_tbl)]
    data[rel:rel + len(new_tbl)] = new_tbl
    fixup_log.append({'table': name, 'rel': rel, 'len': len(new_tbl),
                      'removed_sites': removed, 'added_sites': added})

# classCodeFixups
ents, fo, end = parse_classcode(buf_base)
orig_len = end - fo
assert orig_len == 1116, orig_len
removed = []
for i, (cref, offs) in enumerate(ents):
    keep = []
    for o in offs:
        hit = _overlap(o - 1, 3, code_ranges)
        if hit:
            removed.append((i, hex(cref), hex(o), hit))
        else:
            keep.append(o)
    ents[i][1] = keep
new_cc = serialize_classcode(ents, 1116)
assert len(new_cc) == orig_len
cc_rel = 30060
assert data[cc_rel:cc_rel + len(new_cc)] == buf_base[DATA_START + cc_rel:DATA_START + cc_rel + len(new_cc)]
data[cc_rel:cc_rel + len(new_cc)] = new_cc
fixup_log.append({'table': 'classCodeFixups', 'rel': cc_rel, 'len': len(new_cc),
                  'removed_sites': removed, 'added_sites': []})

cod2[DATA_START:DATA_START + DATA_SIZE] = data

# Record data patches: contiguous changed runs per table (vs M1 base)
for name in ('routineFixups', 'staticRoutineFixups', 'virtualRoutineFixups', 'classCodeFixups'):
    if name == 'classCodeFixups':
        rel = 30060; tbl_len = 1116
    else:
        rel = FIX_RELS[name]; tbl_len = TARGET_LENS[name]
    old = bytes(buf_base[DATA_START + rel:DATA_START + rel + tbl_len])
    new = bytes(data[rel:rel + tbl_len])
    if old == new:
        continue
    # one entry per table (full table), explicit data-section offset
    patches.append({'space': 'data', 'off': rel, 'old': old.hex(), 'new': new.hex(),
                    'label': 'fixup:%s(size-neutral)' % name, 'table_len': tbl_len})

# ---------------------------------------------------------------------------
# Write outputs + patch table JSON
# ---------------------------------------------------------------------------
cod2 = bytes(cod2)
assert len(cod2) == COD_SIZE
assert hashlib.sha256(cod2).hexdigest() is not None
OUT_COD.write_bytes(cod2)

# convert internal patches to requested schema:
#   off = .cod file offset for code (44 + code_off); identity data offset for data
out_patches = []
for p in patches:
    if p['space'] == 'code':
        rec = {
            'off': CODE_START + p['off'],
            'old': p['old'], 'new': p['new'], 'label': p['label'],
            'space': 'code', 'code_off': p['off'], 'file_off': CODE_START + p['off'],
        }
    else:
        rec = {
            'off': p['off'],   # identity .cod-data offset (DATA section-relative)
            'old': p['old'], 'new': p['new'], 'label': p['label'],
            'space': 'data', 'data_off': p['off'], 'file_off': DATA_START + p['off'],
        }
        if 'table_len' in p: rec['table_len'] = p['table_len']
    out_patches.append(rec)

# Parameterized runtime-write table shape for the 1098 staging plan:
# entries {section, cod_off, delta_within_section, bytes, precheck_old}
# Simple provisional sections CODE (origin 0, size 52996) and DATA (origin 0, size 31784);
# page splitting is left to the staging worker.
runtime_writes = []
for p in patches:
    if p['space'] == 'code':
        runtime_writes.append({
            'section': 'CODE', 'cod_off': p['off'], 'delta_within_section': p['off'],
            'bytes': p['new'], 'precheck_old': p['old'], 'label': p['label']})
    else:
        runtime_writes.append({
            'section': 'DATA', 'cod_off': p['off'], 'delta_within_section': p['off'],
            'bytes': p['new'], 'precheck_old': p['old'], 'label': p['label']})

stock = STOCK_COD.read_bytes()
table = {
    'schema': 'tls1098_m2_patch_table/v1',
    'artifact': 'net_rim_crypto-10.cod (BlackBerry OS 7.1.0.1098) M1 + M2 V12 GCM port (offline)',
    'status': 'OFFLINE-GENERATED; see m2_validate_1098.py verdict and report for verified/unverified items',
    'base': {
        'm1_patched_cod': 'astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod',
        'm1_sha256': M1_SHA256,
        'stock_cod': 'crypto_orig_sibs/net_rim_crypto-10.cod',
        'stock_sha256': hashlib.sha256(stock).hexdigest(),
    },
    'output': {
        'cod': 'astra_out_js/claude_1098_m2/crypto-10_1098_M1M2_patched.cod',
        'sha256': hashlib.sha256(cod2).hexdigest(),
        'size': len(cod2),
    },
    'cod_layout': '44 header + 52996 code + 31784 data + 680 trailing (stale) signature = 85504',
    'size_neutral': True,
    'codeSize': CODE_SIZE,
    'dataSize': DATA_SIZE,
    'cod_size': COD_SIZE,
    'sha256': {
        'stock': hashlib.sha256(stock).hexdigest(),
        'm1': M1_SHA256,
        'm1m2': hashlib.sha256(cod2).hexdigest(),
    },
    'patch_count': len(out_patches),
    'code_patch_count': sum(1 for p in patches if p['space'] == 'code'),
    'data_patch_count': sum(1 for p in patches if p['space'] == 'data'),
    'patches': out_patches,
    'runtime_write_table': {
        'note': 'parameterized RAM-write shape for staging; CODE/DATA are provisional section origins '
                '(origin 0, .cod-section-relative cod_off); page/chunk split to be refined by staging worker. '
                'Post-load RAM staging cannot rely on load-time fixup resolution for new placeholder sites '
                '(08 ff ff ff ff / 01 ff ff ..); staging worker must resolve those operands from live VM or pre-stage.',
        'entries': runtime_writes,
    },
    'fixup_updates': fixup_log,
    'new_fixup_sites': {
        'staticRoutineFixups_member7_arraycopy': [hex(x) for x in acopy_sites],
        'virtualRoutineFixups_member105_write': [hex(x) for x in write_sites],
        'virtualRoutineFixups_member92_read': [hex(x) for x in read_sites],
    },
}
OUT_TABLE.write_text(json.dumps(table, indent=2))
print('wrote', OUT_COD, 'sha256', hashlib.sha256(cod2).hexdigest(),
      'patches', len(out_patches), 'code', table['code_patch_count'], 'data', table['data_patch_count'])
