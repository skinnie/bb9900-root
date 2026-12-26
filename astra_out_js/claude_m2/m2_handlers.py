"""
M2 GCM record handlers (342). Inline P5 caves spliced into SSLRecordProtocol.write/read,
operating in the host method's frame (Main's "inline via P5 record-method trampoline"
option, so the 3-arg static contract does not apply). They call the byte-final crypto
methods: CTR @0x2790 via `07 0d 90 27`, GHASH @0x5130 via `07 12 30 51`, and AES block
encrypt via `04 03 e6 06 05`.

PROVEN TOKENS harvested from write @0x5d15's own tail (so the handler reuses sequences
the live method already uses, not guesses):
  arraycopy(src,srcoff,dst,dstoff,len) = 08 1a 52 34 a6   (invokestatic_lib, 5 args)
  this.fld24.write(buf,off,len)        = 67 18 ; <3 args> ; 01 05 00 04
  AES engine.encrypt(in,inoff,out,outoff) = 04 03 e6 06 05 (invokenonvirtual_lib, parm5)
  vtable short: getEncryptorEngine s31 = de 7c ; getIV s30 = de 78 ; getData s4 = de 10
  (selbyte = (slot<<2)|(argc-1); write uses fld28=_currentWrite conn state, getfield 0x1c)

STATUS: static-checked (decode + stack/CF + branch reach) and the transform MATH is
validated separately (m2_validate test_tls_record). The integrated stream/buffer path is
NOT execution-validatable offline -> DEVICE LOOP REQUIRED to confirm field/stream wiring.
Residual device-verify points are listed in build_gcm_write_cave()'s docstring.
"""
import struct
from m2_bbvm import Asm

WRITE_SPLICE = 0x5df9           # overwrite 3 bytes (41 3a 33) with goto_w; orphan 0x5dfc(09)
WRITE_SPLICE_RESUME = 0x5dfd    # CBC path rejoins here (bipush 13 ...)
WRITE_CAVE = 0x54be             # findDHKeyPair region (331B), same P5 page as 0x5df9
CTR_CALL  = bytes([0x07, 0x0d, 0x90, 0x27])   # ctr(engine,cb,data)  class13 rout 0x2790
GHASH_CALL = bytes([0x07, 0x12, 0x30, 0x51])  # ghash(H,data,out)    class18 rout 0x5130
AES_CALL  = bytes([0x04, 0x03, 0xe6, 0x06, 0x05])
ACOPY     = bytes([0x08, 0x1a, 0x52, 0x34, 0xa6])
WR_FLD24  = bytes([0x67, 0x18])               # aload_0_getfield _output(fld24)
WR_WRITE  = bytes([0x01, 0x05, 0x00, 0x04])   # invokevirtual write, argc4


def _gotow(a, target):
    a.b.append(0xa2); op = a.pc; a.b += struct.pack('<h', target - op)

def _acopy(a, src, soff, dst, doff, ln):
    # src/dst are (kind,val): ('a',local) aload / ('i',const); soff/doff/ln emit helpers
    src(a); soff(a); dst(a); doff(a); ln(a); a.b += ACOPY

def AL(n):  return lambda a: a.aload(n)
def IL(n):  return lambda a: a.iload(n)
def IC(n):  return lambda a: a.iconst(n)


REGION_C = 0x54be   # findDHKeyPair body, 332B  -> write crypto half
REGION_B = 0x539d   # checkForDH body, 228B     -> write output half


def build_write_part1(c_base=REGION_C, b_base=REGION_B, ghash_call=None):
    """Write handler crypto half (Region C @0x54be). Inline in write's frame.
    Entry test (GCM?), CBC-reproduce path, build cb/ct via CTR, H, E(J0), ghashIn,
    S via GHASH, tag=S^E(J0). Ends: goto_w b_base (stack empty after tag loop).
    Leaves for part2: l9=buf(AAD+hdr), l14=ct, l18=S(tag), l4=len."""
    a = Asm(c_base)
    ghash_call = ghash_call or GHASH_CALL
    # entry: this.fld28.getIVLength()==4 ?  (getIVLength slot12 = de30)
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x30]); a.iconst(4); a.if_icmpeq('gcm')
    # CBC path: reproduce original 0x5df9 (aload_2;iload_3;aload_9) and rejoin 0x5dfd
    a.aload(2); a.iload(3); a.aload(9); _gotow(a, WRITE_SPLICE_RESUME)
    a.label('gcm')
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x7c]); a.astore(11)          # eng
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x78, 0xde, 0x10]); a.astore(12)  # iv4
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(13)                    # cb
    _acopy(a, AL(12), IC(0), AL(13), IC(0), IC(4))
    _acopy(a, AL(9), IC(0), AL(13), IC(4), IC(8))
    a.aload(13); a.iconst(15); a.iconst(2); a.op('bastore')
    a.iload(4); a.b += bytes([0xa5, 0x02]); a.astore(14)                      # ct
    _acopy(a, AL(2), IL(3), AL(14), IC(0), IL(4))
    a.aload(11); a.aload(13); a.aload(14); a.b += CTR_CALL                    # ctr
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(22)                    # z16
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(16)                    # H
    a.aload(11); a.aload(22); a.iconst(0); a.aload(16); a.iconst(0); a.b += AES_CALL
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(19)                    # j0 = copy cb
    _acopy(a, AL(13), IC(0), AL(19), IC(0), IC(12))  # copy IV4||seq8 only; keep j0[12..14]=0, [15]=1
    a.aload(19); a.iconst(15); a.iconst(1); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(20)                    # ej0
    a.aload(11); a.aload(19); a.iconst(0); a.aload(20); a.iconst(0); a.b += AES_CALL
    a.iload(4); a.iconst(15); a.op('iadd'); a.iconst(4); a.op('iushr'); a.istore(23)  # nblk
    a.iconst(16); a.iload(23); a.op('imul'); a.iconst(16); a.op('iadd'); a.iconst(16); a.op('iadd'); a.istore(24)  # ghlen
    a.iload(24); a.b += bytes([0xa5, 0x02]); a.astore(17)                     # ghIn
    _acopy(a, AL(9), IC(0), AL(17), IC(0), IC(13))
    _acopy(a, AL(14), IC(0), AL(17), IC(16), IL(4))
    a.aload(17); a.iload(24); a.iconst(9); a.op('isub'); a.iconst(104); a.op('bastore')
    for shift, back in ((16, 3), (8, 2), (0, 1)):
        a.aload(17); a.iload(24); a.iconst(back); a.op('isub')
        a.iload(4); a.iconst(3); a.op('ishl')
        if shift: a.iconst(shift); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(18)                    # S
    a.aload(16); a.aload(17); a.aload(18); a.b += ghash_call
    a.iconst(0); a.istore(26)                                                 # tag xor
    a.label('xor')
    a.iload(26); a.iconst(16); a.if_icmpge('xend')
    a.aload(18); a.iload(26)
    a.aload(18); a.iload(26); a.op('baload'); a.aload(20); a.iload(26); a.op('baload'); a.op('ixor')
    a.op('bastore'); a.iinc(26, 1); a.goto('xor')
    a.label('xend')
    _gotow(a, b_base)                                                         # -> part2
    return a.resolve()


def build_write_part2(b_base=REGION_B):
    """Write handler output half (Region B @0x539d). out=seq8|ct|tag; record len;
    this.fld24.write(buf,8,5) header; this.fld24.write(out,0,len+24) body; return."""
    a = Asm(b_base)
    a.iload(4); a.iconst(24); a.op('iadd'); a.istore(25)                      # outlen
    a.iload(25); a.b += bytes([0xa5, 0x02]); a.astore(21)                     # out
    _acopy(a, AL(9), IC(0), AL(21), IC(0), IC(8))
    _acopy(a, AL(14), IC(0), AL(21), IC(8), IL(4))
    _acopy(a, AL(18), IC(0), AL(21), (lambda a: (a.iconst(8), a.iload(4), a.op('iadd'))), IC(16))
    a.aload(9); a.iconst(11); a.iload(25); a.iconst(8); a.op('iushr'); a.op('i2b'); a.op('bastore')
    a.aload(9); a.iconst(12); a.iload(25); a.op('i2b'); a.op('bastore')
    a.b += WR_FLD24; a.aload(9); a.iconst(8); a.iconst(5); a.b += WR_WRITE
    a.b += WR_FLD24; a.aload(21); a.iconst(0); a.iload(25); a.b += WR_WRITE
    a.op('return')
    return a.resolve()


def build_gcm_write_cave(cave_base=WRITE_CAVE):
    """GCM write seal, inline in write(type=l1, data=l2, off=l3, len=l4)'s frame.
    Entry tests GCM (IVLength==4); CBC path reproduces the 3 overwritten insns and
    goto_w back to 0x5dfd. GCM path builds the record and returns.
    Free locals (write maxLocals bumped to 28): 11 eng,12 iv4,13 cb,14 ct,16 H,17 ghIn,
    18 S,19 j0,20 ej0,21 out,22 z16,23 nblk,24 ghlen,25 outlen,26 k.
    DEVICE-VERIFY RESIDUALS: (a) engine/IV read from fld28(_currentWrite) slots 31/30/4
    as write itself does — confirm the GCM engine was installed there by the conn-state
    cave; (b) explicit_nonce = buf[0..7] (seq8) matches peer expectation; (c) MAC length
    reported 0 for GCM so no MAC bytes reserved; (d) fld24.write(buf,8,5) emits the 5-byte
    record header with buf[11,12]=be16(len+24)."""
    a = Asm(cave_base)
    # --- entry test: this.fld28.getIVLength()==4 ? ---  getIVLength = slot12 -> de30
    a.aload(0); a.b += bytes([0x63, 0x1c])          # getfield fld28 (_currentWrite)
    a.b += bytes([0xde, 0x30])                       # invokevirtual_short getIVLength (slot12)
    a.iconst(4); a.if_icmpeq('gcm')
    # --- CBC path: reproduce original aload_2; iload_3; aload_9; back to 0x5dfd ---
    a.aload(2); a.iload(3); a.aload(9); _gotow(a, WRITE_SPLICE_RESUME)
    a.label('gcm')
    # eng = this.fld28.getEncryptorEngine(s31=de7c)
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x7c]); a.astore(11)
    # iv4 = this.fld28.getIV(s30=de78).getData(s4=de10)
    a.aload(0); a.b += bytes([0x63, 0x1c, 0xde, 0x78, 0xde, 0x10]); a.astore(12)
    # cb = new byte[16]; cb[0..3]=iv4; cb[4..11]=buf[0..7]; cb[15]=2
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(13)
    _acopy(a, AL(12), IC(0), AL(13), IC(0), IC(4))
    _acopy(a, AL(9), IC(0), AL(13), IC(4), IC(8))
    a.aload(13); a.iconst(15); a.iconst(2); a.op('bastore')
    # ct = new byte[len]; arraycopy(data,off,ct,0,len)
    a.iload(4); a.b += bytes([0xa5, 0x02]); a.astore(14)
    _acopy(a, AL(2), IL(3), AL(14), IC(0), IL(4))
    # ctr(eng, cb, ct)
    a.aload(11); a.aload(13); a.aload(14); a.b += CTR_CALL
    # H = AES(0^16): z16=new[16]; H=new[16]; eng.encrypt(z16,0,H,0)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(22)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(16)
    a.aload(11); a.aload(22); a.iconst(0); a.aload(16); a.iconst(0); a.b += AES_CALL
    # j0 = copy of cb (same nonce||ctr prefix), then j0[15]=1 ; ej0=AES(j0)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(19)
    _acopy(a, AL(13), IC(0), AL(19), IC(0), IC(12))  # copy IV4||seq8 only; keep j0[12..14]=0, [15]=1
    a.aload(19); a.iconst(15); a.iconst(1); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(20)
    a.aload(11); a.aload(19); a.iconst(0); a.aload(20); a.iconst(0); a.b += AES_CALL
    # nblk=(len+15)>>4 ; ghlen = 32 + nblk*16
    a.iload(4); a.iconst(15); a.op('iadd'); a.iconst(4); a.op('iushr'); a.istore(23)
    a.iconst(16); a.iload(23); a.op('imul'); a.iconst(16); a.op('iadd'); a.iconst(16); a.op('iadd'); a.istore(24)
    # ghIn = new byte[ghlen] ; ghIn[0..12]=buf[0..12] ; ghIn[16..16+len]=ct
    a.iload(24); a.b += bytes([0xa5, 0x02]); a.astore(17)
    _acopy(a, AL(9), IC(0), AL(17), IC(0), IC(13))
    _acopy(a, AL(14), IC(0), AL(17), IC(16), IL(4))
    # lenblock: ghIn[ghlen-9]=104 (AAD bits) ; be32(len*8) -> ghIn[ghlen-4..ghlen-1]
    a.aload(17); a.iload(24); a.iconst(9); a.op('isub'); a.iconst(104); a.op('bastore')
    # TLS record len <= 2^14, so ctbits=len*8 < 2^17 -> only bytes [ghlen-3..ghlen-1]
    # can be nonzero; [ghlen-4] stays 0 from newarray. Write the low 3 bytes.
    for shift, back in ((16, 3), (8, 2), (0, 1)):
        a.aload(17); a.iload(24); a.iconst(back); a.op('isub')
        a.iload(4); a.iconst(3); a.op('ishl')
        if shift:
            a.iconst(shift); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    # S = new[16] ; ghash(H, ghIn, S)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(18)
    a.aload(16); a.aload(17); a.aload(18); a.b += GHASH_CALL
    # tag: S[k] ^= ej0[k], k=0..15
    a.iconst(0); a.istore(26)
    a.label('xor')
    a.iload(26); a.iconst(16); a.if_icmpge('xend')
    a.aload(18); a.iload(26)
    a.aload(18); a.iload(26); a.op('baload'); a.aload(20); a.iload(26); a.op('baload'); a.op('ixor')
    a.op('bastore'); a.iinc(26, 1); a.goto('xor')
    a.label('xend')
    # outlen = len + 24 ; out = new[outlen] ; out[0..7]=buf[0..7] ; out[8..]=ct ; out[8+len..]=S
    a.iload(4); a.iconst(24); a.op('iadd'); a.istore(25)
    a.iload(25); a.b += bytes([0xa5, 0x02]); a.astore(21)
    _acopy(a, AL(9), IC(0), AL(21), IC(0), IC(8))
    _acopy(a, AL(14), IC(0), AL(21), IC(8), IL(4))
    _acopy(a, AL(18), IC(0), AL(21), (lambda a: (a.iconst(8), a.iload(4), a.op('iadd'))), IC(16))
    # record header length buf[11,12] = be16(outlen)
    a.aload(9); a.iconst(11); a.iload(25); a.iconst(8); a.op('iushr'); a.op('i2b'); a.op('bastore')
    a.aload(9); a.iconst(12); a.iload(25); a.op('i2b'); a.op('bastore')
    # this.fld24.write(buf,8,5) header ; this.fld24.write(out,0,outlen) body
    # WR_FLD24 (67 18) = aload_0_getfield _output(fld24), a complete instruction.
    a.b += WR_FLD24; a.aload(9); a.iconst(8); a.iconst(5); a.b += WR_WRITE
    a.b += WR_FLD24; a.aload(21); a.iconst(0); a.iload(25); a.b += WR_WRITE
    a.op('return')
    return a.resolve()


# =====================================================================
#  READ handler: readGcmOpen -- callable in P2 class13 @0x2605 (07 0d 05 26)
# =====================================================================
READGCM_ENTRY = 0x2605          # getSupportedCipherSuitesNoAnonymous, 252B
READGCM_CALL  = bytes([0x07, 0x0d, 0x05, 0x26])
# field slots on SSLRecordProtocol (MAIN UPDATE 1): 5=_readSequenceNumber,
# 8=_readHeader[5]=type,verHi,verLo,lenHi,lenLo, 27=_currentRead (conn state).
# conn-state vtable: getDecryptorEngine=s32(de80), getIV=s30(de78), getData=s4(de10).

def build_read_gcm_open():
    """int readGcmOpen(this=l0, body=l1, _dummy=l2)  -- static, 3 args (proto reuse 0x5fd7),
    ret=int(0x5723). Verifies the GCM tag over the CIPHERTEXT, then decrypts in place so the
    plaintext sits at body[0..ctlen] (mirrors the CBC decryptor contract confirmed @0x205c:
    in-place, plaintext-at-front, return = plaintext length). Returns ctlen on success, -1 on
    tag failure. Increments this._readSequenceNumber (fld5). Calls ctr(07 0d 90 27) and
    ghash(07 12 30 51); AES block via 04 03 e6 06 05.
    locals: 3 len,4 ctlen,5 eng,6 iv4,7 cb(ctr=2),8 ct,9 H,10 z16,11 ghIn,12 S,13 j0(ctr=1),
    14 ej0,15 nblk,16 ghlen,17 diff,18 k,19 seq."""
    a = Asm(READGCM_ENTRY)
    a.op('enter')
    a.aload(1); a.op('arraylength'); a.istore(3)                 # len
    a.iload(3); a.iconst(24); a.op('isub'); a.istore(4)          # ctlen
    a.iload(4); a.ifge('ck1'); a.goto_w('fail'); a.label('ck1')  # ctlen<0 -> fail
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x80]); a.astore(5)          # eng=fld27.getDecryptorEngine(s32)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x78, 0xde, 0x10]); a.astore(6)  # iv4=fld27.getIV(s30).getData(s4)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(7)        # cb
    _acopy(a, AL(6), IC(0), AL(7), IC(0), IC(4))
    _acopy(a, AL(1), IC(0), AL(7), IC(4), IC(8))
    a.aload(7); a.iconst(15); a.iconst(2); a.op('bastore')       # cb[15]=2
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(13)       # j0 = copy cb, [15]=1
    _acopy(a, AL(7), IC(0), AL(13), IC(0), IC(16))
    a.aload(13); a.iconst(15); a.iconst(1); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(10)       # z16
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(9)        # H=AES(0)
    a.aload(5); a.aload(10); a.iconst(0); a.aload(9); a.iconst(0); a.b += AES_CALL
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(14)       # ej0=AES(j0)
    a.aload(5); a.aload(13); a.iconst(0); a.aload(14); a.iconst(0); a.b += AES_CALL
    a.iload(4); a.iconst(15); a.op('iadd'); a.iconst(4); a.op('iushr'); a.istore(15)   # nblk
    a.iconst(16); a.iload(15); a.op('imul'); a.iconst(16); a.op('iadd'); a.iconst(16); a.op('iadd'); a.istore(16)  # ghlen
    a.iload(16); a.b += bytes([0xa5, 0x02]); a.astore(11)        # ghIn
    # AAD: seq8 (hi4=0, lo4=be32(fld5)), type=fld8[0], ver=fld8[1,2], ctlen be16
    a.aload(0); a.b += bytes([0x63, 0x05]); a.istore(19)         # seq=fld5
    for i, sh in ((4, 24), (5, 16), (6, 8), (7, 0)):
        a.aload(11); a.iconst(i); a.iload(19)
        if sh: a.iconst(sh); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    for g, hidx in ((8, 0), (9, 1), (10, 2)):                    # type/verHi/verLo from fld8
        a.aload(11); a.iconst(g); a.aload(0); a.b += bytes([0x63, 0x08]); a.iconst(hidx); a.op('baload'); a.op('bastore')
    a.aload(11); a.iconst(11); a.iload(4); a.iconst(8); a.op('iushr'); a.op('i2b'); a.op('bastore')
    a.aload(11); a.iconst(12); a.iload(4); a.op('i2b'); a.op('bastore')
    # ciphertext body[8..8+ctlen] into ghIn[16..]
    _acopy(a, AL(1), IC(8), AL(11), IC(16), IL(4))
    # lenblock: ghIn[ghlen-9]=104 ; be32(ctlen*8) low 3 bytes
    a.aload(11); a.iload(16); a.iconst(9); a.op('isub'); a.iconst(104); a.op('bastore')
    for shift, back in ((16, 3), (8, 2), (0, 1)):
        a.aload(11); a.iload(16); a.iconst(back); a.op('isub')
        a.iload(4); a.iconst(3); a.op('ishl')
        if shift: a.iconst(shift); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(12)       # S=ghash(H,ghIn)
    a.aload(9); a.aload(11); a.aload(12); a.b += GHASH_CALL
    # constant-time compare (S^ej0) vs body[len-16+k]
    a.iconst(0); a.istore(17)                                    # diff=0
    a.iconst(0); a.istore(18)
    a.label('cmp')
    a.iload(18); a.iconst(16); a.if_icmpge('cmpend')
    a.iload(17)
    a.aload(12); a.iload(18); a.op('baload'); a.aload(14); a.iload(18); a.op('baload'); a.op('ixor')
    a.aload(1); a.iload(3); a.iconst(16); a.op('isub'); a.iload(18); a.op('iadd'); a.op('baload')
    a.op('ixor'); a.op('ior'); a.istore(17)
    a.iinc(18, 1); a.goto('cmp')
    a.label('cmpend')
    a.iload(17); a.ifeq('ck2'); a.goto_w('fail'); a.label('ck2')  # diff!=0 -> tag mismatch
    # decrypt: ct=new[ctlen]; copy body[8..]->ct; ctr(eng,cb,ct); copy ct->body[0..]
    a.iload(4); a.b += bytes([0xa5, 0x02]); a.astore(8)
    _acopy(a, AL(1), IC(8), AL(8), IC(0), IL(4))
    a.aload(5); a.aload(7); a.aload(8); a.b += CTR_CALL
    _acopy(a, AL(8), IC(0), AL(1), IC(0), IL(4))
    # seq++ : this.fld5 = seq+1
    a.aload(0); a.iload(19); a.iconst(1); a.op('iadd'); a.b += bytes([0x5f, 0x05])
    a.iload(4); a.op('ireturn')                                  # return ctlen
    a.label('fail')
    a.iconst(-1); a.op('ireturn')
    return a.resolve()


# ---- 2-callable split (MAIN UPDATE 5): tag helper in class27 @0x7243, core in class13 @0x2605
READGCM_TAG_ENTRY = 0x7243
READGCM_TAG_CALL  = bytes([0x07, 0x1b, 0x43, 0x72])   # readGcmTag(this,body,outTag)

def build_read_gcm_tag(base=READGCM_TAG_ENTRY):
    """void readGcmTag(this=l0, body=l1, outTag=l2): compute GCM tag over the CIPHERTEXT
    into outTag[16]. AAD = seq8(fld5)|type|ver(fld8)|ctlen; tag = GHASH(H, AAD|C|lenblk) ^
    AES(J0). Heavy half; callable 07 1b 43 72 (class27 @0x7243, 395B region).
    locals: 3 len,4 ctlen,5 eng,6 iv4,9 H,10 z16,11 ghIn,12 S,13 j0,14 ej0,15 nblk,16 ghlen,
    17 seq,18 k."""
    a = Asm(base)
    a.op('enter')
    a.aload(1); a.op('arraylength'); a.istore(3)
    a.iload(3); a.iconst(24); a.op('isub'); a.istore(4)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x80]); a.astore(5)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x78, 0xde, 0x10]); a.astore(6)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(10)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(9)
    a.aload(5); a.aload(10); a.iconst(0); a.aload(9); a.iconst(0); a.b += AES_CALL   # H=AES(0)
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(13)                           # j0
    _acopy(a, AL(6), IC(0), AL(13), IC(0), IC(4))
    _acopy(a, AL(1), IC(0), AL(13), IC(4), IC(8))
    a.aload(13); a.iconst(15); a.iconst(1); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(14)                           # ej0
    a.aload(5); a.aload(13); a.iconst(0); a.aload(14); a.iconst(0); a.b += AES_CALL
    a.iload(4); a.iconst(15); a.op('iadd'); a.iconst(4); a.op('iushr'); a.istore(15)
    a.iconst(16); a.iload(15); a.op('imul'); a.iconst(16); a.op('iadd'); a.iconst(16); a.op('iadd'); a.istore(16)
    a.iload(16); a.b += bytes([0xa5, 0x02]); a.astore(11)                            # ghIn
    a.aload(0); a.b += bytes([0x63, 0x05]); a.istore(17)                             # seq
    for i, sh in ((4, 24), (5, 16), (6, 8), (7, 0)):
        a.aload(11); a.iconst(i); a.iload(17)
        if sh: a.iconst(sh); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    for g, hidx in ((8, 0), (9, 1), (10, 2)):
        a.aload(11); a.iconst(g); a.aload(0); a.b += bytes([0x63, 0x08]); a.iconst(hidx); a.op('baload'); a.op('bastore')
    a.aload(11); a.iconst(11); a.iload(4); a.iconst(8); a.op('iushr'); a.op('i2b'); a.op('bastore')
    a.aload(11); a.iconst(12); a.iload(4); a.op('i2b'); a.op('bastore')
    _acopy(a, AL(1), IC(8), AL(11), IC(16), IL(4))
    a.aload(11); a.iload(16); a.iconst(9); a.op('isub'); a.iconst(104); a.op('bastore')
    for shift, back in ((16, 3), (8, 2), (0, 1)):
        a.aload(11); a.iload(16); a.iconst(back); a.op('isub')
        a.iload(4); a.iconst(3); a.op('ishl')
        if shift: a.iconst(shift); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(12)                           # S=ghash
    a.aload(9); a.aload(11); a.aload(12); a.b += GHASH_CALL
    a.iconst(0); a.istore(18)                                                        # outTag[k]=S^ej0
    a.label('t'); a.iload(18); a.iconst(16); a.if_icmpge('te')
    a.aload(2); a.iload(18)
    a.aload(12); a.iload(18); a.op('baload'); a.aload(14); a.iload(18); a.op('baload'); a.op('ixor')
    a.op('bastore'); a.iinc(18, 1); a.goto('t')
    a.label('te')
    a.op('return')
    return a.resolve()



def build_read_gcm_tag_compact(base, ghash_call=None):
    """Compact readGcmTag (same math/contract as build_read_gcm_tag) for relocation:
    arraycopy type/ver from fld8[0..2] and pack int locals into short slots 6/7/8."""
    a = Asm(base)
    ghash_call = ghash_call or GHASH_CALL
    a.op('enter')
    a.aload(1); a.op('arraylength'); a.istore(3)
    a.iload(3); a.iconst(24); a.op('isub'); a.istore(4)
    a.aload(0); a.b += bytes([0x63,0x1b,0xde,0x80]); a.astore(5)
    a.aload(0); a.b += bytes([0x63,0x1b,0xde,0x78,0xde,0x10]); a.astore(6)
    a.iconst(16); a.b += bytes([0xa5,0x02]); a.astore(10)
    a.iconst(16); a.b += bytes([0xa5,0x02]); a.astore(9)
    a.aload(5); a.aload(10); a.iconst(0); a.aload(9); a.iconst(0); a.b += AES_CALL
    a.iconst(16); a.b += bytes([0xa5,0x02]); a.astore(13)
    _acopy(a, AL(6), IC(0), AL(13), IC(0), IC(4))
    _acopy(a, AL(1), IC(0), AL(13), IC(4), IC(8))
    a.aload(13); a.iconst(15); a.iconst(1); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5,0x02]); a.astore(14)
    a.aload(5); a.aload(13); a.iconst(0); a.aload(14); a.iconst(0); a.b += AES_CALL
    # nblk -> l8 (short-lived), ghlen -> l7
    a.iload(4); a.iconst(15); a.op('iadd'); a.iconst(4); a.op('iushr'); a.istore(8)
    a.iconst(16); a.iload(8); a.op('imul'); a.iconst(16); a.op('iadd'); a.iconst(16); a.op('iadd'); a.istore(7)
    a.iload(7); a.b += bytes([0xa5,0x02]); a.astore(11)
    a.aload(0); a.b += bytes([0x63,0x05]); a.istore(8)   # seq -> l8 (nblk dead)
    for i, sh in ((4, 24), (5, 16), (6, 8), (7, 0)):
        a.aload(11); a.iconst(i); a.iload(8)
        if sh: a.iconst(sh); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    # type/ver from fld8[0..2] via arraycopy -> ghIn[8..10]
    _acopy(a, lambda a: (a.aload(0), a.b.extend(bytes([0x63,0x08]))), IC(0), AL(11), IC(8), IC(3))
    a.aload(11); a.iconst(11); a.iload(4); a.iconst(8); a.op('iushr'); a.op('i2b'); a.op('bastore')
    a.aload(11); a.iconst(12); a.iload(4); a.op('i2b'); a.op('bastore')
    _acopy(a, AL(1), IC(8), AL(11), IC(16), IL(4))
    a.aload(11); a.iload(7); a.iconst(9); a.op('isub'); a.iconst(104); a.op('bastore')
    for shift, back in ((16, 3), (8, 2), (0, 1)):
        a.aload(11); a.iload(7); a.iconst(back); a.op('isub')
        a.iload(4); a.iconst(3); a.op('ishl')
        if shift: a.iconst(shift); a.op('iushr')
        a.op('i2b'); a.op('bastore')
    a.iconst(16); a.b += bytes([0xa5,0x02]); a.astore(12)
    a.aload(9); a.aload(11); a.aload(12); a.b += ghash_call
    # k -> l6 (iv4 l6 dead after initial copy)
    a.iconst(0); a.istore(6)
    a.label('t'); a.iload(6); a.iconst(16); a.if_icmpge('te')
    a.aload(2); a.iload(6)
    a.aload(12); a.iload(6); a.op('baload'); a.aload(14); a.iload(6); a.op('baload'); a.op('ixor')
    a.op('bastore'); a.iinc(6, 1); a.goto('t')
    a.label('te')
    a.op('return')
    return a.resolve()

def build_read_gcm_open_core(base=READGCM_ENTRY, tag_call=None):
    """int readGcmOpen(this=l0, body=l1, _dummy=l2): ctlen=len-24; call readGcmTag; constant-
    time compare to body[len-16..]; on fail -1; else CTR-decrypt in place to body[0..ctlen];
    seq++ (fld5); return ctlen. Core half; callable 07 0d 05 26 (class13 @0x2605, 252B).
    locals: 3 len,4 ctlen,5 eng,6 iv4,7 cb,8 ct,17 diff,18 k,20 tag16."""
    a = Asm(base)
    tag_call = tag_call or READGCM_TAG_CALL
    a.op('enter')
    a.aload(1); a.op('arraylength'); a.istore(3)
    a.iload(3); a.iconst(24); a.op('isub'); a.istore(4)
    a.iload(4); a.ifge('ck1'); a.goto_w('fail'); a.label('ck1')
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(20)                           # tag16
    a.aload(0); a.aload(1); a.aload(20); a.b += tag_call                     # readGcmTag(this,body,tag16)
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
    a.iconst(16); a.b += bytes([0xa5, 0x02]); a.astore(7)                            # cb
    _acopy(a, AL(6), IC(0), AL(7), IC(0), IC(4))
    _acopy(a, AL(1), IC(0), AL(7), IC(4), IC(8))
    a.aload(7); a.iconst(15); a.iconst(2); a.op('bastore')
    a.iload(4); a.b += bytes([0xa5, 0x02]); a.astore(8)                              # ct
    _acopy(a, AL(1), IC(8), AL(8), IC(0), IL(4))
    a.aload(5); a.aload(7); a.aload(8); a.b += CTR_CALL                              # ctr decrypt
    _acopy(a, AL(8), IC(0), AL(1), IC(0), IL(4))
    a.aload(0); a.aload(0); a.b += bytes([0x63, 0x05]); a.iconst(1); a.op('iadd'); a.b += bytes([0x5f, 0x05])  # seq++
    a.iload(4); a.op('ireturn')
    a.label('fail'); a.iconst(-1); a.op('ireturn')
    return a.resolve()


READ_SPLICE_AT   = 0x596f         # read decrypt call: 45 33 08 | 01 04 00 02 | 50(istore_3)
READ_SPLICE_RESUME = 0x5977       # CBC path rejoins here
READ_SPLICE_CAVE = 0x5303         # checkCertificateType body (86B, P5, same page as read)
READ_GCM_REJOIN  = 0x5a53         # DEVICE HYPOTHESIS: post-MAC finalize (stream-push + return)
READ_BADMAC      = 0x5aaf         # bad_record_mac athrow

def build_read_splice_cave(base=READ_SPLICE_CAVE, open_call=None):
    """Inline test cave for the read splice (reached by goto_w from 0x596f, read's frame).
    CBC/non-GCM: reproduce the original decryptor call and rejoin 0x5977 (byte-exact).
    GCM: call readGcmOpen(this,body,dummy) -> l3; on -1 route to bad_record_mac; else set
    l7:=ctlen and rejoin read's finalize past the MAC-verify block.
    DEVICE HYPOTHESES (see design doc): rejoin @0x5a53, MAC-block bypass, l7 contract, alert state."""
    a = Asm(base)
    open_call = open_call or READGCM_CALL
    # test: this.fld27.getIVLength()==4 ?  (getIVLength slot12 = de30)
    a.aload(0); a.b += bytes([0x63, 0x1b, 0xde, 0x30]); a.iconst(4); a.if_icmpeq('rgcm')
    # CBC: reproduce original 0x596f (aload_6; aload(8); invokevirtual 01 04 00 02; istore_3)
    a.b += bytes([0x45]); a.aload(8); a.b += bytes([0x01, 0x04, 0x00, 0x02]); a.istore(3)
    _gotow(a, READ_SPLICE_RESUME)
    a.label('rgcm')
    a.aload(0); a.aload(8); a.aload(0); a.b += open_call; a.istore(3)   # readGcmOpen(this,body,dummy)->l3
    a.iload(3); a.ifge('rok'); _gotow(a, READ_BADMAC)                      # -1 -> bad_record_mac
    a.label('rok')
    a.iload(3); a.istore(7)                                               # l7 := ctlen (device hypothesis)
    _gotow(a, READ_GCM_REJOIN)
    return a.resolve()


# ---------------------------------------------------------------------------
# M2 correction (MAIN UPDATE 7): add 0xC02F/0xC02B -> map key 0x2f in
# TLSCipherSuites.getKeyExchangeAlgorithm @0x70d5, mirroring M1's get_keyex_patch
# (which maps C027/C023/003C -> 0x2f). 342 stock KEY_EXCHANGE_MAP[0x2f]=1 (verified
# by dumping the 44 inline <clinit> puts @0x768b..0x79c4; M1 makes no map edit), so
# map.get(0x2f)=Byte(1) = the same ECDHE keyex-id the device-verified C027/C023 use.
# No header change (stack depth and locals identical to M1's inline path).
KEYEX_METHOD_GETSTATIC = 0x70d6   # getstatic MAP (6d 1b 70 00); trampoline overwrites 6d1b70, orphan 0x70d9(00)
KEYEX_M1_CASES         = 0x70da   # M1's C027/C023/003C if-chain start (expects [MAP] on stack)
KEYEX_MAPGET_TAIL      = 0x7103   # invokevirtual MAP.get (01 0c 00 02); checkcast Byte; areturn (PRESERVED)
KEYEX_CAVE             = 0x7425   # 48B nop padding after getPriority's areturn (P7, same page as 0x70d6)

def build_keyex_gcm_cave(base=KEYEX_CAVE, norm_key=0x2f):
    """P7 cave reached by goto_w from 0x70d6 (replacing the getstatic). Reproduces
    getstatic MAP, then for C02F/C02B pushes normalized key `norm_key` and jumps to the
    live map.get tail @0x7103; for any other suite jumps back into M1's live C027/C023/003C
    if-chain @0x70da (so M1's suites stay byte-identical in behavior). 35 bytes.

    BASE ASSUMPTION (342-specific): norm_key=0x2f because 342's stock KEY_EXCHANGE_MAP has
    MAP[0x2f]=Byte(1) (=the ECDHE keyex-id M1's C027/C023 already borrow; verified by
    dumping the 44 <clinit> puts @0x768b..0x79c4, M1 makes no map edit). On a DIFFERENT base
    whose stock map lacks key 0x2f (e.g. the '1098' build, keys 0x00..0x1b only), MAP.get(0x2f)
    would be null -> set norm_key to any key that maps to id 1 there (e.g. 0x01), identical
    result id, no map-population patch. Keep 0x2f for 342."""
    a = Asm(base)
    a.b += bytes([0x6d, 0x1b, 0x70, 0x00])                 # getstatic KEY_EXCHANGE_MAP  -> [MAP]
    for lo in (0x2f, 0x2b):                                 # i2s(0xC02F)/i2s(0xC02B) low byte of 0xffffC0xx
        # iload_0; i2s; iipush 0xffffC0xx; if_icmpne +6; bipush norm_key; goto_w 0x7103.
        # NOTE on the +6: if_icmpne's 8-bit offset is relative to its OPERAND byte (opcode+1),
        # so to skip bipush(2)+goto_w(3)=5 bytes of fall-through the offset is 5+1 = 6, NOT 5.
        # (M1's get_keyex_patch uses +5 because its skip body is bipush(2)+goto(2)=4, so 4+1=5.)
        # v7 shipped 0x05 here, which landed mid-goto_w; device bring-up corrected it to 0x06.
        assert 0 <= norm_key <= 0x7f, "norm_key must fit bipush (342 uses 0x2f)"
        a.b += bytes([0x37, 0x72, 0x26, lo, 0xc0, 0xff, 0xff, 0x94, 0x06, 0x24, norm_key])
        _gotow(a, KEYEX_MAPGET_TAIL)                        # normalized -> map.get(norm_key)
    _gotow(a, KEYEX_M1_CASES)                               # not GCM -> M1's live cases (MAP still on stack)
    return a.resolve()

def build_keyex_trampoline(at=KEYEX_METHOD_GETSTATIC, cave=KEYEX_CAVE):
    """3-byte goto_w overwriting the getstatic opcode+index at 0x70d6 (orphans 0x70d9=00)."""
    a = Asm(at)
    _gotow(a, cave)
    return a.resolve()


def build_gcm_safe_generate_encryptor(base=0x63a7):
    """GCM-safe replacement for the 59-byte explicit-IV generateEncryptor body.

    The M1 explicit-IV body assumes a CBC engine whose virtual slot 4 is
    setIV(InitializationVector). GCM installs a raw AESEncryptorEngine in the
    connection state, so the M1 body fails before the record handler runs.
    For GCM (and NullMAC/plaintext) the connection state's MAC length is 0:
    return the harmless NullEncryptor wrapper (GCM's write handler ignores l7
    and seals the record itself). CBC keeps the exact original explicit-IV path.
    Length is 59 bytes == the stock/current body extent 0x63a7..0x63e1.
    """
    a = Asm(base)
    a.op('enter')
    a.aload(1)                              # state (arg1)
    a.b += bytes([0xde, 0x24])              # getMACLength slot9
    a.ifeq('null')                          # 0 -> GCM / plaintext wrapper
    a.aload(1)
    a.b += bytes([0xde, 0x7c])              # getEncryptorEngine slot31
    a.astore(2)
    a.aload(1)
    a.b += bytes([0xde, 0x78])              # getIV slot30
    a.op('dup')
    a.aload(2)
    a.op('swap')
    a.b += bytes([0xde, 0x11])              # engine.setIV(iv)
    a.b += bytes([0x67, 0x1a])              # field26 output stream
    a.op('swap')
    a.b += bytes([0xde, 0x10])              # iv.getData()
    a.b += bytes([0xde, 0x11])              # field26.write(IV bytes)
    a.b += bytes([0xb9, 0x03, 0x0f, 0xcf])  # new BlockEncryptor
    a.b += bytes([0xb9, 0x05, 0x29, 0xcf])  # new TLSBlockFormatterEngine
    a.aload(2)
    a.b += bytes([0x06, 0x05, 0x7b, 0x51, 0x02])
    a.b += bytes([0x67, 0x1a])
    a.b += bytes([0x06, 0x03, 0x09, 0x15, 0x03])
    a.op('areturn')
    a.label('null')
    a.b += bytes([0xb9, 0x0e, 0x46, 0xcf, 0x67, 0x1a, 0x06, 0x0e, 0x06, 0x63, 0x02])
    a.op('areturn')
    out = a.resolve()
    assert len(out) == 59, len(out)
    return out

