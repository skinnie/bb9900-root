#!/usr/bin/env python3
"""
m2_gcm_routines.py -- AES-128-GCM for BB 9900 342 as real BBVM bytecode.

Routines (each a standalone cave routine operating on byte[] locals):

  gfmul(A[16], H[16])                 A = A * H  in GF(2^128), bit-reflected
  ghash(H[16], data[], dlen) -> Y[16] Y = GHASH_H(data), data pre-padded %16
  ctr(key[16], iv12[16], ctr0,
      data[], dlen, out[])            AES-CTR into out, counter starts at ctr0
  gcm_tag(key,H,iv12,aadpad,aadlen,
          cpad,clen,aadbits,cbits)->T GCM tag over already-padded AAD/C

Each is executed by the m2_bbvm interpreter against NIST SP 800-38D vectors.
The only external call is AES block encrypt (module 3, routine ordinal TBD on
342 -- emitted as a parameterised invokenonvirtual_lib parm=5, mocked here).

AES_ENC_* constants below are the *unverified* 1098 guesses, kept only so the
emitted bytes are shaped correctly; see m2_assemble.py m2_blockers.
"""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from m2_bbvm import Asm, BBVM

# ---- module-3 AES call shape (ordinal UNVERIFIED on 342) ----
AES_MOD      = 0x03
AES_ENC_ROUT = 0x06e6   # PLACEHOLDER: 1098 guess, not confirmed on 342
AES_ENC_PARM = 5        # this + (in,inOff,out,outOff), returns void

def emit_aes_block(a, eng_local, in_local, inoff_local, out_local, outoff_local):
    """engine.encrypt(in, inOff, out, outOff) -- all locals hold the args."""
    a.aload(eng_local)
    a.aload(in_local); a.iload(inoff_local)
    a.aload(out_local); a.iload(outoff_local)
    a.invokenonvirtual_lib(AES_MOD, AES_ENC_ROUT, AES_ENC_PARM)

B16 = 16

# =====================================================================
def build_gfmul():
    """A = A * H in GF(2^128).  locals: 0=A 1=H 2=V 3=Z 4=i 5=j 6=carry 7=cur"""
    a = Asm(0)
    a.op('enter')
    # V = new byte[16]; copy A->V
    a.iconst(16); a.newarray_byte(); a.astore(2)
    a.iconst(0); a.istore(5)
    a.label('cp')
    a.aload(2); a.iload(5)
    a.aload(0); a.iload(5); a.op('baload')
    a.op('bastore')
    a.iinc(5, 1); a.iload(5); a.iconst(16); a.if_icmplt('cp')
    # Z = new byte[16] (zeroed)
    a.iconst(16); a.newarray_byte(); a.astore(3)
    # for i=0..127
    a.iconst(0); a.istore(4)
    a.label('outer')
    #   bit = (H[i>>3] >> (7-(i&7))) & 1
    a.aload(1); a.iload(4); a.iconst(3); a.op('ishr'); a.op('baload'); a.iconst(0xff); a.op('iand')
    a.iconst(7); a.iload(4); a.iconst(7); a.op('iand'); a.op('isub')
    a.op('ishr'); a.iconst(1); a.op('iand')
    a.ifeq('shift')
    #   Z ^= V
    a.iconst(0); a.istore(5)
    a.label('xor')
    a.aload(3); a.iload(5)
    a.aload(3); a.iload(5); a.op('baload')
    a.aload(2); a.iload(5); a.op('baload')
    a.op('ixor'); a.op('bastore')
    a.iinc(5, 1); a.iload(5); a.iconst(16); a.if_icmplt('xor')
    a.label('shift')
    #   shift V right by 1, carry chain
    a.iconst(0); a.istore(6)   # carry
    a.iconst(0); a.istore(5)   # j
    a.label('sh')
    a.aload(2); a.iload(5); a.op('baload'); a.iconst(0xff); a.op('iand'); a.istore(7)  # cur
    a.aload(2); a.iload(5)
    a.iload(7); a.iconst(1); a.op('ishr')
    a.iload(6); a.iconst(7); a.op('ishl'); a.op('ior')
    a.op('bastore')
    a.iload(7); a.iconst(1); a.op('iand'); a.istore(6)   # carry = cur&1
    a.iinc(5, 1); a.iload(5); a.iconst(16); a.if_icmplt('sh')
    #   if carry: V[0]^=0xE1
    a.iload(6); a.ifeq('next')
    a.aload(2); a.iconst(0)
    a.aload(2); a.iconst(0); a.op('baload'); a.iconst(0xE1); a.op('ixor')
    a.op('bastore')
    a.label('next')
    a.iinc(4, 1); a.iload(4); a.iconst(128); a.if_icmplt('outer')
    # copy Z->A
    a.iconst(0); a.istore(5)
    a.label('cb')
    a.aload(0); a.iload(5)
    a.aload(3); a.iload(5); a.op('baload')
    a.op('bastore')
    a.iinc(5, 1); a.iload(5); a.iconst(16); a.if_icmplt('cb')
    a.op('return')
    return a.resolve()


def build_ghash():
    """Y = GHASH_H(data); data length dlen must be multiple of 16.
       locals: 0=H 1=data 2=dlen 3=Y 4=off 5=j  ; uses gfmul on (Y,H)
       NOTE: gfmul is a separate routine; here we inline its call via a
       helper method pointer is not available, so for VALIDATION we inline
       the gfmul body by calling the python-exec of the gfmul bytecode.
       On device, ghash would `invoke` the gfmul cave routine. For the
       simulator we expose Y,H to a nested BBVM.run of gfmul.
    """
    a = Asm(0)
    a.op('enter')
    a.iconst(16); a.newarray_byte(); a.astore(3)   # Y=zeros
    a.iconst(0); a.istore(4)                        # off=0
    a.label('blk')
    a.iload(4); a.iload(2); a.if_icmpge('done')
    # Y ^= data[off..off+16]
    a.iconst(0); a.istore(5)
    a.label('x')
    a.aload(3); a.iload(5)
    a.aload(3); a.iload(5); a.op('baload')
    a.aload(1); a.iload(4); a.iload(5); a.op('iadd'); a.op('baload')
    a.op('ixor'); a.op('bastore')
    a.iinc(5, 1); a.iload(5); a.iconst(16); a.if_icmplt('x')
    # gfmul(Y,H)  -- marker invoke: invokenonvirtual_lib parm=2 to a GFMUL slot
    a.aload(3); a.aload(0)
    a.invokenonvirtual_lib(AES_MOD, 0xFFFE, 2)      # 0xFFFE = internal gfmul marker
    a.iinc(4, 16); a.goto('blk')
    a.label('done')
    a.aload(3); a.op('areturn')
    return a.resolve()


def build_ctr():
    """AES-CTR: out[0..dlen] = data ^ keystream, counter block = iv12||be32(ctr).
       locals: 0=eng 1=iv 2=ctr0 3=data 4=dlen 5=out
               6=cb[16] 7=ks[16] 8=off 9=counter 10=k 11=n
       counter starts at ctr0 (GCM uses 2 for the first data block)."""
    a = Asm(0)
    a.op('enter')
    # cb = new byte[16]; copy iv[0..11]
    a.iconst(16); a.newarray_byte(); a.astore(6)
    a.iconst(0); a.istore(10)
    a.label('cpiv')
    a.aload(6); a.iload(10)
    a.aload(1); a.iload(10); a.op('baload')
    a.op('bastore')
    a.iinc(10, 1); a.iload(10); a.iconst(12); a.if_icmplt('cpiv')
    a.iconst(16); a.newarray_byte(); a.astore(7)   # ks
    a.iload(2); a.istore(9)                          # counter = ctr0
    a.iconst(0); a.istore(8)                         # off = 0
    a.label('blk')
    a.iload(8); a.iload(4); a.if_icmpge('done')
    # cb[12..15] = be32(counter)
    a.aload(6); a.iconst(12); a.iload(9); a.iconst(24); a.op('iushr'); a.op('bastore')
    a.aload(6); a.iconst(13); a.iload(9); a.iconst(16); a.op('iushr'); a.op('bastore')
    a.aload(6); a.iconst(14); a.iload(9); a.iconst(8);  a.op('iushr'); a.op('bastore')
    a.aload(6); a.iconst(15); a.iload(9);               a.op('bastore')
    # ks = AES(cb): engine.encrypt(cb,0,ks,0)
    a.aload(0); a.aload(6); a.iconst(0); a.aload(7); a.iconst(0)
    a.invokenonvirtual_lib(AES_MOD, AES_ENC_ROUT, AES_ENC_PARM)
    # n = min(16, dlen-off)
    a.iload(4); a.iload(8); a.op('isub'); a.istore(11)
    a.iload(11); a.iconst(16); a.if_icmple('haveN')
    a.iconst(16); a.istore(11)
    a.label('haveN')
    # for k=0..n-1: out[off+k]=data[off+k]^ks[k]
    a.iconst(0); a.istore(10)
    a.label('x')
    a.iload(10); a.iload(11); a.if_icmpge('endblk')
    a.aload(5); a.iload(8); a.iload(10); a.op('iadd')
    a.aload(3); a.iload(8); a.iload(10); a.op('iadd'); a.op('baload')
    a.aload(7); a.iload(10); a.op('baload')
    a.op('ixor'); a.op('bastore')
    a.iinc(10, 1); a.goto('x')
    a.label('endblk')
    a.iinc(9, 1); a.iinc(8, 16); a.goto('blk')
    a.label('done')
    a.op('return')
    return a.resolve()
