#!/usr/bin/env python3
import struct, sys
sys.path.insert(0,'/tmp/opencode')
import coddis

class Asm:
    def __init__(self, base):
        self.base=base; self.b=bytearray(); self.labels={}; self.fix=[]
    @property
    def pc(self): return self.base+len(self.b)
    def label(self,name): self.labels[name]=self.pc
    def label_at(self,name,addr): self.labels[name]=addr
    def emit(self,*bs): self.b.extend(bytes(bs))
    def emit_hex(self,h): self.b.extend(bytes.fromhex(h))
    def s32(self,v): self.b.extend(struct.pack('<i',v))
    def branch8(self,name,op):
        pos=self.pc; self.emit(op,0); self.fix.append(('b8',pos+1,name))
    def branch16(self,name,op):
        pos=self.pc; self.emit(op,0,0); self.fix.append(('b16',pos+1,name))
    def resolve(self):
        for kind,pos,name in self.fix:
            tgt=self.labels[name]; off=tgt-pos
            if kind=='b8':
                if not -128<=off<=127: raise ValueError(('b8',name,hex(pos),hex(tgt),off))
                self.b[pos-self.base]=off&0xff
            else:
                if not -32768<=off<=32767: raise ValueError(('b16',name,off))
                self.b[pos-self.base:pos-self.base+2]=struct.pack('<h',off)
        return bytes(self.b)

WS='0805415071' # writeShort(mod05,cls41,rout7150)
def ws(a): a.emit_hex(WS)
def wb(a,n): 
    # aload_1 + push + writeByte slot58
    a.emit(0x40)
    if n==0: a.emit(0x23)
    elif n==1: a.emit(0x2c)
    elif 0<=n<=255: a.emit(0x24,n)
    else: raise ValueError(n)
    a.emit(0xde,(58<<2)|1)

def ext_writer(base, normal=0x31a5):
    a=Asm(base); a.label_at('normal',normal)
    # hostname = recordProtocol.getDomainName()
    a.emit(0x67,20)                    # aload_0_getfield 20
    a.emit(0xde,(39<<2)|0)             # invokevirtual_short slot39 argc1
    a.emit(0x58)                       # astore_3
    a.emit(0x42)                       # aload_3
    a.branch8('have_host',0xa0)        # ifnonnull
    a.branch16('normal',0xa2)          # goto_w normal
    a.label('have_host')
    # outer extensions len = hostlen + 33
    a.emit(0x40,0x42,0xd9,0x24,33,0x7a); ws(a)
    # SNI type 0
    a.emit(0x40,0x23); ws(a)
    # SNI ext len host+5
    a.emit(0x40,0x42,0xd9,0x24,5,0x7a); ws(a)
    # list len host+3
    a.emit(0x40,0x42,0xd9,0x24,3,0x7a); ws(a)
    # name_type 0
    wb(a,0)
    # host len
    a.emit(0x40,0x42,0xd9); ws(a)
    # host string
    a.emit(0x40,0x42,0xde,(41<<2)|1)
    # SIG ext type 0x000d len6 listlen4 algs 0x0401 0x0403
    a.emit(0x40,0x24,0x0d); ws(a)
    a.emit(0x40,0x24,6); ws(a)
    a.emit(0x40,0x24,4); ws(a)
    a.emit(0x40,0x26); a.s32(0x0401); ws(a)
    a.emit(0x40,0x26); a.s32(0x0403); ws(a)
    # groups type 0x000a len4 listlen2 group 0x0017
    a.emit(0x40,0x24,0x0a); ws(a)
    a.emit(0x40,0x24,4); ws(a)
    a.emit(0x40,0x24,2); ws(a)
    a.emit(0x40,0x24,0x17); ws(a)
    # point formats type 0x000b len2 listlen1 format0
    a.emit(0x40,0x24,0x0b); ws(a)
    a.emit(0x40,0x24,2); ws(a)
    wb(a,1)
    wb(a,0)
    a.branch16('normal',0xa2)
    return a.resolve()

def ske_ec_handler(base):
    a=Asm(base)
    # skip curve_type (1 byte) and named_curve (2 bytes), read as unsigned bytes
    for _ in range(3):
        a.emit(0x40); a.emit_hex('01360001'); a.emit(0xcd)
    # point_len
    a.emit(0x40); a.emit_hex('01360001'); a.emit(0x4f) # istore_2
    # new byte[point_len]
    a.emit(0x39,0xa5,2,0x58) # iload_2, newarray 2, astore_3
    # readFully(point)
    a.emit(0x40,0x42); a.emit_hex('01480002')
    # curve = new ECCryptoSystem("EC256R1")
    a.emit(0xb9,0x04,0x1d,0xcf,0x28,0xc8,0x15); a.emit_hex('06040f2c02'); a.emit(0x59)
    # this._publicKey = new ECPublicKey(curve, point)
    a.emit(0x3f)                       # aload_0
    a.emit(0xb9,0x04,0x22,0xcf,0x43,0x42); a.emit_hex('0604633503')
    # putfield fld=7
    a.emit(0x5f,7)
    # goto_w 0x3a5e
    a.label_at('tail',0x3a5e)
    a.branch16('tail',0xa2)
    return a.resolve()

def cke_ec_rsa_handler(base):
    a=Asm(base)
    a.emit(0x0e)                       # enter
    a.emit(0x67,7)                     # field7
    a.emit(0xc0,0x04,0x22)             # instanceof ECPublicKey
    a.emit(0x4e)                       # istore_1 (flag)
    # new DataBuffer
    a.emit(0xb9,0x01,0x1c,0xcf); a.emit_hex('0601eb4b01'); a.emit(0x57) # astore_2
    # write handshake type 0x10
    a.emit(0x41,0x24,0x10); a.emit_hex('01380002')
    # write 3-byte length placeholder helper 716a
    a.emit(0x41,0x23); a.emit_hex('0805416a71')
    # if EC -> ec_compute
    a.emit(0x38); a.branch8('ec_path',0x96)  # iload_1, ifne ec_path
    # RSA path: body = generatePremasterSecret()
    a.emit(0x3f); a.emit(0xde,(22<<2)|0); a.emit(0x58) # astore_3
    a.branch16('write_rsa',0xa2)
    a.label('ec_path')
    # curve = new ECCryptoSystem("EC256R1")
    a.emit(0xb9,0x04,0x1d,0xcf,0x28,0xc8,0x15); a.emit_hex('06040f2c02'); a.emit(0x58) # astore_3
    # keyPair = new ECKeyPair(curve)
    a.emit(0xb9,0x04,0x20,0xcf,0x42); a.emit_hex('06040d3002'); a.emit(0x59) # astore_4
    # priv = keyPair.getECPrivateKey(); compute ECDH; store field10
    a.emit(0x43); a.emit_hex('0404862f01') # aload_4; getECPrivateKey
    a.emit(0x67,7); a.emit(0xc2,0x04,0x22) # field7; checkcast ECPublicKey
    a.emit(0x23)                           # iconst_0 (false)
    a.emit_hex('080e2acf39')               # ECDH generateSharedSecret
    a.emit(0x58)                           # astore_3 (Z)
    a.emit(0x3f,0x42,0x5f,0x0a)            # aload_0, aload_3, putfield 10
    # client point = keyPair.getECPublicKey().getPublicKeyData(false)
    a.emit(0x43); a.emit_hex('0404742f01') # aload_4; getECPublicKey
    a.emit(0x23)                           # iconst_0
    a.emit_hex('0404753202')               # getPublicKeyData(boolean)
    a.emit(0x58)                           # astore_3
    # EC writes 1-byte length prefix (writeByte); RSA writes 2-byte writeShort
    a.label('write_body')
    a.emit(0x38); a.branch8('write_rsa',0x93) # iload_1; ifeq write_rsa
    a.emit(0x41,0x42,0xa7)                 # aload_2, aload_3, arraylength
    a.emit(0xde,(58<<2)|1)                 # DataBuffer.writeByte(len)
    a.branch16('do_write',0xa2)
    a.label('write_rsa')
    a.emit(0x41,0x42,0xa7); ws(a)          # writeShort(buf,len)
    a.label('do_write')
    # buf.write(body)
    a.emit(0x41,0x42); a.emit_hex('01320002')
    # this.write(buf)
    a.emit(0x3f,0x41,0xde,(29<<2)|1)       # invokevirtual_short slot29 argc2
    a.emit(0x1f)                           # return
    return a.resolve()

def get_keyex_patch(base):
    a=Asm(base)
    a.emit(0xdd)                           # enter_narrow
    a.emit_hex('6d1b7000')                 # getstatic KEY_EXHANGE_MAP
    for i,val in enumerate([-16345, -16349, 0x003C]):  # signed short constants: 0xFFFFC027, 0xFFFFC023, 0x003C
        a.emit(0x37)                       # iload_0
        a.emit(0x72)                       # i2s: normalize unsigned 16-bit suite to signed short
        a.emit(0x26); a.s32(val)           # iipush val
        a.branch8('next%d'%i,0x94)         # if_icmpne
        a.emit(0x24,0x2f)                  # bipush 0x2f
        a.branch8('lookup',0xa1)           # goto lookup
        a.label('next%d'%i)
    a.emit(0x37)                           # iload_0
    a.emit(0x72)                           # i2s
    a.label('lookup')
    a.emit_hex('010c0002')                 # invokevirtual slot12 parm2 (IntHashtable.get)
    a.emit_hex('c2010a')                   # checkcast_lib module1 cls0x0a (Byte)
    a.emit(0x1b)                           # areturn
    return a.resolve()

if __name__=='__main__':
    for name,base,fn in [('ext',0x36a0,ext_writer),('ske',0x3657,ske_ec_handler),('cke',0x816c,cke_ec_rsa_handler),('keyex',0x70d5,get_keyex_patch)]:
        b=fn(base)
        print(name,'base',hex(base),'len',len(b),'end',hex(base+len(b)))
        print(b.hex())
