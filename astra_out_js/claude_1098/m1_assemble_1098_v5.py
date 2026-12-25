#!/usr/bin/env python3
"""1098 M1 V5 assembler — emits the fully-grounded cave handlers as exact bytes and
lays out the cave. Grounded = every byte is either self-emitted control flow/consts, or
copied verbatim from a live 1098 method so loader fixups apply identically.

EMITTED+VALIDATED here: cave_ccs, cave_keyex (TLS 0x5f14 + SSL 0x13e0).
PENDING (need one live-call-site token each, listed in TABLE['pending']): cave_ext, cave_ske, cke.
"""
import struct, sys, json, hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path.insert(0,str(HERE))
from coddis_1098 import decode_insns, s8
CODE=open(HERE/'net_rim_crypto-10_1098_code.bin','rb').read()

# ---- cave layout inside freed verifyCertificateCapabilities body 0x3f71..0x4142 (465B) ----
CAVE_LO,CAVE_HI=0x3f71,0x4142

def emit_ccs():
    b=bytearray(); fx=[]; lb={}
    def e(*x): b.extend(x)
    e(0x3f,0xa7,0x4f,0x23,0x50)
    lb['L']=len(b); e(0x3a,0x39); p=len(b); e(0x99,0); fx.append(('END',p))
    e(0x3f,0x3a,0xaf,0x72,0x38); p=len(b); e(0x94,0); fx.append(('NEXT',p))
    e(0x2c,0x18)
    lb['NEXT']=len(b); e(0x78,0x03,0x01); p=len(b); e(0xa1,0); fx.append(('L',p))
    lb['END']=len(b); e(0x23,0x18)
    for n,p in fx: b[p+1]=(lb[n]-(p+1))&0xff
    return bytes(b)

def emit_keyex(method_off):
    gs=CODE[method_off+1:method_off+5]                 # getstatic MAP (copied)
    p=method_off+5; assert CODE[p]==0x37
    tail=bytes(CODE[p+1:p+5])+bytes(CODE[p+5:p+8])+b'\x1b'   # map.get; checkcast; areturn (copied)
    b=bytearray(); fx=[]; lb={}
    def e(*x): b.extend(x)
    b.extend(gs)
    for i,val in enumerate([-16345,-16349,0x003C]):
        e(0x37,0x72); e(0x26); b.extend(struct.pack('<i',val))
        p1=len(b); e(0x94,0); fx.append(('next%d'%i,p1))
        e(0x24,0x2f); p2=len(b); e(0xa1,0); fx.append(('lookup',p2))
        lb['next%d'%i]=len(b)
    e(0x37,0x72); lb['lookup']=len(b); b.extend(tail)
    for n,p in fx: b[p+1]=(lb[n]-(p+1))&0xff
    return bytes(b)

ccs=emit_ccs(); kx_tls=emit_keyex(0x5f14); kx_ssl=emit_keyex(0x13e0)

# allocation: reserve pending-handler spans at fixed entry points FIRST (clientHello splice
# already targets cave base = cave_ext; SKE hijack targets cave_ske), then place emitted
# handlers after. cke (130B) does NOT fit the 465B budget -> WTLS overflow cave.
EXT_BUDGET,SKE_BUDGET=180,80
alloc=[]; reserved=[]
cur=CAVE_LO
a_ext=cur; reserved.append({"name":"cave_ext","at":hex(cur),"end":hex(cur+EXT_BUDGET),"budget":EXT_BUDGET,"status":"PENDING-bytes","entry_target_of":"clientHello splice 0x1f9a","return":"0x1fe4"}); cur+=EXT_BUDGET
a_ske=cur; reserved.append({"name":"cave_ske","at":hex(cur),"end":hex(cur+SKE_BUDGET),"budget":SKE_BUDGET,"status":"PENDING-bytes","entry_target_of":"serverKeyExchange ECDHE arm","return":"0x289d"}); cur+=SKE_BUDGET
def place(name,body,srcpatch):
    global cur
    at=cur; cur+=len(body)
    alloc.append({"name":name,"at":hex(at),"end":hex(at+len(body)),"len":len(body),
                  "bytes":body.hex(),"source_patch":srcpatch})
    return at
a_kx_tls=place("cave_keyex_tls",kx_tls,"getKeyExchangeAlgorithm TLS 0x5f14")
a_kx_ssl=place("cave_keyex_ssl",kx_ssl,"getKeyExchangeAlgorithm SSL 0x13e0")
a_ccs   =place("cave_ccs",ccs,"checkCipherSuite 0x42ce")
reserved_ext=hex(a_ext)
free_after=CAVE_HI-cur
assert cur<=CAVE_HI, f"cave overflow: used {cur-CAVE_LO}B of {CAVE_HI-CAVE_LO}B"
cke_overflow={"name":"cke","host_cave":"WTLSRecordProtocol.read 0xbe69","len":130,
              "reach_from":"TLSHandshakeProtocol.clientKeyExchange arm 0x701c",
              "goto_w_form":"3B (0x701c->0xbe69 = +0x4e4d, in s16)","status":"bytes=V2-inherited; _lib tokens pending"}

def gotow(src,dst):
    d=dst-(src+1); assert -32768<=d<=32767,(hex(src),hex(dst),d); return bytes([0xa2])+struct.pack('<h',d)

entries={
 "cave_keyex_tls": {"patch_site":"0x5f15","keep":"dd@0x5f14","goto_w":gotow(0x5f15,a_kx_tls).hex(),"maxStack_bump":"->3","maxLocals_bump":0},
 "cave_keyex_ssl": {"patch_site":"0x13e1","keep":"dd@0x13e0","goto_w":gotow(0x13e1,a_kx_ssl).hex(),"maxStack_bump":"->3","maxLocals_bump":0},
 "cave_ccs":       {"patch_site":"0x42cf","keep":"0e@0x42ce","goto_w":gotow(0x42cf,a_ccs).hex(),"maxStack_bump":0,"maxLocals_bump":0},
}

pending=[
 {"handler":"cave_ext","ref_342":"m1_assemble.py ext_writer @0x36a0","return":"0x1fe4",
  "verified_tokens":{"writeShort(DataBuffer,int)":"080a401271 (mod0a cls40 rout0x7112) — from clientHello 0x1f7e"},
  "need_tokens":[
    {"what":"recordProtocol.getDomainName() invokevirtual_short slot","read_from":"a live getDomainName call site in 1098 code (def @ coddec L15713, SSLRecordProtocol)"},
    {"what":"DataBuffer.writeByte(int) slot","read_from":"single-byte append call in clientHello (e.g. 0x1db0 region rout 0x712c may be writeByte-static; confirm static vs virtual)"},
    {"what":"DataBuffer.writeString/append(String) slot","read_from":"host-string write site"}],
  "note":"structure (SNI+sig_algs 0x0401/0x0403 + groups 0x0017 + point_formats) identical to 342; only the writer slots/tokens need the 1098 values."},
 {"handler":"cave_ske","ref_342":"m1_assemble.py ske_ec_handler @0x3657","return":"0x289d",
  "need_tokens":[
    {"what":"new ECCryptoSystem(String) _lib token","1098_ordinal":30,"read_from":"existing EC ctor site if any; else resolve crypto-module import index + rout"},
    {"what":"new ECPublicKey(curve,point) _lib token","1098_ordinal":35},
    {"what":"readByte/readFully/DataBuffer read tokens","read_from":"existing SKE DH parse 0x25d0 region"},
    {"what":"ldc EC256R1 const-pool index","ref_342_index":"0x15c8"}],
  "note":"EC ordinals 30/33/34/35 VERIFIED; the _lib module-import index + rout values must be read from 1098 (the 0xffff fixup forms are NOT usable; _lib forms carry real tokens)."},
 {"handler":"cke","ref_342":"m1_assemble.py cke_ec_rsa_handler @0x816c -> 1098 method 0x6fab arm 0x701c",
  "status":"V2/V4 inherited 130B bytes present; same _lib tokens as cave_ske must be confirmed",
  "need_tokens":["ECKeyPair _lib (ord33)","getECPrivateKey/getECPublicKey/getPublicKeyData routs","ECDHKeyAgreement.generateSharedSecret _lib (net_rim_crypto-2 ord42)","generatePremasterSecret slot22","this.write slot29"]},
]

TABLE={
 "schema":"tls1098_m1_patch_table/v5","generated":"2026-12-25",
 "module":"net_rim_crypto-10","os":"7.1.0.1098","code_sha256":hashlib.sha256(CODE).hexdigest(),
 "status":"NOT-READY (3 of 6 cave handlers emitted+validated; 3 pending specific 1098 tokens)",
 "cave":{"host":"SSLHandshakeUtilities.verifyCertificateCapabilities","usable":[hex(CAVE_LO),hex(CAVE_HI)],
         "usable_bytes":CAVE_HI-CAVE_LO,"opened_by":"0x3f70 41->1f (return) = M1 trust bypass + cave"},
 "reserved_pending_caves":reserved,"cke_overflow":cke_overflow,
 "emitted_handlers":alloc,"entry_patches":entries,"free_after_emitted":free_after,"cave_ext_base":reserved_ext,
 "inline_patches":[
   {"id":"getCipherSuites_ishr","site":"0x764a","orig":"8a","new":"8c"},
   {"id":"verifyCert_bypass+cave","site":"0x3f70","orig":"41","new":"1f"},
   {"id":"clientHello_ext_splice","site":"0x1f9a","orig":"671893","new":"a2d61f","cave_entry":"0x3f71(cave_ext)","return":"0x1fe4"},
 ],
 "serverKeyExchange":{"switch":"0x2477","rsa_arm":"0x24a2","dh_arm":"0x25d0","success_tail":"0x289d",
                      "hijack":"repoint ECDHE arm -> cave_ske"},
 "ec_ordinals_verified":{"ECCryptoSystem":30,"ECKeyPair":33,"ECPrivateKey":34,"ECPublicKey":35,"ECDHKeyAgreement(net_rim_crypto-2)":42},
 "keyex_design":"value-keyed KEY_EXCHANGE_MAP; i2s-normalize key; suites -16345/-16349/0x003C redirect to synthetic key 0x2f (resolves V4 ambiguity, from 342 verified get_keyex_patch)",
 "pending":pending,
 "device_dependent":["scan page bases/tokens","baseline SHA256 classref runtime addrs","encdec explicit-IV runtime offsets","snitrust/verify runtime sites"],
}
(ROOT/'astra_out_js/tls1098_m1_patch_table_v5.json').write_text(json.dumps(TABLE,indent=2))
print("wrote v5 JSON")
for h in alloc: print(f"  {h['name']:16} {h['at']}..{h['end']} ({h['len']}B)")
print("free after emitted:",free_after,"B (next free",reserved_ext,")")
print("cave_keyex tls disasm sanity:")
for p,sz,op,name,d in decode_insns(kx_tls,0,len(kx_tls)):
    if name in('if_icmpne','goto'): assert 0<=p+1+s8(kx_tls[p+1])<=len(kx_tls)
print("  branches in-range OK")
