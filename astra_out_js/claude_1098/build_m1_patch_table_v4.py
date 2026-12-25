#!/usr/bin/env python3
"""Build + validate the 1098 M1 V4 patch table (offline, read-only)."""
import json, hashlib, struct
from pathlib import Path

ROOT = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
BASE = ROOT/'opencode_work/claude_1098'
CODE = open(BASE/'net_rim_crypto-10_1098_code.bin','rb').read()

def b(off,n): return CODE[off:off+n].hex()

# --- goto_w helpers (3-byte form: opcode a2 + s16 little-endian; target = p+1+disp) ---
def gotow3(p, target):
    disp = target-(p+1)
    assert -32768<=disp<=32767, f"disp {disp:#x} out of s16 range at {p:#x}->{target:#x}; use 5-byte goto_w"
    return bytes([0xa2])+struct.pack('<h',disp), disp

# ---- Cave allocation inside freed verifyCertificateCapabilities body [0x3f71..0x4142] (465B) ----
CAVE_BASE=0x3f71; CAVE_END=0x4142
cave = {
  "host_method":"SSLHandshakeUtilities.verifyCertificateCapabilities",
  "host_range":["0x3f6f","0x4142"],
  "freed_by":"1-byte early return at 0x3f70 (enter stays at 0x3f6f); also IS the M1 trust/capability bypass",
  "usable":[hex(CAVE_BASE),hex(CAVE_END)],"usable_bytes":CAVE_END-CAVE_BASE,
  "sub_alloc":[
    {"name":"cave_ext (clientHello extension writer)","at":hex(0x3f71),"budget":200},
    {"name":"cave_ske (EC ServerKeyExchange parser)","at":hex(0x4039),"budget":64},
    {"name":"cave_keyex (getKeyExchangeAlgorithm i2s remap)","at":hex(0x4079),"budget":50},
    {"name":"cave_ccs (checkCipherSuite i2s)","at":hex(0x40ab),"budget":40},
  ],
  "overflow_caves":[
    {"name":"WTLSRecordProtocol.read","range":["0xbe69","0xc231"],"bytes":968,"reach":"5-byte goto_w only"},
    {"name":"WTLSHandshakeProtocol.serverCertificate","range":["0xa64d","0xa9ca"],"bytes":893},
    {"name":"WTLSRecordProtocol.write","range":["0xc25a","0xc5c6"],"bytes":876},
  ],
  "frame_rule":"Executing frame is the SOURCE (patched) method's, not the host's. Bump the SOURCE method's maxStack/maxLocals (in its classdef) to cover its cave segment; cave code must use local slots within the source method's (bumped) maxLocals. Keep host 'enter' at method entry; terminate cave segments with the source method's return kind.",
}

# ---- clientHello splice math (verified) ----
ch_src=0x1f9a; ch_ret=0x1fe4
ch_jmp, ch_disp = gotow3(ch_src, CAVE_BASE)
# original bytes being overwritten (first 3 of the 74-byte extension block 0x1f9a..0x1fe4)
ch_orig = b(ch_src,3)

patches=[
  {"id":"getCipherSuites_ishr","site":"0x764a","len":1,"orig":b(0x764a,1),"new":"8c",
   "kind":"inline","verified":True,"note":"ishl(8a)->ishr(8c); recovers high byte of unsigned-positive suite."},

  {"id":"verifyCertificateCapabilities_bypass_AND_cave","site":"0x3f70","len":1,"orig":b(0x3f70,1),"new":"1f",
   "kind":"inline","verified":True,
   "note":"static void method: 'return' right after 'enter'. Bypasses cert-capability check (M1 trust bypass) and frees 0x3f71..0x4142 as cave. orig 0x41=aload_2."},

  {"id":"clientHello_ext_splice","site":hex(ch_src),"len":3,"orig":ch_orig,"new":ch_jmp.hex(),
   "kind":"branch-to-cave","verified_math":True,
   "disp":ch_disp,"cave_entry":hex(CAVE_BASE),"return_to":hex(ch_ret),
   "overwrites_block":["0x1f9a","0x1fe4"],"dead_after":"0x1f9d..0x1fe3 (74B block minus 3; nothing branches into its interior)",
   "note":"Replaces native (renegotiation-only, field-0x18-guarded) extension writer with M1 writer in cave_ext. Cave writes renegotiation_info + supported_groups + signature_algorithms + ec_point_formats with correct total length, then goto_w 0x1fe4. Must bump clientHello maxStack/maxLocals.",
   "handler_bytes":"PENDING: depends on verified DataBuffer writer routine sigs (mod0a cls40 rout 7112=putShort,712c,7154); spec'd, not emitted."},

  {"id":"serverKeyExchange_ec_hijack","switch":"0x2477","switch_kind":"tableswitch cnt=12 (iload_3=internal kex id 0..11)",
   "arms":{"0":"0x2894(fail/alert47)","1":"0x2496(alert10)","2":"0x24a2(RSA SKE)","3":"0x2496","4":"0x2496",
           "5-9":"0x25d0(DH SKE)","10":"0x2894","11":"0x25d0"},
   "success_tail":"0x289d (stores server kex key into field 7; return 0x28af)",
   "hijack":"repoint the arm selected by the ECDHE internal kex id into cave_ske; cave reads curve_type(1)+named_curve(2)+point_len(1)+point, builds ECPublicKey, putfield 7, goto_w 0x289d",
   "kind":"switch-arm-repoint + cave","verified_structure":True,
   "note":"ECDHE internal id must be fixed consistently with getKeyExchangeAlgorithm remap, CKE switch (0x6fc3) and getConnectionState. 342 ref cave 0x3657 -> tail 0x3a5e; 1098 tail = 0x289d. handler_bytes PENDING EC-ctor verification."},

  {"id":"cke_ecdh","method":"0x6fab","lookupswitch":"0x6fc3","ecdhe_arm":"0x701c","default":"0x7026",
   "kind":"branch-to-cave","EMITTED":"inherited-from-V2","lib_tokens_verified_by_me":False,
   "handler_bytes_130B":"0e6707c004234eb9011ccf0601eb4b01574124100138000241230805416a713896083fde5858a24800b9041ecf28c81506040f2c0258b90421cf4206040d300259430404862f016707c2042323080e2acf39583f425f0a430404742f01230404753202583893094142a7dee9a20a004142a708054150714142013200023f41de751f",
   "ordinal_sites":{"+0x05":"ECPublicKey 0x23","+0x2b":"ECCryptoSystem 0x1e","+0x38":"ECKeyPair 0x21","+0x4b":"ECPublicKey 0x23"},
   "note":"ECDHE arm 0x701c (throws) -> cave; 130B handler from V2 with 1098 EC ordinals applied. mod/cls/rout lib tokens inside were NOT independently re-verified against 1098 this pass."},

  {"id":"getKeyExchangeAlgorithm","method_body_tls":["0x5f14","0x5f22"],"method_body_ssl":["0x13e0","0x13f7"],
   "raw_tls":"dd6d155e003701ffff02c2ffff1b","raw_ssl":"dd6d0721003701ffff02c2ffff1b",
   "kind":"branch-to-cave","EMITTED":False,"open_question":True,
   "note":"V3/V4-prior assumed this is the i2s signed-suite matcher. FINDING: SSLRecordProtocol.getKeyExchangeAlgorithm(suite) @0x4f5a invokestatic -> 0x13e0 passing the suite value, so 0x13e0/0x5f14 ARE on the suite-value path and do a KEY_EXCHANGE_MAP lookup. BUT the map key-encoding (index-keyed vs suite-value-keyed) is ambiguous in the staggered coddec clinit dump. If value-keyed and readShort() is signed, insert i2s before the lookup (copy original operand bytes, splice i2s) in a cave. DO NOT emit until the map key build (TLSCiphinitSuites.<clinit> @0x642d, SSLCiphinitSuites.<clinit> @0x181c) is disassembled to confirm the key values."},

  {"id":"checkCipherSuite_i2s","compare_site":{"iaload":"0x42da","iload_1":"0x42db","if_icmpne":"0x42dc"},
   "kind":"branch-to-cave","verified":True,"EMITTED":True,
   "method":["0x42ce","0x42e7"],
   "entry_patch":{"site":"0x42cf","orig":b(0x42cf,3),"new":"a2dbfd","note":"keep enter@0x42ce; goto_w -> cave_ccs 0x40ab"},
   "cave_ccs":{"at":"0x40ab","len":25,
     "bytes":"3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318",
     "maxStack_bump":0,"maxLocals_bump":0,
     "disasm":"aload_0;arraylength;istore_2;iconst_0;istore_3; L:iload_3;iload_2;if_icmpge END; aload_0;iload_3;iaload;i2s;iload_1;if_icmpne NEXT; iconst_1;ireturn; NEXT:iinc s3,1;goto L; END:iconst_0;ireturn"},
   "note":"self-contained (no lib tokens): re-emits the linear search with i2s(0x72) normalizing arr[j] to signed before compare. Fully disassembles; branches resolve in-cave. No frame bump (reuses slots 0-3)."},

  {"id":"getConnectionState_literals","ssl":{"range":["0xf1a","0x10f8"],"switch":"0xf52"},
   "tls":{"range":["0x5bf8","0x5ecf"]},"kind":"inline-literal",
   "note":"patch the AES128-SHA256 arm literals (key/IV sizes + SHA256 MAC) in the arm selected by 0xC027's priority index; equal-length edits, no cave. Exact arm pending finalized priority index."},
]

table={
  "schema":"tls1098_m1_patch_table/v4","generated":"2026-12-25",
  "module":"net_rim_crypto-10","os":"7.1.0.1098",
  "code_sha256":hashlib.sha256(CODE).hexdigest(),
  "cave_solution":cave,
  "patches":patches,
  "ec_ordinals_verified_from_1098":{"ECCryptoSystem":30,"ECKeyPair":33,"ECPrivateKey":34,"ECPublicKey":35,"ECDHKeyAgreement":42},
  "goto_w_reach":{"form_3B":"s16 +-32767 (target=p+1+disp)","form_5B":"s32 (for WTLS overflow caves)",
                  "clientHello_to_cave_disp":ch_disp},
  "handler_emission_status":{
     "cave_ccs":"EMITTED+VALIDATED (self-contained, 25B)",
     "cke_ecdh":"EMITTED (V2-inherited 130B, lib tokens unverified this pass)",
     "cave_keyex":"BLOCKED: resolve KEY_EXCHANGE_MAP key encoding (<clinit> @0x642d / @0x181c) first",
     "cave_ext":"BLOCKED: confirm TLSNoCopyByteArrayOutputStream writer sigs (mod0a cls40 rout 7112/712c/7154 arg order)",
     "cave_ske":"BLOCKED: confirm EC-ctor tokens (mod03 cls38/33, rout 50e4/5d67, mod07 cls51 rout7901) build an ECPublicKey from (namedCurve, point)"},
  "device_dependent":["scan page bases/tokens","baseline SHA256 classref runtime addrs",
                      "encdec explicit-IV runtime offsets","snitrust/verify runtime sites"],
}
out=ROOT/'astra_out_js/tls1098_m1_patch_table_v4.json'
out.write_text(json.dumps(table,indent=2))
print("wrote",out,out.stat().st_size,"B")
print("clientHello splice bytes:",ch_jmp.hex(),"disp",hex(ch_disp),"orig",ch_orig)
print("cave usable bytes:",cave['usable_bytes'])
print("code_sha256",table['code_sha256'][:16])
