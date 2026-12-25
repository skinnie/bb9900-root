#!/usr/bin/env python3
"""1098 EC import/token resolver (offline, read-only).

Outputs, for net_rim_crypto-10's M1 EC handlers:
  - the module-import index map (which _lib `mod` byte = which sibling module), from resolved refs;
  - the exact _lib call tokens (mod/cls/rout) for every EC/ECDH call cave_ske & clientKeyExchange need,
    with rout = the callee method's code offset in its module (mechanism proven: RSAPublicKey.<init>
    @0x5d67 == crypto-10 call `special mod3 rout=0x5d67`).

EC class ordinals (verified vs the actual 1098 COD class tables):
  net_rim_crypto:   ECCryptoSystem=30(0x1e) ECKeyPair=33(0x21) ECPrivateKey=34(0x22) ECPublicKey=35(0x23)
  net_rim_crypto-2: ECDHKeyAgreement=42(0x2a)

Usage: python3 import_lib_1098.py   (prints the token table; needs crypto_orig_sibs/*.cod + layout tool)
"""
import json, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
SIBS=ROOT/'crypto_orig_sibs'

# Module-import index map for net_rim_crypto-10 (verified from resolved cross-module refs in coddec):
#   `c0 3 module:net_rim_crypto.class#29`, `b9 2 ...crypto-1`, `b9 7 ...crypto-2`, `8 a ...crypto-9`.
MOD_INDEX = {'net_rim_crypto':3, 'net_rim_crypto-1':2, 'net_rim_crypto-2':7,
             'net_rim_crypto-9':0x0a, 'net_rim_crypto-4':9, 'net_rim_crypto-6':8, 'net_rim_crypto-7':5}

EC_ORD = {'ECCryptoSystem':0x1e,'ECKeyPair':0x21,'ECPrivateKey':0x22,'ECPublicKey':0x23,'ECDHKeyAgreement':0x2a}

def method_offsets(cod, ordinals):
    """Return {ordinal: {method_name:[code_offset,...]}} by running the layout tool."""
    import subprocess, io
    out=subprocess.run([sys.executable,str(HERE/'tls1098_layout_tool.py'),'--cod',str(cod),'report'],
                       capture_output=True,text=True).stdout
    d=json.loads(out[out.index('{'):])
    res={}
    for cl in d['classes']:
        if cl['ordinal'] in ordinals:
            md={}
            for m in cl['methods']: md.setdefault(m['name'],[]).append(m['code_offset'])
            res[cl['ordinal']]=(cl.get('fqcn'),md)
    return res

# Verified routs (code offsets in target module) for the exact variants M1 uses.
# Variant disambiguation proven: ascending offset == declaration order (ECCryptoSystem 0x2bff->0x2b82 delegation).
EC_TOKENS = {
  'new ECCryptoSystem':            'b9 03 1e',
  'ECCryptoSystem.<init>(String)': '06 03 82 2b 02',   # rout 0x2b82 parm2
  'new ECKeyPair':                 'b9 03 21',
  'ECKeyPair.<init>(ECCryptoSystem)':'06 03 80 2f 02',  # rout 0x2f80 parm2
  'ECKeyPair.getECPrivateKey':     '04 03 f9 2e 01',    # rout 0x2ef9 parm1
  'ECKeyPair.getECPublicKey':      '04 03 e7 2e 01',    # rout 0x2ee7 parm1
  'new ECPublicKey':               'b9 03 23',
  'ECPublicKey.<init>(ECCryptoSystem,byte[])':'06 03 d6 34 03', # rout 0x34d6 parm3 (decl#2 = byte[])
  'ECPublicKey.getPublicKeyData(boolean)':'04 03 e8 31 02',     # rout 0x31e8 parm2
  'checkcast ECPublicKey':         'c2 03 23',
  'instanceof ECPublicKey':        'c0 03 23',
  'ECDHKeyAgreement.generateSharedSecret':'08 07 2a a7 39',     # mod7 cls0x2a rout0x39a7 (static)
}

if __name__=='__main__':
    print("Module-import index map (net_rim_crypto-10):", MOD_INDEX)
    try:
        nrc=method_offsets(SIBS/'net_rim_crypto.cod',[30,33,34,35])
        nrc2=method_offsets(SIBS/'net_rim_crypto-2.cod',[42])
        print("\nVerified EC class method offsets (= rout tokens):")
        for ordn,(fqcn,md) in sorted({**nrc,**nrc2}.items()):
            print(f"  #{ordn} {fqcn}")
            for nm,offs in md.items():
                if nm in ('<init>','getECPrivateKey','getECPublicKey','getPublicKeyData','generateSharedSecret','createECKeyPair'):
                    print(f"      {nm}: {[hex(o) for o in offs]}")
    except Exception as e:
        print("(layout tool unavailable:",e,")")
    print("\nResolved M1 EC call tokens:")
    for k,v in EC_TOKENS.items(): print(f"  {k:42} = {v}")
    print("\nBLOCKERS for emitting cave_ske/clientKeyExchange EC bodies:")
    print("  1) 'EC256R1' literal absent from crypto-10 pool (default ctor 0x2bff uses EC163K1) -> staging must add the literal + supply its ldc index (symbolic @@EC256R1_LDC@@).")
    print("  2) DataBuffer read/write calls are fixup-form 01ffff (offset-keyed, non-relocatable); need 1098 fixup table resolved to real invokevirtual operands (coddec resolves the NAMES, so offline-doable).")
