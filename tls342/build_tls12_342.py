#!/usr/bin/env python3
"""build_tls12_342.py  -- legacy TLS 1.2 interoperability patch for the
7.1.0.342 net_rim_crypto-10 TLS module (BlackBerry Bold 9900, stock OS).

Static, offline patch generator.  Mirrors the proven 7.1.0.1098 reference
patch (/tmp/opencode/tlsedit/build_tls12_cod2.py) mapped onto the 342 build.

================================  IMPORTANT  ================================
The patch BASE is the *coddec-consistent* full module image:
    code: logical (0x1000-byte flash gap at code offset 0x0e6f removed) -> 0xd108
    data: FULL, gap PRESENT -> 0x8fac
This is byte-identical to the reference file net_rim_crypto-10_342.cod.

It is deliberately NOT tls342/net_rim_crypto-10_342_logical.cod.  That file
additionally removed a 0x3000-byte block from the DATA section at data offset
0x0b0c.  That block is *live DataBytes*: it contains the encoded identifiers
"MD5Digest" (data 0x17de) and "SHA1Digest" (data 0x19b4) that classrefs 15/16
point at, plus most debug strings.  The module's own classref/identifier
offset tables are expressed in the gap-PRESENT (0x8fac) coordinate system, so
removing that block makes the data section internally inconsistent and the
digest classrefs dangle.  The data-gap removal is therefore wrong; see
TLS342_PATCH_PLAN.md.  Code offsets are identical in both images, so the code
patches below apply unchanged whichever data image you ultimately flash.
=============================================================================

Reproducible: the base is rebuilt from the durable firmware payload
chevka_payload.bin.  Every patch is verified against an expected original byte
pattern before anything is written; if any check fails, nothing is written.
"""
from __future__ import annotations
import json, struct, sys
from pathlib import Path

ROOT = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
PAYLOAD = ROOT / 'chevka_extract/chevka_payload.bin'
OUT = ROOT / 'tls342'

HEADER_LEN = 0x2c
# Layout of the 342 module inside chevka_payload.bin (from extract_342_tls.py).
CODE_START   = 0xb966b08
CODE_SIZE    = 0xd108          # logical code size (flash gap already excluded)
CODE_GAP_OFF = 0x0e6f
CODE_GAP_LEN = 0x1000
DATA_START   = 0xe16ce6c
DATA_SIZE    = 0x8fac          # FULL data (gap PRESENT) -- the consistent image

# SHA-256 digest class name, RIM-identifier encoded (same bytes as the 1098
# reference).  decodeChars-decodes to exactly "SHA256Digest".
SHA256_ENC = bytes.fromhex('53484132353644b1651b')   # "SHA256Digest" (no NUL)

# ---- patch tables ---------------------------------------------------------
# Each CODE patch: (code_offset, expect_hex, new_hex, note)
CODE_PATCHES = [
    (0x8839, '160103', '160303',
     'TLSHandshakeProtocol.getLocalVersion: ireturn_sipush 0x0301 -> 0x0303 (TLS1.2)'),
    (0x8c61, '160103', '160303',
     'TLSRecordProtocol.getLocalVersion: ireturn_sipush 0x0301 -> 0x0303 (TLS1.2)'),
    (0x83d4, '2424', '2420',
     'finished (send path): bipush 36 -> 32  (verify_data seed length)'),
    (0x83e3, '2410', '2400',
     'finished (send path): bipush 16 -> 0   (2nd getDigest write offset)'),
    (0x8450, '2424', '2420',
     'finished (recv path): bipush 36 -> 32  (verify_data seed length)'),
    (0x845f, '2410', '2400',
     'finished (recv path): bipush 16 -> 0   (2nd getDigest write offset)'),
    (0x8937, '670040393a01030004', 'cc'*9,
     'TLSPRF.xorBytes(byte[],int,int): NOP the first (P_MD5) P_hash.xorBytes '
     'call so only the P_SHA1 slot (rerouted to SHA-256) contributes'),
]

# ---- OPTIONAL second pass: RFC 5246 full-secret PRF keying -----------------
# The primary patch (1098 parity) leaves TLSPRF.<init>'s secret split intact, so
# the surviving P_hash is keyed with the SECOND HALF of the master secret.
# RFC 5246 keys P_SHA256 with the WHOLE secret. Making istore_4 hold the full
# secret length (instead of len>>1) makes the P_SHA1 construction compute
# keyoff = len - len = 0 and keylen = len, with no change to the construction
# block itself. Enable with:  python3 build_tls12_342.py --full-secret-prf
# Apply ONLY if the primary patch's Finished check / key derivation fails.
FULL_SECRET_PRF_PATCHES = [
    (0x897b, '40a72c8c51', '40a751cccc',
     'TLSPRF.<init>: istore_4 = secret.length (was len>>1) '
     '-> P_hash keyed with full secret (aload_1 arraylength istore_4 nop nop)'),
    (0x8987, '780401', 'cccccc',
     'TLSPRF.<init>: drop odd-length round-up (iinc var4 +1 -> nop nop nop)'),
]

# Each DATA patch: (data_offset, expect_hex, new_hex, note)
# D1 overwrites the harmless debug string "SSL: Sent empty client certificate
#    message." (data 0x39f4) with encoded "SHA256Digest\0".
# D2/D3 repoint the MD5Digest / SHA1Digest classref clsName offsets to it.
STRING_OFF   = 0x39f4
CR_MD5_CLS   = 0x6ab6     # classref[15] clsName field (data offset)
CR_SHA1_CLS  = 0x6abe     # classref[16] clsName field (data offset)
DATA_PATCHES = [
    (STRING_OFF, b'SSL: Sent e'.hex(), (SHA256_ENC + b'\x00').hex(),
     'overwrite harmless debug string head with encoded "SHA256Digest\\0"'),
    (CR_MD5_CLS,  struct.pack('<H', 0x17de).hex(), struct.pack('<H', STRING_OFF).hex(),
     'classref[15] MD5Digest clsName 0x17de -> 0x%04x (SHA256Digest)' % STRING_OFF),
    (CR_SHA1_CLS, struct.pack('<H', 0x19b4).hex(), struct.pack('<H', STRING_OFF).hex(),
     'classref[16] SHA1Digest clsName 0x19b4 -> 0x%04x (SHA256Digest)' % STRING_OFF),
]


def build_base():
    """Rebuild the coddec-consistent full module from the firmware payload."""
    p = PAYLOAD.read_bytes()
    header = p[CODE_START - HEADER_LEN: CODE_START]
    assert len(header) == HEADER_LEN
    assert struct.unpack_from('<i', header, 0)[0] == -16162, 'bad flashId'
    code = (p[CODE_START: CODE_START + CODE_GAP_OFF] +
            p[CODE_START + CODE_GAP_OFF + CODE_GAP_LEN:
              CODE_START + CODE_SIZE + CODE_GAP_LEN])
    assert len(code) == CODE_SIZE, hex(len(code))
    data = p[DATA_START: DATA_START + DATA_SIZE]
    assert len(data) == DATA_SIZE, hex(len(data))
    # header must agree with reconstructed section sizes
    assert struct.unpack_from('<H', header, 0x26)[0] == CODE_SIZE
    assert struct.unpack_from('<H', header, 0x28)[0] == DATA_SIZE
    return bytearray(header), bytearray(code), bytearray(data)


def apply_patch(buf, off, expect_hex, new_hex, note, kind, report):
    exp = bytes.fromhex(expect_hex)
    new = bytes.fromhex(new_hex)
    assert len(new) == len(exp), f'{kind}@0x{off:x}: size change {len(exp)}->{len(new)}'
    cur = bytes(buf[off: off + len(exp)])
    if cur != exp:
        raise AssertionError(
            f'{kind}@0x{off:x}: expected {exp.hex()} found {cur.hex()} ({note})')
    buf[off: off + len(new)] = new
    report.append({'section': kind, 'offset': off, 'offset_hex': f'0x{off:x}',
                   'original': exp.hex(), 'patched': new.hex(), 'note': note})
    print(f'  {kind}@0x{off:04x}: {exp.hex()} -> {new.hex()}  {note}')


def main():
    # sanity: encoded identifier really decodes to "SHA256Digest"
    assert decode_ident(SHA256_ENC) == 'SHA256Digest', decode_ident(SHA256_ENC)

    full_secret = '--full-secret-prf' in sys.argv[1:]

    header, code, data = build_base()
    report = []
    print('CODE patches:')
    for off, exp, new, note in CODE_PATCHES:
        apply_patch(code, off, exp, new, note, 'code', report)
    if full_secret:
        print('CODE patches (second pass: RFC 5246 full-secret PRF):')
        for off, exp, new, note in FULL_SECRET_PRF_PATCHES:
            apply_patch(code, off, exp, new, note, 'code', report)
    print('DATA patches:')
    for off, exp, new, note in DATA_PATCHES:
        apply_patch(data, off, exp, new, note, 'data', report)

    patched = bytes(header) + bytes(code) + bytes(data)
    base_len = HEADER_LEN + CODE_SIZE + DATA_SIZE
    assert len(patched) == base_len, 'size changed!'

    out_cod = OUT / 'net_rim_crypto-10_342_tls12.cod'
    out_cod.write_bytes(patched)
    (OUT / 'net_rim_crypto-10_342_tls12_code.bin').write_bytes(bytes(code))
    (OUT / 'net_rim_crypto-10_342_tls12_data.bin').write_bytes(bytes(data))

    meta = {
        'base': 'reconstructed from chevka_payload.bin (code gap-removed 0xd108, '
                'data gap-PRESENT 0x8fac) == net_rim_crypto-10_342.cod',
        'output': str(out_cod),
        'output_size': len(patched),
        'code_size': CODE_SIZE, 'data_size': DATA_SIZE,
        'sha256digest_identifier_enc': SHA256_ENC.hex(),
        'sha256digest_identifier_data_offset': STRING_OFF,
        'full_secret_prf_second_pass': full_secret,
        'patches': report,
    }
    (OUT / 'patch_report.json').write_text(json.dumps(meta, indent=2) + '\n')
    print(f'\nwrote {out_cod} ({len(patched)} bytes), patch_report.json, '
          f'and standalone _code.bin/_data.bin')
    print(f'total patches: {len(report)}  (code {len(CODE_PATCHES)}, data {len(DATA_PATCHES)})')


# --- minimal RIM identifier decoder (for the self-check above) -------------
_DECODE = ["","in","et","it","init","init>","de","ce","get","cl","<init>","er","re","<cl","<clinit>","im","on","at","vi","en","vice","rim","net","device","ap","or","api","st","ion","pt","set","al","ro","an","ec","ed","$","ad","St","th","In","ss","ert","Pro","am","ry",".","ord","0","1","2","3","4","5","6","7","8","9","ata","em","<","rypt",">","ut","ar","A","B","C","D","E","F","G","H","I","J","K","L","M","N","O","P","Q","R","S","T","U","V","W","X","Y","Z","co","pert","ic","crypt","_","us","a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u","v","w","x","y","z","Propert","Property","ey","le","Data","va","se","ate","ava","ing","Rec","Val","java","ption","oc","ent","el","ang","io","id","um","rit","crypto","yst","ystem","Ex","Record","ch","Exce","Exception","read","is","gth","ort","ength","ist","int","Re","Key","un","mp","writ","write","Co","la","By","Length","ui","gr","ress","ac","ur","gram","to","ig","Fi","add","ex","dex","Datagram","PropertyVal","Ch","iv","Index","ring","ont","od","eld","Field","String","ase","ation","ect","ll","Of","ocus","ag","List","end","Ad","cld","cldc","lic","ra","up","comp","rec","ran","record","Focus","ow","rans","ext","te","ew","getP","il","ener","umb","op","iz","getM","lang","system","System","base","age","der","ip","No","He","key","Listener","ize","ub","thumb","Up","Stre","Id","pa","Stream","open","ess","Stat","out","ange","send","port","idth","essage","ition","ime","\xff"]
def decode_ident(enc: bytes) -> str:
    out = []; i = 0
    while i < len(enc):
        b = enc[i]
        if b == 0: break
        if b == 0xff:
            i += 1; out.append(chr(enc[i]))
        else:
            out.append(_DECODE[b])
        i += 1
    return ''.join(out)


if __name__ == '__main__':
    sys.exit(main())
