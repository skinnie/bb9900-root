#!/usr/bin/env python3 -u
"""Static prep for SBL dump RE (no device access).
Usage: python3 sbl_scan.py sbl_dump.bin
Scans the pre-partition dump (blocks 0..0x178, 24.6 MB) for:
 - ASCII strings (functions/files/Qualcomm markers)
 - SHA-256 / SHA-1 / MD5 constant tables
 - ARM vector tables / likely code-entry boundaries (B, LDR PC, ...)
 - LDR/SBL/OSBL markers
"""
import sys, re, struct

def main(path):
    d = open(path, 'rb').read()
    print("file %s size %#x (%d)" % (path, len(d), len(d)))
    # strings
    print("=== strings (len>=6, first 200) ===")
    n = 0
    for m in re.finditer(rb'[\x20-\x7e]{6,}', d):
        s = m.group().decode('latin1')
        if any(k in s for k in ('SHA', 'sha', 'SBL', 'sbl', 'OSBL', 'osbl', 'hash', 'auth', 'sign', 'Sign',
                                'Qualcomm', 'AMSS', 'amss', 'PBL', 'pbl', 'cert', 'rsa', 'RSA', 'MIBIB',
                                'verify', 'Verify', 'OEM', 'QCSBL', 'boot', 'Boot', 'Download', 'dload')):
            print(" %#x: %s" % (m.start(), s[:120]))
            n += 1
            if n >= 200:
                print("  ... (truncated)")
                break
    # constant tables
    tables = {
        'SHA256_K': bytes.fromhex('982f8a42' '9144e771' 'a9b5cf79' '1f83d9ab' '5be0cd19'),
        'SHA256_K_full_first2': struct.pack('<II', 0x428a2f98, 0x71374491),
        'SHA1_K': struct.pack('<I', 0x5A827999) + struct.pack('<I', 0x6ED9EBA1),
        'MD5_K': struct.pack('<I', 0xd76aa478) + struct.pack('<I', 0xe8c7b756),
        'AES_sbox': bytes.fromhex('637c777bf26b6fc5'),
        'RSA_OID_sha256RSA': bytes.fromhex('2a864886f70d01010b'),
    }
    print("=== constant tables ===")
    for name, pat in tables.items():
        idx = 0; hits = []
        while True:
            j = d.find(pat, idx)
            if j < 0: break
            hits.append(j); idx = j + 1
        print(" %-22s %d hits: %s" % (name, len(hits), [hex(h) for h in hits[:20]]))
    # ARM vector tables: at 4-byte aligned offsets with B/ldr pc patterns
    print("=== candidate ARM vector tables / entry points ===")
    cnt = 0
    for off in range(0, len(d) - 32, 4):
        w0 = struct.unpack_from('<I', d, off)[0]
        # ARM B: cond 1110 imm24 -> top 4 bits 0xA? (0xEA000000 mask 0x0F000000==0x0A000000)
        if (w0 & 0xFF000000) == 0xEA000000:
            # check next words look like ARM vectors: ldr pc,[pc,#imm] (E59FFxxx) or mov pc (E59F/others)
            ws = struct.unpack_from('<4I', d, off + 4)
            ldr_pc = sum(1 for w in ws if (w & 0xFFFFF000) == 0xE59FF000)
            if ldr_pc >= 2:
                print(" %#x: B + %d LDR-PC vectors  words=%s" % (off, ldr_pc, [hex(x) for x in (w0,) + ws]))
                cnt += 1
                if cnt > 30:
                    print("  ...")
                    break
    # code density by 64KB block using capstone if available
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        print("=== code-like instruction ratio per 64KB (capstone linear) ===")
        for b in range(0, min(len(d), 0x1790000), 0x10000):
            blk = d[b:b + 0x10000]
            ins = list(md.disasm(blk[:0x4000], b))
            # heuristic: count sane mnemonics
            good = sum(1 for i in ins if i.mnemonic in ('mov', 'ldr', 'str', 'bl', 'b', 'bx', 'blx', 'push', 'pop',
                                                       'add', 'sub', 'cmp', 'ldrb', 'strb', 'ldm', 'stm',
                                                       'movw', 'movt', 'ldmia', 'stmia', 'orr', 'and', 'eor'))
            if ins and good / len(ins) > 0.45:
                print("  %#x: %d insn, %.0f%% typical" % (b, len(ins), 100.0 * good / len(ins)))
    except ImportError:
        print("(capstone not available)")
    print("done")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    main(sys.argv[1])
