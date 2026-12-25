#!/usr/bin/env python3
"""Build stage_mega.js from the four landed patch stages.

- common exploit prefix from stage_baseline.js (up to the end of the sc prologue)
- concatenates the patch bodies of baseline/encdec/snitrust/cipher into ONE
  kernel stub `sc`
- relocates STUB from V+0xA40 (360-instr limit) to DBUF+0x11000 (free 0x2000
  bytes, same DBUF mapping that already executes V+0xA40), raising the limit
  to 2000 instructions
- keeps baseline's JS tail (putStr, writeQ, HTTPS trigger, status readback,
  beacons) with S287 -> S293
"""
import re
from pathlib import Path

T = Path('/tmp/opencode/web/templates')
L = (T / 'stage_baseline.js').read_text().split('\n')
E = (T / 'stage_encdec.js').read_text().split('\n')
S = (T / 'stage_snitrust.js').read_text().split('\n')
C = (T / 'stage_cipher.js').read_text().split('\n')

# 1-based line helpers
prefix   = L[0:453]      # lines 1..453 (through "addAbortBranch(0x0A000000); // beq abort")
base_body = L[453:525]   # lines 454..525 (baseline patch body, ends at checkByte D1_AA1)
tail     = L[525:]       # lines 526..end (stub tail + JS post-trigger)

# sanity checks on boundaries
assert 'beq abort' in prefix[-1], prefix[-1]
assert 'fresh-boot patch stage' in base_body[0], base_body[0]
assert 'checkByte(@@D1_AA1@@,0x53)' in base_body[-1], base_body[-1]
assert base_body[-1].strip().endswith('// D1 \'S\''), base_body[-1]
assert 'scReg(0,0x600d0001)' in tail[0], tail[0]

def body(lines, start_pat, end_pat):
    i = next(i for i, l in enumerate(lines) if start_pat in l)
    j = next(j for j in range(i, len(lines)) if end_pat in lines[j])
    return lines[i:j+1]

enc_body = body(E, '// S288 fresh-boot patch stage', 'mark(0x8888);')
sni_body = body(S, '// S289 fresh-boot patch stage', 'mark(0x7777);')
cip_body = body(C, '// S292 0x003C cipher-suite patch', 'checkByte(D1B+0xab4,0x53);')
assert enc_body[-1].strip() == 'mark(0x8888);'
assert sni_body[-1].strip() == 'mark(0x7777);'
assert '0x600d0001' not in '\n'.join(enc_body)
assert '0x600d0001' not in '\n'.join(sni_body)
assert '0x600d0001' not in '\n'.join(cip_body)

# arrays needed by patch bodies (defined early in encdec/snitrust but outside sc)
enc_arrays = [l for l in E[162:164] if l.strip().startswith('var ENC=') or l.strip().startswith('var DEC=')]
sni_arrays = [l for l in S[162:164] if l.strip().startswith('var SNI=') or l.strip().startswith('var SIG=')]
assert len(enc_arrays) == 2 and len(sni_arrays) == 2

# insert arrays right after "var OUT=..." line in prefix
out_idx = next(i for i, l in enumerate(prefix) if 'var OUT=((DBUF+0x10000)' in l)
prefix = prefix[:out_idx+1] + enc_arrays + sni_arrays + prefix[out_idx+1:]

new = prefix + ['          // ---- merged baseline patch body (S287) ----'] + base_body \
    + ['          // ---- merged encdec patch body (S288) ----'] + enc_body \
    + ['          // ---- merged snitrust patch body (S289) ----'] + sni_body \
    + ['          // ---- merged cipher patch body (S292) ----'] + cip_body \
    + tail
txt = '\n'.join(new)

# relocate STUB inside DBUF (free DBUF+0x11000..0x13000)
assert txt.count('var STUB=((V+0xA40)>>>0);') == 1
txt = txt.replace('var STUB=((V+0xA40)>>>0);', 'var STUB=((DBUF+0x11000)>>>0);')
# raise instruction limit and rename baselines
assert txt.count('if(sc.length>360){ throw new Error("S287 stub too big') == 1
txt = txt.replace('if(sc.length>360){ throw new Error("S287 stub too big',
                  'if(sc.length>2000){ throw new Error("S293 stub too big')
txt = txt.replace('S287', 'S293')
# STAGE_ID / header comments
txt = txt.replace('// S293 fresh-boot patch stage using S213 scanned bases',
                  '// S293 MEGA patch stage (baseline+encdec+snitrust+cipher in one stub)')
(T / 'stage_mega.js').write_text(txt)
print('wrote stage_mega.js lines=%d bytes=%d' % (txt.count('\n') + 1, len(txt)))

# verify every @@TOKEN@@ is in server's make_tokens keys
srv = Path('/tmp/opencode/web/dyn_server_v2.py').read_text()
mk = srv[srv.index('def make_tokens'):srv.index('def render_stage')]
known = set(re.findall(r"'(@@[A-Za-z0-9_]+@@)'", mk))
used = set(re.findall(r'@@[A-Za-z0-9_]+@@', txt))
missing = sorted(used - known)
print('tokens used=%d missing=%s' % (len(used), missing))
