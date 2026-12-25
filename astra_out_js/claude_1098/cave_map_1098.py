#!/usr/bin/env python3
"""Cave-candidate analysis for 1098 net_rim_crypto-10 M1."""
import json, sys
from pathlib import Path

BASE = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/claude_1098')
L = json.load(open(BASE/'tls1098_layout_full.json'))
CODE = open(BASE/'net_rim_crypto-10_1098_code.bin','rb').read()

# flat method list with sizes
flat=[]
for cl in L['classes']:
    for m in cl['methods']:
        flat.append([m['code_offset'], cl.get('class'), cl.get('fqcn'), m['name'], m['kind']])
flat.sort(key=lambda e:e[0])
for i in range(len(flat)):
    end = flat[i+1][0] if i+1<len(flat) else len(CODE)
    flat[i].append(end)
    flat[i].append(end-flat[i][0])

# Classes NOT on the TLS1.2 client handshake path (candidate dead space on a TLS1.2-forced client)
DEAD_PKG_HINTS = ('wtls20','.ui.','.server.','ssl30.SSL_HMAC','WTLS')
def deadish(fqcn, name):
    f=fqcn or ''
    if 'wtls20' in f: return 'WTLS (unused on TLS1.2 client)'
    if '.ui' in f: return 'UI dialog (unused on headless client)'
    if '.server' in f: return 'server-only'
    return ''

print("# Largest methods (potential caves / reuse targets)")
print(f"{'off':>8} {'end':>8} {'size':>6}  class.method")
for o,cn,fq,mn,kind,end,size in sorted(flat,key=lambda e:-e[6])[:40]:
    tag=deadish(fq,mn)
    print(f"{o:#8x} {end:#8x} {size:6d}  {cn}.{mn}  {tag}")

print("\n# M1-relevant methods we may bypass->reuse as cave")
for o,cn,fq,mn,kind,end,size in flat:
    if mn in ('vinitifyCertificateCapabilities','checkForDH','sinitvinitAcceptsCertChain','checkCertificateType','writeClientCertificate') and 'ssl30' in (fq or ''):
        print(f"  {cn}.{mn} [{o:#x}..{end:#x}] size={size}")
