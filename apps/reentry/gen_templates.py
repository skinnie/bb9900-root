#!/usr/bin/env python3
"""Build chunk classes + Templates.java from reentry/web/templates/*.js + on-device verify."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'build', 'gen')
verify = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, 'build', 'stage_verify.js')
os.makedirs(outdir, exist_ok=True)
files = [
    ('scan', 'stage_scan.js', os.path.join(ROOT, 'reentry/web/templates/stage_scan.js')),
    ('baseline', 'stage_baseline.js', os.path.join(ROOT, 'reentry/web/templates/stage_baseline.js')),
    ('encdec', 'stage_encdec.js', os.path.join(ROOT, 'reentry/web/templates/stage_encdec.js')),
    ('snitrust', 'stage_snitrust.js', os.path.join(ROOT, 'reentry/web/templates/stage_snitrust.js')),
    ('cipher', 'stage_cipher.js', os.path.join(ROOT, 'reentry/web/templates/stage_cipher.js')),
    ('verify', 'stage_verify.js', verify),
]
CHUNK = 4096
chunks = []  # (const, javaclass, jsstring)
methods = []
for k, fn, path in files:
    s = open(path, encoding='utf-8').read()
    assert all(ord(c) < 128 for c in s), k
    names = []
    for i in range(0, len(s), CHUNK):
        part = s[i:i+CHUNK]
        cname = 'Tpl%d' % len(chunks)
        lit = json.dumps(part)
        assert len(lit) < 12000, (k, i, len(lit))
        open(os.path.join(outdir, cname + '.java'), 'w', encoding='utf-8').write(
            'public class %s { static String S = %s; }\n' % (cname, lit))
        chunks.append(cname)
        names.append(cname)
    methods.append((k, names))
lines = ['public class Templates {']
lines.append('    static String get(String k) {')
for k, names in methods:
    lines.append('        if (k.equals("%s")) {' % k)
    lines.append('            StringBuffer sb = new StringBuffer(%d);' % 0)
    for n in names:
        lines.append('            sb.append(%s.S);' % n)
    lines.append('            return sb.toString();')
    lines.append('        }')
lines.append('        return null;')
lines.append('    }')
lines.append('}')
open(os.path.join(outdir, 'Templates.java'), 'w', encoding='utf-8').write('\n'.join(lines))
print('wrote', len(chunks), 'chunk classes + Templates.java in', outdir)
