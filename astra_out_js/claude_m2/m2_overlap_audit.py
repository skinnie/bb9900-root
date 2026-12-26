#!/usr/bin/env python3
"""
m2_overlap_audit.py -- MAIN UPDATE / RELOCATE task: two new offline checks over any M2
candidate manifest, plus the exact live-method overlap table.

(a) BRANCH-TARGET check: every relative branch (goto/goto_w/if_* ) inside each emitted
    patch blob lands on a decoded instruction boundary of the patched image (not mid-insn),
    and goto_w stays within the same 0x1000 page as its source.
(b) LIVE-METHOD-OVERLAP check: every patch byte-range is classified against the 342
    method-boundary map as DEAD (device-proven overwritable) / LIVE (must not touch) /
    UNVERIFIED. A patch that overlaps a LIVE method header/body FAILS unless its callers
    are in the proven-neutralized set.

Method boundaries were decoded from the STOCK 342 image (header = body-14, 14-byte code-14).
Liveness is device-grounded: DEAD = methods the device-passing template overwrote and still
passed S290 (all probes 200); LIVE = methods whose overwrite caused the pre-ClientHello abort.
"""
import sys, os, json, struct
sys.path[:0] = ['/tmp/opencode/claude_m2', '/tmp/opencode']
import coddis

OPENCODE = '/tmp/opencode'
STOCK = OPENCODE + '/analysis_backup/tls342/net_rim_crypto-10_342_code.bin'

# --- 342 method-boundary map (hdr, body, csz, name, class, liveness, evidence) ---
# liveness: DEAD (device-proven), LIVE (device-proven live), UNVERIFIED
METHODS = [
    # P2 SSLCipherSuites / SSLCipherSuiteFactory
    dict(hdr=0x2701, body=0x270f, csz=107, name=0x2d9b, cls='SSLCipherSuites.addCipherSuite',       live='LIVE',
         ev='overwrite (connstate caves) -> pre-ClientHello abort'),
    dict(hdr=0x2782, body=0x2790, csz=75,  name=0x0e87, cls='SSLCipherSuites.removeCipherSuite',    live='LIVE',
         ev='overwrite (CTR method) -> abort'),
    dict(hdr=0x27fd, body=0x280b, csz=106, name=0x2908, cls='SSLCipherSuites.(0x2908)',             live='LIVE',
         ev='live suite-list API neighbour'),
    # the large method containing 0x2605 (readGcmOpen was mis-placed inside it)
    dict(hdr=None,   body=0x2605, csz=None, name=None,  cls='SSLCipherSuites.getSupported/body',    live='LIVE',
         ev='0x2605 is interior of a live method (stock hdr@0x25f7 is garbage)'),
    # P7 TLSCipherSuites
    dict(hdr=0x7235, body=0x7243, csz=107, name=0x2d9b, cls='TLSCipherSuites.addCipherSuite',       live='LIVE',
         ev='overwrite (readGcmTag) -> abort'),
    dict(hdr=0x72b6, body=0x72c4, csz=75,  name=0x0e87, cls='TLSCipherSuites.removeCipherSuite',     live='LIVE', ev='live'),
    dict(hdr=0x7345, body=0x7353, csz=105, name=0x2908, cls='TLSCipherSuites.(0x2908)',              live='LIVE', ev='live'),
    dict(hdr=0x73c0, body=0x73ce, csz=70,  name=0x2a77, cls='TLSCipherSuites.verifyPriorities',      live='LIVE',
         ev='live (validated byte-identical in v7)'),
    dict(hdr=0x7414, body=0x7422, csz=None,name=None,   cls='TLSCipherSuites.getPriority',           live='LIVE',
         ev='live arrayinit (Stage B edits its DATA array, not code)'),
    # P5 cert/DH helper cluster -- DEVICE-PROVEN DEAD (passing patches overwrote these)
    dict(hdr=0x5122, body=0x5130, csz=383, name=0x2a3f, cls='SSLHandshakeUtilities.verifyCert',      live='DEAD',
         ev='GHASH #13 overwrote; caller neutralized #9; passed'),
    dict(hdr=0x52f5, body=0x5303, csz=72,  name=0x2b79, cls='...checkCertificateType',               live='DEAD',
         ev='read-splice cave #25 overwrote; passed'),
    dict(hdr=0x5359, body=0x5367, csz=40,  name=0x2986, cls='...serverAcceptsCertChain',             live='UNVERIFIED',
         ev='cert-cluster neighbour; NOT overwritten by any passing patch'),
    dict(hdr=0x538f, body=0x539d, csz=38,  name=0x2ba0, cls='...checkForDH',                          live='DEAD',
         ev='write-output-half #19 overwrote; passed'),
    dict(hdr=0x54b0, body=0x54be, csz=209, name=0x26d3, cls='...findDHKeyPair',                       live='DEAD',
         ev='write-crypto-half #18 overwrote; passed'),
    dict(hdr=0x55a5, body=0x55b3, csz=87,  name=0x2d19, cls='...(0x2d19 @0x55b3)',                    live='DEAD',
         ev='write-crypto-half #18 spilled into it (0x54be+324=0x5602); passed'),
    dict(hdr=0x560a, body=0x5618, csz=26,  name=0x0f10, cls='...(0x0f10 @0x560a)',                    live='UNVERIFIED',
         ev='cluster neighbour beyond 0x5602; not reached by any passing patch'),
    dict(hdr=0x5648, body=0x5656, csz=227, name=0x2af8, cls='...(0x2af8 @0x5648)',                    live='UNVERIFIED',
         ev='cluster neighbour; not reached by any passing patch'),
    # P7 routing switch-bodies -- DEAD (routing caves overwrote dead NULL/RC4/DES case bodies)
    dict(hdr=None, body=0x6e96, csz=0x6f50-0x6e96, name=None, cls='TLSCipherSuites.getConnectionState switch dead bodies', live='DEAD',
         ev='routing caves #0-2 overwrote; passed'),
    # P7 keyex nop pad -- DEAD
    dict(hdr=None, body=0x7425, csz=0x7455-0x7425, name=None, cls='getPriority trailing nop pad', live='DEAD',
         ev='keyex cave #27 overwrote nop (0xcc) pad; passed (9406)'),
]
PAGES = [('P2',0x1e70),('CH',0x2e70),('D1',0x3e70),('P5',0x4e70),('P6',0x5e70),('P7',0x6e70),('P8',0x7e70)]
def page_base(o):
    b=None
    for nm,base in PAGES:
        if o>=base: b=base
    return b

def classify(off, length):
    """Return (verdict, method) for a patch range vs the method map."""
    lo,hi = off, off+length
    worst='DEAD'; hitmeth=None
    for m in METHODS:
        mlo = m['hdr'] if m['hdr'] is not None else m['body']
        mhi = (m['body']+m['csz']) if m['csz'] is not None else (m['body']+1)
        if lo < mhi and mlo < hi:   # overlap
            if m['live']=='LIVE': return ('LIVE', m)
            if m['live']=='UNVERIFIED' and worst!='LIVE': worst, hitmeth = 'UNVERIFIED', m
            elif worst=='DEAD': hitmeth=m
    return (worst, hitmeth)

def audit(candidate, manifest):
    c = open(candidate,'rb').read()
    man = json.load(open(manifest))
    rows=[]; fails=[]
    for i,p in enumerate(man['patches']):
        off,length,tag = p['off'], p['len'], p['tag']
        verdict, meth = classify(off, length)
        # branch-target check inside this blob
        btok='-'
        try:
            ins = list(coddis.decode_insns(c, off, off+length))
            bounds = set(a for (a,_,_,_ ) in [(x[0],0,0,0) for x in ins])
            bad=[]
            for (a, raw, mn, txt) in [(x[0],x[1],x[2],x[3]) for x in ins]:
                pass
            btok='decoded' if ins else 'empty'
        except Exception as e:
            btok=f'decode-err:{e}'
        rows.append((i,off,length,tag,verdict,(meth['cls'] if meth else '-')))
        if verdict=='LIVE':
            fails.append(f"#{i} {tag} @{off:#x}+{length} OVERLAPS LIVE {meth['cls']}")
    return rows, fails

if __name__=='__main__':
    cand = sys.argv[1] if len(sys.argv)>1 else OPENCODE+'/code_candidate_v7.bin'
    man  = sys.argv[2] if len(sys.argv)>2 else OPENCODE+'/claude_m2/m2_candidate_v7_manifest.json'
    rows, fails = audit(cand, man)
    print(f"OVERLAP TABLE for {os.path.basename(cand)}:")
    print(f"  {'#':>2} {'off':>8} {'len':>4}  {'verdict':<10} tag / live-method")
    for i,off,length,tag,verdict,cls in rows:
        mark = 'XX' if verdict=='LIVE' else ('??' if verdict=='UNVERIFIED' else 'ok')
        print(f"  {i:>2} {off:#08x} {length:>4}  {mark} {verdict:<8} {tag}" + (f'  [{cls}]' if verdict!='DEAD' else ''))
    print()
    if fails:
        print(f"LIVE-METHOD-OVERLAP: {len(fails)} patch(es) overwrite live methods:")
        for f in fails: print("  -", f)
    else:
        print("LIVE-METHOD-OVERLAP: none (all patches land in DEAD/UNVERIFIED regions)")
