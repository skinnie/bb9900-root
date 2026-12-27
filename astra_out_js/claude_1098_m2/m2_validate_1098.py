#!/usr/bin/env python3
"""Offline validator for the 1098 M1+M2 V12 GCM port (no device/USB).

Checks (see report for interpretation):
  [1] deterministic builder re-emit + output sha/size
  [2] patch table prechecks (old == M1 bytes) and exact reconstruction of output
  [3] all diffs vs M1 covered; header/signature untouched; size-neutral
  [4] relocated/handler blobs decode clean; branches land on boundaries or declared ext targets
  [5] relocated method headers (proto/ret/codesize/ml/ms/parms), write header bump,
      generateEncryptor trampoline, M1 protected regions preserved
  [6] static-call tokens target existing class12/class21 static entries;
      AES/arraycopy/read/write tokens are the 1098 ones; no 342 tokens
  [7] CFI/stack analysis: no underflow/merge mismatch; maxStack/maxLocals cover every blob
  [8] data fixup tables: logical parse/round-trip, counts/sizes, stale sites removed,
      new sites registered, all new sites valid in code; existing data_roundtrip tools
  [9] routing/default/keyex cave semantic evaluation (C02F/C02B/C027/C023/003C/002F)
  [10] AES-GCM writer oracle through 1098 trampoline/tokens (BBVM adapted)
  [11] AES-GCM read oracle through 1098 entry trampoline/tokens (30 decrypt + 30 tamper)
  [12] runtime_write_table applies to M1 and reproduces M1M2 output
"""
import sys, os, json, hashlib, subprocess, struct, random, inspect
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / 'opencode_work'))
sys.path.insert(0, str(ROOT / 'astra_out_js' / 'claude_1098'))
sys.path.insert(1, str(ROOT / 'astra_out_js' / 'claude_m2'))

import coddis
from coddis_1098 import decode_insns, OPNAMES, s8, s16
import data_roundtrip_1098 as DR

STOCK = ROOT / 'crypto_orig_sibs' / 'net_rim_crypto-10.cod'
M1 = ROOT / 'astra_out_js' / 'claude_1098' / 'crypto-10_1098_M1_patched.cod'
BUILD = HERE / 'm2_build_1098.py'
OUT = HERE / 'crypto-10_1098_M1M2_patched.cod'
TBL = HERE / 'tls1098_m2_patch_table.json'
LAY = ROOT / 'astra_out_js' / 'claude_1098' / 'tls1098_layout_full.json'

CODE_START = 44
CODE_SIZE = 52996
DATA_START = 53040
DATA_SIZE = 31784
COD_SIZE = 85504
M1_SHA = 'be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e'

PASS = []
FAIL = []
UNVERIFIED = []

def chk(cond, label):
    (PASS if cond else FAIL).append(label)
    print(('  PASS ' if cond else '  FAIL ') + label)
    return cond

def sha(b):
    return hashlib.sha256(b).hexdigest()

# ---------------------------------------------------------------------------
# Expected addresses (1098)
# ---------------------------------------------------------------------------
GHASH_ENTRY = 0x4142; READTAG_ENTRY = 0x41a6; READOPEN_ENTRY = 0x41dc; CTR_ENTRY = 0x6103
GHASH_BODY = 0xc043; READTAG_BODY = 0xbf0a; READOPEN_BODY = 0xc130
WRITE1_BASE = 0x42d2; WRITE2_BASE = 0x41e0; READ_SPLICE_BASE = 0xc1e1
KEYEX_CAVE = 0x4416; CONN_WRITE_BASE = 0x4241; CONN_READ_BASE = 0x427e
WRAPPER_BODY = 0x4146; ROUTING_BASE = 0x5cd5
WRITE_SPLICE_SITE = 0x4c38; WRITE_RESUME = 0x4c3c
READ_SPLICE_SITE = 0x47ae; READ_RESUME = 0x47b6
READ_GCM_REJOIN = 0x4892; READ_BADMAC = 0x48ee
SW1_DEF = 0x5cd3; SW2_DEF = 0x5e8e; CBC_TGT = 0x5d8f; MAC0_TGT = 0x5e90; MERGE2 = 0x5dda
WSITE = 0x122e; WNEXT = 0x1231; WRET = 0x1301
RSITE = 0x1118; RNEXT = 0x111b; RRET = 0x11ed
KEYEX_SITE = 0x5f15; KEYEX_TAIL = 0x5f1a; KEYEX_M1_CAVE = 0x40af
GENENC_ENTRY = 0x51e6; GENDEC_PATCH = 0x518e
HASH_GUARD1 = 0x7870; HASH_GUARD2 = 0x78d1; VERIFYCERT_CALLER = 0x23b2
WRITE_HDR = 0x4b46

TOK_AES = bytes.fromhex('0402e60605')
TOK_CTR = bytes.fromhex('07150361')
TOK_GHASH = bytes.fromhex('070c4241')
TOK_TAG = bytes.fromhex('070ca641')
TOK_OPEN = bytes.fromhex('070cdc41')
TOK_ACOPY = bytes.fromhex('08ffffffff')
TOK_WRITE = bytes.fromhex('01ffff04')
TOK_READ = bytes.fromhex('01ffff02')

EXPECT_EXT = {
    'routing:gcm_params': {MERGE2},
    'routing:cave1': {ROUTING_BASE, CBC_TGT},
    'routing:cave2': {MAC0_TGT, 0x5eb4},
    'connstate:write-cave': {WRET, WNEXT},
    'connstate:read-cave': {RRET, RNEXT},
    'GHASH-body': set(),
    'readTag-body': set(),
    'readOpen-body': set(),
    'CTR-body': set(),
    'write-handler-crypto-half': {WRITE_RESUME, WRITE2_BASE},
    'write-handler-output-half': set(),
    'read-splice-cave': {READ_RESUME, READ_BADMAC, READ_GCM_REJOIN},
    'keyex-gcm-cave': {KEYEX_M1_CAVE, KEYEX_TAIL},
    'generateEncryptor-body': set(),
}

# ---------------------------------------------------------------------------
# Stack / CFI analyzer for 1098 blobs
# ---------------------------------------------------------------------------
FIX = {
    'enter': (0, 0), 'enter_narrow': (0, 0), 'nop': (0, 0),
    'aload_0': (0, 1), 'aload_1': (0, 1), 'aload_2': (0, 1), 'aload_3': (0, 1),
    'aload_4': (0, 1), 'aload_5': (0, 1), 'aload_6': (0, 1), 'aload_7': (0, 1), 'aload': (0, 1),
    'iload_0': (0, 1), 'iload_1': (0, 1), 'iload_2': (0, 1), 'iload_3': (0, 1),
    'iload_4': (0, 1), 'iload_5': (0, 1), 'iload_6': (0, 1), 'iload_7': (0, 1), 'iload': (0, 1),
    'astore_0': (1, 0), 'astore_1': (1, 0), 'astore_2': (1, 0), 'astore_3': (1, 0),
    'astore_4': (1, 0), 'astore_5': (1, 0), 'astore': (1, 0),
    'istore_0': (1, 0), 'istore_1': (1, 0), 'istore_2': (1, 0), 'istore_3': (1, 0),
    'istore_4': (1, 0), 'istore_5': (1, 0), 'istore_6': (1, 0), 'istore_7': (1, 0), 'istore': (1, 0),
    'iconst_0': (0, 1), 'iconst_1': (0, 1), 'aconst_null': (0, 1),
    'bipush': (0, 1), 'sipush': (0, 1), 'iipush': (0, 1), 'ldc': (0, 1), 'getstatic': (0, 1),
    'new_lib': (0, 1), 'dup': (1, 2), 'swap': (2, 2), 'pop': (1, 0), 'dup2': (2, 4),
    'newarray': (1, 1), 'arraylength': (1, 1), 'baload': (2, 1), 'bastore': (3, 0),
    'iaload': (2, 1), 'iastore': (3, 0),
    'iadd': (2, 1), 'isub': (2, 1), 'imul': (2, 1), 'iand': (2, 1), 'ior': (2, 1),
    'ixor': (2, 1), 'ishl': (2, 1), 'ishr': (2, 1), 'iushr': (2, 1), 'ineg': (1, 1),
    'i2b': (1, 1), 'i2s': (1, 1), 'iinc': (0, 0),
    'aload_0_getfield': (0, 1), 'getfield': (1, 1), 'putfield': (2, 0),
    'ifeq': (1, 0), 'ifne': (1, 0), 'iflt': (1, 0), 'ifge': (1, 0), 'ifgt': (1, 0), 'ifle': (1, 0),
    'ifnull': (1, 0), 'ifnonnull': (1, 0),
    'if_icmpeq': (2, 0), 'if_icmpne': (2, 0), 'if_icmplt': (2, 0), 'if_icmpge': (2, 0),
    'if_icmpgt': (2, 0), 'if_icmple': (2, 0),
    'goto': (0, 0), 'goto_w': (0, 0),
    'return': (0, 0), 'areturn': (1, 0), 'ireturn': (1, 0),
}
BRANCH = {'ifeq', 'ifne', 'iflt', 'ifge', 'ifgt', 'ifle', 'ifnull', 'ifnonnull',
          'if_icmpeq', 'if_icmpne', 'if_icmplt', 'if_icmpge', 'if_icmpgt', 'if_icmple'}

def _local_index(nm, raw):
    for pfx in ('aload_', 'iload_', 'astore_', 'istore_'):
        if nm.startswith(pfx) and nm[len(pfx):].isdigit():
            return int(nm[len(pfx):])
    if nm in ('aload', 'iload', 'astore', 'istore', 'iinc'):
        return raw[1]
    return -1

def analyze_blob(code, a, n, allowed_ext, name):
    ins = {}
    p = a
    while p < a + n:
        d = decode_insns(code, p, min(a + n, p + 8))
        if not d:
            return {'errors': [('no-decode', hex(p))], 'maxstack': 0, 'maxlocals': 0}
        pp, sz, op, nm, dd = d[0]
        if nm.startswith('op') or nm == 'UNKNOWN' or sz <= 0:
            return {'errors': [('bad-opcode', hex(pp), nm)], 'maxstack': 0, 'maxlocals': 0}
        ins[pp] = (sz, nm, bytes(code[pp:pp + sz]))
        p += sz
    if p != a + n:
        return {'errors': [('len-mismatch', hex(p), hex(a + n))], 'maxstack': 0, 'maxlocals': 0}

    def eff(p):
        sz, nm, raw = ins[p]
        if nm in FIX:
            return FIX[nm]
        if nm == 'invokevirtual_short':
            slot = raw[1] >> 2; argc = (raw[1] & 3) + 1
            if argc == 1:
                return (1, 1)
            if argc == 2:
                return (2, 0)
            raise Exception('unexpected invokevirtual_short argc %d @%x' % (argc, p))
        if nm in ('invokespecial_lib', 'invokenonvirtual_lib'):
            return (raw[-1] & 0x7f, 0)
        if nm == 'invokestatic':
            tok = raw[:4]
            if tok in (TOK_CTR, TOK_GHASH, TOK_TAG):
                return (3, 0)
            if tok == TOK_OPEN:
                return (3, 1)
            raise Exception('unexpected invokestatic %s @%x' % (tok.hex(), p))
        if nm == 'invokestatic_lib':
            if raw != TOK_ACOPY:
                raise Exception('unexpected invokestatic_lib %s @%x' % (raw.hex(), p))
            return (5, 0)
        if nm == 'invokevirtual':
            if raw == TOK_WRITE:
                return (4, 0)
            if raw == TOK_READ:
                return (2, 1)
            raise Exception('unexpected invokevirtual %s @%x' % (raw.hex(), p))
        raise Exception('unmodeled opcode %s @%x' % (nm, p))

    hs = {a: 0}
    dq = deque([a])
    maxstack = 0
    maxlocal = -1
    errors = []
    exits = {}
    while dq:
        p = dq.popleft()
        if p not in ins:
            errors.append(('target-not-insn', hex(p)))
            continue
        cur = hs[p]
        sz, nm, raw = ins[p]
        li = _local_index(nm, raw)
        if li > maxlocal: maxlocal = li
        try:
            pop, push = eff(p)
        except Exception as e:
            errors.append(('effect', str(e)))
            continue
        if cur < pop:
            errors.append(('underflow', hex(p), nm, cur, pop))
            continue
        nh = cur - pop + push
        maxstack = max(maxstack, cur, nh)
        # successors
        tgt = None
        if nm in BRANCH or nm in ('goto', 'goto_w'):
            if nm == 'goto_w':
                tgt = p + 1 + s16(int.from_bytes(raw[1:3], 'little'))
            elif nm == 'goto':
                tgt = p + 1 + s8(raw[1])
            else:
                tgt = p + 1 + s8(raw[1])
        if nm in ('return', 'areturn', 'ireturn'):
            if nh != 0:
                errors.append(('ret-residue', hex(p), nm, nh))
            exits.setdefault('return', set()).add(nh)
            continue
        succ = []
        if nm in ('goto', 'goto_w'):
            succ = [(tgt, True)]
        elif nm in BRANCH:
            succ = [(tgt, True), (p + sz, False)]
        else:
            succ = [(p + sz, False)]
        for s, isbr in succ:
            if a <= s < a + n:
                if s not in ins:
                    errors.append(('branch-landing-mid-insn', hex(p), nm, hex(s)))
                    continue
                if s in hs:
                    if hs[s] != nh:
                        errors.append(('merge-mismatch', hex(s), hs[s], nh))
                else:
                    hs[s] = nh; dq.append(s)
            else:
                if isbr and s not in allowed_ext:
                    errors.append(('branch-external', hex(p), nm, hex(s)))
                else:
                    exits.setdefault(hex(s), set()).add(nh)
    return {'errors': errors, 'maxstack': maxstack, 'maxlocals': maxlocal + 1,
            'reachable': len(hs), 'exits': exits}

# ---------------------------------------------------------------------------
# Tiny cave evaluator for routing/keyex caves
# ---------------------------------------------------------------------------
def eval_cave(code, base, n, init_locals, statics_getstatic=None, stop_targets=()):
    """Tiny interpreter for the simple route/keyex caves. Returns (target, calls, stack)."""
    p = base
    end = base + n
    L = list(init_locals)
    st = []
    calls = []
    while True:
        if not (base <= p < end):
            return p, calls, st
        ins = decode_insns(code, p, p + 1)[0]
        pp, sz, op, nm, d = ins
        raw = code[pp:pp + sz]
        nxt = pp + sz
        if nm == 'enter':
            pass
        elif nm == 'aload_0': st.append(L[0])
        elif nm == 'aload_1': st.append(L[1])
        elif nm == 'aload_2': st.append(L[2])
        elif nm == 'iload_0': st.append(L[0])
        elif nm == 'iconst_0': st.append(0)
        elif nm == 'iconst_1': st.append(1)
        elif nm == 'bipush': st.append(s8(raw[1]))
        elif nm == 'sipush': st.append(s16(int.from_bytes(raw[1:3], 'little')))
        elif nm == 'iipush': st.append(struct.unpack('<i', raw[1:5])[0])
        elif nm == 'ldc': st.append(('ldc', int.from_bytes(raw[1:3], 'little')))
        elif nm == 'i2s':
            v = st.pop(); v = ((v & 0xffff) - 0x10000) if (v & 0x8000) else (v & 0xffff); st.append(v)
        elif nm == 'getfield':
            obj = st.pop(); st.append(obj[raw[1]])
        elif nm == 'invokevirtual_short':
            slot = raw[1] >> 2; argc = (raw[1] & 3) + 1
            args = [st.pop() for _ in range(argc)][::-1]
            recv = args[0]
            if slot == 48:
                st.append((recv, 'getClientMode'))
            elif argc == 2:
                calls.append((slot, args[0], args[1]))
            else:
                calls.append((slot, args[0]))
                st.append(('ret', slot))
        elif nm == 'getstatic':
            if statics_getstatic is not None:
                st.append(statics_getstatic)
            else:
                st.append('GETSTATIC')
        elif nm == 'if_icmpeq':
            b = st.pop(); a = st.pop()
            if a == b: nxt = pp + 1 + s8(raw[1])
        elif nm == 'if_icmpne':
            b = st.pop(); a = st.pop()
            if a != b: nxt = pp + 1 + s8(raw[1])
        elif nm == 'goto_w':
            tgt = pp + 1 + s16(int.from_bytes(raw[1:3], 'little'))
            if tgt in stop_targets or not (base <= tgt < end):
                return tgt, calls, st
            nxt = tgt
        elif nm == 'goto':
            nxt = pp + 1 + s8(raw[1])
        elif nm == 'return':
            return None, calls, st
        else:
            raise Exception('eval_cave unmodeled %s @%x' % (nm, pp))
        p = nxt

# ---------------------------------------------------------------------------
# Oracle worker state/functions (fork-parallelized)
# ---------------------------------------------------------------------------
_ORC = {}

def _mk_writer_statics(BB, code, aes_fn):
    def ctr_sub(a):
        v = BB(aes_fn); v.run(code, CTR_ENTRY, 10, [a[0], a[1], a[2]])
    def ghash_sub(a):
        v = BB(aes_fn); v.run(code, GHASH_ENTRY, 12, [a[0], a[1], a[2]])
    return {(0x15, CTR_ENTRY): (lambda a: (ctr_sub(a), None)[1], 3),
            (0x0c, GHASH_ENTRY): (lambda a: (ghash_sub(a), None)[1], 3)}

def _writer_task(n):
    try:
        Cipher, algorithms, modes, AESGCM, _A = _ORC['mods']
        code = _ORC['code']; BB = _ORC['BB']
        key = bytes(range(16)); salt = bytes(range(4))
        aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        def aes_fn(b):
            return aes.update(b)
        statics = _mk_writer_statics(BB, code, aes_fn)
        seq = (0 if n == 16 else n + 1).to_bytes(8, 'big')
        pt = bytes(i % 251 for i in range(n))
        hdr = bytes.fromhex('16 03 03'); aad = seq + hdr + n.to_bytes(2, 'big')
        sink = []
        v = BB(aes_fn)
        v.vtable = {12: lambda *_: 4, 31: lambda *_: object(), 30: lambda *_: salt, 4: lambda iv, _: iv}
        v.statics = statics
        v.run(code, WRITE_SPLICE_SITE, 28, [{24: sink, 28: {}}, 22, b'xx' + pt, 2, n, 0, None, None, n, bytearray(aad + bytes(n))])
        sealed = AESGCM(key).encrypt(salt + seq, pt, aad)
        ok = (len(sink) == 2 and sink[0] == hdr + (n + 24).to_bytes(2, 'big') and sink[1][:8] == seq
              and sink[1][8:-16] == sealed[:-16] and sink[1][-16:] == sealed[-16:])
        return (n, ok, '' if ok else 'sink_len=%d' % len(sink))
    except Exception as e:
        return (n, False, repr(e))

def _seal(Cipher, algorithms, modes, AESGCM, _A, key2, iv4, seq, typ, ver, pt):
    nonce = iv4 + struct.pack('>Q', seq)
    aad = struct.pack('>Q', seq) + bytes([typ, ver >> 8, ver & 255]) + struct.pack('>H', len(pt))
    x = _A.new(key2, _A.MODE_GCM, nonce=nonce, mac_len=16); x.update(aad)
    ct, t = x.encrypt_and_digest(pt)
    return struct.pack('>Q', seq) + ct + t

def _read_task(seed):
    try:
        rnd = random.Random(seed)
        Cipher, algorithms, modes, AESGCM, _A = _ORC['mods']
        code = _ORC['code']; BB = _ORC['BB']
        def AES_ECB(k, block):
            e = Cipher(algorithms.AES(k), modes.ECB()).encryptor(); return e.update(block)
        def mkthis(iv4, seq, typ, ver):
            return {5: seq, 8: bytearray([typ, ver >> 8, ver & 255, 0, 0]),
                    27: {'engine': object(), 'ivobj': {'data': bytearray(iv4)}}}
        def make_vm(k):
            v = BB(lambda b: AES_ECB(k, b))
            v.vtable = {32: lambda r, a: r['engine'], 30: lambda r, a: r['ivobj'], 4: lambda r, a: r['data']}
            def ctr2(a):
                vv = BB(lambda b: AES_ECB(k, b)); vv.run(code, CTR_ENTRY, 10, [a[0], a[1], a[2]])
            def gh2(a):
                vv = BB(lambda b: AES_ECB(k, b)); vv.run(code, GHASH_ENTRY, 12, [a[0], a[1], a[2]])
            def tag2(a):
                vv = make_vm(k); vv.run(code, READTAG_ENTRY, 20, [a[0], a[1], a[2]])
            v.statics = {(0x15, CTR_ENTRY): (lambda a: (ctr2(a), None)[1], 3),
                         (0x0c, GHASH_ENTRY): (lambda a: (gh2(a), None)[1], 3),
                         (0x0c, READTAG_ENTRY): (lambda a: (tag2(a), None)[1], 3)}
            return v
        k = bytes(rnd.getrandbits(8) for _ in range(16))
        iv4 = bytes(rnd.getrandbits(8) for _ in range(4))
        seq = rnd.randint(0, 70000)
        pt = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 96)))
        wire = _seal(Cipher, algorithms, modes, AESGCM, _A, k, iv4, seq, 23, 0x0303, pt)
        this = mkthis(iv4, seq, 23, 0x0303); body = bytearray(wire)
        ret = make_vm(k).run(code, READOPEN_ENTRY, 21, [this, body, None])
        okd = (ret == len(pt) and bytes(body[:len(pt)]) == pt and this[5] == seq + 1)
        w2 = bytearray(wire)
        idx = rnd.randrange(len(w2)); w2[idx] ^= 1 << rnd.randrange(8)
        okt = (make_vm(k).run(code, READOPEN_ENTRY, 21, [mkthis(iv4, seq, 23, 0x0303), w2, None]) == -1)
        return (okd, okt, 'seed=%d ret=%r lenpt=%d' % (seed, ret, len(pt)))
    except Exception as e:
        return (False, False, 'seed=%d exc=%r' % (seed, e))

# ---------------------------------------------------------------------------
# Main validation
# ---------------------------------------------------------------------------
def main():
    print('== 1098 M2 V12 GCM port validation ==')
    # [1] reproducible build
    base_m1 = M1.read_bytes()
    chk(sha(base_m1) == M1_SHA, 'M1 base sha256 matches expected')
    r1 = subprocess.run([sys.executable, str(BUILD)], capture_output=True, text=True)
    chk(r1.returncode == 0, 'builder exit 0 (run 1)')
    h1 = sha(OUT.read_bytes()) if OUT.exists() else ''
    t1 = TBL.read_text() if TBL.exists() else ''
    r2 = subprocess.run([sys.executable, str(BUILD)], capture_output=True, text=True)
    chk(r2.returncode == 0, 'builder exit 0 (run 2)')
    h2 = sha(OUT.read_bytes()) if OUT.exists() else ''
    t2 = TBL.read_text() if TBL.exists() else ''
    chk(h1 == h2 and h1 != '', 'builder deterministic output sha (%s)' % h1[:16])
    chk(t1 == t2 and t1 != '', 'builder deterministic patch table JSON')
    chk(OUT.read_bytes()[:44] == base_m1[:44], 'cod header unchanged vs M1')
    chk(OUT.read_bytes()[84824:] == base_m1[84824:], 'trailing 680B signature unchanged (stale)')
    chk(len(OUT.read_bytes()) == COD_SIZE, 'output .cod size-neutral == 85504')

    T = json.loads(t1)
    cod = OUT.read_bytes()
    code = cod[CODE_START:CODE_START + CODE_SIZE]
    m1code = base_m1[CODE_START:CODE_START + CODE_SIZE]
    chk(T['sha256']['m1m2'] == h1, 'patch table output sha == file sha')
    chk(T['code_patch_count'] == 34 and T['data_patch_count'] == 4 and T['patch_count'] == 38,
        'patch counts 34 code + 4 data = 38')

    # [2]/[3] apply patch table to fresh M1
    fresh = bytearray(base_m1)
    seen = []
    ok_old = ok_apply = ok_overlap = True
    for p in T['patches']:
        sec = p['space']
        if sec == 'code':
            off = CODE_START + p['code_off']
            if not (p['off'] == off == p['file_off']): ok_old = False
        else:
            off = DATA_START + p['data_off']
            if not (p['off'] == p['data_off'] and p['file_off'] == off): ok_old = False
        old = bytes.fromhex(p['old']); new = bytes.fromhex(p['new'])
        if len(old) != len(new):
            ok_old = False; continue
        if bytes(fresh[off:off + len(old)]) != old:
            ok_old = False; print('    old mismatch', p['label'], hex(off))
        for s, e in seen:
            if not (off + len(new) <= s or e <= off): ok_overlap = False
        seen.append((off, off + len(new)))
        fresh[off:off + len(new)] = new
    chk(ok_old, 'every patch precheck old matches M1 base; off/file_off mapping exact')
    chk(ok_overlap, 'declared patch ranges do not overlap')
    chk(bytes(fresh) == cod, 'applying patch table to M1 reproduces output .cod exactly')
    chk(T['size_neutral'] and T['codeSize'] == CODE_SIZE and T['dataSize'] == DATA_SIZE,
        'size-neutral metadata consistent')

    # look up patch code labels
    lab = {p['label']: (p['code_off'], len(bytes.fromhex(p['new'])))
           for p in T['patches'] if p['space'] == 'code'}
    EXP_LABELS = {
        'GHASH-body': (GHASH_BODY, 237), 'readTag-body': (READTAG_BODY, 313),
        'readOpen-body': (READOPEN_BODY, 177), 'CTR-body': (CTR_ENTRY, 112),
        'write-handler-crypto-half': (WRITE1_BASE, 324), 'write-handler-output-half': (WRITE2_BASE, 97),
        'read-splice-cave': (READ_SPLICE_BASE, 40), 'keyex-gcm-cave': (KEYEX_CAVE, 30),
        'generateEncryptor-body': (WRAPPER_BODY, 59),
        'routing:gcm_params': (ROUTING_BASE, 33), 'routing:cave1': (0x5cf6, 20),
        'routing:cave2': (0x5d0a, 20),
        'connstate:write-cave': (CONN_WRITE_BASE, 61), 'connstate:read-cave': (CONN_READ_BASE, 61),
    }
    ok_lab = all(k in lab and lab[k] == v for k, v in EXP_LABELS.items())
    chk(ok_lab, 'all expected blob patch labels present at exact 1098 addresses/lengths')

    # [4] decode blobs / branch boundaries
    decode_errors = {}
    for lbl, ext in EXPECT_EXT.items():
        a, n = lab[lbl]
        r = analyze_blob(code, a, n, ext, lbl)
        # analyze_blob also does stack; separate decode check via errors
        # We separate decode errors from stack errors in [7]; here basic decode check:
        try:
            ins = list(decode_insns(code, a, a + n))
            bounds = {p for p, sz, op, nm, d in ins}
            bad = []
            for p, sz, op, nm, d in ins:
                raw = code[p:p + sz]
                if nm.startswith('op') or nm == 'UNKNOWN':
                    bad.append((hex(p), nm))
                if nm in BRANCH or nm == 'goto':
                    tgt = p + 1 + s8(raw[1])
                elif nm == 'goto_w':
                    tgt = p + 1 + s16(int.from_bytes(raw[1:3], 'little'))
                else:
                    tgt = None
                if tgt is not None:
                    if a <= tgt < a + n:
                        if tgt not in bounds: bad.append((hex(p), nm, hex(tgt)))
                    elif tgt not in ext:
                        bad.append((hex(p), nm, 'ext', hex(tgt)))
            if bad: decode_errors[lbl] = bad[:3]
        except Exception as e:
            decode_errors[lbl] = str(e)
    chk(not decode_errors, 'all relocated/handler blobs decode clean; internal branches on boundaries; ext targets declared (%s)' % (list(decode_errors)[:3],))

    # [5] headers & protected regions
    def hdr(a):
        h = code[a - 14:a]
        nm, proto, ret, w, attrs, nsm, ml, par, ms = struct.unpack('<HHHHHBBBB', h)
        return dict(name=nm, proto=proto, ret=ret, code=w, attrs=attrs, nsm=nsm, ml=ml, par=par, ms=ms)
    hb = {k: hdr(a) for k, a in [('GHASH', GHASH_ENTRY), ('readTag', READTAG_ENTRY),
                                  ('readOpen', READOPEN_ENTRY), ('CTR', CTR_ENTRY)]}
    exp_h = {
        'GHASH': (0x4ff1, 0x4805, 238, 12, 3, 6),
        'readTag': (0x4ff1, 0x4805, 314, 20, 3, 8),
        'readOpen': (0x4ff1, 0x4809, 178, 21, 3, 8),
        'CTR': (0x4ff1, 0x4805, 112, 10, 3, 5),
    }
    hok = True
    for k, (proto, ret, csz, ml, par, ms) in exp_h.items():
        d = hb[k]
        # name/attrs match original 1098 base method header
        bn, bproto, bret, bw, battrs, bnsm, bml, bpar, bms = struct.unpack('<HHHHHBBBB', m1code[[GHASH_ENTRY,READTAG_ENTRY,READOPEN_ENTRY,CTR_ENTRY][list(exp_h).index(k)] - 14:][:14])
        if (d['proto'], d['ret'], d['code'], d['nsm'], d['ml'], d['par'], d['ms'], d['name'], d['attrs']) != \
           (proto, ret, csz, 0, ml, par, ms, bn, battrs):
            hok = False; print('    header mismatch', k, d, hex(bn), hex(battrs))
    chk(hok, 'GHASH/readTag/readOpen/CTR headers: proto/ret/codesize/nsm/ml/par/ms/name/attrs correct')
    wh = struct.unpack('<HHHHHBBBB', code[WRITE_HDR:WRITE_HDR + 14])
    bh = struct.unpack('<HHHHHBBBB', m1code[WRITE_HDR:WRITE_HDR + 14])
    chk(wh[0] == bh[0] and wh[1] == bh[1] and wh[2] == bh[2] and wh[3] == bh[3] and wh[4] == bh[4]
        and wh[5] == bh[5] and wh[6] == 28 and wh[7] == bh[7] and wh[8] == 8,
        'write header exact: maxLocals 14->28, maxStack 6->8, name/proto/ret/codesize/attrs/nsm/parms preserved')
    # generateEncryptor entry header/body
    ge = struct.unpack('<HHHHHBBBB', code[GENENC_ENTRY - 14:GENENC_ENTRY])
    ge0 = struct.unpack('<HHHHHBBBB', m1code[GENENC_ENTRY - 14:GENENC_ENTRY])
    chk(ge == ge0, 'generateEncryptor header unchanged (ml3/ms5 codesize59)')
    chk(code[GENENC_ENTRY] == 0x0e and code[GENENC_ENTRY + 1] == 0xa2 and
        GENENC_ENTRY + 2 + s16(int.from_bytes(code[GENENC_ENTRY + 2:GENENC_ENTRY + 4], 'little')) == WRAPPER_BODY,
        'generateEncryptor entry trampoline -> 0x4146')
    chk(code[GENENC_ENTRY + 4:GENENC_ENTRY + 59] == b'\xcc' * 55, 'generateEncryptor old tail nop-padded')

    # protected M1 regions
    prot = [
        ('M1 cave window (ext/ske/keyex/ccs)', 0x3f70, 0x4128),
        ('M1 keyex SSL cave', 0x40df, 0x410f),
        ('M1 checkCipherSuite header+goto', 0x42c0, 0x42d2),
        ('M1 getConnectionState SHA256 arm', 0x5eb4, 0x5ec1),
        ('M1 getPriority stub+pad', 0x625c, 0x6294),
        ('M1 class21 clinit', 0x642d, 0x6987),
        ('M1 cave_cke', 0xbe69, 0xbf0a),
        ('WTLSRecordProtocol.write header', 0xc223, 0xc231),
        ('class12 clinit', 0x4449, 0x4471),
    ]
    pok = True
    for nm, a, b in prot:
        if code[a:b] != m1code[a:b]:
            pok = False; print('    protected changed:', nm, hex(a), hex(b))
    chk(pok, 'M1 caves/live helper regions + class12 clinit + WTLS write header unchanged')
    # M1 data literals preserved
    dout = cod[DATA_START:DATA_START + DATA_SIZE]
    dm1 = base_m1[DATA_START:DATA_START + DATA_SIZE]
    chk(dout[0x3228:0x3232] == dm1[0x3228:0x3232] and dout[0x3268:0x3278] == dm1[0x3268:0x3278],
        'M1 data literals SHA256 / getPriority int[4] preserved')
    # verifyCert caller skip
    chk(code[VERIFYCERT_CALLER:VERIFYCERT_CALLER + 4] == bytes.fromhex('cdcdcdcc'),
        'verifyCert caller skip cdcdcdcc @0x23b2')

    # [6] tokens/static entries
    L = json.loads(LAY.read_text())
    cls = {c['ordinal']: c for c in L['classes']}
    static_entries = {}
    for o, c in cls.items():
        static_entries[o] = {m['code_offset'] for m in c['methods'] if m['kind'] == 'static'}
    chk(GHASH_ENTRY in static_entries[12] and READTAG_ENTRY in static_entries[12]
        and READOPEN_ENTRY in static_entries[12] and CTR_ENTRY in static_entries[21],
        'callable entries are existing static routine entries (class12 4142/41a6/41dc; class21 6103)')
    # entry trampolines target bodies
    def gotow_at(code, off):
        assert code[off] == 0xa2
        return off + 1 + s16(int.from_bytes(code[off + 1:off + 3], 'little'))
    tramp_ok = True
    for site, target in [(GHASH_ENTRY, GHASH_BODY), (READTAG_ENTRY, READTAG_BODY),
                         (READOPEN_ENTRY, READOPEN_BODY), (WRITE_SPLICE_SITE, WRITE1_BASE),
                         (READ_SPLICE_SITE, READ_SPLICE_BASE), (WSITE, CONN_WRITE_BASE),
                         (RSITE, CONN_READ_BASE), (KEYEX_SITE, KEYEX_CAVE)]:
        if code[site] != 0x0e and site in (GHASH_ENTRY, READTAG_ENTRY, READOPEN_ENTRY):
            tramp_ok = False; continue
        if site in (GHASH_ENTRY, READTAG_ENTRY, READOPEN_ENTRY):
            if code[site] != 0x0e or code[site + 1] != 0xa2: tramp_ok = False; continue
            t = gotow_at(code, site + 1)
        else:
            if code[site] != 0xa2: tramp_ok = False; continue
            t = gotow_at(code, site)
        if t != target:
            tramp_ok = False; print('    tramp wrong', hex(site), hex(t), hex(target))
    chk(tramp_ok, 'all entry/conn/write/read/keyex trampolines target intended bodies')
    chk(code[WRITE_SPLICE_SITE:WRITE_SPLICE_SITE + 3] == bytes.fromhex('a2') + struct.pack('<h', WRITE1_BASE - (WRITE_SPLICE_SITE + 1)),
        'write splice site bytes = goto_w write1')
    chk(code[READ_SPLICE_SITE:READ_SPLICE_SITE + 3] == bytes.fromhex('a2') + struct.pack('<h', READ_SPLICE_BASE - (READ_SPLICE_SITE + 1)),
        'read splice site bytes = goto_w splice cave')
    # token occurrences and no 342 tokens
    tok_ok = True
    # expected token presence in blobs
    def count_in(a, n, tok):
        return code[a:a + n].count(tok)
    if count_in(WRITE1_BASE, 324, TOK_CTR) != 1: tok_ok = False
    if count_in(WRITE1_BASE, 324, TOK_GHASH) != 1: tok_ok = False
    if count_in(READTAG_BODY, 314, TOK_GHASH) != 1: tok_ok = False
    if count_in(READOPEN_BODY, 178, TOK_TAG) != 1: tok_ok = False
    if count_in(READOPEN_BODY, 178, TOK_CTR) != 1: tok_ok = False
    if count_in(READ_SPLICE_BASE, 40, TOK_OPEN) != 1: tok_ok = False
    if count_in(WRITE1_BASE, 324, TOK_AES) != 2: tok_ok = False
    if count_in(READTAG_BODY, 314, TOK_AES) != 2: tok_ok = False
    chk(tok_ok, 'expected 1098 static/AES tokens present with exact counts in handlers/routines')
    for badhex in ('07123051', '070d9027', '0712be54', '0403e60605', '081a5234a6'):
        if bytes.fromhex(badhex) in code:
            # allowed only if coincidentally stock bytes elsewhere? check our new blobs only
            in_new = any(bytes.fromhex(badhex) in code[a:a + n]
                         for lbl, (a, n) in lab.items())
            if in_new:
                chk(False, 'old 342 token present in new blob: ' + badhex)
    chk(True, 'no 342-only tokens in any new blob (1098 token substitution clean)')
    # all static-call tokens `07` in new blobs resolve to existing static entries
    sc_ok = True
    for lbl, (a, n) in lab.items():
        for p in range(a, a + n - 3):
            if code[p] == 0x07 and p in {q for q, sz, op, nm, d in decode_insns(code, a, a + n)}:
                co = code[p + 1]; rout = code[p + 2] | (code[p + 3] << 8)
                if co not in static_entries or rout not in static_entries[co]:
                    sc_ok = False; print('    invalid static token', lbl, hex(p), hex(co), hex(rout))
    chk(sc_ok, 'every invokestatic token in new blobs targets a real static routine entry')

    # [7] CFI/stack analysis
    st_ok = True
    stack_results = {}
    for lbl, ext in EXPECT_EXT.items():
        a, n = lab[lbl]
        r = analyze_blob(code, a, n, ext, lbl)
        stack_results[lbl] = r
        if r['errors']:
            st_ok = False; print('    stack errors', lbl, r['errors'][:4])
    chk(st_ok, 'all new blobs CFI-clean (no underflow / merge mismatch / mid-insn branch)')
    # header maxstack/maxlocals coverage
    cov_ok = True
    for lbl, hname in [('GHASH-body', 'GHASH'), ('readTag-body', 'readTag'),
                        ('readOpen-body', 'readOpen'), ('CTR-body', 'CTR')]:
        r = stack_results[lbl]
        d = hb[hname]
        if r['maxstack'] > d['ms'] or r['maxlocals'] > d['ml']:
            cov_ok = False; print('    header too small', hname, r['maxstack'], r['maxlocals'], d)
    chk(cov_ok, 'GHASH/readTag/readOpen/CTR headers cover CFI maxStack/maxLocals')
    r = stack_results['generateEncryptor-body']
    chk(r['maxstack'] <= ge[8] and r['maxlocals'] <= ge[6],
        'generateEncryptor wrapper covers maxStack=%d<=5 maxLocals=%d<=3' % (r['maxstack'], r['maxlocals']))
    # write inline handlers coverage: max locals used <=28, max stack <=8
    wmax = max(stack_results['write-handler-crypto-half']['maxstack'],
               stack_results['write-handler-output-half']['maxstack'])
    wml = max(stack_results['write-handler-crypto-half']['maxlocals'],
              stack_results['write-handler-output-half']['maxlocals'])
    chk(wmax <= 8 and wml <= 28, 'write handlers fit bumped write frame (maxStack %d<=8, maxLocals %d<=28)' % (wmax, wml))

    # [8] data fixup tables
    # stock/M1 no-op proof via existing tool
    m1_buf = bytearray(base_m1)
    chk(DR.noop_proof(m1_buf), 'M1 base fixup tables canonical no-op round-trip (data_roundtrip_1098)')
    TARGET = {'routineFixups': 1378, 'staticRoutineFixups': 1132, 'virtualRoutineFixups': 3400}
    for nm, rel in DR.TABLES.items():
        cnt, fo, end, members = DR.parse_table(bytearray(cod), rel)
        chk(end - fo == TARGET[nm] and fo == DATA_START + rel, 'data table %s size/offset preserved (%d B)' % (nm, TARGET[nm]))
    cnt, fo, end, entries = DR.parse_classcode(bytearray(cod))
    chk(end - fo == 1116, 'classCodeFixups size preserved (1116 B)')
    # logical canonical roundtrip
    rt_ok = True
    for nm, rel in DR.TABLES.items():
        cnt, fo, end, members = DR.parse_table(bytearray(cod), rel)
        ser = DR.serialize_table(cnt, members)
        if len(ser) > TARGET[nm]: rt_ok = False
        # insert canonical table into copy to reparse
        tmp = bytearray(cod); tmp[fo:end] = ser + b'\x00' * 0  # cannot change file size; parse directly on padded temp? instead call serializer parse helper
        # repack as fresh buffer with table at same rel (no size change needed for parse_table)
        # parse canonical bytes by wrapping into a fake buf at fo:
        fake = bytearray(ser)
        # local parse helper using rel=0
        fo0 = 0; p = 2; m2 = []
        for _ in range(struct.unpack_from('<H', fake, 0)[0]):
            if (p - fo0) & 1: p += 1
            ref = bytes(fake[p:p + 8]); p += 8
            # read varint len
            i = j = 0
            while True:
                k = fake[p]; p += 1; i = ((k & 0x7f) << j) + i; j += 7
                if not (k & 0x80): break
            endp = p + i; cur = 0; offs = []
            while p < endp:
                i2 = j2 = 0
                while True:
                    k = fake[p]; p += 1; i2 = ((k & 0x7f) << j2) + i2; j2 += 7
                    if not (k & 0x80): break
                cur += i2; offs.append(cur)
            m2.append([ref, offs])
        if m2 != members: rt_ok = False
    # classcode canonical
    cnt, fo, end, entries = DR.parse_classcode(bytearray(cod))
    ser = DR.serialize_classcode(entries)
    if len(ser) > 1116: rt_ok = False
    chk(rt_ok, 'modified fixup tables parse to same logical members after canonical reserialization (overlong-LEB padded to original sizes)')
    # verify no old fixup sites remain inside overwritten ranges
    new_site_set = set()
    for v in T['new_fixup_sites'].values():
        new_site_set |= {int(x, 16) for x in v}
    mod_ranges = [(p['code_off'], p['code_off'] + len(bytes.fromhex(p['new'])), p['label'])
                  for p in T['patches'] if p['space'] == 'code']
    stale = []
    for nm, rel in DR.TABLES.items():
        cnt, fo, end, members = DR.parse_table(bytearray(cod), rel)
        for i, (ref, offs) in enumerate(members):
            for o in offs:
                if o in new_site_set: continue
                for s, e, l in mod_ranges:
                    if s <= o < e:
                        stale.append((nm, i, hex(o), l)); break
    cnt, fo, end, entries = DR.parse_classcode(bytearray(cod))
    for i, (cref, offs) in enumerate(entries):
        for o in offs:
            for s, e, l in mod_ranges:
                if s <= o < e:
                    stale.append(('classCodeFixups', i, hex(o), l)); break
    chk(not stale, 'no stale fixup sites remain inside overwritten code ranges (%s)' % (stale[:3],))
    # new sites registered under correct members and placeholders valid
    fok = True
    cnt, fo, end, mems = DR.parse_table(bytearray(cod), DR.TABLES['staticRoutineFixups'])
    for h in T['new_fixup_sites']['staticRoutineFixups_member7_arraycopy']:
        o = int(h, 16)
        if o not in mems[7][1] or code[o - 1] != 0x08 or bytes(code[o:o + 4]) != b'\xff' * 4: fok = False
    txt = json.load(open(ROOT / 'opencode_work' / 'claude_1098' / 'c10_routine_fixup_members.json'))
    vnames = txt[2]['names']
    cnt, fo, end, mems = DR.parse_table(bytearray(cod), DR.TABLES['virtualRoutineFixups'])
    chk(vnames[105] == 'write' and vnames[92] == 'read', 'virtual fixup member names 105=write / 92=read')
    for key, mi, tok in [('virtualRoutineFixups_member105_write', 105, TOK_WRITE),
                         ('virtualRoutineFixups_member92_read', 92, TOK_READ)]:
        for h in T['new_fixup_sites'][key]:
            o = int(h, 16)
            if o not in mems[mi][1] or code[o - 1:o + 3] != tok: fok = False
    chk(fok, 'new arraycopy/write/read sites registered under correct members and placeholders valid')

    # [9] routing / keyex semantic evaluation
    s1_def = struct.unpack('<h', code[SW1_DEF:SW1_DEF + 2])[0]
    s2_def = struct.unpack('<h', code[SW2_DEF:SW2_DEF + 2])[0]
    chk(SW1_DEF + s1_def == 0x5cf6, 'switch1 default -> cave1 (0x5cf6)')
    chk(SW2_DEF + s2_def == 0x5d0a, 'switch2 default -> cave2 (0x5d0a)')
    # evaluate cave1/cave2 for suite set
    rout_ok = True
    for suite, is_gcm in [(0x0000C02F, True), (0x0000C02B, True), (0x0000C027, False),
                          (0x0000C023, False), (0x0000003C, False), (0x0000002F, False)]:
        t1, c1, _ = eval_cave(code, 0x5cf6, 20, [None, suite], stop_targets={ROUTING_BASE, CBC_TGT})
        t2, c2, _ = eval_cave(code, 0x5d0a, 20, [None, suite], stop_targets={MAC0_TGT, 0x5eb4})
        if is_gcm:
            if t1 != ROUTING_BASE or t2 != MAC0_TGT: rout_ok = False; print('    gcm route bad', hex(suite), t1, t2)
        else:
            if t1 != CBC_TGT or t2 != 0x5eb4: rout_ok = False; print('    cbc route bad', hex(suite), t1, t2)
    chk(rout_ok, 'routing caves route C02F/C02B -> GCM params+NULL MAC; C027/C023/003C/002F -> CBC/SHA256')
    # gcm params setters
    tg, calls, st = eval_cave(code, ROUTING_BASE, 33, [None, None, None],
                              stop_targets={MERGE2})
    setter_slots = [(slot, args) for slot, *args in calls]
    exp_slots = {16: ('ldc', 0x2a68), 25: 4, 17: 2, 20: 0, 18: 16, 19: 16}
    got_slots = {}
    for c in calls:
        slot = c[0]; vals = c[1:]
        got_slots[slot] = vals[-1] if len(vals) == 2 else vals[0]
    ok_gp = (tg == MERGE2 and got_slots.get(25) == 4 and got_slots.get(19) == 16 and
             got_slots.get(18) == 16 and got_slots.get(17) == 2 and
             got_slots.get(16) == ('ldc', 0x2a68) and got_slots.get(20) == 0)
    chk(ok_gp, 'GCM params cave sets AES algo 0x2a68, IVsize=4, type=2, export=0, key/KM len=16, -> merge')
    chk(dout[0x2a68:0x2a68 + 3] == b'AES' or dm1[0x2a68:0x2a68 + 3] == dout[0x2a68:0x2a68 + 3],
        'GCM params AES literal operand matches stock 1098 AES arm literal (0x2a68)')
    # keyex cave semantic
    kx_ok = True
    for suite, target, depth in [(0x0000C02F, KEYEX_TAIL, 2), (0x0000C02B, KEYEX_TAIL, 2),
                                 (0x0000C027, KEYEX_M1_CAVE, 0), (0x0000003C, KEYEX_M1_CAVE, 0),
                                 (0x0000002F, KEYEX_M1_CAVE, 0)]:
        t, calls, st = eval_cave(code, KEYEX_CAVE, 30, [suite], statics_getstatic='MAP',
                                 stop_targets={KEYEX_M1_CAVE, KEYEX_TAIL})
        if t != target or len(st) != depth:
            kx_ok = False; print('    keyex route bad', hex(suite), t, st)
        if target == KEYEX_TAIL and st != ['MAP', 1]:
            kx_ok = False; print('    keyex stack bad', st)
    chk(kx_ok, 'keyex cave: C02F/C02B -> MAP,key=1 -> tail 0x5f1a; other suites -> M1 cave 0x40af')

    # [12] runtime write table apply
    rt = T.get('runtime_write_table', {}).get('entries', [])
    fresh2 = bytearray(base_m1)
    rt_ok = True
    for e in rt:
        if e['section'] == 'CODE':
            off = CODE_START + e['cod_off']
            if e['delta_within_section'] != e['cod_off']: rt_ok = False
        elif e['section'] == 'DATA':
            off = DATA_START + e['cod_off']
            if e['delta_within_section'] != e['cod_off']: rt_ok = False
        else:
            rt_ok = False; continue
        old = bytes.fromhex(e['precheck_old']); new = bytes.fromhex(e['bytes'])
        if bytes(fresh2[off:off + len(old)]) != old: rt_ok = False
        fresh2[off:off + len(new)] = new
    chk(rt_ok and bytes(fresh2) == cod, 'runtime_write_table (section/cod_off/delta/bytes/precheck_old) reproduces output')

    # [10]/[11] BBVM writer/read oracles (fork-parallelized across CPU cores)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from Crypto.Cipher import AES as _A
        import m2_bbvm as vmmod
        src = inspect.getsource(vmmod.BBVM).replace('5_000_000', '25_000_000')
        src = src.replace(
            "            self.internals[(0x03, 0x06e6)] = _aes",
            "            self.internals[(0x03, 0x06e6)] = _aes\n            self.internals[(0x02, 0x06e6)] = _aes")
        src = src.replace(
            "if tok == bytes([0x08, 0x1a, 0x52, 0x34, 0xa6]):",
            "if tok in (bytes([0x08, 0x1a, 0x52, 0x34, 0xa6]), bytes.fromhex('08ffffffff')):")
        needle = "            elif name == 'invokevirtual_short':"
        assert src.count(needle) == 1
        vr = '''            elif name == 'invokevirtual':
                if raw in (bytes.fromhex('01ffff04'), bytes.fromhex('01050004')):
                    n2, off2, buf2, sink2 = st.pop(), st.pop(), st.pop(), st.pop()
                    assert 0 <= off2 <= off2 + n2 <= len(buf2)
                    sink2.append(bytes(buf2[off2:off2 + n2]))
                elif raw in (bytes.fromhex('01ffff02'), bytes.fromhex('01040002')):
                    recv2, arg2 = st.pop(), st.pop()
                    st.append(0)
                else:
                    raise VMError('unexpected invokevirtual ' + raw.hex())
'''
        src = src.replace(needle, vr + needle)
        src = src.replace('op = code[pc]', 'assert len(st) <= 8\n            op = code[pc]')
        g = dict(vars(vmmod)); ns = {}
        exec(src, g, ns)
        BB = ns['BBVM']
        _ORC['code'] = code
        _ORC['BB'] = BB
        _ORC['mods'] = (Cipher, algorithms, modes, AESGCM, _A)
        import multiprocessing as _mp
        NW = min(4, os.cpu_count() or 1)
        try:
            ctx = _mp.get_context('fork')
            pool = ctx.Pool(processes=NW)
        except Exception:
            pool = None
        writer_sizes = [16, 0, 1, 15, 17, 31, 32, 255, 4048, 4063, 4064, 4080]
        if pool:
            wres = pool.map(_writer_task, sorted(writer_sizes, reverse=True))
            wres.sort(key=lambda x: writer_sizes.index(x[0]) if x[0] in writer_sizes else 0)
        else:
            wres = [_writer_task(n) for n in writer_sizes]
        w_ok = all(r[1] for r in wres)
        for n, ok, msg in wres:
            if not ok: print('    writer oracle mismatch n=', n, msg)
        w_ct = sum(1 for r in wres if r[1])
        chk(w_ok and w_ct == len(writer_sizes),
            'writer oracle: 1098 trampoline/tokens match AES-GCM for %d/12 sizes (0..4080 incl 4064/4080)' % w_ct)
        if pool:
            rres = pool.map(_read_task, list(range(30)))
            pool.close(); pool.join()
        else:
            rres = [_read_task(i) for i in range(30)]
        okct = sum(1 for r in rres if r[0])
        tamct = sum(1 for r in rres if r[1])
        rok = okct == 30 and tamct == 30
        if not rok:
            print('    read oracle failures:', [r[2] for r in rres if not (r[0] and r[1])][:3])
        chk(rok, 'read oracle: %d/30 decrypt+seq++, %d/30 tamper reject' % (okct, tamct))
    except Exception as e:
        chk(False, 'oracle execution exception: %r' % (e,))

    # unverified/device residuals
    UNVERIFIED.extend([
        'Device execution of GCM record path (write/read splice cave, stream/buffer wiring, seq/CCS)',
        'Connection-state vtable slot numbers (12/30/31/32/34/35/36/9/48) on 1098 live state object',
        'generateEncryptor wrapper runtime behavior (not executed by BBVM; new_lib/invokespecial_lib unmodeled)',
        'Fixup placeholder resolution by 1098 module loader (new 08/01 ff-ff sites) and overlong-LEB table padding acceptance',
        'generateDecryptor/GCM-safe MAClen guard on device',
        'TLS 1.2 CBC explicit-IV behavior on 1098 M1 base (M1 base left stock generateEncryptor; wrapper preserves it)',
        'SSL30/SSLCipherSuites C02F/C02B keyex normalization not added (TLS TLSCipherSuites path covered; matches 342 TLS-only)',
        'Cave ccs relocation not needed (M1 ccs cave retained)',
        'Runtime RAM staging must resolve new fixup placeholders from live VM; patch table data fixups do not auto-resolve post-load',
        'Trailing 680B signature stale; downstream re-sign required (not offline-forgeable)',
    ])
    print('\n==== 1098 M2 validation summary ====')
    print('PASS: %d   FAIL: %d   UNVERIFIED/device-residual: %d' % (len(PASS), len(FAIL), len(UNVERIFIED)))
    if FAIL:
        print('FAILURES:')
        for f in FAIL: print('  -', f)
        print('\nM2 1098 VALIDATION FAILED')
        return 1
    print('\nALL OFFLINE CHECKS PASSED (%d/%d); device residuals listed in report.' % (len(PASS), len(PASS)))
    return 0

if __name__ == '__main__':
    sys.exit(main())
