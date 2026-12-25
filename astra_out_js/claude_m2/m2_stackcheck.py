#!/usr/bin/env python3
"""
m2_stackcheck.py -- abstract stack-height + control-flow verifier for the M2
GCM routines. Walks the CFG from entry, asserts every path reaches a join with
the same stack height, computes maxStack, and reports the max local index
touched (maxLocals lower bound).

Pop/push per opcode (for the subset the routines use). invoke pop = parm byte;
push = 1 if the called routine returns a value, else 0 (AES/gfmul are void).
"""
import sys, os
sys.path.insert(0, '/tmp/opencode')
sys.path.insert(0, os.path.dirname(__file__))
import coddis
from collections import deque

# (pop, push) for fixed-arity ops
FIX = {
    'enter': (0, 0), 'enter_narrow': (0, 0), 'nop': (0, 0),
    'aload_0': (0, 1), 'aload_1': (0, 1), 'aload_2': (0, 1), 'aload_3': (0, 1), 'aload': (0, 1),
    'iload_0': (0, 1), 'iload_1': (0, 1), 'iload_2': (0, 1), 'iload_3': (0, 1),
    'iload_4': (0, 1), 'iload_5': (0, 1), 'iload_6': (0, 1), 'iload_7': (0, 1), 'iload': (0, 1),
    'astore_0': (1, 0), 'astore_1': (1, 0), 'astore_2': (1, 0), 'astore_3': (1, 0),
    'astore_4': (1, 0), 'astore_5': (1, 0), 'astore': (1, 0),
    'istore_0': (1, 0), 'istore_1': (1, 0), 'istore_2': (1, 0), 'istore_3': (1, 0),
    'istore_4': (1, 0), 'istore_5': (1, 0), 'istore_6': (1, 0), 'istore_7': (1, 0), 'istore': (1, 0),
    'iconst_0': (0, 1), 'iconst_1': (0, 1), 'aconst_null': (0, 1), 'bipush': (0, 1), 'sipush': (0, 1),
    'dup': (1, 2), 'dup2': (2, 4), 'pop': (1, 0), 'swap': (2, 2),
    'newarray': (1, 1), 'arraylength': (1, 1), 'baload': (2, 1), 'bastore': (3, 0),
    'iaload': (2, 1), 'iastore': (3, 0),
    'iadd': (2, 1), 'isub': (2, 1), 'imul': (2, 1), 'iand': (2, 1), 'ior': (2, 1),
    'ixor': (2, 1), 'ishl': (2, 1), 'ishr': (2, 1), 'iushr': (2, 1), 'ineg': (1, 1), 'i2b': (1, 1),
    'iinc': (0, 0),
    'ifeq': (1, 0), 'ifne': (1, 0), 'iflt': (1, 0), 'ifge': (1, 0), 'ifgt': (1, 0), 'ifle': (1, 0),
    'ifnull': (1, 0), 'ifnonnull': (1, 0),
    'if_icmpeq': (2, 0), 'if_icmpne': (2, 0), 'if_icmplt': (2, 0), 'if_icmpge': (2, 0),
    'if_icmpgt': (2, 0), 'if_icmple': (2, 0),
    'goto': (0, 0), 'goto_w': (0, 0),
    'return': (0, 0), 'areturn': (1, 0), 'ireturn': (1, 0),
}
BRANCH = {'ifeq','ifne','iflt','ifge','ifgt','ifle','ifnull','ifnonnull',
          'if_icmpeq','if_icmpne','if_icmplt','if_icmpge','if_icmpgt','if_icmple'}
LOCAL_SHORT = {  # name -> local index for *_0.._7 variants
}

def _local_index(name, raw):
    if name in ('aload','iload','astore','istore'):
        return raw[1]
    for pfx in ('aload_','iload_','astore_','istore_'):
        if name.startswith(pfx) and name[len(pfx):].isdigit():
            return int(name[len(pfx):])
    if name == 'iinc':
        return raw[1]
    return -1

def check(code, start, end, void_calls=((0x03,0x06e6),(0x03,0xfffe))):
    ins = {}
    p = start
    while p < end:
        pp, sz, op, nm, d = coddis.decode_insns(code, p, min(end, p+8))[0]
        ins[pp] = (sz, nm, code[pp:pp+sz])
        p += sz
    def eff(nm, raw):
        if nm == 'invokenonvirtual_lib':
            parm = raw[4]; rout = (raw[1], raw[2] | (raw[3] << 8))
            push = 0 if rout in void_calls else 1
            return (parm, push)
        if nm in FIX:
            return FIX[nm]
        raise Exception(f'stackcheck: unmodeled opcode {nm} @ {raw.hex()}')
    h = {start: 0}
    dq = deque([start])
    maxstack = 0
    maxlocal = -1
    errors = []
    while dq:
        p = dq.popleft()
        cur = h[p]
        sz, nm, raw = ins[p]
        li = _local_index(nm, raw)
        if li > maxlocal: maxlocal = li
        pop, push = eff(nm, raw)
        if cur < pop:
            errors.append((hex(p), nm, 'underflow', cur, pop)); continue
        nh = cur - pop + push
        maxstack = max(maxstack, cur, nh)
        if nm in ('return', 'areturn', 'ireturn'):
            # value (if any) already counted in pop; residual stack must be empty
            if nh != 0:
                errors.append((hex(p), 'ret-residue', nh))
            continue
        succ = []
        if nm in ('goto', 'goto_w'):
            succ = [p + 1 + int.from_bytes(raw[1:], 'little', signed=True)]
        elif nm in BRANCH:
            succ = [p + 1 + int.from_bytes(raw[1:], 'little', signed=True), p + sz]
        else:
            succ = [p + sz]
        for s in succ:
            if s not in ins:
                errors.append((hex(p), 'branch-out-of-range', hex(s))); continue
            if s in h:
                if h[s] != nh:
                    errors.append(('join-mismatch', hex(s), h[s], nh))
            else:
                h[s] = nh; dq.append(s)
    return {'maxstack': maxstack, 'maxlocals': maxlocal + 1,
            'reachable': len(h), 'errors': errors}

if __name__ == '__main__':
    import m2_gcm_routines as R
    for name, fn in [('gfmul', R.build_gfmul), ('ghash', R.build_ghash), ('ctr', R.build_ctr)]:
        code = fn()
        r = check(code, 0, len(code))
        ok = 'OK' if not r['errors'] else 'ERRORS'
        print(f"{name:7s} len={len(code):3d} maxStack={r['maxstack']} "
              f"maxLocals={r['maxlocals']} reachable={r['reachable']} {ok}")
        for e in r['errors']:
            print('    ', e)
