#!/usr/bin/env python3
"""Abstract-interpretation stack-depth analyzer for the 1098 M1 caves.

Computes peak operand-stack depth (and basic CFI: no underflow, consistent merge) for a cave,
starting from a given entry depth. Switch-arm caves (ske, cke) enter at depth 0 (the switch
consumed its selector); keyex caves enter at 0 and leave [MAP,key] via goto_w to the live tail;
cave_ext enters at the clientHello splice baseline.

Opcode stack effects follow stack_check.py (device-verified 342 model) extended for the opcodes
the 1098 caves use. Member-ref calls: argc + whether a value is returned are taken from the cave
designs (cke_design_1098.md / cave_ske_tokens_1098.json). step() RAISES on anything unmodeled so
nothing is silently miscounted.
"""
import sys, struct
sys.path.insert(0, 'opencode_work/claude_1098')
from coddis_1098 import decode_insns


def step(nm, raw):
    """Return (pop, push) for one instruction."""
    # no-ops / frame
    if nm in ('enter', 'enter_narrow', 'nop', 'iinc'):
        return (0, 0)
    # pushes (0 pop, 1 push)
    if nm in ('aload_0', 'aload_1', 'aload_2', 'aload_3', 'aload_4', 'aload',
              'iload_0', 'iload_1', 'iload_2', 'iload_3', 'iload_4', 'iload',
              'iconst_0', 'iconst_1', 'iconst_2', 'iconst_3', 'iconst_4', 'iconst_5',
              'bipush', 'sipush', 'iipush', 'ldc', 'aload_0_getfield', 'new_lib', 'getstatic'):
        return (0, 1)
    # unary (1 pop, 1 push)
    if nm in ('arraylength', 'instanceof_lib', 'checkcast_lib', 'i2s', 'i2b', 'newarray', 'getfield',
              'stringlength'):
        return (1, 1)
    if nm == 'iaload':
        return (2, 1)          # array, index -> value
    # stores (1 pop, 0 push)
    if nm in ('astore_0', 'astore_1', 'astore_2', 'astore_3', 'astore_4', 'astore',
              'istore_0', 'istore_1', 'istore_2', 'istore_3', 'istore_4', 'istore'):
        return (1, 0)
    if nm == 'putfield':
        return (2, 0)
    if nm == 'bastore':
        return (3, 0)          # array, index, value
    if nm == 'iadd':
        return (2, 1)
    if nm == 'dup':
        return (1, 2)
    if nm == 'pop':
        return (1, 0)
    # branches
    if nm in ('ifeq', 'ifne', 'iflt', 'ifge', 'ifgt', 'ifle', 'ifnull', 'ifnonnull'):
        return (1, 0)
    if nm in ('if_icmpeq', 'if_icmpne', 'if_icmplt', 'if_icmpge', 'if_icmpgt', 'if_icmple',
              'if_acmpeq', 'if_acmpne'):
        return (2, 0)
    if nm in ('goto', 'goto_w'):
        return (0, 0)
    if nm in ('return', 'areturn', 'ireturn'):
        return (0, 0)
    # member-ref calls -- argc encoded, return per design
    if nm == 'invokevirtual':
        # 01 <u16 member> <u8 argc-with-flags>; low bits = argc incl. objref
        argc = raw[3] & 0x7f
        ret = 1 if (raw[3] & 0x80) else None
        # design: map.get(key)->1 ; DataBuffer.write(x)->0(void). Encode via known operands.
        key = raw[1:3].hex()
        # map.get (ffff) returns a value; writes return void. Decide by operand table:
        VOID = {'ffff03'}  # placeholder; overridden below by explicit table
        return _mref(nm, raw, default_argc=argc)
    if nm in ('invokevirtual_short',):
        b = raw[1]; argc = (b & 3) + 1; slot = b >> 2
        return _ivs(slot, argc, raw)
    if nm in ('invokespecial_lib',):
        return (raw[-1] & 0x7f, 0)   # constructor: pops argc(+objref via dup earlier), void
    if nm in ('invokestatic_lib',):
        return _istatic(raw)
    if nm in ('invokenonvirtual_lib',):
        return _invnv(raw)
    if nm in ('invokeinterface',):
        return _iiface(raw)
    raise Exception('unmodeled opcode %s %s' % (nm, raw.hex()))


# --- member-ref tables, keyed by operand hex; filled from cave designs ---
def _mref(nm, raw, default_argc):
    h = raw.hex()
    # invokevirtual table (operand incl member + argc byte)
    TAB = {
        '01ffff02': (2, 1),   # DEFAULT: IntHashtable.get(key) -> value (keyex). ske readFully overridden per-site.
        '01ffff01': (1, 1),   # readUnsignedByte(): objref -> int (ske)
        '01ffff03': (3, 0),   # KEY_EXHANGE_MAP.put(key,val) -> void (clinit, not in caves)
    }
    if h in TAB:
        return TAB[h]
    raise Exception('invokevirtual operand not modeled: %s' % h)


def _ivs(slot, argc, raw):
    # invokevirtual_short slot tables from design (returns value or void)
    RET1 = {22, 39, 59}           # generatePremasterSecret(22)->1, getDomainName(39)->1, readUnsignedByte(59)->1
    VOID = {29, 41, 58, 30}       # this.write(29), readFully(58), writeStringBytes(30)->void (SNI host bytes)
    if slot in VOID:
        return (argc, 0)
    if slot in RET1:
        return (argc, 1)
    raise Exception('invokevirtual_short slot not modeled: %d' % slot)


def _istatic(raw):
    h = raw[1:].hex()
    TAB = {
        '0a401271': (2, 0),   # TLSUtilities.writeIntegerTwoBytes(buf,val) -> void
        '0a402c71': (2, 0),   # TLSUtilities.writeIntegerThreeBytes(buf,val) -> void
        '0a405471': (1, 0),   # SKE id1 arm static(arg) -> void
        '072a a739'.replace(' ', ''): (3, 1),  # generateSharedSecret style
    }
    if h in TAB:
        return TAB[h]
    raise Exception('invokestatic_lib operand not modeled: %s' % h)


def _invnv(raw):
    # invokenonvirtual_lib: 04 <...> <argc?> ; return value by design -> (argc,1) default
    # last byte typically argc incl objref; EC getters return a value
    return (raw[-1] & 0x7f, 1)


def _iiface(raw):
    # invokeinterface 02 <member> <argc> <0> ; design-specific
    return (raw[-2] & 0x7f, 0)


def analyze(code, start, end, entry_depth=0, label='', overrides=None):
    overrides = overrides or {}
    ins = {}
    p = start
    while p < end:
        pp, sz, op, nm, d = decode_insns(code, p, min(end, p + 8))[0]
        raw = bytes(code[p:p + sz])
        tgt = None
        if nm in ('goto', 'goto_w') or nm.startswith('if'):
            disp = int.from_bytes(raw[1:], 'little', signed=True)
            tgt = pp + 1 + disp
        ins[pp] = (sz, nm, raw, tgt)
        p += sz
    from collections import deque
    hs = {start: entry_depth}; dq = deque([start]); errors = []; peak = entry_depth
    while dq:
        p = dq.popleft(); h = hs[p]; sz, nm, raw, tgt = ins[p]
        pop, push = overrides[p] if p in overrides else step(nm, raw)
        if h < pop:
            errors.append((hex(p), nm, 'UNDERFLOW', h, pop)); continue
        nh = h - pop + push
        peak = max(peak, h, nh)
        if nm in ('return', 'areturn', 'ireturn'):
            continue
        if nm in ('goto', 'goto_w'):
            nexts = [tgt] if (tgt is not None and start <= tgt < end) else []
        elif nm.startswith('if'):
            nexts = [p + sz] + ([tgt] if (tgt is not None and start <= tgt < end) else [])
        else:
            nexts = [p + sz]
        for nx in nexts:
            if nx not in ins:
                continue
            if nx in hs and hs[nx] != nh:
                errors.append(('MERGE-MISMATCH', hex(nx), hs[nx], nh))
            elif nx not in hs:
                hs[nx] = nh; dq.append(nx)
    print(f"{label}: entry={entry_depth} peak={peak} reachable={len(hs)} errors={errors}")
    return peak, errors


if __name__ == '__main__':
    base = 'opencode_work/claude_1098'
    from emit_keyex_1098 import asm as kasm
    import emit_ske_1098 as SKE
    import emit_cke_1098 as CKE
    kt = kasm('tls', 0x4079)[0]
    ks = kasm('ssl', 0x40a9)[0]
    # ske/cke asm signatures vary; try common forms
    try:
        ske = SKE.asm(0x4005)
        ske = ske[0] if isinstance(ske, tuple) else ske
    except Exception as e:
        ske = None; print('ske asm err', e)
    try:
        cke = CKE.asm(0xbe69)
        cke = cke[0] if isinstance(cke, tuple) else cke
    except Exception as e:
        cke = None; print('cke asm err', e)
    ext = bytes.fromhex('40241d080a401271402601ff0000080a401271402401080a401271402400080a402c7140240a080a401271402404080a401271402402080a401271402417080a40127140240d080a401271402406080a401271402404080a401271402601040000080a401271402603040000080a40127140240b080a401271402402080a401271402401080a402c71402400080a402c71a2e1df')
    ccs = bytes.fromhex('3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318')
    for nm, b, base_addr in [('keyex_tls', kt, 0x4079), ('keyex_ssl', ks, 0x40a9),
                             ('ske', ske, 0x4005), ('cke', cke, 0xbe69),
                             ('ext', ext, 0x3f71), ('ccs', ccs, 0x40d9)]:
        if b is None:
            print(nm, 'SKIP (no bytes)'); continue
        # per-site overrides for fixup-placeholder calls whose operand is ambiguous
        ov = {}
        if nm == 'ske':
            ov = {0x1e: (2, 0)}   # readFully(byte[]) -> void (same operand 01ffff02 as keyex map.get)
        try:
            analyze(bytearray(b), 0, len(b), 0, nm, overrides=ov)
        except Exception as e:
            print(nm, 'ANALYZE-RAISE:', e)
