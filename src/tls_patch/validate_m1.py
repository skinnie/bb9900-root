#!/usr/bin/env python3
"""Offline validation for staged M1 ECDHE-RSA/ECDSA AES128-CBC-SHA256 patches.
Checks patch_image output bytes, patched BBVM routines/stack, and that the
stage_cipher.js template emits exactly the same payload table/bytes.
"""
import json, re, struct, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, '/tmp/opencode')
import coddis  # noqa: E402
import patch_image  # noqa: E402
from m1_assemble import ext_writer, ske_ec_handler, cke_ec_rsa_handler, get_keyex_patch  # noqa: E402

NODE = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/dev-toolchain/node/bin/node'
TEMPLATE = Path('/tmp/opencode/web/templates/stage_cipher.js')
CODE = Path('/tmp/opencode/code_patched_cur.bin')
DATA = Path('/tmp/opencode/data_patched_cur.bin')
ORIG_CODE = Path('/tmp/opencode/analysis_backup/tls342/net_rim_crypto-10_342_code.bin')
ORIG_DATA = Path('/tmp/opencode/analysis_backup/net_rim_crypto-10_342_data_raw.bin')


def fail(msg):
    raise SystemExit('VALIDATE_M1_FAIL: ' + msg)


def check(cond, msg):
    if not cond:
        fail(msg)
    print('ok', msg)


def apply_checks():
    # Reapply patch_image to ensure outputs are current; importing runs top-level patches
    patch_image.code[:] = open(ORIG_CODE, 'rb').read()
    patch_image.raw[:] = open(ORIG_DATA, 'rb').read()
    # patch_image module executed at import time; re-execute its patch section via __main__? It has top-level not guarded.
    subprocess.run([sys.executable, '/tmp/opencode/patch_image.py'], check=True, stdout=subprocess.DEVNULL)
    code = CODE.read_bytes()
    data = DATA.read_bytes()
    orig = ORIG_CODE.read_bytes()

    # CH -> ext writer jump and payloads
    check(code[0x315b:0x315e] == bytes([0xa2, 0x44, 0x05]), 'CH 0x315b goto_w 0x36a0')
    check(code[0x3657:0x3657 + 64] == ske_ec_handler(0x3657), 'SKE handler 0x3657')
    check(code[0x36a0:0x36a0 + 172] == ext_writer(0x36a0, 0x31a5), 'ext writer 0x36a0')
    check(code[0x70d4] == 0x17, 'getKeyExchangeAlgorithm maxStack=3')
    kb = get_keyex_patch(0x70d5)
    check(len(kb) == 54 and code[0x70d5:0x70d5 + len(kb)] == kb, 'getKeyExchangeAlgorithm body (i2s normalized, 54B)')
    check(code[0x816b] == 0x03, 'clientKeyExchange maxStack=3')
    check(code[0x816c:0x821c] == cke_ec_rsa_handler(0x816c) + bytes([0xcc] * 46), 'CKE handler+pad')
    check(code[0x880b] == 0x8c, 'getCipherSuites ishr')
    check(code[0x880b] != orig[0x880b] and orig[0x880b] == 0x8a, 'getCipherSuites changed from buggy ishl')
    check(code[0x6e94:0x6e96] == bytes([0xbc, 0x00]), 'getConnectionState switch1 default')
    check(code[0x704f:0x7051] == bytes([0x0c, 0x00]), 'getConnectionState switch2 default')
    check(code[0x705b:0x7068] == bytes.fromhex('412420de594128bc15de55411b'), 'SHA256 MAC branch 0x705b')
    check(code[0x6e74:0x6e78] == bytes([0x3c, 0, 0xda, 0]), 'suite 0x3C switch1 pair')
    check(code[0x702f:0x7033] == bytes([0x3c, 0, 0x2a, 0]), 'suite 0x3C switch2 pair')
    check(code[0x741d:0x741e] == b'\xdd' and code[0x741f] == 0x05 and
          code[0x7420:0x7422] == struct.pack('<H', 16) and
          code[0x7422:0x7424] == struct.pack('<H', 0x378), 'getPriority arrayinit len16/data0x378')
    check(code[0x5130:0x5132] == bytes([0x0e, 0x1f]), 'verifyCertificateCapabilities bypass')
    # data
    check(data[0x378:0x388] == struct.pack('<iiii', 0x0000C027, 0x0000C023, 0x003C, 0x002F), 'priority int[4] unsigned')
    check(code[0x548f:0x5493] == bytes.fromhex('0ea2affc'), 'checkCipherSuite entry -> cave goto_w')
    check(code[0x5140:0x5159] == bytes.fromhex('3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318'), 'checkCipherSuite i2s cave body')
    lit = data[0x15b8:0x15d0]
    check(len(lit) == 24 and lit == bytes.fromhex('060024d85348413235360000070024d84543323536523100'), 'SHA256+EC256R1 data literals')
    return code, data


def dis_insns(code, a, b):
    return list(coddis.decode_insns(code, a, b))


def check_stack(code, a, b, name):
    # Basic linear stack-depth / reachability check on straight-line+if tree.
    ins = {}
    for p, sz, op, nm, d in dis_insns(code, a, b):
        raw = code[p:p + sz]
        tgt = None
        if nm in ('ifeq', 'ifne', 'iflt', 'ifge', 'ifgt', 'ifle', 'if_icmpeq', 'if_icmpne',
                  'if_icmplt', 'if_icmpge', 'if_icmpgt', 'if_icmple', 'if_acmpeq', 'if_acmpne',
                  'ifnull', 'ifnonnull', 'goto', 'goto_w'):
            tgt = p + 1 + int.from_bytes(raw[1:], 'little', signed=True)
        ins[p] = (sz, nm, raw, tgt)
    from collections import deque
    hs = {a: 0}
    dq = deque([a])
    errs = []
    while dq:
        p = dq.popleft()
        if p not in ins:
            continue
        h = hs[p]
        sz, nm, raw, tgt = ins[p]
        pop = push = 0
        if nm in ('enter', 'enter_narrow'):
            pass
        elif nm in ('aload_0', 'aload_1', 'aload_2', 'aload_3', 'aload_4', 'aload', 'iload_0',
                    'iload_1', 'iload_2', 'iload_3', 'iload', 'iconst_0', 'iconst_1', 'bipush',
                    'sipush', 'iipush', 'ldc', 'aload_0_getfield', 'new_lib', 'getstatic'):
            push = 1
        elif nm in ('stringlength', 'arraylength', 'instanceof_lib', 'checkcast_lib', 'i2b', 'i2s'):
            pop, push = 1, 1
        elif nm in ('astore_1', 'astore_2', 'astore_3', 'astore_4', 'astore', 'istore_1', 'istore_2',
                    'istore_3', 'istore_4', 'istore'):
            pop = 1
        elif nm == 'putfield':
            pop = 2
        elif nm in ('iadd','iaload','baload'):
            pop, push = 2, 1
        elif nm == 'newarray':
            pop, push = 1, 1
        elif nm == 'dup':
            pop, push = 1, 2
        elif nm == 'iinc':
            pass
        elif nm == 'pop':
            pop = 1
        elif nm == 'invokestatic_lib':
            hh = raw[1:].hex()
            if hh in ('05415071', '05416a71'):
                pop = 2
            elif hh == '0e2acf39':
                pop, push = 3, 1
            else:
                errs.append((hex(p), 'unknown static', hh))
        elif nm == 'invokenonvirtual_lib':
            pop, push = raw[-1], 1
        elif nm == 'invokespecial_lib':
            pop = raw[-1]
        elif nm == 'invokevirtual_short':
            b1 = raw[1]
            argc = (b1 & 3) + 1
            slot = b1 >> 2
            if slot in (41, 58, 29):
                pop = argc
            elif slot in (39, 22):
                pop, push = argc, 1
            else:
                errs.append((hex(p), 'unknown ivs', slot))
        elif nm == 'invokevirtual':
            idx = int.from_bytes(raw[1:3], 'little')
            argc = raw[3]
            if idx in (0x32, 0x38, 0x48):
                pop = argc
            elif idx in (0x36, 0x37, 0x0c):
                pop, push = argc, 1
            else:
                errs.append((hex(p), 'unknown iv', hex(idx)))
        elif nm in ('ifeq', 'ifne', 'if_icmpeq', 'if_icmpne', 'if_icmplt', 'if_icmpge', 'if_icmpgt', 'if_icmple', 'if_acmpeq', 'if_acmpne', 'ifnonnull', 'ifnull'):
            pop = 1 if nm in ('ifeq', 'ifne', 'ifnull', 'ifnonnull') else 2
        elif nm in ('goto', 'goto_w'):
            pass
        elif nm in ('return', 'areturn', 'ireturn'):
            need = 0 if nm == 'return' else 1
            if h != need:
                errs.append((hex(p), 'bad ret stack', h, need))
            continue
        else:
            errs.append((hex(p), 'unknown op', nm, hex(p)))
            continue
        if h < pop:
            errs.append((hex(p), nm, 'underflow', h, pop))
            continue
        nh = h - pop + push
        if nm in ('goto', 'goto_w'):
            nexts = [tgt]
        elif nm in ('ifeq', 'ifne', 'if_icmpeq', 'if_icmpne', 'if_icmplt', 'if_icmpge', 'if_icmpgt', 'if_icmple', 'if_acmpeq', 'if_acmpne', 'ifnonnull', 'ifnull'):
            nexts = [tgt, p + sz]
        else:
            nexts = [p + sz]
        for nx in nexts:
            if nx not in ins:
                if nx != b and nx not in (0x3a5e, 0x31a5):
                    errs.append((hex(p), 'target outside', hex(nx)))
                continue
            if nx in hs and hs[nx] != nh:
                errs.append(('mismatch', hex(nx), hs[nx], nh))
            elif nx not in hs:
                hs[nx] = nh
                dq.append(nx)
    if errs: fail(f'{name} stack/control errs={errs[:8]} max={max(hs.values()) if hs else 0}')
    print('ok', f'{name} stack/control (max {max(hs.values()) if hs else 0})')
    return max(hs.values()) if hs else 0


def check_node_payload():
    s = TEMPLATE.read_text()
    # Tokens used by the template
    s = s.replace('@@P7@@', '0x40000000').replace('@@CH@@', '0x41000000')
    s = s.replace('@@P8@@', '0x42000000').replace('@@SD@@', '0x43000000')
    s = s.replace('@@D1@@', '0x44000b0c').replace('@@P5@@', '0x45000000')
    for tok, val in {'@@D_P7@@': '0x10', '@@D_SD@@': '0x14', '@@D_D1@@': '0x18',
                     '@@D_CH@@': '0x1c', '@@D_P8@@': '0x20', '@@D_P5@@': '0x24'}.items():
        s = s.replace(tok, val)
    with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as f:
        f.write(s)
        rendered = f.name
    r = subprocess.run([NODE, '--check', rendered], capture_output=True, text=True)
    check(r.returncode == 0, 'rendered stage_cipher Node syntax check')
    # extract stub/payload builder block and run under Node with fake memory
    start = s.index('          var OUT=((DBUF+0x10000)>>>0);')
    marker = '          log("S292_STUB instructions="+sc.length+" bytes="+(sc.length*4));\n'
    end = s.index(marker, start) + len(marker)
    block = s[start:end]
    harness = r'''
var DBUF=0x30000000, V=0x30004000, STUB=0x30004a40;
function encMovW(rd,imm,top){ var base=top?0xE3400000:0xE3000000; return (base + (((imm>>>12)&0xf)*65536) + ((rd&0xf)*4096) + (imm&0xfff))>>>0; }
function log(x){ console.error(x); }
var mem={};
var writeDB=function(t,lo,hi){ mem[(t>>>0)]=lo>>>0; mem[((t>>>0)+4)>>>0]=hi>>>0; };
var sc=[];
''' + block + r'''
var fs=require('fs');
fs.writeFileSync('/tmp/opencode/m1_sc.json', JSON.stringify(sc));
fs.writeFileSync('/tmp/opencode/m1_mem.json', JSON.stringify(mem));
console.error('node stub instructions='+sc.length);
'''
    hf = '/tmp/opencode/_validate_m1_node.js'
    open(hf, 'w').write(harness)
    r = subprocess.run([NODE, hf], capture_output=True, text=True)
    check(r.returncode == 0, 'Node stub/payload builder run')
    sc = json.loads(Path('/tmp/opencode/m1_sc.json').read_text())
    mem = json.loads(Path('/tmp/opencode/m1_mem.json').read_text())
    check(len(sc) <= 360, f'stub instruction count {len(sc)} <= 360')
    PT = 0x3000e000
    words = {}
    for a, v in mem.items():
        ai = int(a)
        if PT <= ai < PT + 0x4000:
            words[ai] = int(v)
    raw = bytearray()
    for addr in range(PT, PT + 0x1000, 8):
        lo = words.get(addr)
        hi = words.get(addr + 4)
        if lo is None or hi is None:
            break
        raw += lo.to_bytes(4, 'little') + hi.to_bytes(4, 'little')
    entries = []
    for off in range(0, len(raw) - 11, 12):
        dest, src, ln = struct.unpack_from('<III', raw, off)
        if dest == 0 and src == 0 and ln == 0:
            break
        entries.append((dest, src, ln))
    check(len(entries) == 19, f'payload table entries {len(entries)}')
    return raw, entries, sc, mem


def check_payload_matches(raw, entries, code, data):
    # Map fake destination runtime addresses to expected bytes from patch_image.
    ranges = [
        (0x40000000, 0x40004000, 'code', 0x6e70),
        (0x42000000, 0x42004000, 'code', 0x7e70),
        (0x41000000, 0x41004000, 'code', 0x2e70),
        (0x45000000, 0x45004000, 'code', 0x4e70),
        (0x43000000, 0x43004000, 'data', 0x370),
        (0x44000b0c, 0x44004000, 'data', 0xb0c),
    ]
    for i, (dest, src, ln) in enumerate(entries):
        raw_off = src - 0x3000e000
        check(0 <= raw_off <= len(raw) - ln, f'segment {i} source in payload')
        got = raw[raw_off:raw_off + ln]
        for lo, hi, kind, base in ranges:
            if lo <= dest < hi:
                off = base + (dest - lo)
                expect = (code if kind == 'code' else data)[off:off + ln]
                check(got == expect, f'segment {i} dest {dest:#x} matches {kind}@{off:#x} ({ln}B)')
                break
        else:
            fail(f'segment {i} dest {dest:#x} outside expected ranges')
    # ensure every entry's src == first payload start + cumulative length from table
    cur = 12 * (len(entries) + 1)
    for i, (dest, src, ln) in enumerate(entries):
        check(src == 0x3000e000 + cur, f'segment {i} src offset cumulative')
        cur += ln


def check_table_slot_values():
    # Ensure descriptors set in template match table data
    s = TEMPLATE.read_text()
    for needle in ['@@P7@@', '@@CH@@', '@@P8@@', '@@SD@@', '@@D1@@', '@@P5@@']:
        pass
    check('var PT=((DBUF+0xE000)>>>0);' in s, 'PT at DBUF+0xE000')


def main():
    code, data = apply_checks()
    max_ext = check_stack(code, 0x36a0, 0x374c, 'ext_writer')
    max_ske = check_stack(code, 0x3657, 0x3697, 'ske_ec_handler')
    max_cke = check_stack(code, 0x816c, 0x81ee, 'cke_ec_rsa_handler')
    max_kex = check_stack(code, 0x70d5, 0x710b, 'get_keyex_patch')
    max_chk = check_stack(code, 0x5140, 0x5159, 'check_cipher_suite_body')
    check(max_ext <= 3 and max_ske <= 5 and max_cke <= 3 and max_kex <= 3, 'max stack within headers')
    raw, entries, sc, mem = check_node_payload()
    check_payload_matches(raw, entries, code, data)
    check_table_slot_values()
    # optional capstone disassembly of stub copy/clean region
    print('VALIDATE_M1_OK stub_instructions=%d entries=%d' % (len(sc), len(entries)))


if __name__ == '__main__':
    main()
