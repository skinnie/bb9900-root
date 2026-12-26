#!/usr/bin/env python3
"""
m2_bbvm.py -- Authoritative-opcode BBVM assembler + interpreter for the
BB 9900 OS 7.1.0.342 net_rim_crypto-10 TLS module.

Why this file exists
--------------------
The earlier M2 scratch (gcm_full_bytecode.py) hand-coded opcode values and
several were WRONG when checked against the decompiler's own opcode table
(coddec/.../Opcodes.java, OpcodeSize.java):

    iconst_2..iconst_5   -- DO NOT EXIST as single-byte ops (must use bipush)
    ifgt   was 0x97      -- 0x97 is actually if_icmpgt; real ifgt = 0x98
    getfield was 0x67    -- 0x67 is aload_0_getfield; real getfield = 0x63
    iastore was 0xb3     -- 0xb3 is castore; real iastore = 0xb5

This module pulls every opcode value from coddis.OP (which parses the
decompiler sources) so the assembled bytes match what the device executes.

It also carries a small interpreter for the subset of opcodes the GCM
routines use, so each routine is validated by EXECUTING the real assembled
bytes against NIST SP 800-38D AES-128-GCM vectors -- not merely by eyeballing
that the bytecode "mirrors" the Python reference.

The single external dependency of the GCM routines is the AES block-encrypt
primitive (AESEncryptorEngine.encrypt, module 3). Its 342 routine ordinal is
NOT yet known (see m2_blockers in m2_assemble.py), so it is emitted as a
parameterised 5-byte invokenonvirtual_lib and the interpreter mocks it with a
real AES-ECB block encrypt.
"""

import struct, sys
sys.path.insert(0, '/tmp/opencode')
import coddis

OP = coddis.OP            # name -> opcode value (authoritative)
SZ = coddis.SIZES         # opcode -> size

# ---- sanity: the ops we rely on must exist and have the size we assume ----
_EXPECT = {
    'enter':1,'enter_narrow':1,'return':1,'areturn':1,'ireturn':1,
    'aload_0':1,'aload_1':1,'aload_2':1,'aload_3':1,'aload':2,
    'iload_0':1,'iload_1':1,'iload':2,
    'astore_1':1,'astore':2,'istore_1':1,'istore':2,
    'iconst_0':1,'iconst_1':1,'bipush':2,'sipush':3,
    'dup':1,'pop':1,'swap':1,'nop':1,
    'newarray':2,'arraylength':1,'baload':1,'bastore':1,
    'iadd':1,'isub':1,'imul':1,'iand':1,'ior':1,'ixor':1,
    'ishl':1,'ishr':1,'iushr':1,'iinc':3,'i2b':1,
    'ifeq':2,'ifne':2,'iflt':2,'ifge':2,'ifgt':2,'ifle':2,
    'if_icmpeq':2,'if_icmpne':2,'if_icmplt':2,'if_icmpge':2,
    'if_icmpgt':2,'if_icmple':2,'ifnull':2,'ifnonnull':2,
    'goto':2,'goto_w':3,
    'new_lib':3,'invokespecial_lib':5,'invokenonvirtual_lib':5,
    'invokevirtual_short':2,'getfield':2,'putfield':2,'aload_0_getfield':2,
}
for n, s in _EXPECT.items():
    assert n in OP, f"opcode {n} missing from table"
    assert SZ[OP[n]] == s, f"opcode {n} size {SZ[OP[n]]} != expected {s}"


class Asm:
    """Minimal assembler; branch offsets relative to the operand byte, which
    matches coddis' decode (target = operand_pos + signed_offset)."""
    def __init__(self, base=0):
        self.base = base
        self.b = bytearray()
        self.labels = {}
        self.fix = []           # (kind, operand_pos, label)

    @property
    def pc(self):
        return self.base + len(self.b)

    def label(self, n):
        self.labels[n] = self.pc

    def _op(self, name):
        self.b.append(OP[name])

    def emit(self, *bs):
        self.b.extend(b & 0xff for b in bs)

    # loads / stores -------------------------------------------------------
    def aload(self, n):
        if n <= 3: self._op(f'aload_{n}')
        else: self._op('aload'); self.b.append(n)
    def iload(self, n):
        if n <= 7: self._op(f'iload_{n}')
        else: self._op('iload'); self.b.append(n)
    def astore(self, n):
        if n <= 5: self._op(f'astore_{n}')
        else: self._op('astore'); self.b.append(n)
    def istore(self, n):
        if n <= 7: self._op(f'istore_{n}')
        else: self._op('istore'); self.b.append(n)

    # constants ------------------------------------------------------------
    def iconst(self, v):
        if v == 0: self._op('iconst_0')
        elif v == 1: self._op('iconst_1')
        elif -128 <= v <= 127: self._op('bipush'); self.b.append(v & 0xff)
        elif -32768 <= v <= 32767: self._op('sipush'); self.b.extend(struct.pack('<h', v))
        else: raise ValueError(v)

    # simple ops -----------------------------------------------------------
    def op(self, name): self._op(name)
    def newarray_byte(self): self._op('newarray'); self.b.append(2)  # T_BYTE=2
    def iinc(self, var, d): self._op('iinc'); self.b.append(var); self.b.append(d & 0xff)
    def getfield(self, f): self._op('getfield'); self.b.append(f)
    def putfield(self, f): self._op('putfield'); self.b.append(f)

    # invokes --------------------------------------------------------------
    def new_lib(self, mod, cls): self._op('new_lib'); self.b.extend([mod, cls])
    def invokespecial_lib(self, mod, rout, parm):
        self._op('invokespecial_lib'); self.b.extend([mod, rout & 0xff, (rout >> 8) & 0xff, parm])
    def invokenonvirtual_lib(self, mod, rout, parm):
        self._op('invokenonvirtual_lib'); self.b.extend([mod, rout & 0xff, (rout >> 8) & 0xff, parm])

    # branches -------------------------------------------------------------
    def _br(self, name, label, wide=False):
        self._op(name)
        operand = self.pc
        if wide:
            self.b.extend([0, 0]); self.fix.append(('b16', operand, label))
        else:
            self.b.append(0); self.fix.append(('b8', operand, label))
    def ifeq(self, l): self._br('ifeq', l)
    def ifne(self, l): self._br('ifne', l)
    def iflt(self, l): self._br('iflt', l)
    def ifge(self, l): self._br('ifge', l)
    def ifgt(self, l): self._br('ifgt', l)
    def ifle(self, l): self._br('ifle', l)
    def ifnull(self, l): self._br('ifnull', l)
    def ifnonnull(self, l): self._br('ifnonnull', l)
    def if_icmpeq(self, l): self._br('if_icmpeq', l)
    def if_icmpne(self, l): self._br('if_icmpne', l)
    def if_icmplt(self, l): self._br('if_icmplt', l)
    def if_icmpge(self, l): self._br('if_icmpge', l)
    def if_icmpgt(self, l): self._br('if_icmpgt', l)
    def if_icmple(self, l): self._br('if_icmple', l)
    def goto(self, l): self._br('goto', l)
    def goto_w(self, l): self._br('goto_w', l, wide=True)

    def resolve(self):
        for kind, pos, name in self.fix:
            tgt = self.labels[name]
            off = tgt - pos
            i = pos - self.base
            if kind == 'b8':
                if not -128 <= off <= 127:
                    raise ValueError(f'b8 out of range {name} {off}')
                self.b[i] = off & 0xff
            else:
                if not -32768 <= off <= 32767:
                    raise ValueError(f'b16 out of range {name} {off}')
                self.b[i:i+2] = struct.pack('<h', off)
        return bytes(self.b)


# =====================================================================
#  Interpreter (subset) -- executes assembled bytes for validation
# =====================================================================
class VMError(Exception):
    pass

class Frame:
    def __init__(self, nlocals):
        self.locals = [None] * nlocals
        self.stack = []

def _s8(v): return v - 256 if v >= 128 else v
def _s16(v): return v - 65536 if v >= 32768 else v
def _i32(v): return ((v + 0x80000000) & 0xffffffff) - 0x80000000

class BBVM:
    """Interprets the opcode subset used by the GCM routines.

    aes_fn(block16)->block16 mocks module-3 AESEncryptorEngine.encrypt:
    the real device call pattern is
        aload engine; aload in; iload inOff; aload out; iload outOff;
        invokenonvirtual_lib mod=3 rout=<AES_ENC> parm=5   (void)
    We detect that invoke and apply aes_fn to in[inOff:inOff+16] -> out[outOff:].
    """
    def __init__(self, aes_fn=None, internals=None, trace=False):
        # internals: {(mod,rout): callable(args_list)->ret_or_None}
        self.internals = dict(internals or {})
        if aes_fn is not None:
            def _aes(args):
                eng, inp, inoff, out, outoff = args
                out[outoff:outoff+16] = aes_fn(bytes(inp[inoff:inoff+16]))
                return None
            self.internals[(0x03, 0x06e6)] = _aes
        self.trace = trace
        self.steps = 0
        # validation mocks (optional): field-objects are dicts; vtable slot->fn(recv,args);
        # statics (classOrd,rout)->(fn,parm). Used to execute record handlers offline.
        self.vtable = {}
        self.statics = {}

    def run(self, code, base, nlocals, args):
        self.steps = 0          # per-call budget (routines are small loops)
        f = Frame(nlocals)
        for i, a in enumerate(args):
            f.locals[i] = a
        pc = base
        st = f.stack
        L = f.locals
        while True:
            self.steps += 1
            if self.steps > 5_000_000:
                raise VMError('step limit')
            op = code[pc]
            name = coddis.OPNAMES[op]
            sz = SZ[op]
            raw = code[pc:pc+sz]
            if self.trace:
                print(f'{pc:04x} {name:16s} stack={st}')
            nxt = pc + sz
            # --- control ---
            if name in ('enter', 'enter_narrow', 'nop'):
                pass
            elif name == 'return':
                return None
            elif name == 'ireturn':
                return st.pop()
            elif name == 'areturn':
                return st.pop()
            # --- loads ---
            elif name in ('aload_0','aload_1','aload_2','aload_3'):
                st.append(L[int(name[-1])])
            elif name == 'aload':
                st.append(L[raw[1]])
            elif name in ('iload_0','iload_1','iload_2','iload_3','iload_4','iload_5','iload_6','iload_7'):
                st.append(L[int(name[-1])])
            elif name == 'iload':
                st.append(L[raw[1]])
            # --- stores ---
            elif name in ('astore_0','astore_1','astore_2','astore_3','astore_4','astore_5'):
                L[int(name[-1])] = st.pop()
            elif name == 'astore':
                L[raw[1]] = st.pop()
            elif name in ('istore_0','istore_1','istore_2','istore_3','istore_4','istore_5','istore_6','istore_7'):
                L[int(name[-1])] = st.pop()
            elif name == 'istore':
                L[raw[1]] = st.pop()
            # --- consts ---
            elif name == 'iconst_0': st.append(0)
            elif name == 'iconst_1': st.append(1)
            elif name == 'aconst_null': st.append(None)
            elif name == 'bipush': st.append(_s8(raw[1]))
            elif name == 'sipush': st.append(_s16(raw[1] | (raw[2] << 8)))
            # --- stack ---
            elif name == 'dup': st.append(st[-1])
            elif name == 'dup2': st.extend(st[-2:])
            elif name == 'pop': st.pop()
            elif name == 'swap': st[-1], st[-2] = st[-2], st[-1]
            # --- arrays ---
            elif name == 'newarray':
                n = st.pop(); st.append(bytearray(n))
            elif name == 'arraylength':
                st.append(len(st.pop()))
            elif name == 'baload':
                idx = st.pop(); arr = st.pop(); st.append(_s8(arr[idx] & 0xff))
            elif name == 'bastore':
                v = st.pop(); idx = st.pop(); arr = st.pop(); arr[idx] = v & 0xff
            # --- int arithmetic / bitwise ---
            elif name == 'iadd': b = st.pop(); a = st.pop(); st.append(_i32(a + b))
            elif name == 'isub': b = st.pop(); a = st.pop(); st.append(_i32(a - b))
            elif name == 'imul': b = st.pop(); a = st.pop(); st.append(_i32(a * b))
            elif name == 'iand': b = st.pop(); a = st.pop(); st.append(_i32((a & b)))
            elif name == 'ior':  b = st.pop(); a = st.pop(); st.append(_i32((a | b)))
            elif name == 'ixor': b = st.pop(); a = st.pop(); st.append(_i32((a ^ b)))
            elif name == 'ishl': s = st.pop() & 31; a = st.pop(); st.append(_i32(a << s))
            elif name == 'ishr': s = st.pop() & 31; a = st.pop(); st.append(a >> s)
            elif name == 'iushr':
                s = st.pop() & 31; a = st.pop() & 0xffffffff; st.append(_i32(a >> s))
            elif name == 'ineg': st.append(_i32(-st.pop()))
            elif name == 'i2b': st.append(_s8(st.pop() & 0xff))
            elif name == 'iinc': L[raw[1]] = _i32(L[raw[1]] + _s8(raw[2]))
            # --- branches ---
            elif name in ('ifeq','ifne','iflt','ifge','ifgt','ifle','ifnull','ifnonnull',
                          'if_icmpeq','if_icmpne','if_icmplt','if_icmpge','if_icmpgt','if_icmple'):
                tgt = (pc + 1) + _s8(raw[1])
                if name.startswith('if_icmp'):
                    b = st.pop(); a = st.pop()
                    cmp = {'if_icmpeq': a == b,'if_icmpne': a != b,'if_icmplt': a < b,
                           'if_icmpge': a >= b,'if_icmpgt': a > b,'if_icmple': a <= b}[name]
                elif name in ('ifnull','ifnonnull'):
                    v = st.pop(); cmp = (v is None) if name == 'ifnull' else (v is not None)
                else:
                    v = st.pop()
                    cmp = {'ifeq': v == 0,'ifne': v != 0,'iflt': v < 0,
                           'ifge': v >= 0,'ifgt': v > 0,'ifle': v <= 0}[name]
                if cmp: nxt = tgt
            elif name == 'goto':
                nxt = (pc + 1) + _s8(raw[1])
            elif name == 'goto_w':
                nxt = (pc + 1) + _s16(raw[1] | (raw[2] << 8))
            # --- cave-routine / library calls (AES block, gfmul, ...) ---
            elif name == 'invokenonvirtual_lib':
                mod = raw[1]; rout = raw[2] | (raw[3] << 8); parm = raw[4]
                fn = self.internals.get((mod, rout))
                if fn is None:
                    raise VMError(f'unregistered call mod={mod:#x} rout={rout:#x} parm={parm}')
                args = [st.pop() for _ in range(parm)][::-1]
                ret = fn(args)
                if ret is not None:
                    st.append(ret)
            # --- field access / vtable / static (validation mocks) ---
            elif name == 'aload_0_getfield':
                st.append(L[0][raw[1]])
            elif name == 'getfield':
                o = st.pop(); st.append(o[raw[1]])
            elif name == 'putfield':
                v = st.pop(); o = st.pop(); o[raw[1]] = v
            elif name == 'invokevirtual_short':
                sel = raw[1]; slot = sel >> 2; argc = (sel & 3) + 1
                a2 = [st.pop() for _ in range(argc)][::-1]
                fn = self.vtable.get(slot)
                if fn is None:
                    raise VMError(f'no vtable slot {slot} @ {pc:04x}')
                ret = fn(a2[0], a2[1:])
                if ret is not None:
                    st.append(ret)
            elif name == 'invokestatic':
                classOrd = raw[1]; rout = raw[2] | (raw[3] << 8)
                ent = self.statics.get((classOrd, rout))
                if ent is None:
                    raise VMError(f'no static {classOrd:#x}:{rout:#x} @ {pc:04x}')
                sfn, parm = ent
                a2 = [st.pop() for _ in range(parm)][::-1]
                ret = sfn(a2)
                if ret is not None:
                    st.append(ret)
            elif name == 'invokestatic_lib':
                tok = bytes(raw)
                if tok == bytes([0x08, 0x1a, 0x52, 0x34, 0xa6]):   # System.arraycopy
                    ln = st.pop(); doff = st.pop(); dst = st.pop(); soff = st.pop(); src = st.pop()
                    dst[doff:doff + ln] = src[soff:soff + ln]
                else:
                    raise VMError(f'unknown invokestatic_lib {tok.hex()} @ {pc:04x}')
            else:
                raise VMError(f'unhandled opcode {name} @ {pc:04x}')
            pc = nxt


if __name__ == '__main__':
    # smoke test: assemble & run a tiny "xor 16 bytes out^=in" routine
    a = Asm(0)
    a.op('enter')
    a.iconst(0); a.istore(4)                 # i=0  (locals: 0=out,1=outOff? we use 0=out,1=in,2=len unused)
    a.label('L')
    a.aload(0); a.iload(4)                    # out, i
    a.aload(0); a.iload(4); a.op('baload')    # out[i]
    a.aload(1); a.iload(4); a.op('baload')    # in[i]
    a.op('ixor')
    a.op('bastore')                           # out[i]=out[i]^in[i]
    a.iinc(4, 1)
    a.iload(4); a.iconst(16); a.if_icmplt('L')
    a.op('return')
    code = a.resolve()
    vm = BBVM(lambda b: b)
    out = bytearray(16); inp = bytearray(range(16))
    vm.run(code, 0, 8, [out, inp])
    assert bytes(out) == bytes(range(16)), out
    print('m2_bbvm smoke OK, code len', len(code))
