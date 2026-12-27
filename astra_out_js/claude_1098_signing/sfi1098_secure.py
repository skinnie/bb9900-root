#!/usr/bin/env python3
"""Evidence extractor for the 1098 (5.1.0.705) JVM secure-flag / signing gate.

Outputs the concrete addresses/bytes for:
  * JVM secure init (0x401a095c) and ctx fields
  * RimGetDeviceHardwareInfo import stub (obfuscated name table at 0x404c3ba0..)
  * secure/dev/app helpers (0x401a4e40 / 0x401a4e0c / 0x401a4ed0 / 0x401a4e88)
  * Ce_CodeSigning_verify gate (0x401adcb4 + fallback 0x401adc68)
  * property 0x32 time-offset consumer (0x401a2d70)
  * BORK debug commands 0x40..0x43 that write the hashed secure properties
  * secure-API link gate chain (0x401e7c4c -> 0x401a1ec4 -> 0x4019113c -> 0x401d98b4)
"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

SFI = 'firmware/UMTS/rim0x07001204.sfi'
HDR = 0x14
data = open(SFI, 'rb').read()

def v2f(v): return v - 0x40000000 + HDR
def u32(v): return struct.unpack('<I', data[v2f(v):v2f(v)+4])[0]
def insn(v):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    i = next(md.disasm(data[v2f(v):v2f(v)+4], v, 1))
    return i.mnemonic, i.op_str

def cstr(va):
    o = v2f(va); e = data.find(b'\0', o, o+120)
    b = data[o:e]
    return b.decode('latin1') if len(b) > 2 and all(32 <= c < 127 for c in b) else ''

def show(v, note=''):
    m, o = insn(v)
    print(f'  0x{v:08x}: {data[v2f(v):v2f(v)+4].hex()}  {m:<7} {o:<32} {note}')

def main():
    print('== 1) JVM secure init 0x401a095c (ctx pointer global 0x47800348) ==')
    for v, note in [
        (0x401a09cc, 'r0 = &stack_dev_info (sp+8)'),
        (0x401a09d0, 'blx 0x404c3bcc -> RimGetDeviceHardwareInfo (import stub)'),
        (0x401a09d4, 'r4 = byte [sp+0x44] (offset 0x3c of hw-info struct)'),
        (0x401a09e4, 'ctx->0x70 = (r4 != 0)'),
        (0x401a09ec, 'ctx->0x71 = byte [sp+8]'),
        (0x401a0a6c, 'r1 = ctx'),
        (0x401a0a70, 'ctx->0x78 = 0x4019305c(0xc10c7fcd,0x75e94c2a)'),
        (0x401a0a8c, 'ctx->0x79 = 0x4019305c(0x4a4adcd7,0x6e436e26)'),
        (0x401a0b1c, 'ctx->0x74 = 0x402379e8()'),
        (0x401a0bf0, 'ctx->0x1ac = 1'),
        (0x401a0ba0, 'cfg read id 0x32 -> ctx+0x198 (8 bytes, time offset)'),
        (0x401a0bb0, 'bl 0x4024be3c(0,0x32,ctx+0x198)'),
        (0x401a0bcc, 'ctx+0x198 = 0 on absent'),
        (0x401a0bd0, 'ctx+0x19c = 0 on absent'),
    ]:
        show(v, note)

    print('\n== 2) RimGetDeviceHardwareInfo import stub 0x404c3bcc ==')
    o = v2f(0x404c3bcc)
    raw = data[o-0x1c:o]
    name = bytes(b ^ 0xff for b in raw)
    print(f'  stub bytes 0x404c3bcc: {data[o:o+8].hex()}  (ldr r3,[pc,#0]; bx r3)')
    print(f'  literal = 0x{struct.unpack("<I", data[o+4:o+8])[0]:08x}')
    print(f'  obfuscated name (XOR 0xff): {name.decode("latin1").rstrip(chr(255))!r}')

    print('\n== 3) Secure helpers (ctx = [0x47800348]; getter 0x401a9be8 -> 0x4780463c) ==')
    for v, note in [
        (0x401a9be8, 'movw r0,#0x463c; movt r0,#0x4780; bx lr  => returns 0x4780463c'),
        (0x401a4e0c, 'helper: ldr ctx=[0x47800348]; if ctx+0x70!=0 return 0; return (ctx+0x78!=0)'),
        (0x401a4e60, 'secure 0x401a4e40: ld ctx=[0x47800348]'),
        (0x401a4e6c, 'r3 = ldrb [ctx+0x70]'),
        (0x401a4e74, 'ldrbeq r0,[ctx+0x78]; movne r0,#1  => secure = (ctx+0x70!=0) || (ctx+0x78!=0)'),
        (0x401a4ed0, 'app helper: bl 0x401a4e40 (secure)'),
        (0x401a4ef0, 'bl 0x401a4e40'),
        (0x401a4efc, 'if secure==0: r0=[0x47800348]; ldrb r0,[r0,#0x79]'),
        (0x401a4eb0, '0x401a4e88: returns 1 if secure==0 OR 0x401a4e0c!=0 OR 1<=ctx+0x74<=0x63, else 0'),
    ]:
        show(v, note)

    print('\n== 4) Ce_CodeSigning_verify 0x401adcb4 gate ==')
    for v, note in [
        (0x401adcb4, 'push {r0-r3,r4-fp,lr}; sub sp,#0x174'),
        (0x401adf60, 'bl 0x401a9be8 -> r7 = ctx (0x4780463c)'),
        (0x401ae134, 'bl 0x401a4e40 (secure)'),
        (0x401ae138, 'cmp r0,#0'),
        (0x401ae13c, 'bne 0x401ae14c (secure !=0 -> keep ok flag)'),
        (0x401ae144, 'bl 0x401adc68 (fallback; returns 1 unconditionally)'),
        (0x401ae14c, 'ldrb r0,[sp+0x10] (accept flag)'),
        (0x401ae150, 'cmp r0,#0'),
        (0x401ae154, 'beq 0x401ae1a8 -> log "no sig from 0x%x", return 0'),
        (0x401ae19c, 'mov r0,#1; return'),
        (0x401adca8, 'fallback 0x401adc68: mov r0,#1; return'),
    ]:
        show(v, note)

    print('\n== 5) Property 0x32 consumer (time offset) 0x401a2d60 ==')
    for v, note in [
        (0x401a2d60, 'start of function: push {r4,lr}'),
        (0x401a2d70, 'ldrb r0,[ctx+0x1ac]'),
        (0x401a2d88, 'ldr r2,[0x47800348] (ctx)'),
        (0x401a2d8c, 'ldr r3,[ctx+0x19c]'),
        (0x401a2d90, 'ldr r2,[ctx+0x198]'),
        (0x401a2d94, 'adds r0,r0,r2; adc r1,r3,#0 => 64-bit clock + prop 0x32'),
        (0x401a2b68, 'prop 0x31 getter: if ctx+0x1ac, return ctx+0x1a8 + ctx+0x1a0/1a4'),
        (0x401a2b88, 'ldr r0,[r2,#0x1a8]; ldr r3,[r2,#0x1a4]; ldr r2,[r2,#0x1a0]'),
    ]:
        show(v, note)

    print('\n== 6) BORK debug dispatcher 0x4019bfe8 command table ==')
    jt = 0x4019c014
    for cmd in [0x40, 0x41, 0x42, 0x43]:
        tgt = u32(jt + cmd*4)
        print(f'  cmd 0x{cmd:02x} -> 0x{tgt:08x}')
    for v, note in [
        (0x4019d0a4, 'cmd 0x42/0x43 handler: cmp r6,#0x42; r0=1 (ON) for 0x42, 0 (OFF) for 0x43'),
        (0x4019d0cc, 'bl 0x4019bc50 -> set hashed DEV secure property (c10c7fcd/75e94c2a)'),
        (0x4019d0dc, 'ctx->0x78 = result'),
        (0x4019d0ec, 'cmd 0x40/0x41 handler: cmp r6,#0x40; r0=1 (ON) for 0x40, 0 (OFF) for 0x41'),
        (0x4019d114, 'bl 0x4019bc50 -> set hashed APP secure property (4a4adcd7/6e436e26)'),
        (0x4019d124, 'ctx->0x79 = result'),
        (0x4019bc50, 'helper: calls 0x401930dc(value=1) or 0x4019315c(value=0)'),
        (0x40225808, 'BORK handler checks 0x401a4e88 then calls 0x401a193c'),
        (0x40225830, 'bl 0x401a193c (JLBORK command parser)'),
    ]:
        show(v, note)

    print('\n== 7) 1098 secure-API link gate ==')
    for v, note in [
        (0x401e7c4c, 'gate entry: push {r4,r5,r6,lr}'),
        (0x401e7c54, 'ldrh r2,[target_class+0x18] (secureIndex)'),
        (0x401e7c64, 'bl 0x401d9728 -> b 0x401a1ec4 (auth_check)'),
        (0x401e7c6c, 'bne pass'),
        (0x401a1f04, 'bl 0x4019113c (lookup authorization record)'),
        (0x401a1f08, 'movs r4,r0'),
        (0x401a1f14, 'moveq r0,#1; beq return => lookup NULL = GRANTED'),
        (0x4019117c, 'lookup: obj=[0x47804b3c]; bit14 of [obj+0x1f4]'),
        (0x40191198, 'if policy bit14==0 return NULL'),
        (0x401d99cc, 'ldrh r3,[record+0xe]; cmpne r3,#0xff (0xff sentinel skipped)'),
    ]:
        show(v, note)

if __name__ == '__main__':
    main()
