#!/usr/bin/env python3
"""
BB 9900 TLS 1.2 firmware patch -- COMPLETE
Generates ARM Thumb-2 binary at 0x4067B86C (18KB free space).

Version encoding: session+0x15E stores LE wire format:
  0x0003 = SSL 3.0, 0x0103 = TLS 1.0, 0x0303 = TLS 1.2

Firmware: rim0x07001204.sfi (VA 0x40000000, 1:1 mapping)
"""

import struct, sys
from keystone import *

ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)

PATCH_BASE = 0x4067B86C
FW_PATH = "/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/firmware/UMTS/rim0x07001204.sfi"

# =====================================================================
# LAYOUT
# =====================================================================
K_OFF     = 0x000   # SHA-256 K constants (256 bytes)
INIT_OFF  = 0x100   # sha256_init (~76B)
XFRM_OFF  = 0x150   # sha256_transform (~372B)
UPD_OFF   = 0x2C8   # sha256_update (~134B)
FIN_OFF   = 0x350   # sha256_final (~128B)
HMAC_OFF  = 0x3D0   # hmac_sha256 (~170B)
PRF_OFF   = 0x480   # prf_sha256 (~200B)
MCPY_OFF  = 0x560   # memcpy_ctx (~32B)
HH_OFF    = 0x580   # hash_header_hook (~192B)
HF_OFF    = 0x650   # hash_func_hook (~176B)
SVR_FIN   = 0x710   # tls12_server_finished (~320B)
CLT_FIN   = 0x860   # tls12_client_finished (~320B)
VER_ACC   = 0x9B0   # version_accept trampoline (~32B)
VER_SH    = 0x9D0   # serverhello_accept trampoline (~32B)
VER_FORCE = 0x9F0   # version_force trampoline (~20B)
SVR_DSP1  = 0xA10   # server_dispatch_1 (~48B)
SVR_DSP2  = 0xA50   # server_dispatch_2 (~48B)
CLT_DSP1  = 0xA90   # client_dispatch_1 (~48B)
CLT_DSP2  = 0xAD0   # client_dispatch_2 (~48B)
CLT_DSP3  = 0xB10   # client_dispatch_3 (~48B)
# Data
CTX_RUN   = 0xB50   # running SHA-256 context (104B)
CTX_CLN   = 0xBB8   # clone SHA-256 context (104B)
INIT_FLG  = 0xC20   # init flag (4B)
SESS_PTR  = 0xC24   # saved session ptr (4B)
TEMP_CTX  = 0xC28   # temp context for finalize (104B)
TEMP_DIG  = 0xC90   # temp digest (32B)
TEMP_MS   = 0xCB0   # temp master secret (48B)
TEMP_LBS  = 0xCE0   # temp label+seed (48B)
TEMP_PRF  = 0xD10   # temp PRF output (16B)
ZERO_BUF  = 0xD20   # 20 zero bytes
# --- PRF interception (master secret + key expansion) ---
PRF_MULTI = 0xD40   # multi-iteration prf_sha256 (~350B)
PRF_HOOK  = 0xE80   # PRF entry hook (~400B)
# Data areas for PRF hook
SAVE_AREA      = 0x1020  # 20B: seed_handle, secret_handle, lr, sec_len, seed_len
CACHED_SEED    = 0x1040  # 80B: cached seed data
CACHED_SECRET  = 0x1090  # 64B: cached secret/PMS data
PRF_OUTPUT_BUF = 0x10D0  # 160B: SHA-256 PRF output buffer

PATCH_SIZE = 0x1800  # 6KB (was 4KB, expanded for PRF hooks)

def A(off):
    return PATCH_BASE + off

def asm(code, off, label=""):
    """Assemble at PATCH_BASE + off, return bytes."""
    try:
        enc, cnt = ks.asm(code, addr=A(off))
        return bytes(enc)
    except KsError as e:
        print(f"ASM ERROR in {label} at 0x{A(off):08X}: {e}")
        print(f"Code:\n{code}")
        sys.exit(1)

def encode_bw(from_addr, to_addr):
    """Encode Thumb-2 B.W (unconditional branch)."""
    offset = to_addr - (from_addr + 4)
    assert -(1 << 24) <= offset < (1 << 24), f"Branch range: {offset}"
    if offset < 0:
        raw = offset + (1 << 25)
    else:
        raw = offset
    S = 1 if offset < 0 else 0
    imm10 = (raw >> 12) & 0x3FF
    imm11 = (raw >> 1) & 0x7FF
    I1 = (raw >> 23) & 1
    I2 = (raw >> 22) & 1
    J1 = 1 - (I1 ^ S)
    J2 = 1 - (I2 ^ S)
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = 0x9000 | (J1 << 13) | (J2 << 11) | imm11
    return struct.pack('<HH', hw1, hw2)

# =====================================================================
# SHA-256 K CONSTANTS
# =====================================================================
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
k_data = b''.join(struct.pack('<I', k) for k in K)

# =====================================================================
# sha256_init(ctx)
# =====================================================================
sha256_init = asm(f"""
    push    {{r4, lr}}
    mov     r4, r0
    ldr     r1, =0x6a09e667
    str     r1, [r4, #0]
    ldr     r1, =0xbb67ae85
    str     r1, [r4, #4]
    ldr     r1, =0x3c6ef372
    str     r1, [r4, #8]
    ldr     r1, =0xa54ff53a
    str     r1, [r4, #12]
    ldr     r1, =0x510e527f
    str     r1, [r4, #16]
    ldr     r1, =0x9b05688c
    str     r1, [r4, #20]
    ldr     r1, =0x1f83d9ab
    str     r1, [r4, #24]
    ldr     r1, =0x5be0cd19
    str     r1, [r4, #28]
    movs    r1, #0
    str     r1, [r4, #0x20]
    str     r1, [r4, #0x24]
    pop     {{r4, pc}}
""", INIT_OFF, "sha256_init")
print(f"sha256_init:      {len(sha256_init):4d} bytes @ 0x{A(INIT_OFF):08X}")

# =====================================================================
# sha256_transform(state[8], block[64])
# =====================================================================
sha256_transform = asm(f"""
    push    {{r4-r11, lr}}
    sub     sp, #0x130

    str     r0, [sp, #0x120]
    mov     r10, r1

    mov     r4, sp
    movs    r5, #0
load_w:
    lsl     r6, r5, #2
    ldr     r0, [r10, r6]
    rev     r0, r0
    str     r0, [r4, r6]
    adds    r5, #1
    cmp     r5, #16
    blt     load_w

    movs    r5, #16
extend_w:
    sub     r0, r5, #15
    lsl     r0, r0, #2
    ldr     r0, [r4, r0]
    ror     r1, r0, #7
    eor     r1, r1, r0, ror #18
    eor     r1, r1, r0, lsr #3

    sub     r0, r5, #2
    lsl     r0, r0, #2
    ldr     r0, [r4, r0]
    ror     r2, r0, #17
    eor     r2, r2, r0, ror #19
    eor     r2, r2, r0, lsr #10

    sub     r0, r5, #16
    lsl     r0, r0, #2
    ldr     r0, [r4, r0]
    add     r0, r1
    sub     r3, r5, #7
    lsl     r3, r3, #2
    ldr     r3, [r4, r3]
    add     r0, r3
    add     r0, r2
    lsl     r3, r5, #2
    str     r0, [r4, r3]
    adds    r5, #1
    cmp     r5, #64
    blt     extend_w

    ldr     r0, [sp, #0x120]
    add     r1, sp, #0x100
    ldm     r0, {{r2-r9}}
    stm     r1, {{r2-r9}}

    ldr     r9, ={A(K_OFF):#010x}
    movs    r11, #0

round_loop:
    add     r8, sp, #0x100
    ldr     r4, [r8, #16]
    ldr     r5, [r8, #20]
    ldr     r6, [r8, #24]
    ldr     r7, [r8, #28]

    ror     r0, r4, #6
    eor     r0, r0, r4, ror #11
    eor     r0, r0, r4, ror #25

    and     r1, r4, r5
    bic     r2, r6, r4
    eor     r1, r2

    add     r0, r7
    add     r0, r1
    lsl     r1, r11, #2
    ldr     r2, [r9, r1]
    add     r0, r2
    ldr     r2, [sp, r1]
    add     r0, r2

    ldr     r4, [r8, #0]
    ldr     r5, [r8, #4]
    ldr     r6, [r8, #8]

    ror     r1, r4, #2
    eor     r1, r1, r4, ror #13
    eor     r1, r1, r4, ror #22

    and     r2, r4, r5
    and     r3, r4, r6
    eor     r2, r3
    and     r3, r5, r6
    eor     r2, r3

    add     r1, r2

    ldr     r3, [r8, #24]
    str     r3, [r8, #28]
    ldr     r3, [r8, #20]
    str     r3, [r8, #24]
    ldr     r3, [r8, #16]
    str     r3, [r8, #20]
    ldr     r3, [r8, #12]
    add     r3, r0
    str     r3, [r8, #16]
    ldr     r3, [r8, #8]
    str     r3, [r8, #12]
    ldr     r3, [r8, #4]
    str     r3, [r8, #8]
    ldr     r3, [r8, #0]
    str     r3, [r8, #4]
    add     r0, r1
    str     r0, [r8, #0]

    adds    r11, #1
    cmp     r11, #64
    blt     round_loop

    ldr     r10, [sp, #0x120]
    add     r8, sp, #0x100
    movs    r11, #0
add_state:
    lsl     r0, r11, #2
    ldr     r1, [r10, r0]
    ldr     r2, [r8, r0]
    add     r1, r2
    str     r1, [r10, r0]
    adds    r11, #1
    cmp     r11, #8
    blt     add_state

    add     sp, #0x130
    pop     {{r4-r11, pc}}
""", XFRM_OFF, "sha256_transform")
print(f"sha256_transform: {len(sha256_transform):4d} bytes @ 0x{A(XFRM_OFF):08X}")

# =====================================================================
# sha256_update(ctx, data, len)
# =====================================================================
sha256_update = asm(f"""
    push    {{r4-r7, lr}}
    mov     r4, r0
    mov     r5, r1
    mov     r6, r2

    ldr     r0, [r4, #0x20]
    and     r7, r0, #0x3F

    adds    r0, r6
    str     r0, [r4, #0x20]
    ldr     r1, [r4, #0x24]
    bcc     no_carry
    adds    r1, #1
no_carry:
    str     r1, [r4, #0x24]

    add     r0, r7, r6
    cmp     r0, #64
    blt     copy_tail

    cmp     r7, #0
    beq     full_blocks

    movs    r0, #64
    subs    r0, r7
    add     r1, r4, #0x28
    add     r1, r7
fill_buf:
    ldrb    r2, [r5]
    strb    r2, [r1]
    adds    r5, #1
    adds    r1, #1
    subs    r0, #1
    bne     fill_buf

    rsb     r0, r7, #64
    subs    r6, r0
    movs    r7, #0

    mov     r0, r4
    add     r1, r4, #0x28
    bl      {A(XFRM_OFF):#010x}

full_blocks:
    cmp     r6, #64
    blt     check_tail
    mov     r0, r4
    mov     r1, r5
    bl      {A(XFRM_OFF):#010x}
    adds    r5, #64
    subs    r6, #64
    b       full_blocks

check_tail:
    cmp     r6, #0
    beq     done

copy_tail:
    add     r0, r4, #0x28
    add     r0, r7
    mov     r1, r5
    mov     r2, r6
copy_loop:
    cmp     r2, #0
    beq     done
    ldrb    r3, [r1]
    strb    r3, [r0]
    adds    r0, #1
    adds    r1, #1
    subs    r2, #1
    b       copy_loop

done:
    pop     {{r4-r7, pc}}
""", UPD_OFF, "sha256_update")
print(f"sha256_update:    {len(sha256_update):4d} bytes @ 0x{A(UPD_OFF):08X}")

# =====================================================================
# sha256_final(ctx, digest[32])
# =====================================================================
sha256_final = asm(f"""
    push    {{r4-r6, lr}}
    mov     r4, r0
    mov     r5, r1

    ldr     r0, [r4, #0x20]
    and     r6, r0, #0x3F

    add     r1, r4, #0x28
    movs    r0, #0x80
    strb    r0, [r1, r6]
    adds    r6, #1

    cmp     r6, #56
    ble     zero_to_56

zero_to_64:
    cmp     r6, #64
    bge     xform_extra
    add     r0, r4, #0x28
    movs    r1, #0
    strb    r1, [r0, r6]
    adds    r6, #1
    b       zero_to_64
xform_extra:
    mov     r0, r4
    add     r1, r4, #0x28
    bl      {A(XFRM_OFF):#010x}
    movs    r6, #0

zero_to_56:
    cmp     r6, #56
    bge     append_len
    add     r0, r4, #0x28
    movs    r1, #0
    strb    r1, [r0, r6]
    adds    r6, #1
    b       zero_to_56

append_len:
    ldr     r0, [r4, #0x20]
    ldr     r1, [r4, #0x24]
    lsl     r2, r1, #3
    orr     r2, r2, r0, lsr #29
    lsl     r3, r0, #3

    add     r0, r4, #0x28
    rev     r2, r2
    rev     r3, r3
    str     r2, [r0, #56]
    str     r3, [r0, #60]

    mov     r0, r4
    add     r1, r4, #0x28
    bl      {A(XFRM_OFF):#010x}

    movs    r6, #0
out_digest:
    lsl     r0, r6, #2
    ldr     r1, [r4, r0]
    rev     r1, r1
    str     r1, [r5, r0]
    adds    r6, #1
    cmp     r6, #8
    blt     out_digest

    pop     {{r4-r6, pc}}
""", FIN_OFF, "sha256_final")
print(f"sha256_final:     {len(sha256_final):4d} bytes @ 0x{A(FIN_OFF):08X}")

# =====================================================================
# hmac_sha256(key, key_len, data, data_len, out)
# r0=key, r1=key_len, r2=data, r3=data_len, [sp+0x1C4]=out (after push+sub)
#
# Stack layout (all from sp after push+sub):
#   sp+0x000: inner SHA-256 ctx (104B)
#   sp+0x068: outer SHA-256 ctx (104B, to sp+0xCF)
#   sp+0x0D0: inner digest (32B, to sp+0xEF)
#   sp+0x100: ipad (64B, to sp+0x13F)
#   sp+0x140: opad (64B, to sp+0x17F)
#   sp+0x180: saved key (4B)
#   sp+0x184: saved key_len (4B)
#   sp+0x188: saved data (4B)
#   sp+0x18C: saved data_len (4B)
#   sp+0x190: saved out (4B)
# =====================================================================
hmac_sha256 = asm(f"""
    push    {{r4-r11, lr}}
    sub     sp, #0x1A0

    str     r0, [sp, #0x180]
    str     r1, [sp, #0x184]
    str     r2, [sp, #0x188]
    str     r3, [sp, #0x18C]
    ldr     r0, [sp, #0x1A0+36]
    str     r0, [sp, #0x190]

    add     r0, sp, #0x100
    movs    r1, #0
    movs    r2, #0
    movs    r3, #0
    movs    r4, #0
    stm     r0!, {{r1-r4}}
    stm     r0!, {{r1-r4}}
    stm     r0!, {{r1-r4}}
    stm     r0!, {{r1-r4}}
    add     r0, sp, #0x140
    stm     r0!, {{r1-r4}}
    stm     r0!, {{r1-r4}}
    stm     r0!, {{r1-r4}}
    stm     r0!, {{r1-r4}}

    ldr     r5, [sp, #0x180]
    ldr     r6, [sp, #0x184]
    add     r7, sp, #0x100
    movs    r4, #0
copy_key:
    cmp     r4, r6
    bge     xor_pads
    ldrb    r0, [r5, r4]
    strb    r0, [r7, r4]
    adds    r4, #1
    b       copy_key

xor_pads:
    add     r7, sp, #0x100
    add     r8, sp, #0x140
    movs    r4, #0
xor_loop:
    ldrb    r0, [r7, r4]
    eor     r1, r0, #0x36
    strb    r1, [r7, r4]
    eor     r1, r0, #0x5C
    strb    r1, [r8, r4]
    adds    r4, #1
    cmp     r4, #64
    blt     xor_loop

    mov     r0, sp
    bl      {A(INIT_OFF):#010x}
    mov     r0, sp
    add     r1, sp, #0x100
    movs    r2, #64
    bl      {A(UPD_OFF):#010x}
    mov     r0, sp
    ldr     r1, [sp, #0x188]
    ldr     r2, [sp, #0x18C]
    bl      {A(UPD_OFF):#010x}

    mov     r0, sp
    add     r1, sp, #0xD0
    bl      {A(FIN_OFF):#010x}

    add     r0, sp, #0x68
    bl      {A(INIT_OFF):#010x}
    add     r0, sp, #0x68
    add     r1, sp, #0x140
    movs    r2, #64
    bl      {A(UPD_OFF):#010x}
    add     r0, sp, #0x68
    add     r1, sp, #0xD0
    movs    r2, #32
    bl      {A(UPD_OFF):#010x}

    add     r0, sp, #0x68
    ldr     r1, [sp, #0x190]
    bl      {A(FIN_OFF):#010x}

    add     sp, #0x1A0
    pop     {{r4-r11, pc}}
""", HMAC_OFF, "hmac_sha256")
print(f"hmac_sha256:      {len(hmac_sha256):4d} bytes @ 0x{A(HMAC_OFF):08X}")

# =====================================================================
# prf_sha256(secret, sec_len, seed, seed_len, output, out_len)
# r0=secret, r1=sec_len, r2=seed, r3=seed_len
# [sp+36]=output, [sp+40]=out_len (after push)
# P_SHA256: A1 = HMAC(secret, seed), P1 = HMAC(secret, A1||seed)
# 12 bytes needed, one HMAC iteration suffices (32 > 12)
# =====================================================================
prf_sha256 = asm(f"""
    push    {{r4-r11, lr}}
    sub     sp, #0xC0

    // Save params
    str     r0, [sp, #0xA0]      // secret
    str     r1, [sp, #0xA4]      // sec_len
    str     r2, [sp, #0xA8]      // seed
    str     r3, [sp, #0xAC]      // seed_len
    ldr     r0, [sp, #0xC0+36]   // output ptr
    str     r0, [sp, #0xB0]
    ldr     r0, [sp, #0xC0+40]   // out_len
    str     r0, [sp, #0xB4]

    // A1 = HMAC(secret, seed) -> sp+0x00 (32 bytes)
    ldr     r0, [sp, #0xA0]      // key = secret
    ldr     r1, [sp, #0xA4]      // key_len = sec_len
    ldr     r2, [sp, #0xA8]      // data = seed
    ldr     r3, [sp, #0xAC]      // data_len = seed_len
    mov     r4, sp                // out = sp+0 (A1 buffer)
    push    {{r4}}                // 5th arg: out
    bl      {A(HMAC_OFF):#010x}
    add     sp, #4

    // Build A1 || seed at sp+0x20 (32 + seed_len bytes)
    // Copy A1 (32 bytes)
    add     r0, sp, #0x20        // dest = sp+0x20
    mov     r1, sp                // src = sp+0 (A1)
    movs    r2, #0
copy_a1:
    ldr     r3, [r1, r2]
    str     r3, [r0, r2]
    adds    r2, #4
    cmp     r2, #32
    blt     copy_a1

    // Copy seed after A1
    ldr     r4, [sp, #0xA8]      // seed ptr
    ldr     r5, [sp, #0xAC]      // seed_len
    add     r6, sp, #0x40        // sp+0x20+32 = sp+0x40
    movs    r2, #0
copy_seed:
    cmp     r2, r5
    bge     do_p1
    ldrb    r3, [r4, r2]
    strb    r3, [r6, r2]
    adds    r2, #1
    b       copy_seed

do_p1:
    // P1 = HMAC(secret, A1||seed) -> sp+0x80 (32 bytes)
    ldr     r0, [sp, #0xA0]      // key = secret
    ldr     r1, [sp, #0xA4]      // key_len = sec_len
    add     r2, sp, #0x20        // data = A1||seed
    ldr     r3, [sp, #0xAC]
    adds    r3, #32              // data_len = 32 + seed_len
    add     r4, sp, #0x80        // out = sp+0x80
    push    {{r4}}
    bl      {A(HMAC_OFF):#010x}
    add     sp, #4

    // Copy out_len bytes from P1 to output
    ldr     r4, [sp, #0xB0]      // output ptr
    ldr     r5, [sp, #0xB4]      // out_len
    add     r6, sp, #0x80        // P1
    movs    r2, #0
copy_out:
    cmp     r2, r5
    bge     prf_done
    ldrb    r3, [r6, r2]
    strb    r3, [r4, r2]
    adds    r2, #1
    b       copy_out

prf_done:
    add     sp, #0xC0
    pop     {{r4-r11, pc}}
""", PRF_OFF, "prf_sha256")
print(f"prf_sha256:       {len(prf_sha256):4d} bytes @ 0x{A(PRF_OFF):08X}")

# =====================================================================
# prf_sha256_multi(secret, sec_len, seed, seed_len, output, out_len)
# Multi-iteration P_SHA256 for arbitrary output length.
# r0=secret, r1=sec_len, r2=seed, r3=seed_len
# [sp+0xD0+36]=output, [sp+0xD0+40]=out_len
#
# Stack layout (after push+sub):
#   sp+0x00: A_i buffer (32B)
#   sp+0x20: A_i||seed buffer (112B max = 32+80)
#   sp+0x90: P_i buffer (32B)
#   sp+0xB0: saved secret (4B)
#   sp+0xB4: saved sec_len (4B)
#   sp+0xB8: saved seed (4B)
#   sp+0xBC: saved seed_len (4B)
#   sp+0xC0: saved output (4B)
#   sp+0xC4: saved out_len (4B)
#   sp+0xC8: remaining (4B)
#   sp+0xCC: offset (4B)
# =====================================================================
prf_sha256_multi = asm(f"""
    push    {{r4-r11, lr}}
    sub     sp, #0xD0

    str     r0, [sp, #0xB0]
    str     r1, [sp, #0xB4]
    str     r2, [sp, #0xB8]
    str     r3, [sp, #0xBC]
    ldr     r0, [sp, #0xD0+36]
    str     r0, [sp, #0xC0]
    ldr     r0, [sp, #0xD0+40]
    str     r0, [sp, #0xC4]
    str     r0, [sp, #0xC8]
    movs    r0, #0
    str     r0, [sp, #0xCC]

    // A(1) = HMAC(secret, seed)
    ldr     r0, [sp, #0xB0]
    ldr     r1, [sp, #0xB4]
    ldr     r2, [sp, #0xB8]
    ldr     r3, [sp, #0xBC]
    mov     r4, sp
    push    {{r4}}
    bl      {A(HMAC_OFF):#010x}
    add     sp, #4

pm_loop:
    ldr     r0, [sp, #0xC8]
    cmp     r0, #0
    ble     pm_done

    // Copy A_i (32B) to sp+0x20
    add     r0, sp, #0x20
    mov     r1, sp
    movs    r2, #0
pm_cpa:
    ldr     r3, [r1, r2]
    str     r3, [r0, r2]
    adds    r2, #4
    cmp     r2, #32
    blt     pm_cpa

    // Copy seed after A_i
    ldr     r4, [sp, #0xB8]
    ldr     r5, [sp, #0xBC]
    add     r6, sp, #0x40
    movs    r2, #0
pm_cps:
    cmp     r2, r5
    bge     pm_pi
    ldrb    r3, [r4, r2]
    strb    r3, [r6, r2]
    adds    r2, #1
    b       pm_cps

pm_pi:
    // P_i = HMAC(secret, A_i||seed)
    ldr     r0, [sp, #0xB0]
    ldr     r1, [sp, #0xB4]
    add     r2, sp, #0x20
    ldr     r3, [sp, #0xBC]
    adds    r3, #32
    add     r4, sp, #0x90
    push    {{r4}}
    bl      {A(HMAC_OFF):#010x}
    add     sp, #4

    // n = min(remaining, 32)
    ldr     r5, [sp, #0xC8]
    movs    r6, #32
    cmp     r5, r6
    ble     pm_ur
    mov     r5, r6
pm_ur:
    // Copy n bytes from P_i to output+offset
    ldr     r4, [sp, #0xC0]
    ldr     r0, [sp, #0xCC]
    add     r4, r4, r0
    add     r6, sp, #0x90
    movs    r2, #0
pm_cpo:
    cmp     r2, r5
    bge     pm_upd
    ldrb    r3, [r6, r2]
    strb    r3, [r4, r2]
    adds    r2, #1
    b       pm_cpo

pm_upd:
    ldr     r0, [sp, #0xC8]
    subs    r0, r0, r5
    str     r0, [sp, #0xC8]
    ldr     r0, [sp, #0xCC]
    adds    r0, r0, r5
    str     r0, [sp, #0xCC]

    ldr     r0, [sp, #0xC8]
    cmp     r0, #0
    ble     pm_done

    // A(i+1) = HMAC(secret, A_i)
    ldr     r0, [sp, #0xB0]
    ldr     r1, [sp, #0xB4]
    mov     r2, sp
    movs    r3, #32
    mov     r4, sp
    push    {{r4}}
    bl      {A(HMAC_OFF):#010x}
    add     sp, #4

    b       pm_loop

pm_done:
    add     sp, #0xD0
    pop     {{r4-r11, pc}}
""", PRF_MULTI, "prf_sha256_multi")
print(f"prf_sha256_multi: {len(prf_sha256_multi):4d} bytes @ 0x{A(PRF_MULTI):08X}")

# =====================================================================
# prf_hook -- replaces first 4 bytes of PRF (0x414C6B98)
# Original: push {r0-r7,lr}; sub sp,#0x24 -> FF B5 89 B0
# For TLS 1.2: caches inputs, runs original PRF, overwrites output
# with SHA-256 PRF result via linked list walk.
# For non-TLS-1.2: executes original instructions and continues.
# =====================================================================
_sa = A(SAVE_AREA)
_cs = A(CACHED_SEED)
_ct = A(CACHED_SECRET)
_po = A(PRF_OUTPUT_BUF)
_sp = A(SESS_PTR)

prf_hook = asm(f"""
    // === Version check ===
    push    {{r4, r5}}
    movw    r4, #{_sp & 0xFFFF:#06x}
    movt    r4, #{(_sp >> 16) & 0xFFFF:#06x}
    ldr     r4, [r4]
    cmp     r4, #0
    beq.w   ph_fb45
    movw    r5, #0x15E
    ldrh    r5, [r4, r5]
    movw    r4, #0x0303
    cmp     r5, r4
    pop     {{r4, r5}}
    bne.w   ph_fb

    // === TLS 1.2 path ===
    push    {{r4-r7}}

    // Save handles, lr, lengths to static area
    movw    r4, #{_sa & 0xFFFF:#06x}
    movt    r4, #{(_sa >> 16) & 0xFFFF:#06x}
    str     r0, [r4]
    str     r2, [r4, #4]
    str     lr, [r4, #8]
    str     r3, [r4, #12]
    str     r1, [r4, #16]

    // Cache seed data: seed_len bytes from seed_handle+0x10
    ldr     r4, [r0, #0x10]
    movw    r5, #{_cs & 0xFFFF:#06x}
    movt    r5, #{(_cs >> 16) & 0xFFFF:#06x}
    movs    r6, #0
ph_cs:
    cmp     r6, r1
    bge     ph_csd
    ldrb    r7, [r4, r6]
    strb    r7, [r5, r6]
    adds    r6, #1
    b       ph_cs
ph_csd:

    // Cache secret data: sec_len bytes from secret_handle+0x10
    ldr     r4, [r2, #0x10]
    movw    r5, #{_ct & 0xFFFF:#06x}
    movt    r5, #{(_ct >> 16) & 0xFFFF:#06x}
    movs    r6, #0
ph_ct:
    cmp     r6, r3
    bge     ph_ctd
    ldrb    r7, [r4, r6]
    strb    r7, [r5, r6]
    adds    r6, #1
    b       ph_ct
ph_ctd:

    pop     {{r4-r7}}
    // r0-r3 intact (only r4-r7 were used as temps)

    // Redirect PRF return to our post-fixup
    adr     lr, ph_pf
    orr     lr, lr, #1

    // Execute original PRF
    push    {{r0, r1, r2, r3, r4, r5, r6, r7, lr}}
    sub     sp, #0x24
    b.w     0x414C6B9C

ph_pf:
    // Post-fixup: PRF returned, sp = caller_sp, r0 = error code
    cmp     r0, #0
    bne.w   ph_ret

    push    {{r0-r3, r4-r7, lr}}
    sub     sp, #0x10
    // caller_sp = sp + 36 + 16 = sp + 0x34

    // Compute correct SHA-256 PRF to static buffer
    movw    r0, #{_po & 0xFFFF:#06x}
    movt    r0, #{(_po >> 16) & 0xFFFF:#06x}
    str     r0, [sp]
    ldr     r5, [sp, #0x38]
    str     r5, [sp, #4]

    movw    r0, #{_ct & 0xFFFF:#06x}
    movt    r0, #{(_ct >> 16) & 0xFFFF:#06x}
    movw    r4, #{_sa & 0xFFFF:#06x}
    movt    r4, #{(_sa >> 16) & 0xFFFF:#06x}
    ldr     r1, [r4, #12]
    movw    r2, #{_cs & 0xFFFF:#06x}
    movt    r2, #{(_cs >> 16) & 0xFFFF:#06x}
    ldr     r3, [r4, #16]

    bl      {A(PRF_MULTI):#010x}

    // Overwrite output handle linked list with correct data
    ldr     r0, [sp, #0x34]
    ldr     r4, [r0]
    cbz     r4, ph_fd

    movw    r6, #{_po & 0xFFFF:#06x}
    movt    r6, #{(_po >> 16) & 0xFFFF:#06x}
    movs    r7, #0

ph_wl:
    cmp     r4, #0
    beq     ph_fd
    cmp     r7, r5
    bge     ph_fd
    ldr     r0, [r4, #0x10]
    cbz     r0, ph_fd
    ldrh    r1, [r4, #0x22]
    sub     r2, r5, r7
    cmp     r1, r2
    ble     ph_ul
    mov     r1, r2
ph_ul:
    movs    r3, #0
ph_cn:
    cmp     r3, r1
    bge     ph_nn
    add     r2, r6, r7
    ldrb    r2, [r2, r3]
    strb    r2, [r0, r3]
    adds    r3, #1
    b       ph_cn
ph_nn:
    add     r7, r7, r1
    ldr     r4, [r4, #8]
    b       ph_wl

ph_fd:
    add     sp, #0x10
    pop     {{r0-r3, r4-r7, lr}}

ph_ret:
    movw    r12, #{_sa & 0xFFFF:#06x}
    movt    r12, #{(_sa >> 16) & 0xFFFF:#06x}
    ldr     r12, [r12, #8]
    bx      r12

ph_fb45:
    pop     {{r4, r5}}
ph_fb:
    push    {{r0, r1, r2, r3, r4, r5, r6, r7, lr}}
    sub     sp, #0x24
    b.w     0x414C6B9C
""", PRF_HOOK, "prf_hook")
print(f"prf_hook:         {len(prf_hook):4d} bytes @ 0x{A(PRF_HOOK):08X}")

# =====================================================================
# memcpy_ctx(dest, src) -- copies 104 bytes (SHA-256 context)
# =====================================================================
memcpy_ctx = asm(f"""
    push    {{r4-r7}}
    movs    r2, #0
mcpy_loop:
    ldr     r3, [r1, r2]
    str     r3, [r0, r2]
    adds    r2, #4
    cmp     r2, #104
    blt     mcpy_loop
    pop     {{r4-r7}}
    bx      lr
""", MCPY_OFF, "memcpy_ctx")
print(f"memcpy_ctx:       {len(memcpy_ctx):4d} bytes @ 0x{A(MCPY_OFF):08X}")

# =====================================================================
# hash_header_hook -- replaces first 4 bytes of hash_header (0x40ED53AE)
# Original: push {r4,r5,lr}; mov r4,r0 -> 30 B5 04 46
# Params: r0=session, r1=data_desc, r2=msg_type, r3=body_length
# =====================================================================
hash_header_hook = asm(f"""
    push    {{r4-r7, lr}}
    mov     r4, r0              // session
    mov     r5, r1              // data_desc
    mov     r6, r2              // msg_type
    mov     r7, r3              // body_length

    // Check if contexts are initialized for this session
    ldr     r0, ={A(INIT_FLG):#010x}
    ldr     r1, [r0]
    cmp     r1, #0
    beq     hh_init

    ldr     r0, ={A(SESS_PTR):#010x}
    ldr     r1, [r0]
    cmp     r1, r4
    beq     hh_do_hash
    // Different session -- reinit
    str     r4, [r0]
    b       hh_reinit

hh_init:
    ldr     r0, ={A(SESS_PTR):#010x}
    str     r4, [r0]
    ldr     r0, ={A(INIT_FLG):#010x}
    movs    r1, #1
    str     r1, [r0]

hh_reinit:
    ldr     r0, ={A(CTX_RUN):#010x}
    bl      {A(INIT_OFF):#010x}
    ldr     r0, ={A(CTX_CLN):#010x}
    bl      {A(INIT_OFF):#010x}

hh_do_hash:
    // Build 4-byte header on stack: [msg_type, 0, len_hi, len_lo]
    sub     sp, #4
    strb    r6, [sp]              // header[0] = msg_type
    movs    r0, #0
    strb    r0, [sp, #1]          // header[1] = 0
    lsrs    r0, r7, #8
    strb    r0, [sp, #2]          // header[2] = body_length >> 8
    uxtb    r0, r7
    strb    r0, [sp, #3]          // header[3] = body_length & 0xFF

    // Update running context
    ldr     r0, ={A(CTX_RUN):#010x}
    mov     r1, sp
    movs    r2, #4
    bl      {A(UPD_OFF):#010x}

    // Update clone context
    ldr     r0, ={A(CTX_CLN):#010x}
    mov     r1, sp
    movs    r2, #4
    bl      {A(UPD_OFF):#010x}

    add     sp, #4

    // Restore original params
    mov     r0, r4
    mov     r1, r5
    mov     r2, r6
    mov     r3, r7
    pop     {{r4-r7, lr}}

    // Execute original first 2 instructions
    push    {{r4, r5, lr}}
    mov     r4, r0
    // Continue original hash_header at +4
    b.w     0x40ED53B2
""", HH_OFF, "hash_header_hook")
print(f"hash_header_hook: {len(hash_header_hook):4d} bytes @ 0x{A(HH_OFF):08X}")

# =====================================================================
# hash_func_hook -- replaces first 4 bytes of hash_func (0x40ED5270)
# Original: push {r0-r7,lr}; sub sp,#0xc -> FF B5 83 B0
# Params: r0=session, r1=data_desc, r2=body_len, r3=mode
# Mode: 0=both, 1=clone only, 2=running only
# =====================================================================
hash_func_hook = asm(f"""
    // Save ALL original params+lr on stack
    push    {{r0, r1, r2, r3, r4, r5, lr}}
    // r0=session, r1=data_ptr, r2=data_len, r3=mode
    mov     r4, r1              // r4 = data_ptr (preserved across calls)
    mov     r5, r2              // r5 = data_len

    // Check initialized
    ldr     r0, ={A(INIT_FLG):#010x}
    ldr     r0, [r0]
    cmp     r0, #0
    beq     hf_skip

    // Check session matches
    ldr     r0, ={A(SESS_PTR):#010x}
    ldr     r0, [r0]
    ldr     r1, [sp, #0]        // reload session from stack
    cmp     r0, r1
    bne     hf_skip

    // Check data valid
    cmp     r4, #0
    beq     hf_skip
    cmp     r5, #0
    beq     hf_skip

    // Mode routing: r3 still has mode from entry
    cmp     r3, #1
    beq     hf_clone_only

    // Mode 0 or 2: update running
    ldr     r0, ={A(CTX_RUN):#010x}
    mov     r1, r4
    mov     r2, r5
    bl      {A(UPD_OFF):#010x}

    ldr     r0, [sp, #12]       // reload mode (r3 saved at sp+12)
    cmp     r0, #0
    bne     hf_skip             // mode 2: running only done

hf_clone_only:
    // Mode 0 or 1: update clone
    ldr     r0, ={A(CTX_CLN):#010x}
    mov     r1, r4
    mov     r2, r5
    bl      {A(UPD_OFF):#010x}

hf_skip:
    pop     {{r0, r1, r2, r3, r4, r5, lr}}

    // Execute original first 2 instructions then continue
    push    {{r0, r1, r2, r3, r4, r5, r6, r7, lr}}
    sub     sp, #0xc
    b.w     0x40ED5274
""", HF_OFF, "hash_func_hook")
print(f"hash_func_hook:   {len(hash_func_hook):4d} bytes @ 0x{A(HF_OFF):08X}")

# =====================================================================
# tls12_server_finished -- computes SHA-256 based server verify_data
# Called with r0=session (r4=session already saved by dispatch)
# Uses RUNNING context, label="server finished", stores to fields 0x1518/0x1548
# Publish via 0x40EFDC14 (v_14) with types 0x0A/0x0B
# =====================================================================
tls12_server_finished = asm(f"""
    push    {{r4-r7, lr}}
    sub     sp, #0x30
    mov     r4, r0              // r4 = session

    // Clone running context to TEMP_CTX for finalization
    ldr     r0, ={A(TEMP_CTX):#010x}
    ldr     r1, ={A(CTX_RUN):#010x}
    bl      {A(MCPY_OFF):#010x}

    // Finalize clone -> TEMP_DIG (32 bytes)
    ldr     r0, ={A(TEMP_CTX):#010x}
    ldr     r1, ={A(TEMP_DIG):#010x}
    bl      {A(FIN_OFF):#010x}

    // Read master secret from session via stream_read
    // 0x40EF8EF8(dest, src_handle, size, trace, [sp]=trace, [sp+4]=trace)
    movs    r3, #0
    str     r3, [sp]
    str     r3, [sp, #4]
    ldr     r0, ={A(TEMP_MS):#010x}    // dest
    ldr     r1, =0x07A90000
    add     r1, r4                      // src = session + 0x07A90000
    movs    r2, #48                     // 48 bytes
    blx     0x40EF8EF8

    // Build label+seed: "server finished" (15) || digest (32) = 47 bytes
    // "server finished" is at 0x40ED5106 in firmware
    ldr     r5, ={A(TEMP_LBS):#010x}
    ldr     r6, =0x40ED5106            // "server finished"
    movs    r2, #0
copy_label_svr:
    ldrb    r3, [r6, r2]
    strb    r3, [r5, r2]
    adds    r2, #1
    cmp     r2, #15
    blt     copy_label_svr

    // Copy digest after label
    ldr     r6, ={A(TEMP_DIG):#010x}
    movs    r2, #0
copy_dig_svr:
    ldrb    r3, [r6, r2]
    add     r7, r2, #15
    strb    r3, [r5, r7]
    adds    r2, #1
    cmp     r2, #32
    blt     copy_dig_svr

    // PRF(master_secret, 48, label+seed, 47, output, 12)
    ldr     r7, ={A(TEMP_PRF):#010x}
    movs    r3, #12               // out_len
    push    {{r3}}
    push    {{r7}}                // output
    ldr     r0, ={A(TEMP_MS):#010x}    // secret
    movs    r1, #48                     // sec_len
    ldr     r2, ={A(TEMP_LBS):#010x}   // seed
    movs    r3, #47                     // seed_len
    bl      {A(PRF_OFF):#010x}
    add     sp, #8

    // Zero pad bytes 12-15 of TEMP_PRF
    ldr     r0, ={A(TEMP_PRF):#010x}
    movs    r1, #0
    strb    r1, [r0, #12]
    strb    r1, [r0, #13]
    strb    r1, [r0, #14]
    strb    r1, [r0, #15]

    // Write 16 bytes to MD5 output field via stream_write
    // 0x40EF8914(src, dest_handle, size, trace, [sp]=trace)
    movs    r3, #0
    str     r3, [sp]
    ldr     r0, ={A(TEMP_PRF):#010x}
    ldr     r1, =0x15180000
    add     r1, r4                      // session + field_1518
    movs    r2, #16
    blx     0x40EF8914

    // Publish MD5 field: v_14(0x0A, session+field_1518, 16, 0x1E)
    movs    r0, #0x0A
    ldr     r1, =0x15180000
    add     r1, r4
    movs    r2, #16
    movs    r3, #0x1E
    blx     0x40EFDC14

    // Write 20 zeros to SHA-1 output field
    movs    r3, #0
    str     r3, [sp]
    ldr     r0, ={A(ZERO_BUF):#010x}
    ldr     r1, =0x15480000
    add     r1, r4
    movs    r2, #20
    blx     0x40EF8914

    // Publish SHA-1 field: v_14(0x0B, session+field_1548, 20, 0x1E)
    movs    r0, #0x0B
    ldr     r1, =0x15480000
    add     r1, r4
    movs    r2, #20
    movs    r3, #0x1E
    blx     0x40EFDC14

    // Return success
    movs    r0, #0
    add     sp, #0x30
    pop     {{r4-r7, pc}}
""", SVR_FIN, "tls12_server_finished")
print(f"tls12_svr_fin:    {len(tls12_server_finished):4d} bytes @ 0x{A(SVR_FIN):08X}")

# =====================================================================
# tls12_client_finished -- same as server but with clone context
# Uses CLONE context, label="client finished"
# Output fields: 0x088F/0x089F, types 0x0D/0x0E, veneer 0x40EFDC10
# =====================================================================
tls12_client_finished = asm(f"""
    push    {{r4-r7, lr}}
    sub     sp, #0x30
    mov     r4, r0              // session

    // Clone SHA-256 clone context to TEMP_CTX
    ldr     r0, ={A(TEMP_CTX):#010x}
    ldr     r1, ={A(CTX_CLN):#010x}
    bl      {A(MCPY_OFF):#010x}

    // Finalize -> TEMP_DIG
    ldr     r0, ={A(TEMP_CTX):#010x}
    ldr     r1, ={A(TEMP_DIG):#010x}
    bl      {A(FIN_OFF):#010x}

    // Read master secret
    movs    r3, #0
    str     r3, [sp]
    str     r3, [sp, #4]
    ldr     r0, ={A(TEMP_MS):#010x}
    ldr     r1, =0x07A90000
    add     r1, r4
    movs    r2, #48
    blx     0x40EF8EF8

    // Build "client finished" (15) || digest (32) = 47 bytes
    ldr     r5, ={A(TEMP_LBS):#010x}
    ldr     r6, =0x40ED50F6            // "client finished"
    movs    r2, #0
copy_label_clt:
    ldrb    r3, [r6, r2]
    strb    r3, [r5, r2]
    adds    r2, #1
    cmp     r2, #15
    blt     copy_label_clt

    ldr     r6, ={A(TEMP_DIG):#010x}
    movs    r2, #0
copy_dig_clt:
    ldrb    r3, [r6, r2]
    add     r7, r2, #15
    strb    r3, [r5, r7]
    adds    r2, #1
    cmp     r2, #32
    blt     copy_dig_clt

    // PRF(master_secret, 48, label+seed, 47, output, 12)
    ldr     r7, ={A(TEMP_PRF):#010x}
    movs    r3, #12
    push    {{r3}}
    push    {{r7}}
    ldr     r0, ={A(TEMP_MS):#010x}
    movs    r1, #48
    ldr     r2, ={A(TEMP_LBS):#010x}
    movs    r3, #47
    bl      {A(PRF_OFF):#010x}
    add     sp, #8

    // Zero pad bytes 12-15
    ldr     r0, ={A(TEMP_PRF):#010x}
    movs    r1, #0
    strb    r1, [r0, #12]
    strb    r1, [r0, #13]
    strb    r1, [r0, #14]
    strb    r1, [r0, #15]

    // Write 16 bytes to client MD5 field (0x088F)
    movs    r3, #0
    str     r3, [sp]
    ldr     r0, ={A(TEMP_PRF):#010x}
    ldr     r1, =0x085F0000
    add     r1, r4
    movs    r2, #16
    blx     0x40EF8914

    // Publish via v_DC10(0x0D, field_085F, 16, 0x1E)
    movs    r0, #0x0D
    ldr     r1, =0x085F0000
    add     r1, r4
    movs    r2, #16
    movs    r3, #0x1E
    blx     0x40EFDC10

    // Write 20 zeros to client SHA-1 field (0x089F)
    movs    r3, #0
    str     r3, [sp]
    ldr     r0, ={A(ZERO_BUF):#010x}
    ldr     r1, =0x086F0000
    add     r1, r4
    movs    r2, #20
    blx     0x40EF8914

    // Publish via v_DC10(0x0E, field_086F, 20, 0x1E)
    movs    r0, #0x0E
    ldr     r1, =0x086F0000
    add     r1, r4
    movs    r2, #20
    movs    r3, #0x1E
    blx     0x40EFDC10

    movs    r0, #0
    add     sp, #0x30
    pop     {{r4-r7, pc}}
""", CLT_FIN, "tls12_client_finished")
print(f"tls12_clt_fin:    {len(tls12_client_finished):4d} bytes @ 0x{A(CLT_FIN):08X}")

# =====================================================================
# VERSION ACCEPTANCE TRAMPOLINES
# =====================================================================

# ver_accept -- replaces rejection at version setter (0x40ED40E6)
# Original: movs r0, #0x11; pop {r4,r5,r6,pc}
# After TLS 1.1 check failed, r1 = r0 - 0x203. Need to check for 0x303.
ver_accept = asm(f"""
    // r1 = original_version - 0x203 (from the TLS 1.1 check)
    // Check if r1 == 0x100 (meaning original = 0x303 = TLS 1.2)
    cmp     r1, #0
    // If r1 is not zero, check for 0x100 more
    sub     r1, #0x80
    sub     r1, #0x80           // r1 -= 0x100
    beq     ver_accept_ok
    // Not TLS 1.2 either -- reject
    movs    r0, #0x11
    pop     {{r4, r5, r6, pc}}
ver_accept_ok:
    b.w     0x40ED40EA          // jump to accepted path
""", VER_ACC, "ver_accept")
print(f"ver_accept:       {len(ver_accept):4d} bytes @ 0x{A(VER_ACC):08X}")

# ver_sh -- replaces rejection at ServerHello handler (0x40ED7F40)
# Same pattern: after TLS 1.1 check, r0 = version - 0x203
ver_sh = asm(f"""
    // r0 = server_version - 0x203 (from subs chain before 0x40ED7F40)
    sub     r0, #0x80
    sub     r0, #0x80           // r0 -= 0x100
    beq     vsh_accept
    // Not TLS 1.2 -- reject (skip overwritten log, go to error response)
    b.w     0x40ED7F46
vsh_accept:
    b.w     0x40ED7F54          // jump to accepted path
""", VER_SH, "ver_sh")
print(f"ver_sh:           {len(ver_sh):4d} bytes @ 0x{A(VER_SH):08X}")

# ver_force -- replaces ldrh at version setter store (0x40ED40F2)
# Forces stored version to 0x0303 (TLS 1.2)
ver_force = asm(f"""
    movw    r0, #0x0303         // TLS 1.2 LE wire format
    adds    r5, #0xFF
    adds    r5, #0x41           // r5 = session + 0x140
    strh    r0, [r5, #0x1C]    // store offered version
    movs    r0, #0              // return success
    pop     {{r4, r5, r6, pc}}
""", VER_FORCE, "ver_force")
print(f"ver_force:        {len(ver_force):4d} bytes @ 0x{A(VER_FORCE):08X}")

# =====================================================================
# SERVER DISPATCH TRAMPOLINES
# =====================================================================

# svr_dsp1 -- replaces cmp+bne at 0x40ED7C42-7C44
# r0 = negotiated version, r4 = session
svr_dsp1 = asm(f"""
    cmp     r0, #3              // SSL 3.0?
    beq     sd1_ssl3
    ldr     r1, =0x0303
    cmp     r0, r1              // TLS 1.2?
    beq     sd1_tls12
    // TLS 1.0 -- original path
    b.w     0x40ED7C50          // bne target (old_path)
sd1_ssl3:
    b.w     0x40ED7C46          // mov r0,r4; bl SSL3_wrapper
sd1_tls12:
    mov     r0, r4
    bl      {A(SVR_FIN):#010x}
    add     sp, #0x10
    pop     {{r4, pc}}
""", SVR_DSP1, "svr_dsp1")
print(f"svr_dsp1:         {len(svr_dsp1):4d} bytes @ 0x{A(SVR_DSP1):08X}")

# svr_dsp2 -- replaces cmp+bne at 0x40ED7FFE-8000
svr_dsp2 = asm(f"""
    cmp     r0, #3
    beq     sd2_ssl3
    ldr     r1, =0x0303
    cmp     r0, r1
    beq     sd2_tls12
    b.w     0x40ED801E          // TLS 1.0 path
sd2_ssl3:
    b.w     0x40ED8002          // mov r0,r4; bl SSL3_wrapper
sd2_tls12:
    mov     r0, r4
    bl      {A(SVR_FIN):#010x}
    b.w     0x40ED803E          // common continuation
""", SVR_DSP2, "svr_dsp2")
print(f"svr_dsp2:         {len(svr_dsp2):4d} bytes @ 0x{A(SVR_DSP2):08X}")

# =====================================================================
# CLIENT DISPATCH TRAMPOLINES
# =====================================================================

# clt_dsp1 -- replaces cmp+bne at 0x40ED5B9A-5B9C
# Note: uses r1 for version, not r0. Must preserve r0 (session).
clt_dsp1 = asm(f"""
    cmp     r1, #3
    beq     cd1_ssl3
    movw    r2, #0x0303
    cmp     r1, r2
    beq     cd1_tls12
    b.w     0x40ED5BA4          // TLS 1.0: bl 0x40ED5430
cd1_ssl3:
    b.w     0x40ED5B9E          // SSL 3.0: bl 0x40ED5A32
cd1_tls12:
    bl      {A(CLT_FIN):#010x}
    pop     {{r4, pc}}
""", CLT_DSP1, "clt_dsp1")
print(f"clt_dsp1:         {len(clt_dsp1):4d} bytes @ 0x{A(CLT_DSP1):08X}")

# clt_dsp2 -- replaces cmp+mov+bne at 0x40ED5EE0-5EE4
# r0=version at entry, r4=session. Code does mov r0,r4 between cmp and bne.
clt_dsp2 = asm(f"""
    // r0 = version, r4 = session
    cmp     r0, #3
    beq     cd2_ssl3
    movw    r1, #0x0303
    cmp     r0, r1
    beq     cd2_tls12
    // TLS 1.0
    mov     r0, r4              // r0 = session
    b.w     0x40ED5EEC          // bl 0x40ED5430
cd2_ssl3:
    mov     r0, r4
    b.w     0x40ED5EE6          // bl 0x40ED5A32
cd2_tls12:
    mov     r0, r4
    bl      {A(CLT_FIN):#010x}
    b.w     0x40ED5EF0          // continue after dispatch
""", CLT_DSP2, "clt_dsp2")
print(f"clt_dsp2:         {len(clt_dsp2):4d} bytes @ 0x{A(CLT_DSP2):08X}")

# clt_dsp3 -- replaces cmp+mov+bne at 0x40ED6B20-6B24 (same pattern)
clt_dsp3 = asm(f"""
    cmp     r0, #3
    beq     cd3_ssl3
    movw    r1, #0x0303
    cmp     r0, r1
    beq     cd3_tls12
    mov     r0, r4
    b.w     0x40ED6B2C          // TLS 1.0: bl 0x40ED5430
cd3_ssl3:
    mov     r0, r4
    b.w     0x40ED6B26          // SSL 3.0: bl 0x40ED5A32
cd3_tls12:
    mov     r0, r4
    bl      {A(CLT_FIN):#010x}
    b.w     0x40ED6B30          // continue
""", CLT_DSP3, "clt_dsp3")
print(f"clt_dsp3:         {len(clt_dsp3):4d} bytes @ 0x{A(CLT_DSP3):08X}")

# =====================================================================
# BUILD PATCH BINARY
# =====================================================================
patch = bytearray(PATCH_SIZE)
patch[K_OFF:K_OFF+256] = k_data

# Zero buffer
patch[ZERO_BUF:ZERO_BUF+20] = b'\x00' * 20

sections = [
    (INIT_OFF, sha256_init, "sha256_init"),
    (XFRM_OFF, sha256_transform, "sha256_transform"),
    (UPD_OFF, sha256_update, "sha256_update"),
    (FIN_OFF, sha256_final, "sha256_final"),
    (HMAC_OFF, hmac_sha256, "hmac_sha256"),
    (PRF_OFF, prf_sha256, "prf_sha256"),
    (MCPY_OFF, memcpy_ctx, "memcpy_ctx"),
    (HH_OFF, hash_header_hook, "hash_header_hook"),
    (HF_OFF, hash_func_hook, "hash_func_hook"),
    (SVR_FIN, tls12_server_finished, "tls12_svr_fin"),
    (CLT_FIN, tls12_client_finished, "tls12_clt_fin"),
    (VER_ACC, ver_accept, "ver_accept"),
    (VER_SH, ver_sh, "ver_sh"),
    (VER_FORCE, ver_force, "ver_force"),
    (SVR_DSP1, svr_dsp1, "svr_dsp1"),
    (SVR_DSP2, svr_dsp2, "svr_dsp2"),
    (CLT_DSP1, clt_dsp1, "clt_dsp1"),
    (CLT_DSP2, clt_dsp2, "clt_dsp2"),
    (CLT_DSP3, clt_dsp3, "clt_dsp3"),
    (PRF_MULTI, prf_sha256_multi, "prf_sha256_multi"),
    (PRF_HOOK, prf_hook, "prf_hook"),
]

for off, code, name in sections:
    end = off + len(code)
    next_section = min((o for o, _, _ in sections if o > off), default=PATCH_SIZE)
    if end > next_section:
        print(f"WARNING: {name} ({len(code)}B) overflows into next section at 0x{next_section:X} (needs 0x{end:X})")
    if end > PATCH_SIZE:
        print(f"ERROR: {name} overflows patch binary!")
    patch[off:off+len(code)] = code

# =====================================================================
# FIRMWARE MODIFICATION TABLE
# =====================================================================
print("\n=== FIRMWARE MODIFICATIONS ===")

fw_mods = {}

# 1. hash_header hook: 0x40ED53AE -> b.w hash_header_hook
bw = encode_bw(0x40ED53AE, A(HH_OFF))
fw_mods[0x40ED53AE - 0x40000000] = (b'\x30\xB5\x04\x46', bw, "hash_header -> hook")

# 2. hash_func hook: 0x40ED5270 -> b.w hash_func_hook
bw = encode_bw(0x40ED5270, A(HF_OFF))
fw_mods[0x40ED5270 - 0x40000000] = (b'\xFF\xB5\x83\xB0', bw, "hash_func -> hook")

# 3. Version setter acceptance: 0x40ED40E6 -> b.w ver_accept
bw = encode_bw(0x40ED40E6, A(VER_ACC))
fw_mods[0x40ED40E6 - 0x40000000] = (b'\x11\x20\x70\xBD', bw, "ver_setter reject -> accept_check")

# 4. Version forcing: 0x40ED40F2 -> b.w ver_force
bw = encode_bw(0x40ED40F2, A(VER_FORCE))
fw_mods[0x40ED40F2 - 0x40000000] = (b'\x20\x88\xFF\x35', bw, "ver_setter store -> force 0x303")

# 5. ServerHello acceptance: 0x40ED7F40 -> b.w ver_sh
# Original at 0x40ED7F40: ldr r0, [pc, #0x364]; blx 0x40EF4DE8 (error log)
# We need 4 bytes. The ldr is 2 bytes + blx is 4 bytes... hmm
# Actually 0x40ED7F40 is after the last BEQ. Let me recheck.
# At 0x40ED7F3E: beq (TLS 1.1 accepted). 0x40ED7F40: ldr r0 (error log start)
# I need to intercept at 0x40ED7F3E+2 = 0x40ED7F40.
# But I should intercept BEFORE the error handling, at the failed TLS 1.1 check.
# Actually, let me just check the subs pattern again:
# 0x40ED7F3A: subs r0, #0xFF -> r0 = version - 0x103 - 0xFF = version - 0x202
# 0x40ED7F3C: subs r0, #1   -> r0 = version - 0x203
# 0x40ED7F3E: beq accepted  (TLS 1.1)
# 0x40ED7F40: ldr r0, [pc, #0x364] (error log -- start of rejection)
# Replace 0x40ED7F40 with b.w ver_sh (4 bytes)
bw = encode_bw(0x40ED7F40, A(VER_SH))
fw_mods[0x40ED7F40 - 0x40000000] = (b'\xD9\x48\x1C\xF0', bw, "serverhello reject -> accept_check")

# 6. Server dispatch 1: 0x40ED7C42 -> b.w svr_dsp1
bw = encode_bw(0x40ED7C42, A(SVR_DSP1))
fw_mods[0x40ED7C42 - 0x40000000] = (b'\x03\x28\x04\xD1', bw, "svr_dispatch_1 -> trampoline")

# 7. Server dispatch 2: 0x40ED7FFE -> b.w svr_dsp2
bw = encode_bw(0x40ED7FFE, A(SVR_DSP2))
fw_mods[0x40ED7FFE - 0x40000000] = (b'\x03\x28\x0D\xD1', bw, "svr_dispatch_2 -> trampoline")

# 8. Client dispatch 1: 0x40ED5B9A -> b.w clt_dsp1
bw = encode_bw(0x40ED5B9A, A(CLT_DSP1))
fw_mods[0x40ED5B9A - 0x40000000] = (b'\x03\x29\x02\xD1', bw, "clt_dispatch_1 -> trampoline")

# 9. Client dispatch 2: 0x40ED5EE0 -> b.w clt_dsp2
bw = encode_bw(0x40ED5EE0, A(CLT_DSP2))
fw_mods[0x40ED5EE0 - 0x40000000] = (b'\x03\x28\x20\x46', bw, "clt_dispatch_2 -> trampoline")

# 10. Client dispatch 3: 0x40ED6B20 -> b.w clt_dsp3
bw = encode_bw(0x40ED6B20, A(CLT_DSP3))
fw_mods[0x40ED6B20 - 0x40000000] = (b'\x03\x28\x20\x46', bw, "clt_dispatch_3 -> trampoline")

# 11. PRF entry: 0x414C6B98 -> b.w prf_hook
# Original: push {r0-r7,lr}; sub sp,#0x24 -> FF B5 89 B0
bw = encode_bw(0x414C6B98, A(PRF_HOOK))
fw_mods[0x414C6B98 - 0x40000000] = (b'\xFF\xB5\x89\xB0', bw, "prf_entry -> tls12_hook")

for offset in sorted(fw_mods):
    orig, new_bytes, desc = fw_mods[offset]
    addr = 0x40000000 + offset
    if orig:
        print(f"  0x{addr:08X}: {orig.hex()} -> {new_bytes.hex()}  ({desc})")
    else:
        print(f"  0x{addr:08X}: ???? -> {new_bytes.hex()}  ({desc})")

# =====================================================================
# WRITE OUTPUT
# =====================================================================
out_path = '/tmp/claude-1000/s/190104862997/scratchpad/sha256_patch.bin'
with open(out_path, 'wb') as f:
    f.write(patch)

total_code = sum(len(c) for _, c, _ in sections)
max_end = max(off + len(c) for off, c, _ in sections)
print(f"\nTotal code: {total_code} bytes")
print(f"Highest offset: 0x{max_end:X} ({max_end} bytes)")
print(f"Patch binary: {PATCH_SIZE} bytes ({PATCH_SIZE - max_end} bytes remaining)")
print(f"Free in 18KB: {18*1024 - max_end} bytes")
print(f"Firmware modifications: {len(fw_mods)} patch points")

# Verify branch encodings by decoding
print("\n=== BRANCH VERIFICATION ===")
for offset in sorted(fw_mods):
    _, new_bytes, desc = fw_mods[offset]
    hw1, hw2 = struct.unpack('<HH', new_bytes)
    S = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    J1 = (hw2 >> 13) & 1
    J2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    I1 = 1 - (J1 ^ S)
    I2 = 1 - (J2 ^ S)
    imm32 = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
    if S:
        imm32 -= (1 << 25)
    from_addr = 0x40000000 + offset
    target = from_addr + 4 + imm32
    print(f"  0x{from_addr:08X}: b.w 0x{target:08X}  ({desc})")

# Verify original bytes in firmware
print("\n=== FIRMWARE BYTE VERIFICATION ===")
try:
    with open(FW_PATH, 'rb') as f:
        fw = f.read()
    all_match = True
    for offset in sorted(fw_mods):
        orig, new_bytes, desc = fw_mods[offset]
        actual = fw[offset:offset+4]
        if orig and actual != orig:
            print(f"  MISMATCH 0x{0x40000000+offset:08X}: expected {orig.hex()} got {actual.hex()} ({desc})")
            all_match = False
        else:
            print(f"  OK 0x{0x40000000+offset:08X}: {actual.hex()} ({desc})")
    if all_match:
        print("  All original bytes verified!")
except FileNotFoundError:
    print("  Firmware file not found, skipping verification")

# Apply to firmware if --apply flag
if '--apply' in sys.argv:
    print("\n=== APPLYING PATCH TO FIRMWARE ===")
    import shutil
    bak_path = FW_PATH + '.bak'
    if not __import__('os').path.exists(bak_path):
        shutil.copy2(FW_PATH, bak_path)
        print(f"  Backup: {bak_path}")
    else:
        print(f"  Backup already exists: {bak_path}")

    with open(FW_PATH, 'rb') as f:
        fw = bytearray(f.read())

    # Write patch code block
    patch_file_off = PATCH_BASE - 0x40000000
    fw[patch_file_off:patch_file_off+PATCH_SIZE] = patch
    print(f"  Wrote {PATCH_SIZE} bytes at file offset 0x{patch_file_off:X}")

    # Apply branch patches
    for offset in sorted(fw_mods):
        orig, new_bytes, desc = fw_mods[offset]
        fw[offset:offset+4] = new_bytes
        print(f"  Patched 0x{0x40000000+offset:08X}: {new_bytes.hex()} ({desc})")

    out_fw = FW_PATH.replace('.sfi', '_tls12.sfi')
    with open(out_fw, 'wb') as f:
        f.write(fw)
    print(f"\n  Patched firmware: {out_fw}")
    print(f"  Size: {len(fw)} bytes")
else:
    print("\nRun with --apply to generate patched firmware")
