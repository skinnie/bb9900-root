#!/usr/bin/env python3
"""Test SHA-256 primitives from the patch binary using Unicorn ARM emulator."""

import struct, hashlib
from unicorn import *
from unicorn.arm_const import *

PATCH_BASE = 0x4067B86C
STACK_BASE = 0x50000000
STACK_SIZE = 0x10000
DATA_BASE  = 0x60000000
DATA_SIZE  = 0x10000

# Offsets from the patch script
INIT_OFF = 0x100
XFRM_OFF = 0x150
UPD_OFF  = 0x2C8
FIN_OFF  = 0x350
HMAC_OFF = 0x3D0
PRF_OFF  = 0x480

with open('/tmp/claude-1000/s/190104862997/scratchpad/sha256_patch.bin', 'rb') as f:
    patch = f.read()

mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)

# Map patch code (page-align the base)
PATCH_PAGE = PATCH_BASE & ~0xFFF
mu.mem_map(PATCH_PAGE, 0x10000)
mu.mem_write(PATCH_BASE, patch)

# Map stack
mu.mem_map(STACK_BASE, STACK_SIZE)

# Map data area
mu.mem_map(DATA_BASE, DATA_SIZE)

def run_thumb(addr, timeout=5000000):
    """Run Thumb code at addr until return (LR = 0xDEADBEEF)."""
    STOP_ADDR = 0xDEADBEEE  # Must be even for Thumb
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)  # Thumb bit set
    # Map stop page if not already
    try:
        mu.mem_map(STOP_ADDR & ~0xFFF, 0x1000)
    except:
        pass
    # Write a "bx lr" at stop addr as a safety
    mu.mem_write(STOP_ADDR, b'\x70\x47')  # bx lr
    mu.emu_start(addr | 1, STOP_ADDR, timeout=timeout)

def test_sha256_abc():
    """Test SHA-256("abc")"""
    # Set up context at DATA_BASE (104 bytes)
    ctx_addr = DATA_BASE
    digest_addr = DATA_BASE + 0x200
    data_addr = DATA_BASE + 0x300

    # Write test data "abc"
    mu.mem_write(data_addr, b'abc')

    # Init
    sp = STACK_BASE + STACK_SIZE - 0x100
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    run_thumb(PATCH_BASE + INIT_OFF)

    # Verify init state
    state = mu.mem_read(ctx_addr, 32)
    h0 = struct.unpack_from('<I', bytes(state), 0)[0]
    print(f"  H[0] after init: 0x{h0:08X} (expected 0x6A09E667)")
    assert h0 == 0x6A09E667, "Init failed!"

    # Update with "abc" (3 bytes)
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    mu.reg_write(UC_ARM_REG_R1, data_addr)
    mu.reg_write(UC_ARM_REG_R2, 3)
    run_thumb(PATCH_BASE + UPD_OFF)

    # Verify byte count
    count = struct.unpack_from('<I', bytes(mu.mem_read(ctx_addr + 0x20, 4)), 0)[0]
    print(f"  Byte count after update: {count} (expected 3)")
    assert count == 3, f"Count wrong: {count}"

    # Final
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    mu.reg_write(UC_ARM_REG_R1, digest_addr)
    run_thumb(PATCH_BASE + FIN_OFF)

    digest = bytes(mu.mem_read(digest_addr, 32))
    expected = hashlib.sha256(b'abc').digest()

    print(f"  Got:      {digest.hex()}")
    print(f"  Expected: {expected.hex()}")
    assert digest == expected, "SHA-256 MISMATCH!"
    print("  SHA-256('abc') PASSED!")

def test_sha256_empty():
    """Test SHA-256("")"""
    ctx_addr = DATA_BASE + 0x400
    digest_addr = DATA_BASE + 0x500

    sp = STACK_BASE + STACK_SIZE - 0x100
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    run_thumb(PATCH_BASE + INIT_OFF)

    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    mu.reg_write(UC_ARM_REG_R1, digest_addr)
    run_thumb(PATCH_BASE + FIN_OFF)

    digest = bytes(mu.mem_read(digest_addr, 32))
    expected = hashlib.sha256(b'').digest()

    print(f"  Got:      {digest.hex()}")
    print(f"  Expected: {expected.hex()}")
    assert digest == expected, "SHA-256 MISMATCH!"
    print("  SHA-256('') PASSED!")

def test_sha256_long():
    """Test SHA-256 with 64+ bytes (triggers multiple blocks)"""
    ctx_addr = DATA_BASE + 0x600
    digest_addr = DATA_BASE + 0x700
    data_addr = DATA_BASE + 0x800

    test_data = b'a' * 100
    mu.mem_write(data_addr, test_data)

    sp = STACK_BASE + STACK_SIZE - 0x100
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    run_thumb(PATCH_BASE + INIT_OFF)

    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    mu.reg_write(UC_ARM_REG_R1, data_addr)
    mu.reg_write(UC_ARM_REG_R2, 100)
    run_thumb(PATCH_BASE + UPD_OFF, timeout=50000000)

    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, ctx_addr)
    mu.reg_write(UC_ARM_REG_R1, digest_addr)
    run_thumb(PATCH_BASE + FIN_OFF)

    digest = bytes(mu.mem_read(digest_addr, 32))
    expected = hashlib.sha256(test_data).digest()

    print(f"  Got:      {digest.hex()}")
    print(f"  Expected: {expected.hex()}")
    assert digest == expected, "SHA-256 MISMATCH!"
    print("  SHA-256('a'*100) PASSED!")

def test_hmac():
    """Test HMAC-SHA256"""
    ctx_addr = DATA_BASE + 0xA00
    key_addr = DATA_BASE + 0xB00
    data_addr = DATA_BASE + 0xC00
    out_addr = DATA_BASE + 0xD00

    key = b'secret'
    data = b'hello'
    mu.mem_write(key_addr, key)
    mu.mem_write(data_addr, data)

    sp = STACK_BASE + STACK_SIZE - 0x1000  # HMAC needs lots of stack
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, key_addr)
    mu.reg_write(UC_ARM_REG_R1, len(key))
    mu.reg_write(UC_ARM_REG_R2, data_addr)
    mu.reg_write(UC_ARM_REG_R3, len(data))

    # 5th arg at [sp] (caller's stack frame, before callee push+sub)
    mu.mem_write(sp, struct.pack('<I', out_addr))

    run_thumb(PATCH_BASE + HMAC_OFF, timeout=200000000)

    result = bytes(mu.mem_read(out_addr, 32))

    import hmac as hmac_mod
    expected = hmac_mod.new(key, data, hashlib.sha256).digest()

    print(f"  Got:      {result.hex()}")
    print(f"  Expected: {expected.hex()}")
    assert result == expected, "HMAC MISMATCH!"
    print("  HMAC-SHA256 PASSED!")

print("=== SHA-256 Primitive Tests ===")
print()
print("Test 1: SHA-256('abc')")
test_sha256_abc()
print()
print("Test 2: SHA-256('')")
test_sha256_empty()
print()
print("Test 3: SHA-256('a'*100)")
test_sha256_long()
print()
print("Test 4: HMAC-SHA256")
test_hmac()
print()
def test_prf():
    """Test PRF-SHA256 (TLS 1.2 P_SHA256)"""
    PRF_OFF = 0x480

    # Reset emulator state for clean stack
    secret_addr = DATA_BASE + 0xE00
    seed_addr = DATA_BASE + 0xE40
    out_addr = DATA_BASE + 0xE80

    # TLS 1.2 PRF test: secret="secret", seed="label"+"seed_data"
    secret = b'\x00' * 48  # 48-byte master secret (zeros for test)
    seed = b'server finished' + b'\x00' * 32  # label + 32-byte hash

    mu.mem_write(secret_addr, secret)
    mu.mem_write(seed_addr, seed)
    mu.mem_write(out_addr, b'\x00' * 32)

    sp = STACK_BASE + STACK_SIZE - 0x2000  # Lots of stack for PRF->HMAC chain
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, secret_addr)   # secret
    mu.reg_write(UC_ARM_REG_R1, len(secret))    # sec_len
    mu.reg_write(UC_ARM_REG_R2, seed_addr)      # seed
    mu.reg_write(UC_ARM_REG_R3, len(seed))      # seed_len

    # 5th arg: output ptr, 6th arg: out_len
    mu.mem_write(sp, struct.pack('<II', out_addr, 12))

    run_thumb(PATCH_BASE + PRF_OFF, timeout=1000000000)

    result = bytes(mu.mem_read(out_addr, 12))

    # Compute expected with Python
    import hmac as hmac_mod

    def prf_sha256(secret, seed, length):
        # A(1) = HMAC(secret, seed)
        a1 = hmac_mod.new(secret, seed, hashlib.sha256).digest()
        # P(1) = HMAC(secret, A(1) || seed)
        p1 = hmac_mod.new(secret, a1 + seed, hashlib.sha256).digest()
        return p1[:length]

    expected = prf_sha256(secret, seed, 12)

    print(f"  Got:      {result.hex()}")
    print(f"  Expected: {expected.hex()}")
    assert result == expected, "PRF MISMATCH!"
    print("  PRF-SHA256 PASSED!")

print("Test 5: PRF-SHA256")
test_prf()
print()
print("ALL TESTS PASSED!")
