# ARM-Based AES-GCM Implementation for BB9900 TLS

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25  
**Status**: ~~Design proposal~~ **SUPERSEDED** — see CLAUDE_ECDHE_GCM_SHA384_PLAN_V2.md

---

> **UPDATE 2026-12-25 05:30 UTC**: Found `NativeBlockCipher.crypt()` in `net_rim_cldc-6.cod`
> (Class #65) which provides **raw AES block encryption via native code**. This makes bytecode
> GCM feasible (~480 bytes: CTR wrapper + GHASH) without needing ARM kernel stubs.
> 
> **Preferred approach**: Use NativeBlockCipher for AES + bytecode GHASH.
> See `CLAUDE_ECDHE_GCM_SHA384_PLAN_V2.md` for the updated implementation plan.

---

## Original Design (preserved for reference)

### Executive Summary

AES-GCM can be implemented via **ARM kernel stubs** using the existing trigger mechanism. This avoids the need for bytecode GCM and leverages the CPU's native performance.

**Key insight**: We already execute ARM code via D.zzz triggers. Instead of a one-shot patch stub, we can create a **persistent GCM crypto stub** that processes TLS records.

---

## Architecture

### Two-Phase Approach

**Phase 1: GCM Setup (runs once per session)**
- Derive GCM keys from TLS key expansion
- Compute H = AES(K, 0^128) for GHASH
- Precompute H multiplication table (4KB or 256-byte variants)
- Store in persistent DBUF region

**Phase 2: GCM Record Processing (runs per record)**
- JS extracts record: nonce (8B explicit), ciphertext, tag (16B)
- JS writes to DBUF input area
- JS triggers ARM stub via D.zzz
- ARM stub: AES-CTR decrypt, GHASH verify, write plaintext
- JS reads plaintext from DBUF output area

### Memory Layout

```
DBUF + 0x0000: GCM state block (persistent)
  +0x00: AES round keys (176 bytes for AES-128)
  +0xB0: H value (16 bytes)
  +0xC0: H table (256 bytes for 4-bit table, or 4KB for 8-bit)
  +0x1C0: Implicit nonce (4 bytes)
  +0x1C4: Reserved

DBUF + 0x1000: Input area (per-record)
  +0x00: Explicit nonce (8 bytes)
  +0x08: AAD: seq(8) || type(1) || version(2) || length(2) = 13 bytes
  +0x18: Ciphertext (up to 16KB)
  +0x4018: Expected tag (16 bytes)

DBUF + 0x5000: Output area (per-record)
  +0x00: Status (4 bytes): 0 = success, 1 = tag mismatch
  +0x04: Plaintext length (4 bytes)
  +0x08: Plaintext (up to 16KB)
```

---

## ARM Implementation

### AES-128 Core (~180 instructions with T-tables)

Using 4 T-tables (4KB total), AES can be very compact:

```arm
; AES-128 encrypt one block
; Input: r0 = state ptr, r1 = round key ptr, r2 = T-table base
; Output: state updated in place
aes_encrypt:
    push {r4-r11, lr}
    ldmia r0, {r4-r7}       ; load state
    ldmia r1!, {r8-r11}     ; load first round key
    eor r4, r4, r8
    eor r5, r5, r9
    eor r6, r6, r10
    eor r7, r7, r11
    
    mov r12, #9             ; 9 main rounds
.round_loop:
    ; T-table lookups for each byte
    ; ... (about 40 instructions per round)
    subs r12, r12, #1
    bne .round_loop
    
    ; Final round (no MixColumns)
    ; ... (about 20 instructions)
    
    stmia r0, {r4-r7}       ; store result
    pop {r4-r11, pc}
```

**T-tables**: Can be generated once and stored in DBUF during setup.

### GHASH (~100 instructions with 256-byte table)

Using 4-bit table (16 entries × 16 bytes = 256 bytes):

```arm
; GHASH: X = X xor block; X = X * H
; Input: r0 = X ptr (16 bytes), r1 = block ptr, r2 = H_table ptr
ghash_block:
    push {r4-r11, lr}
    ldmia r0, {r4-r7}       ; load X
    ldmia r1, {r8-r11}      ; load block
    eor r4, r4, r8          ; X = X xor block
    eor r5, r5, r9
    eor r6, r6, r10
    eor r7, r7, r11
    
    ; 32 iterations: 4 bits at a time
    mov r12, #32
.ghash_loop:
    ; Extract 4 bits from X
    and r8, r4, #0xF
    ; Lookup H_table[nibble] (16 bytes)
    add r9, r2, r8, lsl #4
    ldmia r9, {r8-r11}
    ; XOR into result
    ; Shift X right by 4
    ; ... (about 20 instructions per iteration for Shoup's method)
    subs r12, r12, #1
    bne .ghash_loop
    
    stmia r0, {r4-r7}       ; store result
    pop {r4-r11, pc}
```

### CTR Mode (~40 instructions)

```arm
; AES-CTR: encrypt/decrypt buffer
; Input: r0 = buffer ptr, r1 = length, r2 = nonce ptr, r3 = key ptr
aes_ctr:
    push {r4-r11, lr}
    sub sp, sp, #16         ; counter block on stack
    
    ; Initialize counter: nonce (12B) || counter (4B)
    ldmia r2, {r4-r6}       ; load 12-byte nonce
    mov r7, #1              ; initial counter
    stmia sp, {r4-r7}       ; store counter block
    
.ctr_loop:
    cmp r1, #0
    ble .ctr_done
    
    ; Encrypt counter block
    mov r0, sp
    mov r1, r3
    bl aes_encrypt
    
    ; XOR with plaintext/ciphertext
    ldmia r0!, {r4-r7}      ; load keystream
    ldmia r8!, {r9-r12}     ; load input
    eor r4, r4, r9
    eor r5, r5, r10
    eor r6, r6, r11
    eor r7, r7, r12
    stmia r0!, {r4-r7}      ; store output
    
    ; Increment counter
    ldr r4, [sp, #12]
    add r4, r4, #1
    str r4, [sp, #12]
    
    subs r1, r1, #16
    b .ctr_loop
    
.ctr_done:
    add sp, sp, #16
    pop {r4-r11, pc}
```

### GCM Decrypt Full (~60 instructions wrapper)

```arm
; GCM decrypt and verify
; Input: parameters in DBUF
; Output: status and plaintext in DBUF
gcm_decrypt:
    push {r4-r11, lr}
    
    ; Load pointers from DBUF
    ldr r4, =DBUF_BASE
    
    ; 1. Construct full nonce: implicit_IV (4B) || explicit_nonce (8B)
    ldr r0, [r4, #0x1C0]    ; implicit IV
    ldr r1, [r4, #0x1000]   ; explicit nonce lo
    ldr r2, [r4, #0x1004]   ; explicit nonce hi
    ; Store as 12-byte nonce
    
    ; 2. Compute GHASH over AAD
    add r0, r4, #0xC0       ; H_table
    add r1, r4, #0x1008     ; AAD
    mov r2, #13             ; AAD length
    bl ghash_aad
    
    ; 3. AES-CTR decrypt ciphertext
    add r0, r4, #0x1018     ; ciphertext
    ldr r1, [r4, #0x5004]   ; length (from input)
    add r2, r4, #0x1C0      ; nonce
    add r3, r4, #0x00       ; round keys
    bl aes_ctr_to_output
    
    ; 4. GHASH over ciphertext
    ; ... 
    
    ; 5. Finalize: GHASH(len(A)||len(C)), XOR with AES(K, Y0)
    ; ...
    
    ; 6. Compare computed tag with expected tag
    add r0, r4, #0x4018     ; expected tag
    ; ... compare
    
    ; 7. Store status
    str r0, [r4, #0x5000]
    
    pop {r4-r11, pc}
```

---

## Instruction Budget

| Component | Instructions | Notes |
|-----------|--------------|-------|
| AES-128 encrypt | 180 | With T-tables |
| GHASH one block | 100 | With 256B table |
| CTR mode wrapper | 40 | Loop + counter |
| GCM glue/wrapper | 60 | Nonce, AAD, tag |
| **Total** | **380** | Exceeds 360 limit |

### Solution: Split into Two Stubs

**Stub A: GCM Setup (run once at session start)**
- Generate T-tables from key (~200 instructions)
- Compute H and H-table (~150 instructions)
- Store to persistent DBUF area
- **Total: ~350 instructions** ✓

**Stub B: GCM Decrypt (run per record)**
- Uses precomputed tables
- AES-CTR + GHASH + tag verify
- Can be optimized by inlining AES into GHASH loop
- **Target: ~350 instructions** ✓ (challenging but feasible)

---

## Integration with TLS Stack

### Record Layer Hook

The existing `SSLBlockDecryptor.read()` method needs to be modified:

**Current flow** (CBC):
```
read() → _unformatter.read() → CBC decrypt → MAC verify → return plaintext
```

**New flow** (GCM):
```
read() → extract record → write to DBUF → trigger ARM stub → 
         read from DBUF → check status → return plaintext
```

### Bytecode Modifications

Need to add a branch in `SSLCipherSuiteFactory.updateReadConnectionState`:

```
if (isGCMSuite(suite)) {
    _decryptor = new SSLGCMDecryptor(params);  // new class
} else {
    _decryptor = new SSLBlockDecryptor(cbc, stream, explicitIV);
}
```

The `SSLGCMDecryptor` class would:
1. Implement `read()` to extract GCM records
2. Call a native method (or use the D.zzz trigger) for actual crypto
3. Return decrypted data

---

## Alternative: Minimal Table-less GHASH

If 256 bytes for H-table is too much, GHASH can be done with **bit-by-bit multiplication**:

```arm
; GHASH multiply without tables (slower but smaller)
; ~200 instructions, no table storage needed
ghash_mult_notable:
    ; For each bit of X:
    ;   if bit set: result ^= H
    ;   H = H >> 1; if carry: H ^= POLY
    ; 128 iterations
```

This increases per-block time but eliminates table setup.

---

## Risk Assessment

| Risk | Impact | Mitigation |
|------|--------|------------|
| ARM stub size exceeds 360 | High | Split into setup + process stubs |
| D.zzz trigger per-record too slow | Medium | Batch multiple records if possible |
| Memory corruption from DBUF overlap | High | Careful layout validation |
| Tag verification bypass attack | Critical | Never return plaintext before tag verify |
| T-table cache timing attacks | Low | Not a concern for client-side TLS |

---

## Conclusion

ARM-based GCM is **feasible** with the following approach:

1. **Setup stub** (~350 instr): Run once to initialize T-tables and H-table
2. **Decrypt stub** (~350 instr): Run per-record for GCM-decrypt
3. **JS glue**: New `SSLGCMDecryptor` class to marshal data to/from DBUF
4. **Bytecode patches**: Branch to GCM path for 0xC02F/0xC02B suites

**Estimated effort**: 1-2 weeks for ARM implementation + 1 week for integration

**Next step**: Prototype the AES-128 and GHASH ARM code on a test harness before integrating with TLS.
