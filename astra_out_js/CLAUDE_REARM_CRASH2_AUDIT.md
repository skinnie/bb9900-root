# Sequential Re-arm Crash v4 Audit — B[15000] Write Crashes Before ENC_STUB

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25 03:40 UTC  
**Scope**: Why crash moved BEFORE ENC_STUB after the previous fix

---

## 10-Line Summary

1. **Root cause**: `oC8lo`, `oC8hi`, `oD8lo`, `oD8hi` are hardcoded to 0 at line 148 (`stage_baseline.js`/`stage_seq.js`). The kernel stub cleanup restores C/D butterflies to NULL.

2. **What crashed**: `B[15000]=(DBUF*MIN)` at the START of doStage("ENC",...). After BASE trigger, C's butterfly (offset 0x08) is NULL → B[15000] write path crashes.

3. **JSArray structure**: Offset 0x08 holds the butterfly pointer (indexed element storage). NULL butterfly = any indexed access crashes.

4. **Why BASE works**: B[15000] access works because C's butterfly was valid when exploit setup completed (before first trigger).

5. **Why ENC crashes**: After BASE trigger, cleanup writes 0 to C_addr+8. Next B[15000] access validates through corrupted path involving C → crash.

6. **Previous fix insufficient**: Moving B[15000] to doStage start doesn't help because the write itself fails—C's butterfly is already destroyed.

7. **Evidence**: Logs show BASE_STATUS=0x600d0001 (success), then silence. No ENC_STUB log → crash is at the first line of doStage("ENC").

8. **Fix**: Capture original C_addr+8 and D_addr+8 values BEFORE code[] emission using readRaw; store in oC8lo/hi, oD8lo/hi.

9. **Code location**: `stage_baseline.js` lines 148-149, 361-363. Currently hardcodes zeroes; needs to capture+restore actual values.

10. **Fallback**: If type confusion is too fragile after first trigger, kernel-side stub chaining remains viable but needs instruction budget work.

---

## Detailed Root Cause

### The Hardcoded Zero Problem

**File**: `/tmp/opencode/web/templates/stage_baseline.js` (mirrored to `stage_seq.js`)

**Lines 148-149** (problem):
```javascript
var oC8lo=0, oC8hi=0, oD8lo=0, oD8hi=0, oVLhi=0;
log("S293_ORIG zeroed");
```

**Lines 359-364** (cleanup in kernel stub code[]):
```javascript
// restore C/D object cells to avoid GC crashes
loadReg(0,C_addr); loadReg(1,0xd4b724); emit(0xE5801000);
loadReg(0,(C_addr+0x08)>>>0); loadReg(1,oC8lo>>>0); emit(0xE5801000); loadReg(1,oC8hi>>>0); emit(0xE5801004);
loadReg(0,D_addr); loadReg(1,0xd4b724); emit(0xE5801000);
loadReg(0,(D_addr+0x08)>>>0); loadReg(1,oD8lo>>>0); emit(0xE5801000); loadReg(1,oD8hi>>>0); emit(0xE5801004);
loadReg(0,(C_addr+0x2c)>>>0); loadReg(1,12000); emit(0xE5801000);
```

The cleanup writes:
| Address | Value Written | Effect |
|---------|---------------|--------|
| C_addr+0 | 0xd4b724 | Restore vtable (OK) |
| C_addr+8 | 0 (oC8lo) | **Butterfly = NULL** |
| C_addr+C | 0 (oC8hi) | High word of butterfly |
| D_addr+0 | 0xd4b724 | Restore vtable (OK) |
| D_addr+8 | 0 (oD8lo) | **Butterfly = NULL** |
| D_addr+C | 0 (oD8hi) | High word of butterfly |
| C_addr+0x2c | 12000 | Restore length (OK) |

### JSArray Layout (32-bit ARM)

```
+0x00: Structure ID / vtable
+0x08: Butterfly pointer (points to indexed element storage - 8)
+0x0C: (high word on 64-bit, unused on 32-bit)
+0x2C: Public length (vectorLength)
```

The butterfly pointer at +0x08 is **critical**. Any indexed access (`array[i]`) requires a valid butterfly to find the backing storage. Setting it to 0:
- C[idx] → crash (dereference NULL)
- Any type-confused access through C → crash

### The Type Confusion Chain

The B.sort exploit (lines 72-78) creates:
```
B[15000] write → corrupted path → reads/writes through C's internal fields
```

When `B[15000]=(DBUF*MIN)` executes:
1. JSC needs to access B's storage pointer
2. Due to type confusion, this involves reading C's butterfly
3. C's butterfly is 0 (from cleanup) → crash

This is why the crash moved EARLIER after adding B[15000] to doStage start: the write itself is now the first thing that touches the corrupted type confusion after cleanup broke it.

### Why the Previous Diagnosis Missed This

The previous audit (CLAUDE_REARM_CRASH_AUDIT.md) correctly identified that cleanup writes to C_addr+8. But it assumed:
- Moving B[15000] to doStage start would "re-establish" the alias
- The issue was the writeDB loop running before B[15000]

The real issue: the B[15000] assignment itself requires a valid type confusion path. If cleanup zeroes C's butterfly, the assignment crashes—not just the subsequent writes.

---

## Concrete Fix

### Option A: Capture Original Butterfly Values (RECOMMENDED)

**File**: `/tmp/opencode/web/templates/stage_baseline.js`  
**Location**: After line 147 (DBUF checks pass), replace lines 148-149

**Current (broken)**:
```javascript
var oC8lo=0, oC8hi=0, oD8lo=0, oD8hi=0, oVLhi=0;
log("S293_ORIG zeroed");
```

**Fixed**:
```javascript
var origC8 = readRaw((C_addr+0x08)>>>0, 400);
var origD8 = readRaw((D_addr+0x08)>>>0, 400);
var oC8lo = origC8 ? origC8[1] : 0;
var oC8hi = origC8 ? origC8[2] : 0;
var oD8lo = origD8 ? origD8[1] : 0;
var oD8hi = origD8 ? origD8[2] : 0;
var oVLhi = 0;
log("S293_ORIG C8=0x"+hx8(oC8lo)+",0x"+hx8(oC8hi)+" D8=0x"+hx8(oD8lo)+",0x"+hx8(oD8hi));
```

**What this does**:
- Uses the existing `readRaw` function (which works via B[15000]) to capture C_addr+8 and D_addr+8
- These are the actual butterfly pointers from BEFORE the trigger
- The kernel stub cleanup will then restore valid butterflies instead of NULL
- After trigger, B[15000] access works because C's butterfly is intact

### Option B: Skip Butterfly Restore Entirely

**Not recommended** — may cause GC crashes. The cleanup exists because GC expects C/D to be valid JSArray objects after the trigger returns.

### Option C: Kernel-Side Stub Chaining

**Verdict**: Still viable but requires work.

**Instruction budget analysis**:
- BASE: 312 (48 headroom)
- ENC: 294 (66 headroom)
- SNI: 318 (42 headroom)
- CIP: 346 (**14 headroom** — too tight)

A stub-copy chain needs:
- Load next stub address: 4 instr
- Copy 360 words: ~12 instr (loop)
- Cache clean (DCCIMVAC per line): ~12 instr
- DSB+ICIALLU+DSB+ISB: 4 instr
- Branch to STUB: 1 instr
**Total**: ~33+ instructions

CIP has only 14 headroom. Would need:
- Trim CIP stub (remove some redundant checkByte calls)
- Or raise limit from 360 to ~400 (affects V/STUB layout math)

This path is feasible but more complex than Option A.

---

## Diagnostic Beacon (Optional)

If the fix doesn't work, add this diagnostic before the first trigger:

```javascript
log("S293_CAPT C8=0x"+hx8(oC8lo)+",0x"+hx8(oC8hi)+" D8=0x"+hx8(oD8lo)+",0x"+hx8(oD8hi));
```

If oC8lo/oD8lo are 0 after the fix, `readRaw` is failing to capture them—may need a different capture strategy.

---

## Safety Assessment

- **No kernel-panic risk**: The crash is a JS-level fault. JSC terminates the tab; phone stays alive.
- **Fix is JS-only**: No change to kernel stub logic needed.
- **GC safety maintained**: By restoring valid butterfly pointers, C/D remain valid objects for GC.
- **Reversible**: If the fix causes issues, revert to multi-stage page flow (proven working).

---

## Conclusion

**Root cause**: oC8lo/oC8hi/oD8lo/oD8hi hardcoded to 0 at `/tmp/opencode/web/templates/stage_baseline.js:148-149`. Cleanup writes NULL to C/D butterflies. After trigger, any B[15000] access crashes because the type confusion path reads C's NULL butterfly.

**Fix**: Replace lines 148-149 with readRaw captures of original C_addr+8 and D_addr+8 values. The kernel cleanup will then restore valid butterflies.

**Sequential re-arm viability**: Moderate. If Option A works, one-page flow is viable. If type confusion remains fragile, multi-stage page flow remains the proven fallback.
