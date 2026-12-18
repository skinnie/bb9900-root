# Brief for Codex: Verify the secureIndex=255 bypass theory (Route C)

## Goal
Verify that setting the `secureIndex` field to 255 (0x00FF) in BB .cod class definitions truly bypasses the native secure-API linker check, with no secondary gate.

## What we found

### secureIndex: the trigger field
In the BB .cod binary format, each class definition record has a 16-bit field called `secureIndex` at byte offset +0x0E (14 decimal) from the record start.

The field encodes which RIM signing authority is required to access that class:
- 0 = internal (not exposed)
- 1 = RBB (BlackBerry Apps API — HomeScreen, SMS, etc.)
- 2 = RCR (RIM Crypto — crypto kernel, FIPS, signatures)
- 3 = RCR (second group — digests, HMAC, tokens)
- 4 = RRT (RIM Runtime — File I/O, Bluetooth, GPS)
- 255 (0xFF) = **unrestricted — no signing key required**

We confirmed this mapping from the coddec decompiler source (ClassDefLocal.java line 115: `_secureIndex = __input.readUnsignedShort()`) and from the ARM disassembly of the check function.

### The native check mechanism

At runtime, the JVM widens each class-def record by 10 bytes (5 u16 fields become u32 pointers), so the on-disk offset +0x0E becomes runtime offset +0x18.

The linker's check function at SFI offset 0x1E7C60:

```arm
; func check_secure_api(R0=target_descriptor, R1=caller_context)
1E7C60: STMFD SP!, {R4-R6, LR}
1E7C64: MOV R5, R1          ; save caller
1E7C68: LDRH R2, [R0, #0x18] ; READ secureIndex from target class-def
1E7C6C: MOV R4, R0          ; save target
1E7C70: MOV R1, #0
1E7C74: MOV R0, R5          ; R0=caller_context
1E7C78: BL 0x1DD73C         ; check_authorization(caller, 0, secureIndex)
1E7C7C: CMP R0, #0
1E7C80: BNE granted          ; nonzero = ok
; DENIED: "Module '%s' attempts to access a secure API."
; ...
granted: MOV R0, #1; return
```

This is called from exactly ONE site in the entire 66MB SFI (at 0x1E97F8 in the linker).

### Our plan
We set secureIndex to 255 (unrestricted) for ALL classes in ALL sibs of net_rim_crypto (807 classes across 12 sibs), stripped signatures, and rebundled. The theory: when `check_authorization(caller, 0, 255)` is called, secureIndex=255 means "unrestricted" and the function returns non-zero (GRANTED) regardless of the caller's signing state.

## Questions for Codex

1. **Is secureIndex=255 a true "skip" or a "different key" lookup?**
   The function `check_authorization` at 0x1DD73C receives (caller, 0, secureIndex). If it uses secureIndex as an index into a signing-key table, then 255 might map to key slot 255 (nonexistent) rather than "no check needed." Does the ARM code at 0x1DD73C handle the value 255 as a special case (early return), or does it always look up a key?

2. **Is there a secondary gate we missed?**
   The secureIndex check is at LINK time. Are there runtime checks that re-verify signing when a method is first invoked (like JIT compilation) or when certain APIs are called? The separate Java-level `ControlledAccess.verifyCodeModuleSignature()` exists but OpenCode confirmed it can't be called from the native linker (circular dependency). But is there a third, independent check?

3. **What happens when a module has valid signatures stripped but its classes claim secureIndex=255?**
   We're modifying the data section (secureIndex bytes) of sibs that originally had RIM signatures. After modification, the signatures are invalid so we strip them. The module loads unsigned. Its classes now claim "unrestricted." Is there a consistency check that cross-references the module's signing keys against the secureIndex values of its classes?

4. **Can you trace the control flow of `check_authorization` (0x1DD73C)?**
   We need to know: given arguments (caller_ctx, 0, 255), does it:
   - (a) Look up key index 255, fail to find it, return DENIED
   - (b) See 255 as "unrestricted," return GRANTED immediately
   - (c) Something else entirely

   The SFI is at: rim0x07001204.sfi, 66MB, ARM 32-bit, base VA 0x40000000, file offset = VA - 0x40000000.

## Supporting evidence

Distribution of secureIndex across net_rim_crypto (stock):
```
sib     classes  secureIndex values present
main    84       mostly 2 (RCR), some 1 (RBB), some 0 (internal)
-1      72       mix of 0, 1, 2
-2      100      mix of 0, 1, 2, 3
-3      104      mix of 0, 1, 2
-4      95       mix of 1, 2
-5      51       mix of 1, 2
-6      53       mix of 1, 2
-7      51       mix of 1, 2
-8      30       mix of 1, 2
-9      70       mix of 1, 2
-10     44       mix of 0, 1, 2
-11     53       mix of 0, 1
```

ZERO classes in the entire crypto module have secureIndex=255. Every class requires at least one RIM signing key.
