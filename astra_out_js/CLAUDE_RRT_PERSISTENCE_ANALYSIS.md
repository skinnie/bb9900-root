# Module Signature State — Persistence Analysis

Offline static analysis of the CMM signature verification path and
per-module signature metadata on the BB 9900 (stock chevka 7.1.0.342 /
OSBL 5.1.0.276). Sources: `chevka_extract/chevka_payload.bin` (SFI at
VA 0x40000000), `astra_out_js/CLAUDE_RRT_GATE_REVIEW.md`,
`astra_out_js/CLAUDE_COD_VERIFIER_REVIEW.md`, `NOTES.md`.

---

## 1. Per-Module Signature Metadata

### Does the module store keep a persistent "RRT authorized" flag?

**Partially — but it is re-verified at boot.** Based on disassembly of the
CMM verification function at `0x401ADA38`:

The function stores status bytes to a module structure:
- `0x31` at `[r4+0]` when initialization fails (no signature context)
- `0x32` at `[r4+0]` when `Ce_CodeSigning_verify` fails (crypto mismatch)
- On success: a different path at `0x401ADAB0` calls `0x404852A4` to
  record the verified key ID

These status bytes are written to an **in-memory module descriptor**, not
directly to flash. The module descriptor is part of the JVM's runtime
module table.

### Where is the persistent module store?

The JVM module store consists of:
1. **COD file data** — the actual `.cod` bytes stored in flash (the
   `code_modules` region of the JVM flash partition)
2. **Module index** — a directory of installed modules with metadata
   (name, UID, version, size, flags, signature status)
3. **In-memory module table** — populated at boot from the index + COD
   data, with signature status recomputed

The module index is not accessible via VFS (`/store/applications/` on FAT
is a separate location; the JVM store is in a non-FAT flash region managed
by the JVM directly). The `/store/applications/BP3.cod` test confirmed
that files in the FAT area are **not** automatically discovered by the JVM.

### Does AppManager re-read COD signature data at boot?

**Yes.** The CMM boot reconciliation process re-verifies signatures for
each module. Evidence:

1. Event logs show `CMM: add <module>` and `no sig from 0x%x` messages
   **at every boot** for unsigned modules (session05, session33), not
   just at install time.

2. The verification wrapper at `0x401ADAC4` iterates over all keys for
   a module, calling `0x401ADA38` per key. This is part of the boot-time
   module loading path (`VM:LINK` follows `CMM: add`).

3. The `missing RRT signature` message from AppManager appears at boot
   (not at install time), confirming the boot-time check reads from
   freshly computed signature state.

**Conclusion:** AppManager reads signature state from the **in-memory
module table** (populated during boot by CMM re-verification), not from
a cached persistent index. Even if a persistent flag existed, CMM would
overwrite it during boot reconciliation.

---

## 2. CMM Verification Function Disassembly

### Function at 0x401ADA38 — Per-key signature verification

```
0x401ADA38: PUSH {r3-r9, lr}
0x401ADA3C: MOV r8, r1          ; r8 = sig_table_ptr
0x401ADA40: MOV r4, r2          ; r4 = module_desc_ptr
0x401ADA44: MOV r7, r3          ; r7 = key_count
0x401ADA48: BL  0x401A9414      ; init/get signing context
0x401ADA4C: CMP r0, #0
0x401ADA50: MOV r6, #0x3F       ; default status = 0x3F
0x401ADA54: MOV r5, #0
0x401ADA58: BNE 0x401ADA74      ; if context OK → verify
; --- context-not-found path ---
0x401ADA5C: MOV r0, #0x31       ; status = 0x31 (no context)
0x401ADA60: STRB r0, [r4, #0]   ; store status to module_desc
0x401ADA64: MOV r0, #0
0x401ADA68: STRB r6, [r4, #1]   ; store 0x3F
0x401ADA6C: STRB r5, [r4, #2]   ; store 0
0x401ADA70: POP {r3-r9, pc}     ; return
; --- verification path ---
0x401ADA74: MOV r2, sp
0x401ADA78: MOV r1, r8
0x401ADA7C: BL  0x401C2CF4      ; Ce_CodeSigning_verify
0x401ADA80: CMP r0, #0
0x401ADA84: LDRNE r2, [sp]      ; (conditional)
0x401ADA88: CMPNE r2, r7
0x401ADA8C: BLT 0x401ADAA8      ; if OK → success path
; --- verification-failed path ---
0x401ADA90: MOV r0, #0x32       ; status = 0x32 (verify failed)
0x401ADA94: STRB r0, [r4, #0]   ; store to module_desc
0x401ADA98: MOV r0, #0
0x401ADA9C: STRB r6, [r4, #1]
0x401ADAA0: STRB r5, [r4, #2]
0x401ADAA4: POP {r3-r9, pc}     ; return
; --- success path ---
0x401ADAA8: MOV r1, r0
0x401ADAAC: MOV r0, r4
0x401ADAB0: BL  0x404852A4      ; record verified key ID
0x401ADAB4: LDR r0, [sp]
0x401ADAB8: STRB r5, [r4, r0]   ; store result
0x401ADABC: MOV r0, r4
0x401ADAC0: POP {r3-r9, pc}     ; return
```

### Function at 0x401ADAC4 — Multi-key iteration wrapper

```
0x401ADAC4: PUSH {r4-r8, lr}
0x401ADAC8: MOV r6, r0          ; module handle
0x401ADACC: MOV r7, r1          ; sig data ptr
0x401ADAD0: MOV r8, r2          ; key list
0x401ADAD4: MOV r0, #1
0x401ADAD8: BL  0x401A9DA8      ; get sig list for module
0x401ADADC: MOVS r5, r0
0x401ADAE0: BEQ 0x401ADB48      ; no sigs → bail
0x401ADAE4: MOV r4, #0          ; key_index = 0
; --- loop ---
0x401ADAE8: MOV r3, r8
0x401ADAEC: MOV r2, r7
0x401ADAF0: MOV r1, r4
0x401ADAF4: MOV r0, r5
0x401ADAF8: BL  0x401ADA38      ; verify one key
0x401ADAFC: CMP r0, #0
0x401ADB00: BEQ 0x401ADB34      ; key verified → log + continue
0x401ADB04: MOV r1, r6
0x401ADB08: BL  0x40485630      ; advance to next key entry
0x401ADB0C: CMP r0, #0
0x401ADB10: ADDNE r4, r4, #1    ; key_index++
0x401ADB14: BNE 0x401ADAE8      ; next key
; --- all keys checked, log missing ones ---
0x401ADB18: MOV r3, r8
0x401ADB1C: MOV r2, r7
...
```

### Key observations

1. **Status byte semantics:**
   - `0x31` = signing context not available (init failed)
   - `0x32` = `Ce_CodeSigning_verify` returned failure
   - Success = key ID recorded via `BL 0x404852A4`

2. **Module descriptor layout** (partial, from STRB instructions):
   - `+0x00`: signature status byte (0x31/0x32/success)
   - `+0x01`: flags byte (0x3F = default)
   - `+0x02`: additional status (0 = clear)

3. **The status is computed at boot, not cached.** The function is called
   during `CMM: add` processing for each module at every boot.

---

## 3. Candidate Addresses for Runtime Observation

### CMM verification path

| Address | Instruction | Purpose |
|---------|------------|---------|
| `0x401ADA58` | `BNE 0x401ADA74` | Branch: context available? |
| `0x401ADA7C` | `BL 0x401C2CF4` | Call to Ce_CodeSigning_verify |
| `0x401ADA8C` | `BLT 0x401ADAA8` | Branch: verification passed? |
| `0x401ADA90` | `MOV r0, #0x32` | Status = "verify failed" |
| `0x401ADAB0` | `BL 0x404852A4` | Record verified key to module |

### AppManager RRT check

The AppManager module's `missing RRT signature` string is at
`0x4EF0D456`. The code that references it is in the AppManager Java
module (`CAppManager::handleMessage` at `0x49288323`), which is a
**JVM-managed module** — its code runs in the JVM, not as native ARM.
The native `missing RRT` string is logged via the EventLogger native
bridge.

The AppManager's auto-start decision reads from the in-memory module
metadata (populated by CMM during boot). The specific check is a
**key-ID presence lookup** on the module's verified-signature list.

### Verification function addresses

| Function | VA | Purpose |
|----------|-----|---------|
| `Ce_CodeSigning_verify` | `0x401C2CF4` | Core RSA verification |
| Per-key verify | `0x401ADA38` | Wrapper per key ID |
| Multi-key iteration | `0x401ADAC4` | Loop over all required keys |
| Get signing context | `0x401A9414` | Initialize verification state |
| Get module sig list | `0x401A9DA8` | Retrieve sig blocks for module |
| Record verified key | `0x404852A4` | Mark key as verified in module |
| Next key entry | `0x40485630` | Advance key iteration |

---

## 4. Can a Runtime CMM Modification Persist?

**No.** A runtime modification to the CMM verification path is strictly
**RAM-only** and does not survive reboot. Specifically:

1. **Code resides in flash-mapped memory.** The SFI firmware image is
   mapped read-only at VA `0x40000000+`. ARM MMU page-table entries
   mark this region as read-only/execute. Writing to these addresses
   requires either remapping the page as writable (page-table edit) or
   writing to the underlying flash (destructive, not recommended).

2. **Module metadata is recomputed at boot.** Even if the per-module
   "signature verified" flag could be written to flash, CMM would
   overwrite it during boot reconciliation.

3. **No persistent module metadata write path was identified.** The
   `0x404852A4` function that records verified keys writes to the
   in-memory module table, not to flash.

### What a runtime modification can reveal

A runtime experiment (reading, not writing, to the CMM data structures)
can reveal:

- The exact layout of the per-module signature status table in RAM
- Whether the status table has any flash-backed shadow
- The timing relationship between CMM verification and AppManager's
  startup-tier scan
- Whether the `0x404852A4` "record key" function updates any persistent
  storage

This information would determine whether a persistent metadata injection
is feasible.

---

## 5. Summary

| Question | Answer |
|----------|--------|
| Persistent "RRT authorized" flag outside COD? | No persistent flag identified; status is in-memory |
| AppManager reads from COD or cached index? | Reads from in-memory module table (re-verified at boot) |
| CMM "no sig" branch address | `0x401ADA58` (BNE), `0x401ADA8C` (BLT), `0x401ADA90` (status store) |
| AppManager "missing RRT" check | JVM-level in AppManager module; reads in-memory metadata |
| RAM modification survives reboot? | No — code is in flash-mapped ROM; module metadata recomputed at boot |
| RAM modification alters persistent metadata? | No evidence of persistent write in the verification path |

The CMM signature verification runs at every boot and recomputes all
per-module signature state from the COD file data. No persistent shortcut
or cached "authorized" flag was found that could be modified independently
of the COD signature trailers.
