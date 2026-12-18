# BB 9900 Secure API Gate — Full RE

## Summary

The JVM native linker gate that blocks unsigned modules from accessing
signed-module classes has been fully decoded. **The firmware verifies actual
RSA crypto**, not just key ID presence. Forged signatures will NOT work.

The viable bypass is **stripping ALL referenced sibs** so target classes load
without signing key IDs (key_id=0 → lookup returns NULL → PASS).

## Gate Function Chain

### 1. Gate entry — 0x401E7C60 (72 bytes)

```
gate(r0=class_struct, r1=module_handle):
  PUSH {r4,r5,r6,lr}
  MOV  r5, r1                    ; save module handle
  LDRH r2, [r0, #0x18]           ; <<< KEY: signing key ID from target class
  MOV  r4, r0                    ; save class struct
  MOV  r1, #0
  MOV  r0, r5                    ; r0 = module handle
  BL   0x401D973C                ; dispatch(module, 0, key_id)
  CMP  r0, #0
  BNE  pass                      ; nonzero → authorized
  ; FAIL PATH:
  MOV  r0, r4
  BL   0x401E00C4                ; get_module_name(class_struct)
  MOV  r2, r0                    ; module name as format arg
  ADR  r1, "Module '%s' attempts to access a secure API. VerifyError"
  MOV  r0, r5
  BL   0x401CF9F0                ; log_error
  MOV  r0, #0                    ; return 0 (FAIL)
  POP  {r4,r5,r6,pc}
pass:
  MOV  r0, #1                    ; return 1 (SUCCESS)
  POP  {r4,r5,r6,pc}
```

**LDRH r2, [r0, #0x18]** loads the signing key ID from the TARGET class's
runtime structure at offset 0x18. This is the class being accessed, not the
accessor.

Only ONE caller in the entire firmware: 0x401E97F8 (inside the linker's
cross-module reference resolution loop).

### 2. Trampoline — 0x401D973C

```
MOV r0, r1          ; r0 = 0
MOV r1, r2          ; r1 = key_id
B   0x401A1ED8      ; tail call → auth_check(0, key_id)
```

Drops the module handle, passes (0, key_id) to the auth checker.

### 3. Authorization check — 0x401A1ED8

```
auth_check(r0=0, r1=key_id):
  ; stack canary setup
  r8 = 0, r7 = key_id
  
  BL 0x40191150(key_id, 0)       ; look up key in signing key table
  MOVS r4, r0                    ; r4 = entry pointer
  BEQ  → return 1 (PASS)         ; <<< NULL = KEY NOT IN TABLE → AUTHORIZED
  
  ; Key found — iterate entries:
  loop:
    extract entry data → stack
    BL 0x401A1D08(0, &entry_data)  ; verify signature
    CMP r0, #0
    BNE loop                       ; nonzero = keep checking
    ; zero = FAIL:
    return 0
```

**Critical logic: if key_id is NOT in the firmware's signing key table,
the lookup returns NULL and access is GRANTED unconditionally.**

If key_id IS found, it iterates all entries and calls the crypto verifier.

### 4. Crypto verifier — 0x401A1D08

```
verify_entry(r0=0, r1=&entry_data):
  r5 = entry_data[8]  (signature data pointer)
  r8 = entry_data[4]  (hash/module ref)
  r9 = entry_data[12] (key size)
  
  if r5 == 0: return 0  (no sig data)
  
  BL 0x401AFE60(sig_data, key_size)     ; extract something
  r10 = result
  
  BL 0x401AFFA8(sig_data, key_size, &out_len, out_buf_128)
                                         ; extract 1024-bit RSA public key
  if fails: log "unable to find public key for module %d" → return 0
  
  BL 0x401ADCC8(0, hash, r10, pubkey)   ; Ce_CodeSigning_verify (RSA)
  if nonzero: return 1 (VERIFIED)
  else: log "module %d cannot reference %s" → return 0 (FAIL)
```

**CONFIRMED: Ce_CodeSigning_verify (0x401ADCC8) performs actual RSA signature
verification.** The public key is extracted from the firmware's key table
(128 bytes = 1024-bit RSA). The module's signature is verified against this
key. Forged/random signatures WILL NOT PASS.

## Key Addresses

| Address      | Function                    | Purpose                        |
|-------------|-----------------------------|--------------------------------|
| 0x401E7C60  | gate function               | Entry point, loads key_id      |
| 0x401E7CA4  | gate pass path              | MOV r0,#1; POP                 |
| 0x401E7CA0  | gate fail path              | MOV r0,#0; POP                 |
| 0x401E7CAC  | error string                | "Module '%s' attempts..."      |
| 0x401D973C  | trampoline                  | Drops module, passes key_id    |
| 0x401A1ED8  | auth_check                  | Key table lookup + loop        |
| 0x40191150  | key_lookup                  | Signing key table lookup       |
| 0x401A1D08  | verify_entry                | RSA crypto verification        |
| 0x401ADCC8  | Ce_CodeSigning_verify       | The actual RSA verifier        |
| 0x401AFFA8  | extract_pubkey              | Gets 1024-bit RSA public key   |
| 0x401AFE60  | extract_data                | Pre-verification data extract  |
| 0x401E00C4  | get_module_name             | Module name from struct        |
| 0x401CF9F0  | log_error                   | Error formatting + raise       |
| 0x401E97F8  | sole caller                 | In linker resolution loop      |

## The secureIndex Field

The halfword at runtime struct[+0x18] maps to the **secureIndex** field
in the COD class-def metadata at offset +0x0E. Each class-def has a u16
secureIndex value:

| secureIndex | Meaning                                      |
|-------------|----------------------------------------------|
| 0           | Requires RIM signing key 0 (highest security)|
| 1           | Requires RIM signing key 1                   |
| 2           | Requires RIM signing key 2                   |
| 3           | Requires RIM signing key 3                   |
| 4           | Requires RIM signing key 4                   |
| 255 (0xFF)  | **Unrestricted** — no signing key needed     |

The gate function loads this value via LDRH [r0, #0x18] and passes it to
the key table lookup at 0x40191150. When secureIndex=255, the lookup
returns NULL (255 is not a valid key index), and auth_check returns 1
(PASS) immediately — Ce_CodeSigning_verify is NEVER called.

**net_rim_crypto:** ALL 807 classes across 12 sibs have secureIndex 0, 1,
or 2. This is why unsigned modules can't reference them.

**net_rim_cldc:** 3,129 classes have secureIndex != 255.

## Bypass Strategy

### DEAD approaches:
- **Forged signatures**: Ce_CodeSigning_verify checks actual RSA crypto
- **AMSS firmware patch**: SBL verifies AMSS hash/signature (proven v2-v8)
- **Java bytecode patch**: Gate is native (iinvokenative), not bytecode

### BUILT AND READY TO TEST:

**secureIndex=255 bypass** — set all class-defs to unrestricted:

1. `crypto_patched/net_rim_crypto_patched.cod` — 12 sibs, all 807
   class-defs set to secureIndex=255, signatures stripped (no native
   methods in crypto → safe to strip)

2. `cldc_patched/net_rim_cldc_patched.cod` — 38 sibs, all 3,129
   non-255 class-defs set to 255, signatures KEPT (cldc has native
   methods that need RIMAPPSA2 key ID from sig blocks)

Tool: `clear_secure_index.py --batch <dir_in> <dir_out>`

**Why it works (confirmed by firmware RE):**
- secureIndex=255 → LDRH loads 0xFF → key_lookup(0xFF, 0) returns NULL
- auth_check sees NULL → returns 1 (PASS) without any crypto verification
- Pure data-only edit, zero bytecode changes, 3,936 class-defs total

## Test Procedure (after device recovery)

Stage 1: patched cldc only (sigs kept, safest)
Stage 2: add patched crypto (sigs stripped)
Stage 3: test bbtls referencing crypto classes

See COORD.md 10:30Z entry for full bjavaloader commands.
