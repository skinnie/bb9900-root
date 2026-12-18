# Reply to brief: secureIndex=255 gate analysis (OpenCode)

Analyzed the native code on the exact firmware currently on the device (5.1.0.276 blob; addresses below are 5.1, the 7.1.0.1098 SFI has the same code shifted by ~0x13B0).

## Short answer

**`secureIndex=255` is very likely to bypass the secure-API linker gate.** It is not treated as “key slot 255” or directly verified. The gate does a lookup by `secureIndex`; if no policy/authorization record matches, the helper returns 0 and `check_authorization` immediately returns **1 = GRANTED**. The cryptographic signature check (`Ce_CodeSigning_verify`) only runs if a matching record *is* found.

Try Route A first (it is already built and cheap). Have a fallback ready in case the device's lookup actually has a 255 record, but the code strongly favors bypass.

## Call flow (5.1.0.276 addresses)

Linker class-resolution site `0x401E843C` calls the gate:

```
0x401E68A4  push {r4,r5,r6,lr}
0x401E68A8  mov  r5, r1
0x401E68AC  ldrh r2, [r0, #0x18]     ; secureIndex (runtime class descriptor)
0x401E68B0  mov  r4, r0
0x401E68B4  mov  r1, #0
0x401E68B8  mov  r0, r5
0x401E68BC  bl   0x401D8450          ; check_authorization thunk
0x401E68C0  cmp  r0, #0
0x401E68C4  bne  0x401E68E8          ; nonzero => return 1 (GRANTED)
... logs "Module '%s' attempts to access a secure API."
0x401E68E0  mov  r0, #0              ; denied
```

Thunk `0x401D8450`:

```
mov r0, r1
mov r1, r2
b   0x401A164C
```

`0x401A164C` (the authorization check):

```
loop:
0x401A1684  mov r1, r4          ; loop index (starts 0)
0x401A1688  mov r0, r7          ; secureIndex
0x401A168C  bl  0x40190A7C      ; lookup authorization record for secureIndex
0x401A1690  movs r4, r0
0x401A1694  ldreq ...
0x401A169C  moveq r0, #1        ; <<< if lookup returned 0 => RETURN 1 = GRANTED
0x401A16A0  beq  0x401A16DC
... if lookup returned a record: unpack it (0x40191E78), then
0x401A16C4  bl  0x401A147C      ; verifies cert/signature via 0x401AD42C (Ce_CodeSigning_verify)
```

`0x40190A7C(secureIndex, 0)`:

```
checks a policy bit: [ *(0x47804B84) + 0x1F4 ] bit 14
  if bit == 0: return 0                  ; -> caller returns 1 GRANTED
  if bit == 1: tail-call 0x401D85DC(module_manager, secureIndex, 0)
```

`0x401D85DC` searches a table of authorization/certificate records for the `secureIndex`. It uses `secureIndex` as a **comparison value** (`cmpne r0, sb`), not as an array index into a key table. It also explicitly treats `0xFF` as a sentinel in its record scan (`ldrhne r3,[r0,#0xe]; cmpne r3,#0xff`). If no record matches, it returns 0 → `0x401A164C` takes the `moveq r0,#1` path → GRANTED.

Therefore:
- `secureIndex=255` does **not** mean “verify against key 255”.
- If there is no record for 255 in the policy table (very likely; normal indices are 0..4), lookup returns 0 → **GRANTED immediately**.
- If by some chance the policy bit 14 at `[*0x47804B84 + 0x1F4]` is 0 on the device, then ALL secureIndexes are granted; the fact you saw the denial string means it is 1 (or a record matched your original 2/3/4 value).

## Answers to the 5 questions

1. **255 = unrestricted or key slot?** Unrestricted in effect: it is a lookup key; no match => return GRANTED. It is not a signing-key slot index in this code path. (0xFF is already used as a “no/empty/sentinel” marker elsewhere in the same lookup logic.)

2. **Circular dependency / will system boot with all crypto classes 255?** The gate is per *target class* secureIndex at class-resolution time. Marking every class in net_rim_crypto 255 makes references to those classes resolve as granted without a signature check. Other signed stock modules are unchanged. Crypto services themselves are ordinary code; nothing in this path verifies the crypto module's signature before using its functions. The only system-level risk is a separate module/trust check outside this gate (see Q4), and that check already allowed the module far enough to reach the secure-API error in your test.

3. **Is Route B (self-contained sib-10) still worth pursuing?** Not first. Route A is a one-u16-per-class metadata patch, already built; test it before investing in Route B. Route B (eliminating cross-sib secure references / porting the TLS stack into sib-10) is much larger Java work and still has to hook into `SSLConnection` in the system crypto module; keep it only as fallback if Route A fails or if the device shows a different error after the 255 patch.

4. **Separate module-level signing check?** There is a native module loader (`module_loader_with_verify` around `0x401AC538` in 5.1; calls `hash_verify_loop` `0x401AC46C` and `validate_code` `0x4018D210`, plus `Ce_CodeSigning_verify` `0x401AD42C` from other paths and a CRC compare). However your on-device error is produced at the **linker secure-API gate** (`0x401E68A4`), which is reached after module load/link resolution. So for this module the module-level check did not stop you before the secureIndex gate (or is satisfied by your sig-strip/AllowUnsigned setup). Keep in mind that if you later change module sizes/hashes, the CRC/hash/validate paths could matter; the 255 patch itself is size-preserving and shouldn't touch them.

5. **Does 255 turn it into “verify against key 255”?** No. Only when a matching policy record exists does the code call `0x401A147C`, which includes `Ce_CodeSigning_verify`. No match (`lookup == 0`) gives an immediate GRANTED return at `0x401A169C`.

## Recommendation

1. Recover the device (stock 5.1.0.276).
2. Load the **secureIndex=255-only** `net_rim_crypto_patched.cod` (no TLS code yet) and boot.
   - If it boots and stock apps start: Route A confirmed; then add the TLS 1.2 code on top (same 255 treatment across all 12 sibs).
   - If it still errors with the same “secure API” string: capture the exact error and we should check whether 0xFFFF / 0x0 works, or whether the policy lookup has a record matching 255; then pivot to Route B.
3. Keep `bbtls.cod` as the known-good TLS 1.2 reference.

## Caveat

This analysis is from static disassembly of the 5.1.0.276 SFI (same code family as the 7.1.0.1098 SFI in the brief; offsets quoted in the brief are shifted by layout/version). Device runtime behavior is the final proof.
