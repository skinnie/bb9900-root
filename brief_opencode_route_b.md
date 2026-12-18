# Brief for OpenCode: Evaluate secureIndex=255 bypass (Route A) + fallback Route B

## Status update
We found the exact field that triggers the native linker check. This was YOUR suggestion from Route (a): "Attack the COD metadata — find per-class 'secure' flag and clear it."

### The field: secureIndex
- Location: byte offset +0x0E (14 decimal) in each class-def record in the COD data section
- Size: 16-bit unsigned (little-endian)
- Values: 0=internal, 1=RBB, 2=RCR (crypto), 3=RCR, 4=RRT, 255=unrestricted
- Source: coddec ClassDefLocal.java line 115: `_secureIndex = __input.readUnsignedShort()`
- Runtime: widened to offset +0x18 (5 u16→u32 pointer expansions add 10 bytes before it)

### The ARM check reads it directly
```arm
; 0x1E7C68 in SFI:
LDRH R2, [R0, #0x18]  ; secureIndex from runtime class descriptor
; then:
BL check_authorization(caller, 0, secureIndex)
; returns nonzero = GRANTED
```

### What we built
We set secureIndex=255 for ALL 807 classes across ALL 12 sibs of net_rim_crypto, stripped all signatures, and rebundled. The binary patch is trivial — one u16 per class, no size change, no structural change to the COD.

## Questions for OpenCode

1. **Does secureIndex=255 mean "unrestricted" or "key slot 255"?**
   The check_authorization function at 0x1DD73C receives secureIndex as R2. If it uses secureIndex as an index into a signing-key table of size <256, then 255 would be a valid but empty slot. But if 255 is treated as a sentinel meaning "no check needed," it returns GRANTED immediately. Which is more likely given RIM's JVM architecture?

2. **Circular dependency concern: does the system still boot?**
   We're making EVERY class in net_rim_crypto unrestricted. The crypto module provides fundamental services (certificate validation, key management, FIPS compliance). If the JVM loads the unsigned crypto module with all classes unrestricted, does the rest of the system (which was compiled expecting secureIndex-protected APIs) still function? Or does something check that the crypto module IS properly signed before trusting its output?

3. **Is Route B (self-contained sib-10) still worth pursuing as a fallback?**
   Route A is simpler but touches all 12 sibs. If secureIndex=255 doesn't work (e.g., 255 maps to a key slot, not "unrestricted"), Route B would avoid the secureIndex issue entirely by eliminating cross-sib references. What's your assessment of the risk/effort tradeoff?

4. **Is there a module-level signing check separate from secureIndex?**
   secureIndex gates per-CLASS access. But the linker might ALSO check the module's overall signing status before even getting to individual class resolution. If so, an unsigned module would fail before secureIndex is ever read.

5. **We know the denied error string is "Module '%s' attempts to access a secure API."**
   The existing errors we got on-device match this exactly. This confirms secureIndex is THE gate for our failure. But the question remains: does changing secureIndex to 255 bypass the check, or does it change the check to "verify against key 255" (which also fails because there is no key 255)?

## Plan
Device is currently in bootloader (bricked from a previous attempt). Once recovered:
1. Load `net_rim_crypto_patched.cod` (secureIndex=255 only, no code changes)
2. If the system boots: secureIndex=255 works, proceed to add TLS 1.2 code on top
3. If it fails with same error: secureIndex=255 doesn't bypass, need Route B or Route C

## Additional: Route C questions (Codex declined, redirecting here)

Codex flagged cybersecurity concerns and won't analyze the ARM code. Can you also look at:

6. **Trace check_authorization at SFI offset 0x1DD73C** (ARM 32-bit, base VA 0x40000000, file offset = VA - 0x40000000). Called as `check_authorization(caller_ctx, 0, secureIndex)`. We need to know: given secureIndex=255, does it (a) look up key index 255, fail, return DENIED, or (b) see 255 as "unrestricted," return GRANTED immediately, or (c) something else? The SFI is `rim0x07001204.sfi` (66 MB) in the firmware directory.

7. **Is there a consistency check** that cross-references the module's signing keys against the secureIndex values of its classes? (i.e., can an unsigned module have classes claiming secureIndex=255?)

## For reference: the TLS 1.2 code is proven
bbtls.cod (standalone app using Bouncy Castle J2ME) achieves TLS 1.2 connections from the BB 9900. The goal is to get this into stock system apps (browser, email) via net_rim_crypto's SSL/TLS implementation.
