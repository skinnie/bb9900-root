# Codex: BBOS module verification architecture question

## Background

We're studying the boot-time verification architecture of the BlackBerry OS 7.1 Java Virtual Machine on a personal BB 9900 research device. This is purely academic firmware analysis — understanding how the platform's security model works at an architectural level.

We've identified through static analysis and device testing that the BBOS JVM has a **two-phase module verification model**:

**Phase 1 — Load time** (when a module is installed via USB):
- Full cryptographic signature verification (SHA-1, SHA-256, SHA-512, ECC)
- Modules with invalid signatures (content modified but signatures retained) are rejected
- Modules with signatures completely removed ("unsigned") are accepted for storage

**Phase 2 — Link time** (at every boot, when the JVM links modules):
- Cross-module reference authorization check via `secureIndex` field (class-level metadata)
- Native method call authorization check (module-level)
- Both checks deny access for unsigned modules

## Architectural question

We're trying to understand the relationship between these two phases:

1. **Does Phase 2 (link-time) perform independent cryptographic verification of module signatures?** Or does it rely on metadata/flags set during Phase 1 (load-time), trusting that modules in flash have already been verified?

2. **How is module authorization status represented in flash?** When a signed module passes Phase 1 verification and is stored, is the "authorized/signed" status:
   - (a) Derived at link time by re-reading and re-verifying the actual signature bytes in the stored module binary?
   - (b) Stored as separate metadata (a flag or database entry) set during the Phase 1 verification?
   - (c) Inferred from the mere presence of signature blocks in the stored binary (without re-verifying their cryptographic validity)?

3. **Is there a flash-level integrity mechanism** (hash table, CRC, etc.) that protects the stored module content between Phase 1 and Phase 2? Or is the flash content trusted once written?

The SFI (native OS) contains the linker code. The check_secure_api function uses secureIndex to look up authorization records. The error messages are:
- "Module '%s' attempts to access a secure API" (secureIndex check failure)
- "'%s' may not call a native method" (native method authorization failure)

We're specifically interested in understanding whether the authorization lookup in check_secure_api reads the module's actual signature bytes from flash, or whether it reads a pre-computed authorization level from module metadata.

Any insights into the BBOS JVM's verification architecture would be very helpful for our understanding of the platform's security design.
