# Reply: Flash-patch (TOCTOU) viability analysis — OpenCode

**Bottom line: the TOCTOU assumption is wrong. The JVM re-verifies the module's own code/hashes/signature from the COD bytes whenever the module is loaded (including every boot); there is no persistent "was verified at install time" flag to ride.** With stock native code (SFI unpatched), overwriting the code bytes in flash while leaving the stock signature produces a hash/signature mismatch and the module is rejected at load, before the linker secureIndex / native-method gates are reached. And patching the SFI native verifier is rejected by the boot chain (proven on hardware — `CONCLUSIONS_2026-12-18.md`).

Addresses below are from the exact 5.1.0.276 SFI on the device (7.1.0.1098 has the same functions shifted by roughly `+0x13B0`).

## Answers to the 6 questions

### 1. Does the JVM linker re-verify module signatures at boot?
**Yes.** The native module loader (`module_loader_with_verify`, VA `0x401AC538` in 5.1) is the routine that loads a COD; it:
- compares the COD's CRC fields (`no CRC` / `good CRC` / `bad CRC` paths),
- calls `hash_verify_loop` (`0x401AC46C`),
- calls `validate_code` (`0x4018D210`),
- and the signature checks run through `Ce_CodeSigning_verify` (`0x401AD42C`).

These are native JVM/SFI functions and run **every time a module is loaded**, not just at install. Event log evidence from the live device confirms per-load checks: `CMM: bbtls(...) no sig from 0x545252` / `no sig from 0x33` messages from `Ce_CodeSigning_verify` appear at boot/app load, not only when bjavaloader installs.

The verification cache (`ctx+0x78..0x84` = last module/key fields, `ctx+0x108/0x10c` bitmasks) is **RAM state** created by the running JVM; it is not a flash-persistent per-module “verified” marker. Reboot rebuilds it from the COD files on the filesystem.

So after raw-patching stock `net_rim_crypto` code in flash and rebooting, the loader hashes the modified code and finds it does not match the stock signed hashes (`module hash failure` / hash verify failure) → rejected. Gate 2/3 never run.

### 2. Flash-level integrity / CRC / hash tables
- The COD container itself contains its own CRC/hash/signature records. Changing code/data without valid replacements breaks the COD-internal integrity before any external structure matters.
- There is no evidence of a separate OS-level raw-flash hash table over the Java module store (the SFI's BootROM-verified hash table covers the SFI/native image blocks `0x179..0x597`, not Java COD files). But that is irrelevant because the JVM re-verifies each COD.
- Raw LDR writes also bypass the filesystem/FTL layer; they can corrupt filesystem metadata or entire 64 KiB blocks, and a COD file is not a raw block-aligned object.
- BootROM-level SFI integrity check is real: our verified in-flash patch of 4 native functions (`0x4018D210`, `0x401AC46C`, `0x401AD42C`, `0x401E68E0`; post-write DC CRCs confirmed) caused a red-LED boot failure. So native SFI patches are not a route either.

### 3. Module metadata in flash — persistent authorized flag?
No persistent per-module “authorized” flag is used for the crypto check. Module-level authorization is derived from the actual COD bytes (CRC + hashes + signature records) at load time by `module_loader_with_verify` / `Ce_CodeSigning_verify`. The only persistent global config item related to signing is NVS property `0x32` (“JVM secure”), which gates the **unsigned-module acceptance branch** in `Ce_CodeSigning_verify`; it is not a per-module authorization marker and setting it requires NVS write access (another problem).

### 4. Signature blocks in flash — leaving them intact?
The signature records live in the COD container alongside the code/data (RIMOS-ECC/RSA trailer records; ~0xbc bytes each, tags `B5A60BFD`, `C6B71C0E`, `D7C82D1F`, etc.). They are **not merely a signed/unsigned flag**: the verifier re-hashes the actual code/data bytes and checks them against the signed hash/digest chain (`hash_verify_loop` → `verify_one_hash` → `core_verify`, then `Ce_CodeSigning_verify`). Keeping the signature block while changing code produces a hash mismatch (your bjavaloader error 0x6f on modified-but-original-signed CODs is the same check). You cannot update the signature without RIM's private key.

Note: stripping the signatures entirely and replacing with 0xFF can land in the signed-check acceptance path in some places, but then the linker secureIndex/native-method gates and/or the module signature check still reject unsigned modules on stock firmware (unless NVS secure flag is cleared or native verifier is patched).

### 5. Flash write granularity
- LDRAppend writes/erases in **64 KiB blocks**: each block payload is 5 FD frames = `16364*4 + 80 = 65536` bytes; `DC(block,1,0)` CRCs exactly 64 KiB. Erase is an EE command per block (`mode=2` does actual erase; `mode=3` skips erase after a prior bulk erase), and `C0` commit works in 8-block / 512 KiB groups. Our verified CRC checks prove this.
- LDRAppend also has a **block-range/partition check** (e.g., `DC(0x6B)` was rejected with `0xCE/0x03`; allowed region is the OS/SFI image range). It is not an unrestricted raw NAND writer.
- The Java COD store is a filesystem partition, not raw 64 KiB module blocks; file-level writing (DFTP `/system` works) is the natural way to replace a COD, but that does not bypass Gate 1.

### 6. Other integrity mechanisms
- Native JVM module loader: CRC check, `hash_verify_loop`, `validate_code`, `Ce_CodeSigning_verify`; all in SFI.
- Native-method gate (`Module '%s' may not call a native method`) and secure-API gate (`0x401E68A4`, `Module '%s' attempts to access a secure API.`), both RE'd.
- BootROM/boot-chain SFI signature/hash verification (hardware-verified rejection).
- Potential NV “Device Under Attack” wipe flag on injection attempts (mentioned in prior notes) — worth avoiding triggering.
- Filesystem/FTL integrity: raw block overwrite bypassing the filesystem can lose/corrupt module store metadata; filesystem operations via DFTP are safer but still subject to Gate 1 at load.

## Why the TOCTOU plan fails specifically

The plan assumes Gate 1 is a load/install-time event whose result is stored persistently. It is not. Gate 1 is executed by the native module loader whenever a module is loaded, using the current COD bytes. After raw flash patch + reboot, the module loader reads the patched COD, recomputes hashes/CRC, sees the mismatch against the untouched signature/hash records, and rejects the module before class linking.

## What would actually be needed

1. Disable/neutralize the native module verifier in SFI (we patched `hash_verify_loop`, `validate_code`, `Ce_CodeSigning_verify` via LDR — confirmed in flash via DC — but the boot chain rejects the modified SFI; boot wall as documented).
2. Find a valid signed module with the same hash — cryptographically infeasible (SHA/RSA/ECC).
3. Break the 2014 PSIRT bootloader flaw or find another way to disable verification (requires BootROM/OSBL exploit / signed loader etc.).
4. For TLS 1.2 specifically without native verifier: the secureIndex route (Route A) or self-contained sib (Route B) on top of whatever currently works (unsigned module acceptance under `AllowUnsigned` / IT policy), since those target the linker/native gates rather than the WOULD-BE-modified system COD.
