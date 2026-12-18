# OpenCode: Flash-patch viability analysis

## Context

We're reverse-engineering the BB 9900 (BBOS 7.1/5.1) module security model to understand whether modified Java code can run on the device. This is a personal research device — no network, no users, just firmware RE.

We've now **verified on real hardware** three security gates that prevent running modified Java system modules:

### Gate 1: Load-time signature verification
When bjavaloader sends a module to the device, the device performs cryptographic signature verification. A module whose code/data was modified but retains the original signatures is **rejected with error 0x6f** (hash mismatch). Only stock (unmodified) or fully stripped (unsigned) modules are accepted.

### Gate 2: Linker secureIndex check at boot
At boot, the JVM linker checks cross-module references. When module A references a class in module B, the linker reads the class's `secureIndex` field (at class-def offset +0x0E). If secureIndex is 1–4 (controlled), the linker checks whether module A is authorized. Unsigned modules are **not authorized** → VerifyError.

Key finding: the check is on the **referenced** class's secureIndex (in the target module), not the caller's. We proved this by patching net_rim_crypto's own classes to secureIndex=255 — the error persisted because SymmetricCryptoToken lives in **net_rim_cldc** with secureIndex=3.

### Gate 3: Native method authorization
Unsigned modules cannot call native methods. When we loaded a stripped net_rim_cldc, the linker produced: `'net_rim_cldc' may not call a native method` → VerifyError.

## The proposed approach: flash patching after load

The idea is a TOCTOU (time-of-check/time-of-use) approach:

1. Load the **stock signed** net_rim_crypto via bjavaloader (passes Gate 1 — load-time crypto check)
2. The module is stored in flash
3. Using the LDR write/erase/commit protocol via the Bypass channel (which we fully control — proven), **overwrite the module's code bytes in flash** with our modified TLS 1.2 implementation
4. On next reboot, the linker reads from flash — if it doesn't re-verify signatures, it sees the module as "signed/authorized" (from the load-time verification) and passes Gates 2 and 3

## Questions for you

Please analyze why this approach **might NOT work**. Specifically:

1. **Does the JVM linker re-verify module signatures at boot?** The linker clearly checks secureIndex and native-method authorization. But does it also re-hash the module content and verify against signatures? Or does it rely on a metadata flag (e.g., "this module was verified at load time")?

2. **Flash layout integrity**: Is there a CRC, hash table, or other integrity check on the flash content that would detect our modifications? The LDR write protocol writes raw bytes — if there's a separate integrity structure (like a flash-level hash table maintained by the OS), our writes would create an inconsistency.

3. **Module metadata in flash**: When a signed module is stored in flash, is the "authorized" status stored as separate metadata alongside the module binary? Or is authorization derived from the actual signature bytes in the module at link time?

4. **Signature blocks in flash**: Are the signature blocks (SHA-1/SHA-256/SHA-512/ECC, ~680 bytes per sib) stored alongside the module code in flash? If so, does the linker read them at boot to determine authorization level? If we overwrite only the code/data sections but leave the signature blocks intact, would the linker still see the module as signed?

5. **Flash write granularity**: The LDR protocol works with erase blocks. If we need to erase an entire block to modify a few bytes, we might destroy adjacent module data. What's the typical flash block size on the 9900's NAND?

6. **Any other integrity mechanisms** we should know about — e.g., does the BootROM hash the entire Java module flash region (not just the SFI)?

The SFI files are at:
- Stock: `firmware/UMTS/rim0x07001204.sfi` (69 MB)
- The check_secure_api function is around SFI offset 0x1E7CB8 (error string location)
- The "cannot reference" message is at SFI offset 0x1A1E66

The CONCLUSIONS_2026-12-18.md in this directory has our prior SFI analysis including the BootROM hash enforcement proof.
