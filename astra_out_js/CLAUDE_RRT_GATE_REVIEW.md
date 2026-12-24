# RRT / Auto-Start Gate — Module-Loading Compatibility Review

Offline static analysis of the BB 9900 (stock chevka 7.1.0.342 / OSBL 5.1.0.276)
auto-start gate and the `missing RRT signature` decision path. Sources:
`chevka_extract/chevka_payload.bin` (SFI at VA 0x40000000),
`external_refs/Blackberry-9930-Research/notes/session05-code-signing-wall.md`,
`external_refs/Blackberry-9930-Research/notes/session33-jvm-linktime-secure-api-enforcement.md`,
`external_refs/Blackberry-9930-Research/notes/session34-jvm-runtime-access-control.md`,
`NOTES.md`, `bb9900_root.py`, `astra_out_js/CLAUDE_PERSISTENCE_SETTINGS.md`.

---

## 1. The Two-Phase Signature Gate

The auto-start decision is a **two-phase** process with distinct enforcement
points and consequences:

### Phase 1 — Load-time (CMM: Code Module Manager)

**When:** Module install via JavaLoader / OTA / module reconciliation.

**Function chain:**
- `module_loader_with_verify` @ VA `0x401AC538`
- `verifySigsBeforeLoad` @ VA `0x401ACEA0`
- `hash_verify_loop` @ VA `0x401AC46C`
- `Ce_CodeSigning_verify` @ VA `0x401AD42C`

**Firmware strings (at the CMM verification path):**
```
0x401AD97A: "%s Ce_CodeSigning_verify failed (keyid 0x%x mismatch)"
0x401AD9BC: "%s%s(%d) hash missing"
0x401AD9D4: "%s%s(%d) Ce_CodeSigning_verify failed"
0x401AD9FC: "%s%s(%d) no sig from 0x%x"
```

**Behavior:**
- If signatures are **present**: full RSA-1024 cryptographic verification is
  performed. Forged, zeroed, random, or hash-mismatched signatures produce
  error `0x6F` (NOT_SUPPORTED) and the module is **rejected** at the transport
  protocol level, never reaching the JVM.
- If signatures are **absent** (unsigned .cod): CMM logs `no sig from 0x%x`
  as a **warning** for each required key ID (0x33, 0x545252, etc.) and
  **allows the module to load**. The module enters the JVM store and links.

**Confirmed by device testing (NOTES.md):**

| Test case | Result |
|-----------|--------|
| No signatures at all | Accepted (warnings logged) |
| Zero-filled 128-byte sigs | Rejected 0x6F |
| Random 128-byte sigs | Rejected 0x6F |
| Real RSA sigs from another module (wrong hash) | Rejected 0x6F |

### Phase 2 — Boot-time (AppManager)

**When:** Each device boot, during startup-tier processing.

**Firmware strings (AppManager event-log format, `$\xd8` prefix):**
```
0x4EF0D43A: "$\xd8 missing RRI signature"
0x4EF0D456: "$\xd8 missing RRT signature"
0x4EF0D4CA: "$\xd8 tier "
0x4EF0D4D6: "$\xd8 tiers)"
```

These strings are in the AppManager module (`AppManager.cpp` confirmed at
`0x4928834E`). The AppManager iterates modules registered for auto-start
across startup tiers and performs a **key-ID presence check** on the module's
signature table.

**Observed event-log sequence (session05 / session33):**
```
CMM: add WSSBootTest(5004)
CMM: WSSBootTest(5004) no sig from 0x33           ← Phase 1 warning
VM:LINK WSSBootTest                                ← link succeeds
CMM: WSSBootTest(5004) no sig from 0x545252        ← Phase 1 warning
CMM: WSSBootTest(5004) no sig from 0x43505443      ← "CTPC" key
AppManager: module WSSBootTest missing RRT signature ← Phase 2 denial
```

The `0x545252` ("RRT" = RIM Runtime, stored little-endian as "TRR") key
presence is the **specific gate** that controls auto-start. The AppManager
checks whether the module's signature list includes an entry with key ID
`0x545252`. If not present → auto-start is denied.

---

## 2. Nature of the Check

The Phase 2 check is a **signature-table key-ID presence check**, not a
second cryptographic verification. By the time AppManager runs the
startup-tier scan, the module has already been admitted to the JVM store
(Phase 1 passed). AppManager reads the module's metadata/signature index
and checks for the presence of key `0x545252`.

Evidence:
- Unsigned modules link and persist in the module store across reboots
  (confirmed: BootProbe as module 158, uid=0x6B2A91ED)
- The AppManager string is logged at boot without any associated
  `Ce_CodeSigning_verify` call — only the presence check
- The `tier` string at `0x4EF0D4CA` is immediately adjacent to the
  `missing RRT signature` string, confirming they are in the same
  function (startup-tier iteration)

**Additional key IDs checked:**
- `0x33` — RIM internal master key (checked by CMM at load)
- `0x545252` — TRR/RRT: required for auto-start, system module status,
  controlled API access
- `0x424252` — BBR: checked at runtime for some protected operations
- `0x43505443` — "CTPC": checked at load, purpose unclear

---

## 3. Can Any Persistent Setting Bypass the Gate?

### 3a. NVS Property 0x32

Previously investigated as a potential bypass. The signing policy is
**hardware-fused**: the code-signing context struct at `0x4780463C` reads
the policy flag from hardware registers (confirmed in
`CLAUDE_PERSISTENCE_SETTINGS.md`). NVS property 0x32 is irrelevant on
this hardware — it may be a development flag that only affects non-fused
boards.

### 3b. IT Policy Record

Desktop database exploration (NOTES.md) shows the Policy database has
**0 records** on this consumer device. Even if an IT policy record were
injected, the auto-start gate checks the signature table, not the IT
policy.

### 3c. Property Table

Property key 21 (handle `0x00002dc3`) is labeled "JVM startup key" in the
live property table. This likely controls the JVM initialization sequence
but there is no evidence it affects the RRT presence check in AppManager.
The property is a 64-bit obfuscated hash key — its value and effect would
need live probing to determine.

### 3d. Module Metadata / Flags

The `.rapc` manifest flag `RIM-MIDlet-Flags-1: 1` (0x01 = run-on-startup)
sets the startup tier. The tier flag math is:
```
flags = (run_on_startup ? 0xE1 - ((2*tier)<<4) : 0) | (system_module ? 0x02 : 0)
```

The tier flag alone does NOT grant auto-start — the RRT check is
independent. Setting flag `0x03` (system module + run-on-startup) still
fails without RRT.

### 3e. AllowUnsigned / Third-Party Install Gate

A secondary CMM string at `0x40502431`:
```
"%s%s(%d) no sig from 0x33 or RBA or CTPC and 3rd party app install not allowed"
```

This reveals a **conditional** install path: if "3rd party app install" is
disabled, unsigned modules missing 0x33/RBA/CTPC are rejected entirely.
On the stock consumer device this flag defaults to **allow** (all unsigned
test modules installed successfully). This is an install-time gate, not an
auto-start gate — it does not affect RRT.

### Verdict

**No persistent data-only bypass exists** for the RRT auto-start gate.
The check requires a valid RSA-1024 signature with key ID `0x545252` in
the COD signature table. The cryptographic verification happens at load
time (Phase 1); AppManager's presence check (Phase 2) consults the
result.

---

## 4. Startup Tiers and Exemptions

### Tier structure

Modules declare startup tiers 0-7 via the flags byte. The AppManager
processes tiers sequentially at boot. The `tier` string at `0x4EF0D4CA`
and `tiers)` at `0x4EF0D4D6` confirm per-tier processing.

### Exempt categories

| Category | RRT required? | Evidence |
|----------|---------------|----------|
| Auto-start module (tier 0-7) | **Yes** | `missing RRT signature` for any tier |
| System module (flag 0x02) | **Yes** | session05: "unsigned modules are denied autostart, system-module status" |
| Library module | **No** | Libraries are loaded on-demand by referencing modules, not by AppManager |
| Resource module | **No** | Resource bundles (.rrc) are loaded by their parent |
| Manually-launched UI app (flag 0x00) | **No** | Works without any signatures (session05/NOTES.md) |

The RRT check applies to **all auto-start tiers** uniformly. No tier is
exempt. The only module types exempt are those that are not auto-started:
libraries, resources, and manually-launched applications.

### Additional enforcement layers (session33/34)

Even if a module could somehow pass the RRT gate, two additional layers
restrict unsigned modules:

1. **Link-time API access control** — the class linker refuses references
   to `secureIndex != 255` classes (CodeModuleManager=4,
   ApplicationManager=4, etc.) from unsigned modules → `VerifyError`

2. **Runtime member access control** — referenceable (secureIndex=255)
   classes have protected members that raise `IllegalArgumentException`
   when called by unsigned code

---

## 5. Key VAs and Payload Offsets

| Item | VA | SFI offset | Notes |
|------|-----|------------|-------|
| `Ce_CodeSigning_verify` | `0x401AD42C` | `0x001AD42C` | RSA signature verification entry |
| `verifySigsBeforeLoad` | `0x401ACEA0` | `0x001ACEA0` | Pre-load verification wrapper |
| `hash_verify_loop` | `0x401AC46C` | `0x001AC46C` | Hash iteration over module segments |
| `validate_code` | `0x4018D210` | `0x0018D210` | Code validation entry |
| `module_loader_with_verify` | `0x401AC538` | `0x001AC538` | Loader + verification combined |
| Linker secure-API gate | `0x401E68A4` | `0x001E68A4` | secureIndex check at link time |
| Code-signing context struct | `0x4780463C` | N/A (RAM) | Hardware-fused policy at `+0x70` |
| CMM "no sig from" string | `0x401AD9FC` | `0x001AD9FC` | `%s%s(%d) no sig from 0x%x` |
| CMM "verify failed" string | `0x401AD97A` | `0x001AD97A` | Crypto failure message |
| AppManager "missing RRT" | `0x4EF0D456` | `0x0EF0D456` | Auto-start denial message |
| AppManager "tier" | `0x4EF0D4CA` | `0x0EF0D4CA` | Startup tier log |
| AppManager code | `0x49288323+` | `0x09288323+` | `CAppManager::handleMessage` |
| "bootstrap module not signed" | `0x401D36B0` | `0x001D36B0` | Bootstrap module check |
| "3rd party not allowed" | `0x40502431` | `0x00502431` | AllowUnsigned conditional |

---

## 6. Data-Only Change Candidates

### 6a. Patch AppManager's key-ID check in RAM

If the AppManager's RRT check compares against the constant `0x545252`
(likely loaded via `MOVW r0, #0x5252; MOVT r0, #0x0054` or literal pool),
a kernel write to change this constant in the loaded module's .text could
make AppManager skip the check for all modules. This requires:

- Locating the comparison constant in the loaded AppManager module's RAM
- Writing via KGSL kernel R/W after the module is loaded but before the
  startup-tier scan completes
- **Timing constraint:** AppManager runs early in boot — the browser
  (our code-execution entry) loads much later

### 6b. Inject a fake signature record into the JVM module store

If the module store metadata for BootProbe includes a signature index,
writing a 0x545252 key-ID entry without valid crypto data could satisfy
AppManager's presence check. This requires:

- Locating the per-module signature index in the JVM store (flash or RAM)
- Understanding the signature index format beyond the .cod trailer
- Risk: may trigger Phase 1 re-verification at next boot reconciliation

### 6c. Patch CMM's signature-presence check

The function that logs `no sig from 0x%x` at `0x401AD9FC` is in the same
code path that sets the per-module "has key X" flag. If the branch that
sets "signature absent" can be NOPed or inverted, all modules would appear
to have all signatures.

**All three approaches require code/memory patching — no pure data-only
bypass exists for the RRT auto-start gate.**

---

## 7. Summary

The `missing RRT signature` decision is a two-phase gate:

1. **Load-time (CMM):** RSA-1024 cryptographic verification of signatures.
   Unsigned modules pass with warnings; forged signatures are rejected.
2. **Boot-time (AppManager):** Key-ID `0x545252` presence check in the
   module's signature table. Missing → denied auto-start for all tiers.

No persistent configuration change (NVS tag, IT policy, property, database
record, module flag) can satisfy or bypass the check for an unsigned module.
The signing policy is hardware-fused and the cryptographic verification is
complete. The only viable paths forward are native code patching (via
existing kernel R/W/exec primitives) targeting either AppManager's presence
check or CMM's signature-recording path.
