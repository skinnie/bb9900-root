# BB 9900 OSBL Binary Map

Base: 0x40000000, Size: 2 MB (.osbl_2m.bin)

## Memory Layout

| Range (file)    | Range (addr)              | Content                           |
|-----------------|---------------------------|-----------------------------------|
| 0x000000-0x0FF000 | 0x40000000-0x400FF000  | Core OS: 1851 ARM functions, PBL, crypto libs |
| 0x100000-0x188000 | 0x40100000-0x40188000  | Data/structures (low code density) |
| 0x188D18-0x19FF68 | 0x40188D18-0x4019FF68  | OSBL ARM code: 599 functions (debugger, security, boot) |
| 0x1A0000-0x1C0000 | 0x401A0000-0x401C0000  | JVM OS layer: 515 ARM functions INTERLEAVED with strings |
| 0x1C0000-0x200000 | 0x401C0000-0x40200000  | Crypto library (Ce_Lib_AES, etc.) |

## String Reference Mechanism

Code uses `ADD Rd, PC, #immediate` (ADR pseudo-instruction) for string refs.
Strings are inline between code, jumped over by unconditional B instructions.
NOT literal pools, NOT MOVW/MOVT pairs.

## Key Functions (9900 addresses)

### JVM Initialization (0x401A00E4)
Large function (~1500 bytes). Reads properties from persistent config:
- Property 0x31 → ctx+0x1A0 (8 bytes)
- Property 0x32 → ctx+0x198 (8 bytes) **JVM secure mode**
- ctx+0x1AC = 1 (set unconditionally after property reads)
- cfgRead = 0x4024A3CC, cfgWrite = 0x4024ABE4
- Context base pointer at R10 → [0x47800390]

Prints "JVM: secure %d(%d)" at 0x401A0218 with:
- %d(1) = device security level (from LDRB [SP+0x44])
- %d(2) = byte at ctx+0x70

### Module Hash Verification (0x401AC46C)
```
verify_all_hashes(param):
  log("verifying hashes")
  failure_count = 0
  for each module:
    result = verify_one_hash(param, module)  // 0x401AC3D0
    if result == 0: continue        // hash OK
    if result == 1: failure_count++ // hash MISMATCH
    if result == 2: continue        // skipped
    else: return 0                  // unknown = error
  if failure_count == 0:
    log("hashes verified")
    return 1  // success
  else:
    log("hashes verification failed!")
    return 0  // failure
```

### Module CRC Check (0x401AC53C)
Checks CRC at ctx+0x00C vs ctx+0x000. Logs "good CRC" / "bad CRC" / "no CRC".

### Module Signature Verification
- verify_one_hash: 0x401AC3D0
- Ce_CodeSigning_verify: referenced via ADR at 0x401AD710
- verifySigsBeforeLoad check: ADR at 0x401ACF60

### Linker Security Gate
- "unable to find public key for module %d": ADR at 0x401A1518
- "module %d cannot reference %s": ADR at 0x401A1588
  - This is THE VerifyError message for secureIndex enforcement

### Support Functions
- log_string: 0x401AB954
- printf: 0x401A4940
- get_next_module: 0x401A9D9C / 0x401A9D58 (iterate)
- cfgRead: 0x4024A3CC (R0=0, R1=property_id, R2=buffer)
- cfgWrite: 0x4024ABE4 (R0=0, R1=property_id, R2/R3=data)

## Debug References
- "nessus_stubs.c" at 0x004A15 (first MB)
- "Debugger attaching..." at 0x19B744
- "Debug Screen (Z tap)" at 0x19F863
- "Debug Screen (BORK)" at 0x19FC9F

## RAMLoader (LDRAppend.bin)

180,736 bytes, ARM, base 0x40000000. Header: branch(0), checksum(4), base(8), end(0xC).
Code region: 0x0010-0x27B03 (162,548 bytes).

### Triple-signed — modification impossible
- **RSA-1024** via key `RIMOSSA1` (sig at 0x2C1A0, 128 bytes)
- **ECC-SHA256** via key `OSEL` (sig structure at 0x2C0BC)
- **ECC-SHA512** via key `OSEH` (sig structure at 0x2C000)

### Property table (0x27B24)
RAMLoader initializes NVS properties during boot:
```
0E=00FF, 01=01FF, 04=00FF, 02=A2FF, 03=0002, 07=01FF, 0B=00FF, 3C=01FF
```
Property 0x32 (JVM secure) is in the RAMLoader's template at 0x28608
(`32 28 01 00`) but is NOT provisioned on the actual device NVS.

### NVS on the 9900
Property table (from opcode 0x79 read, 732 bytes):
- Present: 0x01=0x13, 0x02=0xA6, 0x03=0x02, 0x04=0x09, 0x07=0x01,
  0x0B=0x01, 0x3B=0x02, 0x41=0x01, 0x43=0x06, 0x49=0x05, 0x51=0x01
- **Property 0x32 ABSENT** → JVM defaults to secure=0 → unsigned accepted
- This matches observed behavior: AllowUnsigned=true, bbotp loads unsigned

## Boot Chain Security
1. PBL verifies OSBL (hardware root of trust)
2. OSBL verifies AMSS hash (function at 0x401AC46C)
3. JVM verifies COD module signatures (Ce_CodeSigning_verify)
4. JVM enforces secureIndex at link time (VerifyError gate)

Modifying OSBL or AMSS is blocked by the chain above it.
RAMLoader is triple-signed — modification is impossible without RIM keys.

### secureIndex bypass status
- Stock CLDC: mixed secureIndex (0, 4, 255). Most public APIs = 255.
- Stock crypto: secureIndex 0/1/2 (internal classes).
- bbtls.cod v2 (with TlsBrowser): 47,324 bytes, unsigned, version 78,
  46 classrefs (4 external → public API secureIndex 255).
- **bbtls should load without system modifications** — Stage 0 test.

### Enforcement flag reads (ctx+0x1AC)
Two reads in JVM OS layer:
- 0x401A22DC: `LDRB R0, [R2, #0x1AC]` → if 0 skip, else check ctx+0x1A0/1A4/1A8
- 0x401A24D8: `LDRB R0, [R0, #0x1AC]` → if 0 skip, else check ctx+0x198/19C
Both lead to arithmetic on the property 0x32 value. Since prop 0x32=0 (absent),
the check evaluates to "accept" even though ctx+0x1AC=1 (enforcement is "on").

### Code signing verifier (0x401AD42C)
Large function (~1300 bytes). Key ID cascade: compares module's signing key ID
against known RIM keys (RIMOSSA1, RIMOS-ECC-SHA256, RIMOS-ECC-SHA512).
Returns 1 (allow) or 0 (deny). Called from linker gate at 0x401A1558.
For unsigned modules: depends on key-matching cascade + hash lookup.
bbotp (unsigned, 2 ext refs) loads successfully → confirms unsigned path works.

### IT policy database (from device)
Record 1: AllowUnsigned=1 (true)
Record 5: AllowThirdPartyApps=1 (true)
Record 7: WiFi=true, Internal/External Connections=true, Phone=true,
GPS=true, Bluetooth=true, USB=true, Cross App Comms=true (all enabled).
