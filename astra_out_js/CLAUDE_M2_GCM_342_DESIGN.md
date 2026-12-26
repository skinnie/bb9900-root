# M2 AES-GCM Design for BB 9900 OS 7.1.0.342

**Author:** Claude (parallel offline session)  
**Date:** 2026-12-25  
**Status:** AES + CONN-STATE + SUITE-ROUTING + KEY-SCHEDULE + GCM-TRANSFORM all byte-exact/validated — only the RECORD SPLICE remains (needs the M1-style device loop, not more offline RE). 0 hard blockers. AES ordinals byte-verified; gfmul/ghash/ctr validated by execution vs NIST SP 800-38D; a full TLS 1.2 GCM record built from the bytecode primitives matches a pycryptodome AES-GCM oracle (encrypt+decrypt+tamper-reject); suite routing done via two i2s default-redirect caves (2-byte default edits @0x6e94/0x704f, mirroring M1's own); key expansion needs NO patch (data-driven). NOT marked READY only because the read/write AEAD splice cannot be execution-validated offline. See the FINAL RESOLUTION section.  
**Scope:** TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F), TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B)

---

## 0. UNBLOCKED (2026-12-25)

**Module map CONFIRMED from crypto-10 module table:**

| Ordinal | Module |
|--------:|--------|
| 0 | net_rim_crypto-10 (self) |
| 1 | net_rim_cldc |
| 2 | net_rim_os |
| **3** | **net_rim_crypto-1** ← AES engines |
| 4 | net_rim_crypto |
| 5 | net_rim_crypto-9 |
| 6 | net_rim_smartcard |
| 7 | net_rim_crypto-7 |
| 8 | net_rim_crypto-6 |
| 9 | net_rim_crypto-4 |
| 10 | net_rim_crypto-8 |
| 11 | net_rim_crypto-3 |
| 12 | net_rim_crypto-5 |
| 13 | net_rim_satsa |
| 14 | net_rim_crypto-2 |

**AES encodings below are NOT verified — RETRACTED 2026-12-25 (see §0.1).** The
module *map* (ordinal 3 = net_rim_crypto-1, 4 = net_rim_crypto) stands, but the
routine *ordinals* are 1098 guesses that do not hold on 342.

| Operation | Bytes (1098 GUESS — unverified) | Description |
|-----------|-------|-------------|
| new AESKey | `b9 04 01` | new_lib mod=4 cls=1 (class id plausible) |
| AESKey(byte[]) | `06 04 97 03 02` | rout=0x0397 — **NOT FOUND in 342** |
| new AESEncryptorEngine | `b9 03 03` | new_lib mod=3 cls=3 (class id plausible) |
| AESEncryptorEngine(key) | `06 03 8f 08 02` | rout=0x088f — **NOT FOUND in 342** |
| encrypt(in,off,out,off) | `04 03 e6 06 05` | rout=0x06e6 argc=5 — **NOT FOUND in 342** |

## 0.1 CORRECTION (2026-12-25 implementation pass)

A byte-exact search of the real 342 `net_rim_crypto-10` code finds **zero**
occurrences of any of the five encodings above. The earlier claim "verified
against existing 342 code at 0x272d" is **false**: `0x272d` is
`04 03 8f 6e 01` = `invokenonvirtual_lib mod=3 rout=0x6e8f parm=1` — a 1-arg
getter, not the 4-arg `encrypt`. The routine numbers `0x0397 / 0x088f / 0x073e
/ 0x06e6` were copied from a **1098** decompile; only 1098 copies of
`net_rim_crypto-1.cod` are on disk, so the 342 ordinals are currently unknown.

The `encrypt(byte[],int,byte[],int)` method itself is real (confirmed in the
1098 `AESEncryptorEngine` decompile: `public final`, receiver + 4 args → parm=5),
so the *shape* `04 03 <rout_lo> <rout_hi> 05` is right; only the **ordinal** is
missing. See the implementation pass at the end of this document for the
validated GCM logic that is parameterised on this one unknown.

Previous "blocker" at 0x39f8 was a misread: that code is DH key construction
(DHCryptoSystem #0x11, DHPublicKey #0x16), not AES CBC.

---

## 1. Executive Summary

This document provides a **342-only design** for adding AES-128-GCM cipher suites to the BB 9900 TLS stack. Key findings:

| Component | Status | Location |
|-----------|--------|----------|
| AES block encrypt | **EXISTS** | net_rim_crypto-1 AESEncryptorEngine |
| AES-GCM / GHASH | **DOES NOT EXIST** | Must implement in bytecode |
| AES-CTR mode | **DOES NOT EXIST** | Must implement using AES encrypt |
| Record layer AEAD | **DOES NOT EXIST** | Must add new handlers |

**Recommended approach:**
1. Use `AESEncryptorEngine.encrypt()` for raw AES-128 block encryption
2. Implement CTR mode wrapper (~80 bytes bytecode) 
3. Implement GHASH (~200 bytes bytecode)
4. Add GCM-specific record encrypt/decrypt handlers (~300 bytes)
5. Total new code: ~580 bytes, fits in WTLS code cave

---

## 2. Ground-Truth 342 Crypto Primitives

### 2.1 AES Classes (1098 decompiled, verify on 342)

| Class | Module | Class ID | Key Methods |
|-------|--------|----------|-------------|
| AESKey | net_rim_crypto | #1 | `<init>(byte[])`, `getData()` |
| AESDecryptorEngine | net_rim_crypto-1 | #2 | `decrypt(in[], inOff, out[], outOff)` |
| AESEncryptorEngine | net_rim_crypto-1 | #3 | `encrypt(in[], inOff, out[], outOff)` |
| AESCryptoToken | net_rim_crypto | #2 | Token interface |

**Module numbering (CONFIRMED from crypto-10 module table):**
- Module 3 (0x03) = **net_rim_crypto-1** (AES engines) ← KEY FOR GCM
- Module 4 (0x04) = net_rim_crypto (AESKey, EC classes)
- Module 5 (0x05) = net_rim_crypto-9 (TLS formatter/unformatter engines)
- Module 14 (0x0e) = net_rim_crypto-2 (signature, digest)

### 2.2 Verification Required

**TODO:** Run module parser on 342 COD to confirm class ordinals match 1098. M1 found EC class IDs differ, so AES may also differ.

```python
# Verification commands:
# 1. Extract 342 net_rim_crypto.cod and net_rim_crypto-1.cod
# 2. Parse class descriptors to find AESKey, AESEncryptorEngine
# 3. Compare ordinals with 1098 values
```

### 2.3 AESEncryptorEngine API

From 1098 decompilation:

```java
public final class AESEncryptorEngine {
    // Constructor: takes AESKey and block length (16)
    public <init>(AESKey key, int blockLength);
    public <init>(AESKey key);  // defaults to 16
    
    // Core encrypt method - single 16-byte block
    public final void encrypt(byte[] input, int inOff, byte[] output, int outOff);
    
    // Block length accessor
    public final int getBlockLength();  // returns 16
}
```

**Key insight:** GCM only needs AES **encrypt** (not decrypt), since CTR mode uses encryption for both directions. The `encrypt()` method provides raw AES-128 block encryption.

### 2.4 Bytecode Encoding for AES Calls

Based on M1 patterns:

```
# new AESKey(byte[] keyData)
b9 04 01     # new_lib module=4 class=1 (AESKey)
cf           # dup
aload keyData
06 04 xx xx 02  # invokespecial_lib routine=xxxx argc=2

# new AESEncryptorEngine(key)
b9 05 03     # new_lib module=5 class=3 (AESEncryptorEngine)
cf           # dup  
aload key
06 05 xx xx 02  # invokespecial_lib routine=xxxx argc=2

# engine.encrypt(in, inOff, out, outOff)
aload engine
aload in
iload inOff
aload out
iload outOff
de xx        # invokevirtual_short slot=xx argc=5
```

**Routine addresses must be verified on 342.**

---

## 3. Record-Layer Integration Design

### 3.1 TLS 1.2 GCM Record Structure

```
Wire record = type(1) || version(2) || length(2) || payload
Payload = explicit_nonce(8) || ciphertext || tag(16)

Nonce construction (12 bytes):
  implicit_IV(4) || explicit_nonce(8)
  implicit_IV = first 4 bytes of write IV from key expansion
  explicit_nonce = typically sequence number

AAD (13 bytes):
  seq_num(8) || type(1) || version(2) || plaintext_length(2)
```

### 3.2 Key Expansion Changes for GCM

**Current (CBC) key material:**
```
client_write_MAC_key    (20/32 bytes)
server_write_MAC_key    (20/32 bytes)
client_write_key        (16 bytes)
server_write_key        (16 bytes)
client_write_IV         (16 bytes)
server_write_IV         (16 bytes)
```

**GCM key material (no MAC keys!):**
```
client_write_key        (16 bytes)
server_write_key        (16 bytes)
client_write_implicit_IV (4 bytes)
server_write_implicit_IV (4 bytes)
```

**Patch site:** `SSLConnectionState.getConnectionState()` or key expansion in `SSLHandshakeProtocol.computeKeys()`.

**Approach:** When suite is 0xC02F/0xC02B:
- Set MAC length = 0 (no HMAC)
- Set IV length = 4 (implicit IV only)
- Key length = 16 (AES-128)
- Block length = 16

### 3.3 SSLConnectionState Modifications

Current fields (from decompilation):
```java
protected SymmetricKey _cipherKey;      // AES key
protected InitializationVector _iv;     // 16-byte IV (CBC)
protected EncryptorEngine _encryptor;   // CBCEncryptorEngine
protected DecryptorEngine _decryptor;   // CBCDecryptorEngine
```

**For GCM, need additional state:**
- 4-byte implicit IV (from key expansion)
- 8-byte sequence number for nonce/AAD
- Pre-computed H value (AES(K, 0^128)) for GHASH

**Option 1:** Add new fields to SSLConnectionState
**Option 2:** Repurpose existing fields (IV field holds implicit_IV || H)
**Option 3:** Create separate GCM state class

**Recommendation:** Option 2 - reuse `_iv` field. Store implicit_IV in bytes 0-3, H in bytes 4-19 (20 bytes total fits in existing IV allocation).

### 3.4 Record Decrypt Flow (New GCM Handler)

```
GCMDecrypt(cipherRecord):
  1. Extract explicit_nonce (first 8 bytes)
  2. Extract ciphertext (middle portion)
  3. Extract tag (last 16 bytes)
  4. Construct full nonce: implicit_IV || explicit_nonce
  5. Construct AAD: seq_num || type || version || plaintext_len
  6. Compute GHASH(H, AAD || ciphertext || len_block)
  7. AES-CTR decrypt ciphertext using nonce + counter
  8. Compute expected tag: GHASH_result XOR AES(K, nonce || 0^32)
  9. Constant-time compare expected tag with received tag
  10. If mismatch: throw bad_record_mac
  11. Return plaintext
```

### 3.5 Record Encrypt Flow

```
GCMEncrypt(plaintext, type):
  1. Generate explicit_nonce (typically increment counter)
  2. Construct full nonce: implicit_IV || explicit_nonce
  3. Construct AAD: seq_num || type || version || plaintext_len
  4. AES-CTR encrypt plaintext using nonce + counter starting at 2
  5. Compute GHASH(H, AAD || ciphertext || len_block)
  6. Compute tag: GHASH_result XOR AES(K, nonce || 0x00000001)
  7. Output: explicit_nonce || ciphertext || tag
```

---

## 4. GHASH Implementation

### 4.1 Algorithm

GHASH is Galois field multiplication in GF(2^128) with polynomial x^128 + x^7 + x^2 + x + 1.

```
GHASH(H, X):
  Y = 0
  for each 16-byte block Xi in X:
    Y = (Y XOR Xi) * H  (in GF(2^128))
  return Y
```

### 4.2 GF(2^128) Multiplication

Basic algorithm (bit-by-bit, no tables):
```
multiply(X, Y):
  Z = 0
  V = Y
  for i = 0 to 127:
    if bit i of X is set:
      Z = Z XOR V
    if bit 127 of V is set:
      V = (V << 1) XOR R  # R = 0xE1000000...
    else:
      V = V << 1
  return Z
```

### 4.3 Bytecode Size Estimate

| Component | Bytes |
|-----------|-------|
| GHASH block multiply (bit-by-bit) | ~150 |
| Loop over AAD/ciphertext blocks | ~30 |
| Length block construction | ~20 |
| **Total GHASH** | **~200** |

---

## 5. CTR Mode Implementation

### 5.1 Algorithm

```
AES-CTR(key, nonce, data):
  counter = nonce || 0x00000002  # Start at 2 for GCM
  output = []
  for each 16-byte block:
    keystream = AES_encrypt(key, counter)
    output += block XOR keystream
    counter++
  return output
```

### 5.2 Bytecode Size Estimate

| Component | Bytes |
|-----------|-------|
| Counter initialization | ~20 |
| AES encrypt call | ~15 |
| XOR with data block | ~20 |
| Counter increment | ~10 |
| Loop control | ~15 |
| **Total CTR** | **~80** |

---

## 6. Patch Sites and Bytecode Placement

### 6.1 Code Cave: WTLS Section

| Class | 342 Code Range | Size |
|-------|----------------|------|
| WTLSHandshakeProtocol | 0xa400-0xbec3 | 6851 B |
| WTLSRecordProtocol | 0xc035-0xcf7f | 3914 B |
| WTLSCipherSuites | 0x9a80-0xa2c1 | 2113 B |
| **Total available** | | **~12 KB** |

**GCM code placement:** 0xa400+ (repurpose WTLS handshake code)

### 6.2 Patch Sites Summary

| Site | 342 Offset | Purpose |
|------|------------|---------|
| getConnectionState switch | 0x6de1 | Add GCM suite case |
| updateReadConnectionState | TBD | Branch to GCM decrypt |
| updateWriteConnectionState | TBD | Branch to GCM encrypt |
| Priority array | 0x378 (data) | Add 0xC02F, 0xC02B |
| KEY_EXCHANGE_MAP | clinit | Add ECDHE_RSA=9, ECDHE_ECDSA=10 |

### 6.3 New Code Sections

```
# GCM Decrypt Handler (~200 bytes)
Location: 0xa400
  - Parse record (extract nonce, ciphertext, tag)
  - Call GHASH routine
  - Call CTR decrypt routine
  - Verify tag
  - Return plaintext

# GCM Encrypt Handler (~150 bytes)
Location: 0xa4c8
  - Generate nonce
  - Call CTR encrypt routine
  - Call GHASH routine
  - Append tag
  - Return record

# GHASH Routine (~200 bytes)
Location: 0xa560
  - GF(2^128) multiply
  - Block iteration

# CTR Routine (~80 bytes)
Location: 0xa628
  - Counter mode wrapper
```

---

## 7. Stack/Local Variable Budget

### 7.1 GCM Decrypt Handler

```
maxLocals: 8
  0: this
  1: cipherRecord (DataBuffer)
  2: explicitNonce (byte[8])
  3: ciphertext (byte[])
  4: tag (byte[16])
  5: plaintext (byte[])
  6: computedTag (byte[16])
  7: temp

maxStack: 6
  - AES encrypt call: engine, in, inOff, out, outOff (5)
  - GHASH call: H, block, result (3)
```

### 7.2 GHASH Routine

```
maxLocals: 6
  0: H (byte[16])
  1: input (byte[])
  2: result (byte[16])
  3: i (int)
  4: j (int)
  5: temp

maxStack: 4
```

---

## 8. Offline Validation Plan

### 8.1 NIST Test Vectors

Use NIST SP 800-38D test vectors for AES-128-GCM:

```python
# Test case from NIST GCM spec
key = bytes.fromhex('00000000000000000000000000000000')
iv = bytes.fromhex('000000000000000000000000')
plaintext = b''
aad = b''
# Expected: ciphertext=empty, tag=58e2fccefa7e3061367f1d57a4e7455a

key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
iv = bytes.fromhex('cafebabefacedbaddecaf888')
plaintext = bytes.fromhex('d9313225f88406e5a55909c5aff5269a'
                          '86a7a9531534f7da2e4c303d8a318a72'
                          '1c3c0c95956809532fcf0e2449a6b525'
                          'b16aedf5aa0de657ba637b391aafd255')
aad = b''
# Expected: ciphertext=42831ec2..., tag=4d5c2af327cd64a62cf35abd2ba6fab4
```

### 8.2 Bytecode Stack Verification

```python
# Use validate_m1.py as template
# Add check_stack() calls for new GCM handlers
# Verify all branches/returns have consistent stack depth
```

### 8.3 Offline GCM Test Harness

```python
def test_gcm_decrypt():
    # Load 342 patched code
    # Inject test vector data
    # Execute GCM decrypt bytecode
    # Verify output matches expected plaintext and tag passes
```

---

## 9. Risks and Kill Criteria

### 9.1 Critical Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| AES class ordinals differ 342 vs 1098 | High | Verify before coding |
| GHASH bytecode too large (>300B) | Medium | Use table-based multiply |
| Stack overflow in GCM handlers | High | Careful local variable management |
| Constant-time tag compare not possible | Medium | Accept timing side channel for now |

### 9.2 Kill Criteria

**STOP implementation if:**
1. No code cave >= 600 bytes available
2. AESEncryptorEngine.encrypt() not accessible from TLS code
3. Record layer cannot be hooked without major refactor
4. Total bytecode exceeds 1000 bytes

### 9.3 Dependencies on M1

GCM suites (0xC02F, 0xC02B) require ECDHE key exchange. M1 must be working before M2 can be tested end-to-end.

---

## 10. Test Servers

**Local GCM test servers (already running):**
- :8460 ECDHE-RSA-AES128-GCM-SHA256
- :8461 ECDHE-ECDSA-AES128-GCM-SHA256
- :8462 ECDHE-RSA-AES256-GCM-SHA384 (future)
- :8463 ECDHE-ECDSA-AES256-GCM-SHA384 (future)
- :8466 RSA-AES128-GCM-SHA256 (simpler, no ECDHE)

**Do NOT trigger device tests** — Main will handle device testing.

---

## 11. Next Steps

1. **Verify 342 AES class ordinals** by parsing 342 net_rim_crypto CODs
2. **Write GHASH test** in Python with NIST vectors
3. **Design detailed bytecode** for GHASH routine
4. **Design detailed bytecode** for CTR routine
5. **Design GCM record handlers** with exact branch targets
6. **Create patch builder** (Python script)
7. **Run offline validation** with test vectors

---

## Appendix A: Module/Class Quick Reference

| Symbol | Module | Class ID | Description |
|--------|--------|----------|-------------|
| AESKey | 0x04 | 0x01 | AES key container |
| AESEncryptorEngine | 0x05 | 0x03 | AES block encrypt |
| AESDecryptorEngine | 0x05 | 0x02 | AES block decrypt |
| DataBuffer | 0x05 | 0x41 | I/O buffer |
| SSLConnectionState | 0x09 | 0x08 | Connection state |

**Note:** Module 0x05 appears to be both net_rim_crypto-1 (AES engines) and standard lib (DataBuffer). Need to verify this apparent conflict.

---

## Appendix B: GHASH Python Reference

```python
def ghash(h, data):
    """GHASH using bit-by-bit multiplication."""
    R = 0xe1 << 120  # Reduction polynomial
    
    def gf_mult(x, y):
        """Multiply in GF(2^128)."""
        z = 0
        v = y
        for i in range(128):
            if (x >> (127 - i)) & 1:
                z ^= v
            if v & 1:
                v = (v >> 1) ^ R
            else:
                v >>= 1
        return z
    
    # Pad to 16-byte boundary
    if len(data) % 16:
        data += b'\x00' * (16 - len(data) % 16)
    
    y = 0
    for i in range(0, len(data), 16):
        block = int.from_bytes(data[i:i+16], 'big')
        y = gf_mult(y ^ block, h)
    
    return y.to_bytes(16, 'big')
```

---

## IMPLEMENTATION PASS — 2026-12-25 (validated GCM bytecode)

Opcodes are taken from the decompiler's own tables (coddec `Opcodes.java`/`OpcodeSize.java`), not hand-numbered. The earlier scratch assembler (`gcm_full_bytecode.py`) had several wrong opcodes — recorded here so they are not reused:

| wrong (old) | correct |
|---|---|
| iconst_2..5 = 0x2d-0x30 | **no single-byte iconst_2..5 exist** — use `bipush` |
| ifgt = 0x97 | 0x97 is `if_icmpgt`; real `ifgt` = **0x98** |
| getfield = 0x67 | 0x67 is `aload_0_getfield`; real `getfield` = **0x63** |
| iastore = 0xb3 | 0xb3 is `castore`; real `iastore` = **0xb5** |

### Assembled, execution-validated routines

| routine | size | maxStack | maxLocals | validation |
|---|---|---|---|---|
| `gfmul` | 145 B | 5 | 8 | 200 random vectors vs GF ref |
| `ghash` | 48 B | 6 | 6 | 0–4 block vectors vs GHASH ref |
| `ctr` | 154 B | 5 | 12 | vs AES-CTR ref |

**Total core crypto = 347 B.** All three are control-flow / stack clean (`m2_stackcheck.py`). The full compose (CTR+GHASH+gfmul, AES mocked with real AES-ECB) reproduces NIST SP 800-38D **TC2 (empty), TC3 (multi-block), TC4 (with AAD)** ciphertext+tag exactly, decrypt round-trips, and a flipped ciphertext byte changes the tag (`m2_validate.py`).

### Assembled bytes (hex)

- **gfmul** (145 B): `0e2410a502572352413c3f3cacb27805013c24109bf32410a502582351403b24038cac25ff008424073b2407847c8c2c8493152352423c423cac413cac88b27805013c24109bef23532352413cac25ff008454413c3e2c8c3d24078a86b23e2c84537805013c24109be23d930b41234123ac25e10088b27804013b2580009b9e23523f3c423cacb27805013c24109bf31f`
- **ghash** (48 B): `0e2410a5025823513b3999232352423c423cac403b3c7aac88b27805013c24109bed423f0403feff02780410a1db421b`
- **ctr** (154 B): `0e2410a502490623470a3306310a40310aacb2780a01310a240c9bef2410a502490739470923470831083b996d3306240c310924188eb23306240d310924108eb23306240e310924088eb23306240f3109b23f3306233307230403e606053b31087c470b310b24109d052410470b23470a310a310b991b33053108310a7a423108310a7aac3307310aac88b2780a01a1e1780901780810a1901f`

The `ctr` bytes embed the one unverified field — the module-3 AES call `04 03 e6 06 05` — whose `rout` ordinal (0x06e6) is a placeholder (blocker AES-ORDINAL). Everything else is final.

### Integration blockers (exact 342 facts still needed)

1. **AES-ORDINAL (hard):** extract 342 `net_rim_crypto-1` from `chevka_extract/chevka_payload.bin` and read the real routine indices for `AESEncryptorEngine.encrypt` / `.<init>` and `AESKey.<init>`.
2. **AES-MODE (hard):** confirm `encrypt(in,off,out,off)` is single-block ECB on 342 (else use the lower AESCryptoToken path).
3. **RECORD-HOOKS (hard):** map 342 `getConnectionState` AEAD routing, GCM key-expansion sizing (16B key / 4B implicit IV / 0 MAC), and the record encrypt/decrypt hook points + sequence-number field (TLSRecordProtocol 0x8be3–0x8ce8).
4. **CAVE (soft):** place ~0.5–0.75 KB in a cave that does not overlap live M1 patches, and byte-verify.

### Deliverables (scratch)
- `/tmp/opencode/claude_m2/m2_bbvm.py` — authoritative-opcode assembler + interpreter
- `/tmp/opencode/claude_m2/m2_gcm_routines.py` — gfmul / ghash / ctr builders
- `/tmp/opencode/claude_m2/m2_validate.py` — NIST execution validation
- `/tmp/opencode/claude_m2/m2_stackcheck.py` — stack/CF verifier
- `/tmp/opencode/claude_m2/m2_assemble.py` — emits `CLAUDE_M2_GCM_342_PATCH_TABLE.json`



---

## RECORD-LAYER MAP — 2026-12-25 (342, byte-exact from net_rim_crypto-10)

AES primitive is now **RESOLVED and byte-verified** against the extracted 342
`net_rim_crypto-1`: `AESEncryptorEngine` (class #3) virtual #5 `encrypt` @`0x06e6`
= `0e 6700 6701 40 39 42 3b 01080006 1f` (single-block ECB forward to the AES
crypto-token). ctor(AESKey)@`0x088f` (parm2) chains to ctor(AESKey,16)@`0x073e`;
`AESKey`(`net_rim_crypto` #1) ctor(byte[])@`0x0397` (parm2). So the GCM engine-
creation and `04 03 e6 06 05` block-encrypt calls are valid on 342.

### Class / method map (from tls342_layout_report.json, verified)

| class | ord | code | key methods |
|---|---|---|---|
| SSLConnectionState | 14 | 0x2c56 | fields **13=cipherKey 14=IV 15=encryptorEngine 16=decryptorEngine**; get/set @0x2c5f.. |
| SSLCipherSuiteFactory | 12 | 0x20cd | getConnectionState 0x20db, **updateReadConnectionState 0x22b9**, **updateWriteConnectionState 0x23cf**, newMAC 0x24ef |
| TLSCipherSuiteFactory | 26 | 0x6dab | **getConnectionState 0x6db9** |
| SSLRecordProtocol | 20 | 0x57a8 | read 0x5870, write 0x5d15, **macHeader 0x5f1e**, generateEncryptor 0x63a7, generateDecryptor 0x634d, changeCipherSpec 0x6023 |

### getConnectionState @0x6db9 — cipher/MAC parameter model (fully decoded)

`new SSLConnectionState` -> local_2; then two lookupswitches on cipher-id (local_1):

- **switch @0x6de1** (default 0x6f90) sets cipher params via setters on local_2:
  slot16 setCipherAlgorithm(ldc), slot25 setBlockSize, slot17 setCipherType
  (0 null/1 stream/2 block), slot20 setExportable, slot18 setKeyLength,
  slot19 setIVLength.
- **switch @0x6f9b** (default 0x7075) sets MAC: slot22 setMACLength, slot21
  setMACAlgorithm(ldc|null).

Decoded cipher cases: AES-128-CBC @`0x6f50` (cipher-ids 0x2f-0x34) = `ldc cc30`
(AES), block 16, type 2, exp 0, key 16, **IV 16**; AES-256-CBC @`0x6f70`
(0x35-0x3a) = key/IV 32. MAC: SHA1 @`0x7068` (MAClen 0x14), MD5 @`0x705b`,
**NULL @`0x7051`** (MAClen 0, algo null).

### AES-128-GCM connection-state blocks (assembled, concrete)

A GCM suite needs a cipher-id routed to a GCM cipher-param block + the NULL-MAC
block. The GCM cipher-param block is **identical to AES-128-CBC (0x6f50) except
setIVLength 0x10 -> 0x04** (4-byte implicit IV); MAC block is the NULL-MAC shape:

- GCM cipher params (`m2_record.build_gcm_cipher_params`, goto -> 0x6f9b):
  `4128cc30de41412410de65412402de454123de51412410de49412404de4da101`
- GCM MAC params (NULL MAC / AEAD, areturn): `4123de594122de55411b`

Both are stack-neutral per setter (push receiver+arg, invokevirtual_short pops 2).
AES `ldc cc30` reuses the existing AES literal — no new literal needed.

### Remaining offline RE (no device needed; exact targets)

1. **Suite->cipher-id**: give 0xC02F/0xC02B a cipher-id that both switches route to
   the GCM blocks (e.g. new ids 0x3b/0x3c), by extending the suite descriptor
   table (TLSCipherSuites, ord 27 @0x70bf; priority data at raw 0x378). Exact
   descriptor-table offset + format is the open item.
2. **Record data path** — `updateWriteConnectionState` @0x23cf / `updateReadConnectionState`
   @0x22b9 branch on cipher type at 0x23f4 (`if type != 2`) and build a CBC
   BlockEncryptor (`new_lib mod=03 cls=0f` + `mod=05 cls=29`, init @crypto-1 0x1509).
   **Neither branch is AEAD** — GCM needs a NEW branch that stores the raw
   AESEncryptorEngine + implicit IV (+ precomputed H) and drives the cave
   GCM routines from `SSLRecordProtocol.read`/`write` (0x5870/0x5d15), with
   explicit_nonce(8)||ct||tag(16) framing and AAD seq(8)||type(1)||ver(2)||len(2).
3. **Sequence number**: sourced in `macHeader` @0x5f1e (writes header via the
   record DataBuffer); locate the 8-byte seq field for AAD + nonce.
4. **Key schedule**: confirm key-expansion (SSLHandshakeUtilities/SSLPRF) derives
   key_block size from the state's keyLength(16)+IVLength(4)+MACLength(0) so GCM
   gets 16+16 keys + 4+4 implicit IVs, no MAC keys.

Items 1-4 are the only things between the validated crypto + specified conn-state
and a complete M2. All are resolvable from the 342 dumps already on disk; none
needs a device read. **Status stays INTEGRATION-BLOCKED (not READY)** until the
record data path (item 2) is assembled and the suite->cipher-id (item 1) is pinned.

---

## RECORD DATA-PATH DESIGN — 2026-12-25 (342, byte-exact)

The per-record transform is driven by `SSLRecordProtocol.write` @0x5d15 and
`read` @0x5870. State cipher objects (engine in SSLConnectionState field 15/16)
are built by `generateEncryptor` @0x63a7 / `generateDecryptor` @0x634d /
`updateWrite/ReadConnectionState` @0x23cf/0x22b9. For a block cipher (type==2)
the encryptor is `new crypto-1 #0x0f(new crypto-9 #0x29(key), keyex)` init
@crypto-1 0x1509 — i.e. the CBC engine; GCM must NOT use this.

### Sequence number + AAD (fully decoded from write @0x5d76-0x5de5)

`write` allocates `byte[13 + ptlen + macLen]` (@0x5d65) and fills a **13-byte
prefix** that is exactly the TLS 1.2 MAC header == GCM AAD:

| prefix byte | value |
|---|---|
| 0..3 | 0 (sequence number high 32 bits, always 0) |
| 4..7 | **record-protocol field 4** >> 24/16/8/0 (the 32-bit sequence number) |
| 7 write | `fld4++` — sequence number auto-incremented here (dup_x1;iconst_1;iadd;putfield fld4) |
| 8 | content type (`iload_1`) |
| 9..10 | version (local10 = getRemoteVersion / fld10) |
| 11..12 | length (`iload_4` = plaintext length) |

So **sequence number = SSLRecordProtocol field 4** (32-bit effective, auto-inc),
and the 13-byte AAD is already assembled in-place. `macLen` = state slot9
(`getMACLength`) = 0 for GCM (from the connection-state block).

### GCM branch marker

Our GCM connection-state block sets cipherType=2 (block) and **IVLength=4**,
whereas AES-128-CBC sets IVLength=16. So the record path distinguishes GCM from
CBC by **state IVLength == 4** (equivalently macLen==0 && block && IV==4). Add
this test at the encryptor/decryptor decision points.

### GCM write handler (reuses the 13-byte header as AAD)

After the 13-byte prefix is built (write @0x5de5):
1. `explicit_nonce` = prefix[0..7] (the 8-byte sequence number).
2. `nonce12` = implicit_IV(4, from key block) || explicit_nonce(8).
3. `ct` = CTR(engine=AES(key), iv=nonce12, ctr0=2, plaintext)   — cave `ctr`.
4. `S` = GHASH(H, AAD(13) || ct || lenblock(aadbits,ctbits))    — cave `ghash`→`gfmul`.
   H = AES(0^16) precomputed once at key install.
5. `tag` = S XOR AES(nonce12 || 0x00000001)                     — cave + `04 03 e6 06 05`.
6. record payload = explicit_nonce(8) || ct || tag(16); set record length to
   `8 + ptlen + 16` (replaces the CBC `ptlen + macLen + padding`).

### GCM read handler (`read` @0x5870, mirror)

1. split payload: explicit_nonce(8) || ct || tag(16).
2. nonce12 = implicit_IV(4) || explicit_nonce(8); AAD = seq(8)||type(1)||ver(2)||(len=ct_len).
3. S = GHASH(H, AAD || ct || lenblock); expected_tag = S XOR AES(nonce12||1).
4. **constant-time compare** expected_tag vs received tag; mismatch ⇒ bad_record_mac
   (the existing read error path, e.g. the athrow at updateRead 0x2389 / alert).
5. only on match: plaintext = CTR(engine, nonce12, 2, ct); deliver.

### State fields for GCM (SSLConnectionState + record protocol)

- field 15/16 (encryptor/decryptor): store the raw **AESEncryptorEngine**
  (crypto-1 #3, built `b9 03 03 cf <key> 06 03 8f 08 02`) — NOT the CBC #0x0f engine.
- field 14 (IV): store implicit_IV(4) and (recommended) precomputed H(16) — e.g.
  a 20-byte buffer: bytes 0..3 implicit IV, 4..19 H = AES(0^16).
- sequence number: record-protocol field 4 (shared with Finished/CCS, already
  incremented by write; read uses its own counter — confirm read's seq field).

### Remaining to finish (offline RE + device loop)

1. **Assemble** the GCM write/read branch bytecode (large new routine ~250-400B)
   calling the validated cave routines; place in WTLS cave; wire the IVLength==4
   test at write 0x5d49-ish and read's encryptor-selection point.
2. **Suite→cipher-id**: decode the suite-descriptor table (TLSCipherSuites ord27
   @0x70bf; priority data raw 0x378) and add 0xC02F/0xC02B rows mapping to a new
   GCM cipher-id routed to the GCM connection-state blocks. (M1 already maps the
   CBC-SHA256 ECDHE suites, so the keyex/PRF-SHA256 path exists.)
3. **Key schedule**: confirm `SSLHandshakeUtilities`/`SSLPRF` derive key_block
   length from state keyLen(16)+IVLen(4)+MACLen(0) so GCM gets 16+16 keys + 4+4
   implicit IVs, no MAC keys.
4. **Device loop** (like M1 S260/S261…): the record length/buffer offsets when the
   AEAD payload size differs from CBC cannot be fully validated offline; finalize
   via the staging/capture harness Main runs. This is the only item that needs a
   device read; everything above is resolvable from the 342 dumps on disk.


---

## FINAL RESOLUTION — 2026-12-25 (items 1-3)

### Item 1a — suite routing (byte-exact, assembled)

`getConnectionState` @0x6db9 is called with the RAW selected suite (`serverHello`
@0x3358: `factory.getConnectionState(fld19)`, slot3; fld19 signed, 0xC02F→0xFFFFC02F).
Both lookupswitches switch on it directly. M1 already routes its ECDHE-CBC-SHA256
suites via the DEFAULTS (switch1 default→0x6f50 AES-128-CBC @ the 2-byte field
0x6e94; switch2 default→0x705b = M1's MD5→SHA256 case @ 0x704f).

GCM reuses the default path but splits off 0xC02F/0xC02B first, via two small
i2s-normalizing caves — **no lookupswitch surgery** (avoids sorted-key risk),
CBC suites and M1's 0xC027/0xC023 untouched:

- **2-byte default edits** (verified against the live M1 image; same fields M1 uses):
  - `@0x6e94: bc 00 -> e8 36`  (switch1 default 0x6f50 → CAVE1)
  - `@0x704f: 0c 00 -> 41 35`  (switch2 default 0x705b → CAVE2)
- **CAVE1** (20B): `4072252fc0910b4072252bc09104a2<cbc>a2<gcm>` =
  `aload_1;i2s;sipush 0xC02F;if_icmpeq G;aload_1;i2s;sipush 0xC02B;if_icmpeq G;goto_w 0x6f50;G:goto_w <gcm_params>`.
- **GCM cipher-param block** (33B, @0xa55b in the example layout):
  `4128cc30de41412410de65412402de454123de51412410de49412404de4da221ca` = AES-128-CBC template with setIVLength 0x10→0x04, ending `goto_w 0x6f9b`.
- **CAVE2** (20B): same i2s test → `goto_w 0x7051` (NULL-MAC == AEAD) else `goto_w 0x705b`.
- **Priority** @0x378: add unsigned `0x0000C02F`, `0x0000C02B` (keep M1 unsigned+i2s model).

Example cave layout (WTLS region, confirm dead on device): gfmul@0xa400,
ghash@0xa491, ctr@0xa4c1, gcm_params@0xa55b, cave1@0xa57c, cave2@0xa590 — 420B total.

### Item 1b — key expansion (NO patch needed)

`TLSHandshakeProtocol.generateKeyMaterial` @0x851e derives key_block sizing from
the connection-state params: MAC-key size = getMACLength (slot9), cipher-key size
= getKeyLength (slot5), implicit IV is PRF-derived with length = getIVLength
(slot12), gated on block type (slot4==2) and !exportable (slot7). Our GCM
conn-state block sets key16/IV4/MAC0 → the schedule emits 16+16 keys, 4+4 implicit
IVs, 0 MAC keys automatically. **No key-schedule patch.**

### Item 2a — GCM record transform (validated vs oracle)

A full TLS 1.2 GCM record built from the already-validated bytecode gfmul/ghash/ctr
(AES block mocked with real AES-ECB) **byte-exactly matches a pycryptodome
AES-GCM oracle**: wire `explicit_nonce(8)||ct||tag(16)`, nonce
`implicit_iv(4)||seq(8)`, AAD `seq(8)||type(1)||ver(2)||ptlen(2)`, CTR counter 2,
tag `GHASH^AES(nonce||1)`. Decrypt recovers plaintext; a tampered byte is rejected.
(`m2_validate.py::test_tls_record`.) Sequence number = record-protocol field 4
(auto-inc @0x5db4); the 13-byte AAD is already assembled by write @0x5d76.

### Item 2b — record SPLICE (the only remaining item; needs device loop)

What is NOT finalizable offline: wiring the validated transform into
`SSLRecordProtocol.write` @0x5d15 / `read` @0x5870 (and the AEAD branch in
`updateWrite/ReadConnectionState` @0x23cf/0x22b9). This changes record framing,
length, and buffer handling and cannot be execution-validated without the device,
because the full record path uses stream/buffer/library calls the offline BBVM
does not model. Branch marker = state IVLength==4 (CBC AES=16). This is an
implementation + iteration item for the M1-style staging/capture loop (S26x), not
a single missing offset.

### Item 3 — tooling / full-M2-or-nothing

`m2_patch_image.py` stages all byte-exact components on the live M1 image, runs
prechecks (switch defaults confirmed = M1 values), lays out the cave (420B), and
emits the 2-byte routing patches — but **refuses `--emit`** of a deployable image
until the record splice is integrated and device-validated, so no half-GCM image
can advertise a suite that would then fail. Priority rows are likewise withheld
until the splice lands.


---

## RECORD SPLICE — DEVICE-TEST CANDIDATE (2026-12-25)

**Status of this section: DEVICE-TEST CANDIDATE, not READY.** The transform, routing,
conn-state and key schedule are byte-exact/validated (above). The record *splice*
below is statically checked (decode, branch reach, hand stack-proof) but cannot be
execution-validated offline, and surfaces two integration constraints the device
loop must resolve. Main integrates on top of M1 and runs the S292-style loop with
M1 fallback. Tools: `m2_splice.py` (+ `m2_patch_image.py --emit-candidate`).

### Verified anchors (342 disassembly this session)

- `updateWriteConnectionState` @0x23cf: key derivation `invokestatic crypto-2
  cls34 0x4e0c -> local5` (cipher-agnostic; local5 feeds both setCipherKey slot35
  and the AESEngine ctor). CBC engine build @0x2448..0x245f (24B):
  `aload_1; new crypto-1 cls0f; dup; new crypto-9 cls29; dup; aload_5;
  invokespecial crypto-9 0x517b p2; aload_3; invokespecial crypto-1 0x1509 p3;
  setEncryptorEngine(slot27) a2; goto 0x24c2`.
- `SSLRecordProtocol.write` @0x5d15: seq = fld4 (auto-inc @0x5db4); 13B prefix
  seq8||type1||ver2||len2 @0x5d76; output `fld24.write(byte[],int,int)` =
  `invokevirtual op1=0x0005 argc4` (@0x5e9b); writes 5B record header
  (buf[8..12]) then the ciphertext buffer. `read` @0x5870 is the monitor-guarded
  inverse (header parse, content-type dispatch, engine-decrypt, return len).
- AES block primitive: crypto-1 encrypt @0x06e6; AESEncryptorEngine ctor @0x088f.

### Candidate patch A — write conn-state GCM engine (assembled, static-checked)

- **trampoline @0x2448 (3 bytes):** `a2b72f` = `goto_w 0x5400` (overwrites only
  0x2448..0x244a; 0x244b..0x245f become dead).
- **near cave @0x5400 (54B):** `40de302404941640b90303cf330506038f0802de6d4042de39a2a8d040b9030fcfb90529cf4406057b5102420603091503de6da28ed0`
  = `if getIVLength(slot12)!=4 goto CBC; <build raw AESEncryptorEngine(local5),
  setEncryptorEngine, state.setIV(local3)>; goto_w 0x24c2; CBC:<original 24B CBC
  build copied>; goto_w 0x24c2`. Hand stack-proof maxStack=5; decodes clean.
- Mirror change in `updateReadConnectionState` @0x22b9 (decryptor, symmetric).

### Candidate patch B — record handlers (SPEC; see constraints C1/C2)

`gcm_write` (reached by a trampoline at write's encrypt point): build
seq8||type||ver||ptlen (reuse @0x5d76 prefix); explicit_nonce = seq (fld4);
nonce = implicitIV(4,from state field 14)||explicit_nonce(8); ct = CTR(key,nonce,2,pt)
into out[8..]; H = AES(0^16); tag = GHASH(H, AAD13||ct||lenblk) ^ AES(nonce||1) into
out[8+ptlen..]; out[0..7]=explicit_nonce; set record len = ptlen+24; emit via
fld24.write(hdr5) + fld24.write(out). `gcm_read`: split explicit_nonce/ct/tag,
rebuild AAD (len = payloadlen-8-16), verify tag constant-time BEFORE releasing
plaintext via CTR, on mismatch route to the existing bad_record_mac/alert
(athrow) path, increment seq once. Transform validated vs oracle
(`m2_validate.py::test_tls_record`).

### Integration CONSTRAINTS found offline (resolve first in the device loop)

- **C1 — goto_w is 16-bit relative (±32 KB).** HARD. The conn-state cave MUST sit
  **≤0xA4C2** to jump back to 0x24c2; the WTLS crypto cave (0xa400+) is too far for
  that back-jump (0xa5a4->0x24c2 = 0x80E5 > 0x7FFF). So the conn-state branch uses
  its own near cave (candidate 0x5400; confirm dead — M1 uses ~0x5140). Record
  handlers at write/read (~0x5870/0x5d15) CAN reach the WTLS cave (dist ~0x45xx).
- **C2 — crypto routines must be CALLABLE methods.** gfmul/ghash/ctr are validated
  bytecode blobs, not yet method-table entries, so the record handlers cannot
  `invokestatic` them until they are registered in crypto-10's method/exception
  tables (or inlined — ghash calls gfmul in a loop, so gfmul must stay a sub).
  This needs the module method-table layout (Main's `.cod` tooling), not more
  offline RE.

### Two field bindings to confirm on device (B1/B2)

- **B1 key-object compatibility:** candidate assumes crypto-1 AESEncryptorEngine
  ctor @0x088f accepts local5 (the 0x4e0c-derived key) directly. Fallback:
  getKey()->bytes, wrap in crypto-1 AESKey @0x0397. `m2_splice.KEY_DIRECT`.
- **B2 implicit-IV storage:** candidate stores/reads the 4-byte implicit IV in
  SSLConnectionState field 14 via getIV/setIV (slots `IV_GET_SLOT`/`IV_SET_SLOT`,
  ASSUMED 13/14). Confirm from the SSLConnectionState accessor table.

### Buffer / length handling (explicit assumptions)

GCM payload = plaintext_len + 8 (explicit nonce) + 16 (tag). The out buffer must be
sized ptlen+24 (vs CBC's ptlen+macLen+padding). Record header length field (buf[11,12])
= ptlen+24. For read, plaintext_len = record_payload_len - 24. Watch fld10/fld14
size calcs and any pending-buffer reuse in write/read; MAC object (local6) is null
for GCM so the MAC update calls (@0x5e05..0x5e3d) must be bypassed by the handler.

### Device-loop DIAGNOSTICS to log first (in order)

1. On GCM-suite negotiate: does updateWriteConnectionState reach the cave and build
   the engine without ClassCastException? (confirms B1.)
2. Log state.getIV() length/bytes at record time (confirms B2 + the 4-byte IV).
3. Log seq (fld4), the 13-byte AAD, key/IV lengths, and plaintext_len at first write.
4. Capture the first GCM record on the wire; compare explicit_nonce||ct||tag to the
   oracle for the same key/IV/seq/pt (test_tls_record reproduces the expected bytes).
5. Confirm M1 CBC suites still work (fallback probe) — the conn-state trampoline
   touches the shared block-cipher path.

### C3 — cave-region deadness (confirm on device)

The candidate places crypto routines + routing caves at **0xa400..0xa5a4** (WTLS
region) and the conn-state cave at **0x5400**. Both are candidate caves assumed
dead/unused by the live TLS 1.2 path; neither is proven dead offline. Confirm no
live method body is overwritten (cross-check the module method table / layout
report) before relying on the image. `m2_candidate_manifest.json` lists every byte
range changed (also: trampoline @0x2448, switch defaults @0x6e94/@0x704f).

---

## RECORD SPLICE V2 — page-aware re-layout + Main audit fixes (2026-12-25)

Main's audit of the V1 candidate was correct on all three points. **V1
`code_candidate.bin` is withdrawn (do not deploy).** Fixes below.

### Corrected placement model (critical)

Code loads as **0x1000-byte logical pages at independent runtime bases**; the
staging scanner locates each via a per-page marker token. Consequences:
- A cave must be in a **mapped page** (scan-token origins: P2B 0x1e70, CHB 0x2e70,
  VSC 0x3e70, P5B 0x4e70, P6B 0x5e70, P7B 0x6e70, P8B 0x7e70). Logical 0xa400 is
  page origin 0x9e70 — **no token, unpatchable** → rejected.
- `goto_w` is relative; across pages the runtime base differs, so **every goto_w
  cave must be in the SAME page as its source**. (M1 obeys this: clientHello
  splice 0x315b→0x36a0 both CH; checkCipherSuite cave 0x5140 in P5.)
- **0x5400 is LIVE** (checkForDH 0x53e3..0x548f, byte-confirmed) → rejected.

### Proven dead space per page (budget)

| page | origin | dead region | bytes | use |
|---|---|---|---|---|
| P5 | 0x4e70 | verifyCertificateCapabilities body 0x5159..0x5302 (M1 stubbed 0x5130=`0e 1f`) | 426 | crypto method (C2) |
| P7 | 0x6e70 | switch1 NULL/RC4/DES case-bodies 0x6e96..0x6f50 (suites never offered) | 186 | **routing caves (73B) ✓** |
| CH | 0x2e70 | post-clientHello-splice 0x315e..0x31a4 (verify no branch/exc target enters) | ~71 | TBD |
| P2 | 0x1e70 | **none located yet** | 0 | connstate caves need ~110B |

Footprint needed: routing 73 (P7 ✓) + connstate write+read caves ~110 (P2, **unmet**)
+ crypto gfmul/ghash/ctr 347 (P5 verifyCert body, fits as one method) + record
handlers write+read ~300 (P5/overflow). **P5 (426B) cannot hold both the 347B
crypto method AND ~300B of handlers.** So either (a) a second proven dead region in
P5/P6, or (b) a new scan page. See "asks".

### Routing caves — RELOCATED to P7 (emittable, dormant, byte-safe)

gcm_params@0x6e96 (33B) + cave1@0x6eb7 (20B) + cave2@0x6ecb (20B), all page 0x6e70,
in-page with the switch defaults. 2-byte default edits: `@0x6e94 bc00->2300`,
`@0x704f 0c00->7cfe`. The overwritten case-bodies serve only NULL/RC4/DES/export
suites (keys 0-5,0x17,0x18,0x56,0x5a …) which this client never offers, so the
caves are unreachable unless a GCM suite is selected — and GCM is not in priority.
`m2_patch_image.py --emit-candidate` → `code_candidate_v2.bin` (dormant; behaves
exactly like M1) with a page-token manifest.

### Read side resolved (updateReadConnectionState @0x22b9)

Mirrors write: getCipherKey slot3 null-check; getCipherType slot4==2 block test;
key derivation `invokestatic crypto-2 0x26ed` → local5; setCipherKey slot35; the
**decryptor** engine is built @0x2345 (`invokespecial 0x20b6 p4`, version-gated on
fld10 vs 0x0300) and stored via **setDecryptorEngine = slot28** (`de71`). GCM read
branch: if getIVLength==4 build raw AESEncryptorEngine(local5) → setDecryptorEngine
(slot28); same block cipher drives CTR decrypt. Trampoline from ~0x2345, cave in P2.

### B2 corrected — implicit IV storage

The CBC path passes the IV (write aload_3 / read aload_4) **straight to the engine
ctor**; SSLConnectionState has **no getIV/setIV accessor** (V1's slot 13/14
assumption was wrong). Use a **direct `putfield`/`getfield`** on a free
SSLConnectionState reference field to stash the 4-byte implicit IV in the connstate
cave, and read it in gcm_write/gcm_read via the record protocol's write/read-state
field (fld28 / its read analogue). **Confirm a free field index in the
SSLConnectionState field table before emitting** (`m2_splice.IV_FIELD`).

### C2 — crypto routine callability (recommended mechanism)

ghash calls gfmul per block → gfmul must stay a sub (inline gfmul *into ghash's
loop body* so ghash is self-contained, ~193B; ctr self-contained + existing AES
@0x06e6). Recommended: **repurpose the dead verifyCertificateCapabilities method**
(M1 already stubbed it to `0e 1f`; it retains a live method-table entry) as the
shared GCM crypto method, body at 0x5159..0x5302, invoked by both record handlers
via its existing slot. **Confirm before emitting:** (1) verifyCertificateCapabilities'
method slot/selector and arg signature; (2) its header maxStack/maxLocals ≥ ctr's
(5/12) — patch the method header if lower. checkForDH/findDHKeyPair are NOT free
(checkForDH is live). Alternative (a), adding new crypto-10 method-table +
exception-table entries, needs the module method-table layout (Main's .cod tooling).

### Asks for Main (to unblock full M2)

1. A byte-proven dead region in **P2** (0x1e70..0x2e70) ≥110B for the connstate
   write+read caves (or confirm a dead method there).
2. Either a 2nd proven dead P5/P6 region for the ~300B record handlers, **or** add a
   scan token for a page that has proven dead bytes (if 0x9e70, confirm what dead
   space exists there first — being unmapped ≠ dead).
3. Confirm verifyCertificateCapabilities method slot + header (C2) and a free
   SSLConnectionState field index (B2).

### Main staging plan (V2 dormant candidate)

- Patches (all **P7 token P7B**, origin 0x6e70): gcm_params@0x6e96, cave1@0x6eb7,
  cave2@0x6ecb, default1@0x6e94, default2@0x704f. Logical→token in manifest.
- Expected: **identical to M1** — GCM not advertised, caves unreachable. Stage,
  then probe M1 CBC servers (:8464/:8465) → must pass exactly as before. This
  verifies P7 cave bytes land at the right runtime address without risking the live
  path. Then proceed to connstate/handlers once asks 1-3 are met.


---

## RECORD SPLICE V3 — corrected conn-state (per Main's resolutions) (2026-12-25)

Main supplied exact dead regions, module slots and a corrected conn-state design;
the V2 conn-state placement is withdrawn. V3 implements Main's design byte-exact.
P7 routing caves from V2 are kept.

### Two corrections reported back to Main (verified against the M1 image)

1. **Write trampoline site is 0x23ef, not 0x23f0.** The triple `40 de 10`
   (aload_1; getCipherType) is at 0x23ef..0x23f1 (next instr 0x23f2); 0x23f0 is
   `de 10 24`. Read site 0x22d9 matches exactly. V3 uses 0x23ef / back-target 0x23f2.
2. The classdef static-table bytes (0x4b32/0x4b38/0x4b3e) are in the **data**
   section, not the code blob, so they are not patched. The repurposed methods are
   invoked via their EXISTING static entries with `07 12 <lo><hi>` (the live
   `07 12 30 51` at 0x3573 confirms the encoding), so no data-section patch is needed.

### Conn-state GCM engine caves — BYTE-EXACT, static-verified

Placed in the dead `SSLCipherSuites` region (P2, 0x2701..0x2879, 376B; 122B used).
3-byte `goto_w` trampolines replace `40 de 10` at the write/read sites. Each cave:
`if getIVSize(slot12)!=4` -> reproduce `aload_1;getCipherType(slot4)` + `goto_w`
back (exact CBC/stream fallback); else build `new AESEncryptorEngine(key)` (crypto-1
cls3 ctor @0x088f) with the key from KeyMaterial by clientMode
(getClientCipher s3/getServerCipher s4), store via setEncryptorEngine s35 (write) /
setDecryptorEngine s36 (read), store the IV object (getClientIV s7/getServerIV s8)
via setIV s34, then `goto_w` to the method return (0x24c2 write / 0x23ae read). Read
swaps client/server per Main. No `"/CBC"`, no CBC wrapper, no stream setter.

- write cave @0x2701 (61B): `40de302404943140b90303cf3f6300dec0910641de0ca10441de1006038f0802de8d403f6300dec0910641de1ca10441de20de89a28cfd40de10a2b6fc`
- read  cave @0x273e (61B): `40de302404943140b90303cf3f6300dec0910641de10a10441de0c06038f0802de91403f6300dec0910641de20a10441de1cde89a23bfc40de10a263fb`
- write tramp @0x23ef: `a21103` ; read tramp @0x22d9: `a26404`
- Both caves decode clean; all four `goto_w` land exactly (0x24c2/0x23f2/0x23ae/0x22dc);
  client/server key+IV selection correct (read swapped).

### B2 corrected (from Main): SSLConnectionState DOES have getIV/setIV

Fields: 13 _cipherKey, 14 _iv, 15 _encryptor, 16 _decryptor. Virtual slots
(absolute across inheritance): getIV=30, getEncryptorEngine=31, getDecryptorEngine=32,
setIV=34, setEncryptorEngine=35, setDecryptorEngine=36; inherited getIVSize=12,
setEncryptor(stream)=27, setDecryptor(stream)=28. IV comes from KeyMaterial
(getClient/ServerIV s7/s8), an InitializationVector (getData=slot4 -> byte[4]).
`aload_3` in the conn-state methods is the stream arg, NOT an IV (V2 was wrong).
B1: the real key is KeyMaterial.getClient/ServerCipher (runtime AESKey), passed
straight to AESEncryptorEngine ctor @0x088f (fallback: AESKey.getData slot9 + ctor
@0x0397). `local5` at 0x2444/0x2448 is a BlockEncryptorEngine, not a key.

### Static patches — BYTE-EXACT

- verifyCert caller skip @0x3573: `07 12 30 51` -> `cd cd cd cc` (3 pop + nop),
  freeing the class18 static-index1 entry (code 0x5130) for the shared GCM crypto method.
- M1 checkCipherSuite cave relocated 0x5140..0x5158 (25B) -> 0x52c0..0x52d8, inside the
  freed verifyCert exception trailer; trampoline @0x548f offset `af fc` -> `2f fe`
  (goto 0x52c0). Frees 0x5130..0x52bf (≤400B) for the crypto method.

### Candidate `code_candidate_v3.bin` (--emit-v3)

12 patches (prechecks pass at every site): P7 routing + P2 conn-state caves/trampolines
+ caller-skip + CCS relocation. GCM still DORMANT (no priority); conn-state falls back
to CBC for non-GCM. Device test: **M1 CBC (:8464/:8465) must still pass** (the
conn-state trampoline is live). Manifest `m2_candidate_v3_manifest.json` carries
per-patch original bytes + page tokens (P2B/P5B/P7B/CHB).

### PENDING (device loop) — crypto method + record handlers

Not emitted byte-final this pass because their bodies drive the method-header values
(codesize/maxLocals/maxStack) and interact with the record stream/buffer path, which
cannot be execution-validated offline:
- shared GCM crypto method @0x5130 (repurpose verifyCert; header patch: proto=0x5fd7,
  ret=0x571f, attrs=0x0019, nsm=0, parm=3, codesize/maxLocals/maxStack per body) built
  from the validated gfmul/ghash/ctr (inline gfmul into ghash's loop; ctr uses AES @0x06e6);
- read handler @0x539d (class18 idx4, call `07 12 9d 53`) and write handler @0x54be
  (idx7, `07 12 be 54`), headers patched likewise, bodies = AES-GCM framing/AAD/tag/seq/
  decrypt-verify (transform validated in test_tls_record), record-method trampolines in P5.

These are the final device-loop items; the transform math and all control-flow/engine
plumbing around them are now byte-exact.

---

## RECORD SPLICE V4 — AES-call resolved + byte-final GCM primitives (2026-12-25)

### AES block call RESOLVED (was the keystone blocker)

AESEncryptorEngine is crypto-1 (mod 3) class 3; its `encrypt` is virtual method k=5
at code offset **0x06e6**, header **parm=5** (this, inBuf, inOff, outBuf, outOff),
void (net_rim_crypto-1_342_aes_classes.json + disasm). It is called **directly by
(mod,rout)** with `invokenonvirtual_lib 04 03 e6 06 05`, so **no vtable slot is
needed** (the earlier "need the engine's absolute vtable slot" concern is moot).
This unblocks CTR and the whole GCM crypto path.

### Byte-final, validated GCM primitives

- **GHASH inlined** (`build_ghash_inlined`): gfmul folded into the per-block loop so
  it is one self-contained callable — **227 B**, no marker/placeholder calls. 300
  random vectors == reference; stack/CF maxStack=6 maxLocals=12 cf_errors=0. (Long
  body needed wide `goto_w` for the loop exit/back-edge.)
- **CTR** (`build_ctr`): **154 B**, AES via the confirmed `04 03 e6 06 05`. NIST
  TC2/3/4 + TLS-record oracle still green.

### Crypto-method packaging plan (0x5130, 400 B budget)

verifyCert's existing header is 3-arg/void (proto=0x5fd7, ret=0x571f). Fit GHASH as
`ghash(H, data, out)` writing Y into out[] (dlen via `arraylength`), matching that
proto — ~227 B, fits. CTR (154 B) needs a second callable: GHASH+CTR = 381 B both
fit in 0x5130..0x52bf, but CTR needs its own method entry (pointer to 0x5130+227) —
**ask Main for one more proven-unused class18/class13 static entry + token**, or
inline CTR into the handlers (read region 0x539d..0x5480 = 228 B is ~6 B too tight
for CTR+framing; write region 0x54be..0x5609 = 332 B is fine).

### Still PENDING for full byte-final M2 (module-table + device)

- The CTR-entry decision above (1 dead entry or inline + read-region relief).
- Record handlers @0x539d/@0x54be: AAD/tag/seq/decrypt-verify framing + exact
  SSLRecordProtocol read-side buffer/stream/seq field offsets (write side largely
  known: seq=fld4, out=fld24.write slot5, 13B AAD @0x5d76) + P5 record-method
  trampolines. The integrated stream/buffer path is **not execution-validatable
  offline** — device loop required.
- Method-header patches for the repurposed methods (codesize/maxLocals/maxStack)
  finalize once bodies are fixed.

Everything emitted so far (V3 conn-state + routing + static patches, V4 primitives)
is byte-exact/validated; the remainder is the genuinely device/module-table-bound tail.

### V4 addendum — GHASH crypto method emitted (byte-final, dormant)

GHASH packaged as `build_ghash_method` (238 B): `ghash(H, data, out)` writing Y into
out[], dlen via `arraylength`, matching verifyCert's proto=0x5fd7 (3 ref args, void).
Placed at 0x5130 (fits 0x5130..0x521d, < M1 cave 0x52c0). verifyCert header patched to
`3f2ad75f1f57ee001900000c0306` (codesize=238, attrs=0x0019 clearing 0x40, nsm=0,
maxLocals=12, parm=3, maxStack=6). Handlers call it via `07 12 30 51`. Validated (150
vectors == reference; stack/CF 6/12/0); decodes clean in-place in code_candidate_v4.bin
(dormant — caller skipped, no GCM negotiated). `m2_patch_image.py --emit-v4`.

CTR placement (recommended): a shared method in a **0-ref class13 `getSupported*`
method** in P2 (0x2649..0x2701, per Main's dead-space note), called from the handlers
cross-page via `07 0d <lo><hi>` (P2 is a scanned page, so static invoke resolves — unlike
goto_w, module static calls relocate across pages). This keeps both handlers framing-only
and sidesteps the read-region tightness. Pending Main confirming the exact dead entry
(code offset + 0-ref) — or an explicit OK to inline CTR (write handler fits; read ~16 B tight).

### V4 — CTR crypto method emitted; both GCM primitives now byte-final (MAIN UPDATE 1)

- **CTR** packaged as `build_ctr_method` (112 B): `ctr(engine, cb[16], data[])` —
  in-place XOR, `cb` pre-set to IV(12)||be32(initialCtr) (GCM data: 2), increments the
  trailing be32 per block, `dlen=data.length`. 3-arg/void (proto=0x5fd7). Repurposed
  at class13 `removeCipherSuite` **@0x2790** (header @0x2782 patched
  `870ed75f1f5770001900000a0305`: codesize=112, attrs=0x0019, nsm=0, maxLocals=10,
  parm=3, maxStack=5). Fits 0x2790..0x27ff (< live verifyPriorities 0x2879; no overlap
  with conn-state caves ending 0x277b). Call via `07 0d 90 27`. Validated 200 vectors
  == reference CTR; stack/CF 5/10/0.
- Emitted dormant in code_candidate_v4.bin (16 patches; GHASH @0x5130 + CTR @0x2790 +
  V3). verifyPriorities and all live code unchanged; M1 CBC fallback intact.

### Record-handler DESIGN (the remaining device-bound piece)

Both handlers are class18 static entries, 3-arg/void (proto=0x5fd7), calling the two
crypto methods. Using MAIN UPDATE 1 field slots (SSLRecordProtocol `this`):
engine = `this.fld14(_state).getEncryptorEngine(s31)` (write) / `getDecryptorEngine(s32)`
(read); IV4 = `state.getIV(s30).getData(s4)`; write seq = fld4, read seq = fld5;
output = fld24.write(buf,off,len) slot5; input/readStream = fld23/fld25; H = AES(0^16)
via `engine.encrypt(zeros,0,H,0)` (`04 03 e6 06 05`).

**Write seal** (`writeHandler`): cb = IV4||seq8||be32(2); copy plaintext to out[8..];
`ctr(engine, cb, out[8..8+ptlen])` (`07 0d 90 27`); AAD = seq8||type||ver||ptlen;
build ghashIn = AAD|pad16 || ct|pad16 || lenblock(16); `ghash(H, ghashIn, S)`
(`07 12 30 51`); E(J0)=encrypt(IV4||seq8||be32(1)); tag = S^E(J0); out = seq8||ct||tag;
record length = ptlen+24; fld24.write; seq++ (fld4).
**Read open** (`readHandler`): split explicit_nonce(8)||ct||tag(16); cb = IV4||en||be32(2);
rebuild AAD (len = payload-24); ghash+E(J0) → expected tag; constant-time compare to
received tag, on mismatch route to bad_record_mac alert; else `ctr` to decrypt; seq++ (fld5).

**Why not emitted byte-final yet:** the exact record I/O — where `write @0x5d15` hands
the plaintext/length to the splice, output-buffer allocation size, the `read @0x5870`
(0x5870..0x5b86) local/buffer layout, and the alert path — must be traced from the live
record methods and then **device-validated** (the stream/buffer path is not executable in
the offline BBVM). The transform math itself is validated (test_tls_record). This is the
genuine device-loop residual; both crypto primitives it calls are byte-final and callable.

### V4 — write handler assembled (418 B); 2-cave split plan; read deferred (MAIN UPDATE 2)

Traced write @0x5d15 fully: `write(type=l1, data=l2, off=l3, len=l4)`; builds the 13-byte
prefix seq8‖type‖ver‖len into buf(l9) @0x5d76..0x5de4 (seq=fld4, auto-inc @0x5db4); then
arraycopy+MAC+encrypt; output via `this.fld24.write(buf,8,5)` + `fld24.write(cipher,…)`.
Harvested PROVEN tokens from write's own tail: arraycopy=`08 1a 52 34 a6` (5 args),
fld24.write=`67 18` + `01 05 00 04`, AES=`04 03 e6 06 05`, vtable getEncryptorEngine s31=
`de 7c` / getIV s30=`de 78` / getData s4=`de 10` (write uses fld28=_currentWrite).

`build_gcm_write_cave` (m2_handlers.py) — inline cave in write's frame, trampoline at
**0x5df9** (overwrite `41 3a 33`→goto_w; CBC path reproduces aload_2/iload_3/aload_9 and
goto_w 0x5dfd; GCM path tests `fld28.getIVLength()==4`). Builds cb=IV4‖seq8‖be32(2), ct
via `ctr` (`07 0d 90 27`), H=AES(0^16), E(J0), ghashIn=AAD|pad‖CT|pad‖lenblock,
S via `ghash` (`07 12 30 51`), tag=S^E(J0), wire=seq8‖ct‖tag, record len=ptlen+24, two
fld24.write calls. Optimized **418 B**.

**Integration constraint (needs Main/device):** 418 B exceeds either single approved P5
cave (findDHKeyPair 331 B, checkForDH 228 B). Clean fit = **2-cave split**: crypto half
(entry test, cb/ct/CTR, H, E(J0), ghashIn, GHASH, tag) in findDHKeyPair @0x54be (≤331 B),
chained by a same-P5-page goto_w to the output half (assemble out, headers, two writes)
in checkForDH @0x539d (≤228 B). Split boundary must be at an empty-operand-stack point
(after the tag loop). This + the stream/buffer wiring and stack/CF (the offline checker
cannot model getfield/raw invoke tokens) are DEVICE-BOUND. Transform math itself is
validated (test_tls_record). Handler is assembled and persisted; split-emit + device
validation is the next step.

**Read handler** (@0x539d region / read @0x5870): read's decrypt path is STREAM-based
(TLSByteArrayInputStream fld25, DataInputStream fld23, bad_record_mac athrow @0x5aaf/
0x5ad3), not a flat buffer op like write. Needs the read-method local/stream layout traced
+ device validation of the stream splice. Deferred to the device loop; design mirrors
write (swap enc→dec, seq fld5, constant-time tag compare → bad_record_mac alert).

### V5 — GCM WRITE handler EMITTED byte-final (2-cave split); READ fully traced (MAIN UPDATE 3)

**WRITE handler emitted** into code_candidate_v5.bin (20 patches), dormant:
- Trampoline @0x5df9: `41 3a 33` → `goto_w 0x54be` (orphan 0x5dfc=09 unreachable; resume
  0x5dfd=`24 0d 3b 08` intact).
- Region C (findDHKeyPair @0x54be): part1 = **324 B** (≤332), crypto half (GCM test,
  CBC-reproduce, cb/ct via CTR `07 0d 90 27`, H=AES(0), E(J0), ghashIn, S via GHASH
  `07 12 30 51`, tag=S^E(J0)); ends `goto_w 0x539d`.
- Region B (checkForDH @0x539d): part2 = **97 B** (≤228), output half (out=seq8‖ct‖tag,
  record len=ptlen+24, `fld24.write(buf,8,5)` + `fld24.write(out,0,len+24)`, return).
- write header @0x5d07 bumped maxLocals 14→28, maxStack 6→8. Both halves decode clean
  (175 + 50 insns, 0 undecodable). Dormant: trampoline tests `fld28.getIVLength()==4`,
  false for CBC (IVlen=16) → byte-exact reproduce path → M1 untouched. NIST/TLS-record green.

**READ handler — fully traced, design ready; emission pending device-confirmed contract.**
read(this,arg1) @0x5870, maxLocals=22, parm=2, **monitor-locked** on fld7 (_readLock,
monitorenter @0x5875, exception handlers attrs=0x41). Parses 5-byte header from fld8
(_readHeader): type=fld8[0], len=l3 @0x5924. Sets up _currentRead (fld27): macLen=l4,
MAC=l5, decryptor=l6 @0x5934-0x5945. Allocates body buffer l8=new byte[len] @0x595c;
fld23(_input).read fills l8 @0x595e; fld25(_readStream) buffer set @0x5966;
**decrypt @0x596f**: `aload_6(decryptor); aload(8); invokevirtual 0x04 → istore_3`
(plaintext length). MAC-verify follows @0x59c4; **bad_record_mac/alert path @0x5aaf**.

GCM read design (splice @0x596f, replace the decryptor call): test `fld27.getIVLength()==4`;
GCM → l8 = explicit_nonce(8)‖ct‖tag(16), ctlen=len-24; eng=`fld27.getDecryptorEngine`
(s32=de80), iv4=`fld27.getIV(de78).getData(de10)`; cb=iv4‖l8[0..7]‖be32(2); recompute tag
(H, AAD=seq8(fld5)‖type‖ver‖ctlen, ghash, E(J0)); **constant-time** compare to l8[len-16..];
mismatch → bad_record_mac @0x5aaf; match → `ctr` decrypt l8[8..8+ctlen] → plaintext, set
l3=ctlen. Cleanest emission = a **callable** readGcmOpen(this,l8,len)→int in P2 class13
@0x2605 (call `07 0d 05 26`), returning ctlen or −1 (→ route to alert).

GENUINE DEVICE-ONLY RISKS (read — why emission waits on one device fact):
1. **decryptor.processBytes contract**: where CBC decrypt puts plaintext (in-place in l8 /
   into readStream fld25 / new buffer) and exactly what istore_3 means — GCM must match it
   so read's post-decrypt/return path works. Not observable offline.
2. **MAC-skip for GCM**: confirm MAC obj (l5) is null / macLen 0 so @0x59c4+ MAC-verify is
   bypassed, leaving the GCM tag as the sole integrity check.
3. **Return contract + monitor**: l3=plaintext length and the monitorexit on normal/exception
   return must be honoured; a callable readGcmOpen sidesteps the monitor but its int-return
   descriptor differs from the 3-arg/void template.
4. **Alert routing**: reaching bad_record_mac @0x5aaf with the stack/locals it expects.
5. **AAD seq source** (read seq fld5) vs wire explicit_nonce (l8[0..7]).
These are buffer/stream/alert behaviors Main's guidance explicitly assigns to the device
loop. Give me the decryptor.processBytes placement + return contract (risk 1) and I emit
the read handler byte-final the same way as write.

### V6 — READ handler (readGcmOpen) EXECUTION-VALIDATED; decryptor contract confirmed (MAIN UPDATE 4)

**CBC decryptor contract CONFIRMED offline** (SSLBlockDecryptor decrypt body @0x205c..0x208e):
`fld0.processBlocks(data,off,len)` decrypts IN PLACE; `fld2` removes padding; then a
left-shift by 16 strips the explicit IV (`data[i]=data[i+16]`) and it `ireturn`s `len-16`.
⇒ plaintext ends at **data[0..ret] in place**, return = plaintext length. GCM mirrors this.

**readGcmOpen** (`build_read_gcm_open`, m2_handlers.py): `int readGcmOpen(this, body, _dummy)`,
static, callable via `07 0d 05 26` (class13 @0x2605). Verifies the GCM tag over the
CIPHERTEXT, then CTR-decrypts in place so plaintext sits at body[0..ctlen] (CBC contract),
returns ctlen or −1 (tag fail); increments `this._readSequenceNumber` (fld5). AAD =
seq8(fld5)‖type‖ver(fld8[0..2])‖ctlen; constant-time tag compare; calls ctr(`07 0d 90 27`)
and ghash(`07 12 30 51`), AES via `04 03 e6 06 05`; fld27.getDecryptorEngine(s32=de80),
getIV(de78).getData(de10).

**VALIDATED BY EXECUTION** (extended BBVM now models getfield/vtable/static/arraycopy with
mocks; m2_validate_read.py): vs pycryptodome AES-GCM, **decrypt+seq++ 200/200 and
constant-time tamper-reject 200/200 PASS**. Existing NIST/TLS-record suite still green.

**Emission blocker (Main allocation decision — parallel to the write 2-cave approval):**
readGcmOpen is **443 B** and, being a callable method, must be CONTIGUOUS (cannot goto_w
across pages). No single given region fits: P2 @0x2605 = 252 B; Region C (332 B) is occupied
by the write crypto half; Region B tail / checkCertificateType (86 B) / serverAcceptsCertChain
(40 B) are too small and fragmented. Options:
  (A) one contiguous ≥443 B dead callable region, OR
  (B) split into two callables — `readGcmTag(this,body,outTag)` (~280 B, the H/AAD/ghIn/ghash/
      ej0 heavy half) + `readGcmOpen` core (~200 B, fits P2 0x2605: calls tag, compares,
      decrypts, seq++) — which needs a ~300 B callable region in addition to 0x2605 (Region C
      is taken by write; needs a new one or write relocation).
Once a region is set I emit byte-final immediately; the crypto is already proven by execution.

**READ splice + device-execution hypotheses** (the only genuinely device-bound items):
splice at read @0x596f replacing `aload_6.decrypt(l8)` with a GCM test + `readGcmOpen` call
(istore_3), routing −1 to bad_record_mac @0x5aaf. Hypotheses to confirm on device:
(1) for a GCM suite the MAC object (l5 from fld27.slot13) is null / macLen 0, so the
MAC-verify block @0x59c4 must be BYPASSED (jump past it) rather than executed;
(2) exact rejoin/return point so read returns the plaintext length with plaintext at l8[0..];
(3) read's monitor (fld7 _readLock) exit on the GCM return path;
(4) seq-increment ordering vs read's own fld5 increment @0x5a06 (readGcmOpen does it; the
bypassed block must not double-increment).

### V6 final — READ handler EMITTED byte-final (2-callable split) + read splice (MAIN UPDATE 5)

Read routine split per Main's regions, both EMITTED in code_candidate_v6.bin (26 patches),
dormant, and EXECUTION-VALIDATED as a pair (m2_validate_read.py; vs AES-GCM oracle:
decrypt+seq++ + constant-time tamper-reject PASS):
- **readGcmTag** 341 B @0x7243 (class27 addCipherSuite, header @0x7235 → 3-arg/void
  `9b2d...d75f1f57<cs>001900001403 08`), call `07 1b 43 72`: H, AAD, GHASH over ciphertext,
  E(J0), writes tag' → outTag[16].
- **readGcmOpen** 178 B @0x2605 (class13 getSupported, header @0x25f7 → 3-arg/int ret
  0x5723), call `07 0d 05 26`: ctlen=len−24; calls readGcmTag; constant-time compares to
  body[len−16..]; −1 on mismatch; else CTR-decrypt in place to body[0..ctlen]; seq++ (fld5);
  returns ctlen. Both decode clean (204 / 101 insns, 0 undecodable).
- **Read splice**: trampoline @0x596f (`45 33 08` → goto_w 0x5303) to a 40 B test cave in
  checkCertificateType @0x5303 (dead, P5): CBC/non-GCM reproduces the original decryptor
  call byte-exact and rejoins 0x5977; GCM calls readGcmOpen → l3, routes −1 to
  bad_record_mac @0x5aaf, else sets l7:=ctlen and rejoins @0x5a53. Live verifyPriorities
  (0x73c0) / getPriority (0x741d) untouched; write handler + GHASH + CTR intact.

Both GCM record handlers are now emitted byte-final and dormant. GCM negotiates nowhere
yet (priority rows withheld), so the splices test getIVLength()==4 → always the CBC path.

RESIDUAL DEVICE-EXECUTION HYPOTHESES (the only items not provable offline — all in the
read splice integration; both callable crypto routines are execution-validated):
1. **GCM rejoin @0x5a53** — that read's post-MAC finalize (stream-push @0x5a83, monitor
   release @0x5aa5, return l13 @0x5ab2) consumes the in-place plaintext at body[0..ctlen]
   with l7:=ctlen. Best-grounded from the read-tail trace; confirm on device.
2. **MAC-block bypass** — for a GCM suite the MAC object (l5=fld27.slot13) is null/0-len, so
   the MAC-verify block @0x59c4..0x5a52 must be skipped (the splice jumps past it). Confirm
   the GCM conn-state yields a null MAC.
3. **bad_record_mac routing** (−1 → @0x5aaf) reaches the alert/athrow with the state it
   expects (monitor held).
4. **seq ordering** — readGcmOpen increments fld5; the bypassed block must not also do so.
These surface only when a GCM suite is enabled on-device; until then the handlers are inert.

### V6 FINAL — device-ready artifact set, hashes, and staged device tests (MAIN UPDATE 6)

**M2 offline work is complete.** Both GCM record handlers are byte-final and dormant in
code_candidate_v6.bin; all GCM crypto (GHASH, CTR, write, read) is execution-validated; the
opt-in enablement is a separate, reversible patch. `m2_validate_v6.py` passes end-to-end.

**Artifacts + SHA-256 (base = M1-patched 342 image):**
| file | sha256 (first 16) | notes |
|---|---|---|
| code_patched_cur.bin (M1 base code) | `89e9b7b64ee680b1` | input |
| data_patched_cur.bin (M1 base data) | `372e2d343bf15265` | input |
| code_candidate_v6.bin (Stage A, dormant) | `6aeb7ce59496975a` | 53512 B, 26 patches |
| code_gcm_enabled.bin (Stage B code) | `dbbb5aa1d40c13de` | v6 + getPriority int[6] |
| data_gcm_enabled.bin (Stage B data) | `99c8cc6c90d649e4` | M1 data + 24 B (36804) |

`--emit-v6` reproduces code_candidate_v6.bin byte-for-byte from the M1 base with original-byte
prechecks for all 26 patches (deterministic; verified by re-emit). Enablement: `m2_gcm_enable.py`
(+ `m2_gcm_enable_patch.json`).

**STAGE A — dormant (must be byte-safe):** flash code_candidate_v6.bin over the M1 image,
M1 data unchanged. GCM is unreachable (priority still int[4]; every write/read splice tests
getIVLength()==4 → false → byte-exact CBC path). PASS criteria: M1 CBC endpoints (:8464/:8465)
and the public probes behave byte-identically to the pre-V6 M1 image; no regression.

**STAGE B — opt-in GCM (only after Stage A passes):** apply `m2_gcm_enable.py --apply` →
code_gcm_enabled.bin + data_gcm_enabled.bin (repack: set module dataSize += 24, re-sign via
src/tls_patch). 0xC02F/0xC02B are now offered. Test against an ECDHE-GCM server. If the
handshake or a record fails, **revert the enablement only** (2 code bytes @0x7420/0x7422 +
drop 24 data bytes) — the Stage A dormant image and M1 CBC fallback remain intact. This is
where the read-splice device-execution hypotheses are exercised.

**RESIDUAL DEVICE-EXECUTION HYPOTHESES (Stage B only; all in the read splice — both crypto
routines are execution-validated offline):** (1) GCM rejoin @0x5a53 consumes in-place
plaintext with l7:=ctlen; (2) GCM conn-state yields a null MAC so the MAC-verify block
@0x59c4..0x5a52 is correctly bypassed; (3) −1→bad_record_mac @0x5aaf reaches the alert with
the monitor held; (4) seq increment not doubled. Write side: the stream/buffer output path
(fld24.write framing) is likewise only confirmable on device. If any fails, fixes are local
to the splice caves; the validated crypto methods do not change.

---

## V7 — keyex mapping + in-place Stage B + full suite-path audit (MAIN UPDATE 7)

**Status:** `V7_FINAL_OFFLINE_COMPLETE`. code_candidate_v7.bin sha256
`042653e1d3ed858a6630c28dd047a50ea8ed5824d8ff4c308e4219bde892de13` (53512 B, 28 patches,
reproducible). m2_validate_v7.py all green. Base M1 code 89e9b7b6, data 372e2d34.

### Correction 1 — Stage B priority is IN-PLACE (no growth/re-sign)
The 342 staging path writes raw code/data section bins and does not repack/re-sign a grown
COD, so the old grow-to-6 (append int[6] @0x8FAC + getPriority repoint) is retired for the
device. Stage B is now a **16-byte in-place overwrite** of the priority int[4] at raw data
`0x378`: `{C027,C023,003C,002F}` → `{C02F,C02B,C027,C023}` (GCM first so client-order servers
pick GCM; two ECDHE-CBC entries kept as fallback). Data size **36780 unchanged**, no
header/signature change, reversible by restoring the 16 bytes. getPriority (arrayinit @0x741e)
stays int[4]@0x378 untouched. Artifact: data_gcm_enabled.bin sha256 `36cf169e`. Order is a
parameter (m2_gcm_enable.build(order=…)); grow-to-6 kept only as an optional non-device note.

### Correction 2 — getKeyExchangeAlgorithm C02F/C02B → map key 0x2f (keyex-id 1)
`TLSCipherSuites.getKeyExchangeAlgorithm @0x70d5` resolves a suite to a keyex-id via
`MAP.get(normalizedKey)` → `checkcast Byte` → `areturn`. M1 added C027/C023/003C → key 0x2f.
**342 ground truth (dumped):** SSLCipherSuites.<clinit> builds the map with 44 inline puts
@0x768b..0x79c4 (`getstatic MAP; push key; new Byte; dup; push val; Byte.<init>; put; pop`),
and `MAP[0x2f] = Byte(1)` exists in **stock** 342 (M1 makes no map edit — patched == stock
across that range). keyex-id 1 is the ECDHE id both device-verified M1 ECDHE suites borrow;
M1's SKE id-1 arm @0x3657 is the EC handler and the CKE method is replaced. The map also holds
true EC ids 12/16/17 (keys 0x48–0x4a, 0x56–0x5a) but those have no SKE arm (tableswitch @0x2477
covers 0..11), so id 1 is the only value with arms in both switches.

**Patch:** trampoline @0x70d6 overwrites the getstatic opcode+index `6d 1b 70` with
`goto_w 0x7425` (orphan byte 0x70d9 = `00`, unreachable). 35-byte cave @0x7425 (48 B of nop
padding after getPriority's areturn, same P7 page): `getstatic MAP`; if `i2s(suite)` == 0xC02F
or 0xC02B → `bipush 0x2f; goto_w 0x7103` (the live map.get/checkcast/areturn tail); otherwise
`goto_w 0x70da` back into M1's live C027/C023/003C if-chain (MAP still on stack). No method
header change (stack/locals identical to M1's inline path). M1 suites stay byte-identical.
Normalize key is 342-specific (parameterized `norm_key=0x2f`): a base lacking key 0x2f would
use any key mapping to id 1 (e.g. 0x01); 342 keeps 0x2f.

### Audit — all live suite-dependent paths (clean for C02F/C02B)
| Path | Mechanism | C02F/C02B status |
|---|---|---|
| getConnectionState (cave1/cave2) | suite→cipher params routing | M2 routing caves already route C02F/C02B → GCM ✓ |
| getKeyExchangeAlgorithm @0x70d5 | suite→keyex-id | V7 cave → id 1 ✓ |
| getPriority @0x741d | offered-suite list | Stage B in-place (opt-in) ✓ |
| checkCipherSuite @0x5140 | generic membership loop + i2s normalize | suite-agnostic (passes once in list) ✓ |
| cert-capability @0x5130 | blanket `enter;return` bypass | suite-agnostic ✓ |
| SKE/CKE/ext EC handlers (0x3657/0x816c/0x36a0) | keyed on keyex-id 1 | shared with C027/C023 ✓ |
| getPublicKeyAlgorithm | (no M1 patch exists) | C02F(RSA)/C02B(ECDSA) inherit working C027/C023 auth ✓ |

### Device steps
- **Stage A (dormant):** flash code_candidate_v7.bin, keep M1 data (372e2d34). Expect
  byte-for-byte M1 CBC behavior (GCM not advertised; every GCM/keyex path gated by
  getIVLength()==4 / priority). M1 CBC (:8464/:8465) MUST still pass.
- **Stage B (opt-in GCM):** additionally apply the 16-byte in-place data patch
  (→ data_gcm_enabled.bin, 36cf169e), then test a TLS_ECDHE_*_AES_128_GCM_SHA256 server.
- **Residual (unchanged from V6):** read-splice device-execution hypotheses (GCM rejoin
  @0x5a53, MAC-verify bypass) — verifiable only on device.
