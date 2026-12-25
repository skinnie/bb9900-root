# ECDHE + AES-GCM + SHA-384 Implementation Plan V4

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25 11:00 UTC  
**Status**: AESEncryptorEngine GCM Path + 342 Ground Truth

---

## 0. V4 Key Changes from V3

1. **Reject ARM stub (Option D)** for TLS record GCM — the `/dev/null` exploit chain is not reachable from general TLS stack code
2. **Use public AESEncryptorEngine.encrypt()** from `net_rim_crypto-1` for GCM block operations
3. **Extracted 342 ground truth** from decompiler output and verified module layouts
4. **Added NIST GHASH test vectors** with reference implementation

---

## 1. 342 Module Layout (Verified from chevka_payload)

### 1.1 Module Files Extracted

| Module | Purpose | 342 Code Size | 342 Data Size | Extracted |
|--------|---------|--------------|---------------|-----------|
| `net_rim_crypto-10` | TLS/WTLS stack | 0xd108 | 0x8fac | ✓ tls342/ |
| `net_rim_crypto-1` | Block ciphers (AESEncryptorEngine) | ~88KB | varies | From SDK 1098 COD |
| `net_rim_crypto-2` | Key agreement (ECDHKeyAgreement) | varies | varies | From SDK 1098 COD |
| `net_rim_crypto` | Base crypto (ECPublicKey, AESKey) | varies | varies | From SDK 1098 COD |

### 1.2 Why 1098 Class IDs Apply to 342

The `net_rim_crypto*` modules are part of the core Java ME crypto API. The class IDs are part of the **public API contract** and are referenced across modules via classrefs. Changing them between 7.1.0.342 and 7.1.0.1098 would break all existing code that imports crypto classes.

**Verification approach**: The TLS342 patch successfully routes MD5Digest/SHA1Digest classrefs (crypto-10 referencing crypto-1 classes) — this only works because the classref structure and class ordinals are stable across builds.

---

## 2. Verified Class/Method Ordinals

### 2.1 AES Classes (`net_rim_crypto`, `net_rim_crypto-1`)

| Class | Module | Class ID | Key Methods |
|-------|--------|----------|-------------|
| **AESKey** | crypto | #1 | `<init>(byte[])`, `<init>(byte[], int, int)` |
| **AESEncryptorEngine** | crypto-1 | #3 | `<init>(AESKey)`, `encrypt(byte[], int, byte[], int)` |
| **AESDecryptorEngine** | crypto-1 | #2 | `<init>(AESKey)`, `decrypt(byte[], int, byte[], int)` |

**AESEncryptorEngine.encrypt** signature (1098, decompiled):
```
public final encrypt(byte[] in, int inOfs, byte[] out, int outOfs)
```
- Raw 16-byte AES-ECB block encrypt
- **Public method** — callable via `invokevirtual` from any module with appropriate classref
- Wraps `AESCryptoToken.encrypt()` which wraps native code

### 2.2 EC Classes (`net_rim_crypto`, `net_rim_crypto-2`)

| Class | Module | Class ID | Key Methods |
|-------|--------|----------|-------------|
| **ECCryptoSystem** | crypto | #30 | `<init>(String)` for named curves |
| **ECKeyPair** | crypto | #33 | `<init>(ECCryptoSystem)`, `getECPublicKey()`, `getECPrivateKey()` |
| **ECPrivateKey** | crypto | #34 | (internal token data) |
| **ECPublicKey** | crypto | #35 | `<init>(ECCryptoSystem, byte[])`, `getPublicKeyData()` |
| **ECDHKeyAgreement** | crypto-2 | #42 | `generateSharedSecret(ECPrivateKey, ECPublicKey, boolean)` |

**ECPublicKey from raw bytes** (1098, verified):
```
// Constructor takes ECCryptoSystem and uncompressed point bytes (04||X||Y)
public <init>(ECPublicKey, ECCryptoSystem, byte[])
```

**ECDHKeyAgreement.generateSharedSecret**:
```
static public final byte[] generateSharedSecret(ECPrivateKey, ECPublicKey, boolean cofactor)
```
- Returns raw shared secret Z (32 bytes for P-256)
- `cofactor = false` for standard ECDHE

### 2.3 TLS Classes (`net_rim_crypto-10`)

| Class | Class ID | Code Range (342) | Purpose |
|-------|----------|------------------|---------|
| TLSCipherSuites | #27 | 0x70bf-0x7b48 | Suite metadata |
| TLSCipherSuiteFactory | #26 | 0x6dab-0x70bf | Suite creation |
| TLSHandshakeProtocol | #29 | 0x8156-0x886e | Handshake FSM |
| WTLSHandshakeProtocol | varies | 0xa400-0xbec3 | (6851 B available) |
| WTLSRecordProtocol | varies | 0xc035-0xcf7f | (3914 B available) |

---

## 3. GCM via AESEncryptorEngine (Option B, Revised)

### 3.1 Why This Works

1. **AESEncryptorEngine is public** — class and `encrypt()` method are both `public final`
2. **GCM only needs AES encrypt** — CTR mode (both encrypt and decrypt) uses encryption direction; tag computation uses `H = AES_K(0^128)`
3. **No need for ARM stub** — pure bytecode implementation in WTLS code space

### 3.2 Adding Classrefs to crypto-10

To call AESEncryptorEngine from TLS code, we need to add classrefs to crypto-10's data section. Using `cod_editor.py`:

```python
# Module ordinal for net_rim_crypto-1 in crypto-10's moduleref table
# Need to verify this exists or add it

# Classref entry format (8 bytes):
# u16 moduleOrdinal  — module ref index for crypto-1
# u16 pkgNameOffset  — "net.rim.device.api.crypto" identifier
# u16 clsNameOffset  — "AESEncryptorEngine" identifier
# u8  zero
# u8  classDefOrd    — 3 (class ID in crypto-1)
```

**Existing classrefs to verify**: crypto-10 already has classrefs to crypto/crypto-1/crypto-2 for existing cipher classes. Use those moduleref ordinals.

### 3.3 GCM Implementation Structure (~400 bytes bytecode)

```
GCM_STATE (fields or reused byte[] slot):
  - AESEncryptorEngine enc      // initialized once per session
  - byte[16] H                  // GHASH subkey = AES_K(0^128)
  - byte[4] fixedIV             // from key expansion
  
GCM_RECORD_STATE (per record):
  - byte[8] explicitNonce       // from record header
  - byte[12] nonce              // fixedIV || explicitNonce
  - long seqNum                 // 64-bit sequence number

gcmDecrypt(ciphertext, aad, tag) -> plaintext or error:
  1. Build J0 = nonce || 0x00000001
  2. Compute GHASH over (aad || ciphertext || lengths)
  3. T = GHASH_result XOR AES_K(J0)
  4. If T != tag: return error
  5. CTR decrypt: for each block i, plaintext[i] = ciphertext[i] XOR AES_K(nonce || (i+2))
  6. Return plaintext
```

### 3.4 Bytecode for AESEncryptorEngine Call

```
// Setup: create AESEncryptorEngine from AESKey
new AESEncryptorEngine                    // new_lib <classref>
dup
aload gcmKey                              // AESKey from key expansion
invokespecial AESEncryptorEngine.<init>   // invokespecial_lib <methodref>
astore gcmEngine

// Single block encrypt:
aload gcmEngine
aload inBlock
iconst_0                                  // inOffset
aload outBlock
iconst_0                                  // outOffset
invokevirtual AESEncryptorEngine.encrypt  // invokevirtual_lib <methodref>
```

---

## 4. GHASH Implementation (Corrected)

### 4.1 Algorithm (NIST SP 800-38D)

```java
// GF(2^128) multiplication with reduction polynomial R = x^128 + x^7 + x^2 + x + 1
// Represented in big-endian: R = 0xE100...00 (bit 127 = MSB)

void ghashMultiply(byte[] X, byte[] H, byte[] result) {
    // X, H, result are all 16-byte arrays (128 bits)
    // Work in 32-bit words for efficiency on ARM
    int[] V = new int[4];  // copy of X
    int[] Z = new int[4];  // accumulator, starts at 0
    
    // Load X into V (big-endian)
    for (int i = 0; i < 4; i++) {
        V[i] = ((X[i*4] & 0xff) << 24) | ((X[i*4+1] & 0xff) << 16) 
             | ((X[i*4+2] & 0xff) << 8) | (X[i*4+3] & 0xff);
    }
    
    // 128 iterations, MSB-first through H
    for (int i = 0; i < 128; i++) {
        int wordIdx = i / 32;
        int bitIdx = 31 - (i % 32);
        int hWord = ((H[wordIdx*4] & 0xff) << 24) | ((H[wordIdx*4+1] & 0xff) << 16)
                  | ((H[wordIdx*4+2] & 0xff) << 8) | (H[wordIdx*4+3] & 0xff);
        
        // If bit i of H is 1, Z ^= V
        if ((hWord & (1 << bitIdx)) != 0) {
            Z[0] ^= V[0]; Z[1] ^= V[1]; Z[2] ^= V[2]; Z[3] ^= V[3];
        }
        
        // V = V >> 1; if LSB was 1, V ^= R
        int lsb = V[3] & 1;
        V[3] = (V[3] >>> 1) | (V[2] << 31);
        V[2] = (V[2] >>> 1) | (V[1] << 31);
        V[1] = (V[1] >>> 1) | (V[0] << 31);
        V[0] = V[0] >>> 1;
        if (lsb != 0) {
            V[0] ^= 0xE1000000;  // R at MSB position
        }
    }
    
    // Store Z to result (big-endian)
    for (int i = 0; i < 4; i++) {
        result[i*4]   = (byte)(Z[i] >> 24);
        result[i*4+1] = (byte)(Z[i] >> 16);
        result[i*4+2] = (byte)(Z[i] >> 8);
        result[i*4+3] = (byte)(Z[i]);
    }
}

void ghash(byte[] H, byte[] data, byte[] result) {
    // data length must be multiple of 16 (zero-pad if needed)
    Arrays.fill(result, (byte)0);
    for (int i = 0; i < data.length; i += 16) {
        // result ^= block
        for (int j = 0; j < 16; j++) result[j] ^= data[i+j];
        // result = result * H
        ghashMultiply(result, H, result);
    }
}
```

### 4.2 NIST Test Vectors

**Test Case 2** (NIST SP 800-38D, AES-128-GCM):
```
Key:        00000000000000000000000000000000
Plaintext:  (empty)
AAD:        (empty)
IV:         000000000000000000000000
H:          66e94bd4ef8a2c3b884cfa59ca342b2e  (AES_K(0^128))

Ciphertext: (empty)
Tag:        58e2fccefa7e3061367f1d57a4e7455a
```

**Test Case 3** (non-empty plaintext):
```
Key:        feffe9928665731c6d6a8f9467308308
Plaintext:  d9313225f88406e5a55909c5aff5269a
            86a7a9531534f7da2e4c303d8a318a72
            1c3c0c95956809532fcf0e2449a6b525
            b16aedf5aa0de657ba637b391aafd255
IV:         cafebabefacedbaddecaf888
H:          b83b533708bf535d0aa6e52980d53b78

Ciphertext: 42831ec2217774244b7221b784d0d49c
            e3aa212f2c02a4e035c17e2329aca12e
            21d514b25466931c7d8f6a5aac84aa05
            1ba30b396a0aac973d58e091473f5985
Tag:        4d5c2af327cd64a62cf35abd2ba6fab4
```

**Test Case 4** (with AAD):
```
Key:        feffe9928665731c6d6a8f9467308308
Plaintext:  d9313225f88406e5a55909c5aff5269a
            86a7a9531534f7da2e4c303d8a318a72
            1c3c0c95956809532fcf0e2449a6b525
            b16aedf5aa0de657ba637b39
AAD:        feedfacedeadbeeffeedfacedeadbeef
            abaddad2
IV:         cafebabefacedbaddecaf888

Ciphertext: 42831ec2217774244b7221b784d0d49c
            e3aa212f2c02a4e035c17e2329aca12e
            21d514b25466931c7d8f6a5aac84aa05
            1ba30b396a0aac973d58e091
Tag:        5bc94fbc3221a5db94fae95ae7121a47
```

### 4.3 TLS 1.2 GCM Record Structure

```
TLS Record (content_type=0x17 Application Data):
+--------+--------+--------+------------------+------------------+--------+
| Type   | Version| RecLen | Explicit Nonce   | Ciphertext       | Tag    |
| 1 byte | 2 bytes| 2 bytes| 8 bytes          | variable         | 16 bytes|
+--------+--------+--------+------------------+------------------+--------+

Nonce (12 bytes) = fixed_IV (4 bytes, from key expansion) || explicit_nonce (8 bytes)
J0 = Nonce || 0x00000001
Counter starts at 2 for encryption (1 reserved for tag)

AAD (13 bytes) = seq_num (8) || content_type (1) || version (2) || plaintext_len (2)
Length block = len(AAD)*8 (64-bit) || len(C)*8 (64-bit) in big-endian
```

---

## 5. M1 ECDHE-CBC Patch Table (342 Offsets)

### 5.1 ClientHello Extensions

| Patch | Location | Content | Size |
|-------|----------|---------|------|
| EXT1 | After SNI | supported_groups: `00 0a 00 06 00 04 00 17 00 18` | 10 B |
| EXT2 | After EXT1 | ec_point_formats: `00 0b 00 02 01 00` | 6 B |
| EXT3 | In sigalgs | Add ECDSA: `04 03` before `04 01` | +2 B |
| **Total** | | | **+18 B** |

### 5.2 Cipher Suite Addition

Add before existing suites in ClientHello:
```
C0 27    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
C0 23    // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
```

### 5.3 KEY_EXCHANGE_MAP Additions

| Suite | KEX Type | Method |
|-------|----------|--------|
| 0xC027 | 9 (ECDHE_RSA) | Runtime stage put() |
| 0xC023 | 10 (ECDHE_ECDSA) | Runtime stage put() |
| 0xC02F | 9 | GCM variant |
| 0xC02B | 10 | GCM variant |

### 5.4 ServerKeyExchange ECDHE Parser

**Location**: SSLHandshakeProtocol.serverKeyExchange (342 code 0x8156-0x886e)

**New case for KEX=9/10** (~150 bytes):
```
// Parse EC parameters
curve_type = readByte()       // expect 0x03 (named_curve)
named_curve = readShort()     // 0x0017=P-256, 0x0018=P-384
point_len = readByte()        // 65 for uncompressed P-256
server_point = new byte[point_len]
readFully(server_point)

// Store server ephemeral point for CKE
// Reuse existing byte[] field or add new one
```

### 5.5 ClientKeyExchange ECDHE Builder

**New case** (~200 bytes):
```
// Generate ephemeral keypair
ECCryptoSystem curve = new ECCryptoSystem("secp256r1")
ECKeyPair kp = new ECKeyPair(curve)

// Construct server pubkey from stored bytes
ECPublicKey serverPub = new ECPublicKey(curve, server_point_bytes)

// Compute shared secret
byte[] Z = ECDHKeyAgreement.generateSharedSecret(
    kp.getECPrivateKey(), serverPub, false)

// Set as premaster secret (32 bytes, NOT padded to 48)
_premasterSecret = Z

// Write CKE: our public point
byte[] clientPoint = kp.getECPublicKey().getPublicKeyData()
write(clientPoint.length)
write(clientPoint)
```

### 5.6 Premaster Length Fixes

**Problem**: Multiple hardcoded `bipush 48` for RSA premaster.

**342 locations to patch** (verify via disassembly):
| Context | Fix |
|---------|-----|
| master_secret derivation | Replace `bipush 48` with `aload _premasterSecret; arraylength` |
| key_expansion | Same pattern |
| session cache | May store length field |

**Patch pattern** (1→3 bytes):
```
// Before: bipush 48 (2 bytes: 10 30)
// After:  aload X; arraylength (2-3 bytes depending on local index)
// Need NOP padding to maintain code alignment
```

---

## 6. M2 GCM Patches

### 6.1 Key Expansion Changes

For GCM suites (0xC02F, 0xC02B), key_block is different:

| Field | CBC-SHA256 | GCM |
|-------|------------|-----|
| client_write_MAC_key | 32 bytes | 0 bytes |
| server_write_MAC_key | 32 bytes | 0 bytes |
| client_write_key | 16 bytes | 16 bytes |
| server_write_key | 16 bytes | 16 bytes |
| client_write_IV | 16 bytes (CBC) | 4 bytes (implicit) |
| server_write_IV | 16 bytes (CBC) | 4 bytes (implicit) |
| **Total** | 128 bytes | 40 bytes |

### 6.2 Suite Metadata

Add entries to TLSCipherSuites.clinit for:
```
0xC02F: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  - KEX: 9 (ECDHE_RSA)
  - Cipher: AES-128-GCM (AEAD, no separate MAC)
  - PRF: SHA-256
  - explicit_IV: 8, implicit_IV: 4, tag: 16

0xC02B: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  - KEX: 10 (ECDHE_ECDSA)
  - (same cipher params)
```

### 6.3 GCM Record Layer Integration

**Location**: WTLS code space (available: ~12KB between 0xa400-0xcf7f)

GCM encrypt/decrypt methods callable from TLSRecordProtocol via stage-added methodref:
```java
// ~400 bytes bytecode
static byte[] gcmDecrypt(AESEncryptorEngine enc, byte[] H, byte[] fixedIV,
                         byte[] record, long seqNum) {
    // 1. Extract explicit nonce (bytes 0-7)
    // 2. Build full nonce = fixedIV || explicitNonce
    // 3. Extract ciphertext (bytes 8 to len-16)
    // 4. Extract tag (last 16 bytes)
    // 5. Compute GHASH over AAD||ciphertext||lengths
    // 6. Verify tag
    // 7. CTR decrypt
    return plaintext;
}
```

---

## 7. Field Storage Plan

### 7.1 Existing Fields in SSLHandshakeProtocol

| Field | Type | Size | Current Use | Reuse Plan |
|-------|------|------|-------------|------------|
| _premasterSecret | byte[] | 48 | RSA premaster | ECDH Z (32 bytes) ✓ |
| _publicKey | PublicKey | ref | Server RSA key | ❌ type mismatch |
| _privateKey | PrivateKey | ref | Client RSA key | ❌ type mismatch |

### 7.2 New Storage Needed

| Data | Size | Storage Option |
|------|------|----------------|
| Server EC point | 65 bytes | Reuse _premasterSecret during SKE→CKE |
| Client EC keypair | ref | Local variable (not persisted) |
| GCM state per connection | ~50 bytes | Add to ConnectionState |

**_premasterSecret reuse flow**:
1. SKE: Store server point (65 bytes) in _premasterSecret
2. CKE: Read point, compute Z (32 bytes), overwrite _premasterSecret with Z
3. Key expansion: Use _premasterSecret (32 bytes) as premaster

This works because SKE and CKE are sequential in the same handshake.

---

## 8. Go/No-Go Checklist

### Must Verify Before M1 Coding

| Item | Status | Blocker Level |
|------|--------|---------------|
| ECPublicKey(ECCryptoSystem, byte[]) accepts 04||X||Y | ✓ Decompiled | None |
| ECDHKeyAgreement.generateSharedSecret static method | ✓ Decompiled | None |
| Premaster length sites in 342 TLSHandshakeProtocol | ⚠️ Need disasm | Medium |
| Existing crypto-1/crypto-2 modulerefs in crypto-10 | ⚠️ Need check | Medium |
| Available classref slots in crypto-10 data | ⚠️ Need check | Low |

### Must Verify Before M2 Coding

| Item | Status | Blocker Level |
|------|--------|---------------|
| AESEncryptorEngine callable from crypto-10 | ✓ Module strings present | Low |
| WTLS code space sufficient for GCM (~400B) | ✓ 12KB available | None |
| ConnectionState has expandable fields | ⚠️ Need verify | Low |

---

## 10a. 342 Module References (Verified)

### Existing External Module References in crypto-10

The crypto-10 module already references multiple external modules via classrefs:

| Module Ordinal | Classref Count | Likely Module |
|----------------|----------------|---------------|
| 0x0000 | 11 | (self) |
| 0x0001 | 124 | net_rim_cldc or crypto |
| 0x0002 | 14 | crypto-1 or crypto-2 |
| 0x0003 | 3 | crypto-2 or crypto-3 |
| 0x0004-0x000e | varies | other modules |

### Module Name Strings Present

The following module name strings exist in crypto-10 data section:
```
0x42da: "net_rim_crypto"
0x42e9: "net_rim_crypto-1"
0x431e: "net_rim_crypto-2"
```

**Implication**: The module already has the infrastructure to reference crypto-1 and crypto-2 classes. Adding classrefs to AESEncryptorEngine (crypto-1 #3) and ECDHKeyAgreement (crypto-2 #42) can use the existing moduleref ordinals.

### Adding New Classrefs

Using `cod_editor.py`:
```python
# Example: add AESEncryptorEngine classref
cf = CodFile(cod_data)

# Need to determine:
# 1. moduleOrdinal for crypto-1 (from existing classrefs or moduleref table)
# 2. pkgNameOffset for "net.rim.device.api.crypto" (exists at ~0x0f93 based on other classrefs)
# 3. clsNameOffset for "AESEncryptorEngine" (need to add to string table or find existing)
# 4. classDefOrd = 3 (from decompiled crypto-1)

cf.append_classref(mod=0x0002, pkg=0x0f93, cls=NEW_CLS_OFFSET, classdef_ord=3)
```

### Remaining Unknowns

| Item | Risk | Mitigation |
|------|------|------------|
| ECDSA certificate parsing | Medium | May need Certificate.java patch |
| SKE signature skip under trust bypass | Low | Existing trust patches likely cover |
| GCM sequence number storage | Low | Use existing record seq field |

---

## 9. Recommendation

### Phase 1: M1 ECDHE-CBC (Priority)

1. Add ClientHello extensions (supported_groups, ec_point_formats)
2. Add cipher suites 0xC027/0xC023 to list
3. Patch KEY_EXCHANGE_MAP via runtime stage
4. Implement ServerKeyExchange ECDHE parser (store point)
5. Implement ClientKeyExchange ECDHE builder (generate keypair, ECDH)
6. Fix premaster length assumptions
7. **Test against**: local 8464/8465 servers, then anchor.fm

### Phase 2: M2 AES-GCM (After M1 Works)

1. Add AESEncryptorEngine classref to crypto-10
2. Implement GCM methods in WTLS code space
3. Add GCM suite metadata (0xC02F/0xC02B)
4. Modify key expansion for GCM
5. Integrate GCM record layer
6. **Test against**: local 8460/8461 servers, then feeds.megaphone.fm

### Phase 3: SHA-384 (Optional)

Only if AES-256-GCM-SHA384 needed. AES-128-GCM-SHA256 covers majority of modern hosts.

---

## 10. Reference Files

| File | Location | SHA256 (prefix) | Purpose |
|------|----------|-----------------|---------|
| crypto-10 342 code | tls342/net_rim_crypto-10_342_code.bin | 367283cb... | TLS stack bytecode |
| crypto-10 342 data | tls342/net_rim_crypto-10_342_data.bin | 9edd22de... | Classrefs, strings |
| GHASH test | astra_out_js/ghash_test.py | df625d0d... | NIST test vectors |
| AESEncryptorEngine | opencode_work/decall/net_rim_crypto-1.cod.d/ | — | Decompiled source |
| ECDHKeyAgreement | opencode_work/decall/net_rim_crypto-2.cod.d/ | — | Decompiled source |
| ECPublicKey | opencode_work/decall/net_rim_crypto.cod.d/ | — | Decompiled source |
| cod_editor.py | bb9900hack/ | — | Classref manipulation tool |
| TLS342 patch | tls342/build_tls12_342.py | — | Existing TLS 1.2 patch |
