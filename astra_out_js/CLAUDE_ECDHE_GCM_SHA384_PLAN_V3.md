# ECDHE + AES-GCM + SHA-384 Implementation Plan V3

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25 06:00 UTC  
**Status**: 342 Verification Complete + Exact Patch Spec

---

## 1. 342 vs 1098 Verification Results

### 1.1 Critical Version Issue (Resolved)

**Problem**: V2 analysis used 1098 decompiled modules; device runs 342.

**Solution**: Used `dis342.py` to extract exact 342 class/method offsets from `net_rim_crypto-10_342_code.bin` and `net_rim_crypto-10_342_data.bin`.

### 1.2 Verification Table

| Item | 1098 Value | 342 Value | Match? | Notes |
|------|------------|-----------|--------|-------|
| crypto-10 code size | 0xcf04 | 0xd108 | ❌ | 342 is larger |
| crypto-10 classrefs | 136 | 166 | ❌ | 342 has more |
| TLSCipherSuites class | #21 | **#27** | ❌ | Renumbered |
| TLSCipherSuites code | varies | **0x70bf-0x7b48** | ✓ verified |
| TLSCipherSuites.clinit | varies | **0x75ee** | ✓ verified |
| TLSCipherSuites.getKeyExchangeAlgorithm | varies | **0x70d5** | ✓ verified |
| TLSCipherSuites.addCipherSuite | varies | **0x7243** | ✓ verified |
| TLSCipherSuiteFactory class | varies | **#26** | ✓ verified |
| TLSCipherSuiteFactory code | varies | **0x6dab-0x70bf** | ✓ verified |
| WTLS classes exist | yes | **yes** | ✓ verified |
| WTLSHandshakeProtocol | varies | **0xa400-0xbec3** (6851 B) | ✓ verified |
| WTLSRecordProtocol | varies | **0xc035-0xcf7f** (3914 B) | ✓ verified |

### 1.3 Items NOT Yet Verified in 342

| Item | 1098 Value | 342 Value | Blocker? |
|------|------------|-----------|----------|
| ECDHKeyAgreement | crypto-2 #42 | **TBD** | Medium - need 342 crypto-2 extraction |
| ECKeyPair | crypto #33 | **TBD** | Medium - need 342 crypto extraction |
| NativeBlockCipher | cldc-6 #65 | **TBD** | Low - only needed for GCM |
| KEY_EXCHANGE_MAP data offset | 0x3fc4 | **TBD** | Medium - need clinit disassembly |

**Recommendation**: ECDH classes likely match 1098 (same OS version family). Verify during implementation.

---

## 2. NativeBlockCipher Analysis (Revised)

### 2.1 Call Path Clarification

**V2 claimed**: NativeBlockCipher directly callable from crypto-10.

**V3 correction**: NativeBlockCipher is **NOT** directly callable. The actual call chain is:

```
TLS Record Layer (crypto-10)
  │
  ▼
SSLBlockDecryptor / SSLBlockEncryptor (crypto-10, local class #10)
  │
  ▼ invokevirtual_lib
BlockEncryptor (crypto-1, classref #150 in 342)
  │
  ▼
AESCBCEncryptorEngine (crypto-1)
  │
  ▼
AESCryptoToken (crypto-2)
  │
  ▼
SoftwareAESCryptoToken (crypto-1)
  │
  ▼ invokestatic_lib
NativeBlockCipher.initializeAES() / .crypt() / .cryptCBC() (native, in net_rim_cldc)
```

### 2.2 GCM Implementation Path

| Option | Feasibility | Code Location | Size Est. |
|--------|-------------|---------------|-----------|
| **A. Direct NativeBlockCipher** | ❌ Hard | Add classref to native module | N/A |
| **B. Extend SoftwareAESCryptoToken** | ✓ Medium | crypto-1 method override | ~300 B |
| **C. Pure bytecode AES+GHASH** | ❌ Very Hard | WTLS code cave | ~1500 B |
| **D. ARM kernel stub** | ✓ Medium | V+0xA40 trigger | ~700 instr |

**Recommended**: Option D (ARM stub) for GCM - already proven pattern from BASE/ENC stages.

**Alternative**: Option B if we can find suitable method slots in crypto-1 to override.

---

## 3. M1 ECDHE-CBC Exact Patch Table (342 Offsets)

### 3.1 ClientHello Extension Patches

**Location**: `stage_snitrust.js` (builds on existing SNI patch)

| Patch | Type | Content | Size |
|-------|------|---------|------|
| EXT1 | supported_groups | `00 0a 00 06 00 04 00 17 00 18` | 10 B |
| EXT2 | ec_point_formats | `00 0b 00 02 01 00` | 6 B |
| EXT3 | sigalg addition | Add `04 03` to existing `00 0d` | +2 B |
| **Total extension growth** | | | **+18 B** |

**Length field adjustments** (all in ClientHello buffer):
- Record length: +18
- Handshake length: +18
- Extensions length: +18

**Stage budget**: Current SNI ~318 instructions; +18 bytes = ~25 more instructions → ~343 (under 360 limit ✓)

### 3.2 Cipher Suite List Patch

**Location**: `stage_cipher.js`, cipher_suites array at P7+0x1bf

**Add before 0x003C**:
```
C0 27    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
C0 23    // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
```

**Length adjustment**: cipher_suites length += 4

### 3.3 KEY_EXCHANGE_MAP Runtime Patch

**Method 1: Direct clinit modification** (requires 342 clinit disassembly)

TLSCipherSuites.clinit at **0x75ee** initializes KEY_EXCHANGE_MAP with ~40 `put()` calls.
Extend with:
```
getstatic KEY_EXCHANGE_MAP
sipush 0xC027     // suite
new Byte
dup
bipush 9          // KEX_ECDHE_RSA
invokespecial Byte.<init>
invokevirtual IntHashtable.put
pop
// Repeat for 0xC023, 0xC02F, 0xC02B
```

**Method 2: Runtime stage patch** (simpler, proven pattern)

Add to existing stage after module loads:
```javascript
// In stage JS, after module code write:
// Find KEY_EXCHANGE_MAP static field address
// Call put() via function pointer invoke
```

**Recommended**: Method 2 - matches existing stage pattern.

### 3.4 ServerKeyExchange Handler Patch

**Location**: SSLHandshakeProtocol.serverKeyExchange

**342 offset**: Need to find tableswitch in code range 0x8156-0x886e (from layout_342.json)

**New ECDHE case bytecode** (~150 bytes):
```
// If KEX == 9 or KEX == 10:
Label_ECDHE:
  aload_1                      // dataBuffer
  invokevirtual readByte       // curve_type (expect 0x03)
  bipush 3
  if_icmpne error
  
  aload_1
  invokevirtual readShort      // named_curve (0x0017 or 0x0018)
  istore curve_id
  
  aload_1
  invokevirtual readByte       // point_len
  istore point_len
  
  iload point_len
  newarray byte
  astore point
  
  aload_1
  aload point
  invokevirtual readFully      // read EC point
  
  // Store server ephemeral pubkey
  // Option A: Reuse existing _publicKey field (RSA)
  // Option B: Use spare byte[] field
  aload_0
  aload point
  putfield _serverECPoint      // need field slot
  
  // Skip signature (trust bypass already in place)
  goto Label_SKE_done
```

**Field reuse plan**: Use `_premasterSecret` temporarily to hold server EC point bytes during handshake (overwritten later with actual premaster).

### 3.5 ClientKeyExchange Builder Patch

**Location**: TLSHandshakeProtocol.clientKeyExchange (342 code ~0x8156+)

**New ECDHE case bytecode** (~200 bytes):
```
// If KEX == 9 or KEX == 10:
Label_CKE_ECDHE:
  // Get curve from named_curve stored earlier
  // For now, hardcode P-256
  
  // Generate ephemeral keypair
  // ECKeyPair kp = new ECKeyPair(ECCryptoSystem.getInstance("secp256r1"))
  invokestatic ECCryptoSystem.getInstance("secp256r1")
  astore curve_sys
  
  new ECKeyPair
  dup
  aload curve_sys
  invokespecial ECKeyPair.<init>(ECCryptoSystem)
  astore kp
  
  // Compute shared secret
  // byte[] Z = ECDHKeyAgreement.generateSharedSecret(privKey, serverPubKey, false)
  aload kp
  invokevirtual ECKeyPair.getECPrivateKey
  aload_0
  getfield _serverECPoint      // server's point bytes
  // Need to construct ECPublicKey from bytes - TBD
  iconst_0                     // no cofactor
  invokestatic ECDHKeyAgreement.generateSharedSecret
  astore Z
  
  // Set premaster secret
  aload_0
  aload Z
  putfield _premasterSecret    // 32 bytes for P-256
  
  // Write ClientKeyExchange
  // point = kp.getECPublicKey().getEncoded()
  aload kp
  invokevirtual ECKeyPair.getECPublicKey
  invokevirtual ECPublicKey.getEncoded
  astore client_point
  
  aload dataBuffer
  aload client_point
  arraylength
  invokevirtual DataBuffer.write(int)
  
  aload dataBuffer
  aload client_point
  invokevirtual DataBuffer.write(byte[])
  
  goto Label_CKE_done
```

### 3.6 Premaster Length Fixes

**Problem**: Multiple hardcoded `bipush 48` for RSA premaster length.

**342 locations** (need to verify via disassembly):
| Code Offset | Context | Fix |
|-------------|---------|-----|
| ~0x83xx | master_secret derivation | Use `arraylength` |
| ~0x84xx | key_expansion | Use `arraylength` |
| ~0x85xx | Finished verify | May be OK (uses master, not premaster) |

**Recommended fix**: 
```
// Replace: bipush 48
// With:    aload _premasterSecret; arraylength
```

This is a 1-byte → 3-byte change; may need NOP padding elsewhere to maintain stack balance.

---

## 4. M2 AES-GCM Patches (Deferred)

### 4.1 Recommended Approach: ARM Stub

Since NativeBlockCipher is not directly accessible, implement GCM via ARM kernel stub:

**GCM Setup Stub** (run once per session):
- Input: AES key (16/32 bytes) in DBUF
- Compute: AES round keys, H = AES(K, 0^128)
- Output: GCM state block in DBUF

**GCM Decrypt Stub** (run per record):
- Input: nonce (12B), ciphertext, tag in DBUF
- Process: AES-CTR decrypt, GHASH verify
- Output: plaintext or error flag in DBUF

**Code space**: WTLS methods (12KB available) - more than sufficient.

### 4.2 GHASH Algorithm (Corrected)

**NIST SP 800-38D compliant** (big-endian, MSB-first):

```java
// GF(2^128) multiply: X * H with reduction polynomial R
// R = x^128 + x^7 + x^2 + x + 1 = 0xE1 at bit 120
void ghash_multiply(int[] X, int[] H, int[] result) {
    int[] V = {X[0], X[1], X[2], X[3]};
    int[] Z = {0, 0, 0, 0};
    
    for (int i = 0; i < 128; i++) {
        // If bit i of H is set (MSB-first)
        int word = i / 32;
        int bit = 31 - (i % 32);
        if ((H[word] & (1 << bit)) != 0) {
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
    
    result[0] = Z[0]; result[1] = Z[1]; result[2] = Z[2]; result[3] = Z[3];
}
```

**Test Vector (NIST):**
- H = 0x66e94bd4ef8a2c3b884cfa59ca342b2e
- X = 0x00000000000000000000000000000000
- Result = 0x00000000000000000000000000000000 (zero block)

### 4.3 TLS 1.2 GCM Record Structure

```
TLS Record (GCM):
+--------+--------+--------+------------------+------------------+--------+
| Type   | Version| Length | Explicit Nonce   | Ciphertext       | Tag    |
| 1 byte | 2 bytes| 2 bytes| 8 bytes          | variable         | 16 bytes|
+--------+--------+--------+------------------+------------------+--------+

Nonce (12 bytes) = implicit_IV (4 bytes from key expansion) || explicit_nonce (8 bytes from record)
J0 = Nonce || 0x00000001
Counter starts at 2 for encryption (1 is used for tag)
AAD = seq_num (8) || type (1) || version (2) || plaintext_length (2)
```

---

## 5. Blockers & Unknowns

### 5.1 Critical (Must Resolve Before M1)

| Item | Status | Resolution |
|------|--------|------------|
| ECDH class ordinals in 342 | **TBD** | Extract crypto-2 from chevka_payload or verify via test |
| ECPublicKey.fromBytes() existence | **TBD** | May need alternative: construct from X/Y coordinates |
| Premaster length hardcode sites | **TBD** | Need 342 SSLHandshakeProtocol disassembly |

### 5.2 Medium (Can Work Around)

| Item | Status | Workaround |
|------|--------|------------|
| New field for server EC point | **TBD** | Reuse `_premasterSecret` temporarily |
| Classref addition at runtime | **TBD** | May need data section expansion |

### 5.3 Low (GCM Only)

| Item | Status | Notes |
|------|--------|-------|
| NativeBlockCipher direct access | ❌ Not feasible | Use ARM stub instead |
| GCM cipher suite metadata | **TBD** | Add after ECDHE-CBC works |

---

## 6. Recommendation

### Phase 1: M1 ECDHE-CBC (1-2 weeks)

1. ✅ Implement ClientHello extensions (supported_groups, ec_point_formats)
2. ✅ Add ECDHE cipher suites to list
3. ⚠️ Patch KEY_EXCHANGE_MAP via runtime stage
4. ⚠️ Add ServerKeyExchange ECDHE parser
5. ⚠️ Add ClientKeyExchange ECDHE builder
6. ⚠️ Fix premaster length assumptions
7. Test against: anchor.fm, github.com, local 8464/8465 servers

### Phase 2: M2 AES-GCM (2-3 weeks after M1)

1. Implement GCM ARM stub (setup + decrypt)
2. Add GCM cipher suite metadata
3. Integrate GCM record layer
4. Test against: feeds.megaphone.fm, en.wikipedia.org, local 8460/8461 servers

### Phase 3: SHA-384 (Optional)

Only needed for AES-256-GCM-SHA384 suites; defer indefinitely if AES-128-GCM-SHA256 covers all hosts.

---

## 7. Test Server Configurations

Already running on host (per task):
- Port 8460: ECDHE-RSA-AES128-GCM-SHA256
- Port 8461: ECDHE-ECDSA-AES128-GCM-SHA256
- Port 8464: ECDHE-RSA-AES128-SHA256 (CBC)
- Port 8465: ECDHE-ECDSA-AES128-SHA256 (CBC)

**M1 test sequence**:
1. Device → 8464 (ECDHE-RSA-CBC) - validates full ECDHE flow
2. Device → 8465 (ECDHE-ECDSA-CBC) - validates ECDSA cert handling
3. Device → anchor.fm - validates real-world host

**M2 test sequence**:
1. Device → 8460 (GCM) - validates GCM decrypt
2. Device → feeds.megaphone.fm - validates real-world GCM host
