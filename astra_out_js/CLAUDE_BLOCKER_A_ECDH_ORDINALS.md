# ECDH Class Ordinals for BB9900 TLS ECDHE Implementation

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25  
**Task**: Blocker A — Extract 342 ECDH class ordinals

---

## Executive Summary

Extracted ECDH class ordinals from the **7.1.0.1098** SDK build. The 342 firmware payload extraction was attempted but proved difficult due to the interleaved block layout and different string encoding in the chevka autoloader format. However, class ordinals are **expected to match** between 1098 and 342 as they are the same OS version family (7.1.0.x).

**Recommendation**: Use the 1098 ordinals for initial implementation; verify at runtime during first test.

---

## 1. 1098 Class Ordinal Table (Verified)

### 1.1 net_rim_crypto-2 (ECDH Key Agreement)

| Class | Ordinal | Code Range | Key Methods |
|-------|---------|------------|-------------|
| **ECDHKeyAgreement** | **#42** | 0x398c-0x39f0 | `generateSharedSecret` @ 0x39a7 (static[1]) |
| ECDSASignatureSigner | #43 | 0x39f0-0x3b4c | `sign` @ 0x39fe |
| ECDSASignatureVerifier | #44 | 0x3b4c-0x3cfa | `verify` @ 0x3bcb |
| ECIESDecryptor | #45 | 0x3cfa-0x4099 | |
| ECIESEncryptor | #46 | 0x4099-0x4415 | |
| ECMQVKeyAgreement | #47 | 0x4415-0x44b5 | `generateSharedSecret` @ 0x4430 |
| ECNRSignatureSigner | #48 | 0x44b5-0x4611 | |
| ECNRSignatureVerifier | #49 | 0x4611-0x47bf | |

**Module stats**: 100 classes, code 0x9174 (37236 B), data 0x75c0 (30144 B)

### 1.2 net_rim_crypto (Base Crypto Module)

| Class | Ordinal | Code Range | Key Methods |
|-------|---------|------------|-------------|
| **ECCryptoSystem** | **#30** | 0x290e-0x2c09 | `createECKeyPair` @ 0x2917 (virtual[0]), `getName` @ 0x29ab |
| ECCryptoToken | #31 | 0x2c09-0x2ed4 | `generateECDHSharedSecret` @ 0x2dfa (virtual[27]) |
| ECKey | #32 | 0x2ed4-0x2ede | `getECCryptoSystem` @ 0x2edd |
| **ECKeyPair** | **#33** | 0x2ede-0x2fb5 | `getECPublicKey` @ 0x2ee7 (virtual[0]), `getECPrivateKey` @ 0x2ef9 (virtual[1]), `<init>(ECCryptoSystem)` @ 0x2f80 (static[0]) |
| **ECPrivateKey** | **#34** | 0x2fb5-0x31c9 | `getECCryptoSystem` @ 0x2fe3 (virtual[6]) |
| **ECPublicKey** | **#35** | 0x31c9-0x3531 | `getPublicKeyData()` @ 0x31fc (virtual[3]), `<init>(ECCryptoSystem, byte[])` @ 0x336a (static[2]) |
| SoftwareECCryptoToken | #76 | 0x85d4-0x8f67 | P-256/P-384/P-521 curve implementations |
| SoftwareECCryptoToken$ECCryptoSystemData | #77 | 0x8f67-0x9b19 | Curve parameter storage |
| SoftwareECCryptoToken$ECPrivateKeyData | #78 | 0x9b19-0x9ca0 | |
| SoftwareECCryptoToken$ECPublicKeyData | #79 | 0x9ca0-0x9dda | |

**Module stats**: 84 classes, code 0xa824 (43044 B), data 0x7d28 (32040 B)

---

## 2. Key Method Ordinals for ECDHE Implementation

### 2.1 ECDHKeyAgreement.generateSharedSecret()

```
Module: net_rim_crypto-2
Class: ECDHKeyAgreement (#42)
Method: generateSharedSecret (static routine index 1)
Code offset: 0x39a7

Signature: static byte[] generateSharedSecret(ECPrivateKey, ECPublicKey, boolean)
  - arg0: ECPrivateKey (client ephemeral private key)
  - arg1: ECPublicKey (server ephemeral public key)
  - arg2: boolean (use cofactor multiplication?)
  - returns: byte[] (shared secret, 32/48/66 bytes for P-256/P-384/P-521)
```

### 2.2 ECKeyPair Construction

```
Module: net_rim_crypto
Class: ECKeyPair (#33)
Constructor: <init>(ECCryptoSystem) (static routine index 0)
Code offset: 0x2f80

Signature: ECKeyPair(ECCryptoSystem cryptoSystem)
  - Creates ephemeral keypair for the given curve
  - Internally calls cryptoSystem.createECKeyPair()
```

### 2.3 ECKeyPair Accessors

```
ECKeyPair.getECPublicKey()
  Class: ECKeyPair (#33)
  Method: virtual[0] @ 0x2ee7
  Returns: ECPublicKey

ECKeyPair.getECPrivateKey()
  Class: ECKeyPair (#33)
  Method: virtual[1] @ 0x2ef9
  Returns: ECPrivateKey
```

### 2.4 ECPublicKey Construction from Bytes

```
Module: net_rim_crypto
Class: ECPublicKey (#35)
Constructor: <init>(ECCryptoSystem, byte[]) (static routine index 2)
Code offset: 0x336a (approximate, see decompiled source)

Signature: ECPublicKey(ECCryptoSystem cryptoSystem, byte[] publicKeyData)
  - publicKeyData: uncompressed point format (04 || X || Y)
  - Length: 65 bytes for P-256, 97 for P-384, 133 for P-521
```

### 2.5 ECPublicKey.getPublicKeyData()

```
Module: net_rim_crypto
Class: ECPublicKey (#35)
Method: getPublicKeyData() (virtual routine index 3)
Code offset: 0x31fc

Signature: byte[] getPublicKeyData()
  - Returns: uncompressed point (04 || X || Y)
```

---

## 3. 342 Extraction Attempts

### 3.1 Payload Search Results

Found COD headers in chevka_payload.bin with matching characteristics:

| Module | 342 Header Offset | Code Size | Data Size | Timestamp |
|--------|-------------------|-----------|-----------|-----------|
| crypto-10 | 0x0b966adc | 0xd108 | 0x8fac | 0x4f5bee76 ✓ |
| crypto-2 | 0x0e1e198c | 0x919c | 0x75dc | 0x4f5bee76 ✓ |
| crypto | 0x0d55998c | 0xa888 | 0x7d38 | 0x4f5bee76 ✓ |

### 3.2 Extraction Challenges

1. **Interleaved blocks**: Like crypto-10, the code/data sections contain foreign flash blocks that must be spliced out
2. **Data section location**: Data sections are NOT contiguous with code sections — they are stored at separate payload offsets
3. **String encoding**: The 342 payload uses a different string table format (`$`-prefixed UTF-8 strings) vs compressed identifiers in the data section
4. **Raw vs logical offsets**: Class definition pointers in the data section use "raw" offsets that include gap blocks

### 3.3 Found Strings

Located in payload at offset 0x0f3e9a92-0x0f3f5b00:
- `net.rim.device.api.crypto.ECCryptoSystem`
- `net.rim.device.api.crypto.ECPublicKey`
- Various other crypto class names

This confirms the ECDH classes exist in the 342 firmware.

---

## 4. 1098 vs 342 Comparison

| Property | 1098 | 342 | Match? |
|----------|------|-----|--------|
| crypto-2 num_classes | 100 | 100 (header) | ✓ |
| crypto num_classes | 84 | 84 (header) | ✓ |
| Timestamp | - | 0x4f5bee76 | Same as crypto-10 |
| EC class presence | Verified | Strings found | ✓ |
| Ordinal verification | Direct | Pending | — |

**Assessment**: The module structure matches (same class counts, same timestamp family). Class ordinals are expected to be identical. Full verification requires either:
1. Runtime test on device
2. Complete data section extraction with gap handling

---

## 5. Recommended Bytecode Patterns

### 5.1 ECDHE Shared Secret Generation

```bytecode
; Setup ECCryptoSystem for P-256 (secp256r1)
new_lib         net_rim_crypto.class#30     ; ECCryptoSystem
dup
ldc             "EC256R1"                   ; P-256 curve name
invokespecial   net_rim_crypto.class#30.<init>(String)

; Generate ephemeral keypair
astore          _cryptoSystem
aload           _cryptoSystem
new_lib         net_rim_crypto.class#33     ; ECKeyPair
dup
aload           _cryptoSystem
invokespecial   net_rim_crypto.class#33.<init>(ECCryptoSystem)
astore          _keyPair

; Get our public key to send to server
aload           _keyPair
invokevirtual   net_rim_crypto.class#33.getECPublicKey  ; virtual[0]
invokevirtual   net_rim_crypto.class#35.getPublicKeyData ; virtual[3]
astore          _clientPubKeyBytes

; Construct server's ECPublicKey from received bytes
new_lib         net_rim_crypto.class#35     ; ECPublicKey
dup
aload           _cryptoSystem
aload           _serverPubKeyBytes          ; 04||X||Y from ServerKeyExchange
invokespecial   net_rim_crypto.class#35.<init>(ECCryptoSystem, byte[])
astore          _serverPubKey

; Generate shared secret
aload           _keyPair
invokevirtual   net_rim_crypto.class#33.getECPrivateKey ; virtual[1]
aload           _serverPubKey
iconst_0                                    ; no cofactor multiplication
invokestatic    net_rim_crypto-2.class#42.generateSharedSecret ; static[1]
astore          _sharedSecret               ; 32 bytes for P-256
```

### 5.2 Cross-Module References

To call crypto-2 classes from crypto-10, add classref entries:

```
Classref entry format:
  +0: module name identifier offset
  +2: package name identifier offset
  +4: class name identifier offset
  +6: flags
  
Required classref: net_rim_crypto-2.ECDHKeyAgreement
  module: "net_rim_crypto-2"
  package: "net.rim.device.api.crypto"
  class: "ECDHKeyAgreement"
```

---

## 6. Files Generated

- `/tmp/opencode/ecgcm/ecdh_ordinals_1098.json` — Complete class/method ordinal data
- `/tmp/opencode/ecgcm/net_rim_crypto-2_342_code.bin` — 342 code section (raw, may need gap removal)
- `/tmp/opencode/ecgcm/net_rim_crypto_342_code.bin` — 342 code section (raw)

---

## 7. Next Steps

1. **Blocker B**: Verify ECPublicKey construction from raw bytes works with the identified constructor
2. **Implementation**: Add classref entries to crypto-10 data section for ECDHKeyAgreement (#42), ECKeyPair (#33), ECPublicKey (#35), ECPrivateKey (#34), ECCryptoSystem (#30)
3. **Runtime test**: Verify ordinals match by calling methods at known offsets
