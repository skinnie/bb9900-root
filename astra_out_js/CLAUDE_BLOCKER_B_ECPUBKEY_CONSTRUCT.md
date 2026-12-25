# ECPublicKey Construction from Raw Bytes — RIM 7.1.0.1098

## Summary

**Direct constructor exists!** `ECPublicKey(ECCryptoSystem, byte[])` accepts raw public key bytes.

For P-256 (secp256r1), the curve name in RIM's crypto API is `"EC256R1"`.

---

## Available ECPublicKey Constructors

From `net/rim/device/api/crypto/ECPublicKey.java`:

### Constructor 1: From CryptoTokenPublicKeyData
```java
public ECPublicKey(ECCryptoSystem cryptoSystem, CryptoTokenPublicKeyData tokenData)
```
- Requires pre-constructed token data
- Internal use by key generators

### Constructor 2: From Raw Bytes (THE ONE WE NEED)
```java
public ECPublicKey(ECCryptoSystem cryptoSystem, byte[] publicKeyData)
```
- **Line 74-119** in decompiled source
- Takes raw `04 || X || Y` bytes directly
- Validates length against `cryptoSystem.getPublicKeyLength()`
- Internally calls `injectECPublicKey()` via the crypto token

---

## Byte Format Accepted

The constructor accepts both compressed and uncompressed formats:

| Format | P-256 Length | Structure |
|--------|-------------|-----------|
| Uncompressed | 65 bytes | `04 || X (32) || Y (32)` |
| Compressed | 33 bytes | `02/03 || X (32)` |

The `SoftwareECCryptoToken$ECPublicKeyData` constructor (line 24-73) validates:
1. Length matches `getPublicKeyLength(compressed=true)` or `getPublicKeyLength(compressed=false)`
2. Data is not all zeros

---

## Curve Name for P-256

**RIM Name: `"EC256R1"`**

Found in:
- `CryptoSelfTestModule.java:276` — self-test uses "EC256R1"
- `SoftwareECCryptoToken$ECCryptoSystemData.java:304,534` — crypto system data
- `SoftwareECCryptoToken.java:314` — ECDH test vectors

Other available curves:
- EC163K1 (default), EC192R1, EC224R1, EC256R1, EC384R1, EC521R1
- Binary curves: EC163K2, EC233K1, EC283K1, EC409K1, EC571K1, etc.

---

## ECCryptoSystem Construction

From `ECCryptoSystem.java`:

```java
// Simple constructor with curve name
public ECCryptoSystem(String curveName)

// Example for P-256:
ECCryptoSystem ecSystem = new ECCryptoSystem("EC256R1");
```

This internally:
1. Gets `SoftwareECCryptoToken.getInstance()`
2. Calls `getECCryptoSystemData(token, curveName)` to load curve parameters

---

## Complete Usage: ECPublicKey from Raw Bytes

### Java-like pseudocode:
```java
// Raw server ephemeral public key from ServerKeyExchange
// Format: 04 || X (32 bytes) || Y (32 bytes) for P-256
byte[] serverPubKeyBytes = /* 65 bytes received from TLS handshake */;

// Create the crypto system for P-256
ECCryptoSystem ecSystem = new ECCryptoSystem("EC256R1");

// Construct ECPublicKey directly from raw bytes
ECPublicKey serverEphemeralKey = new ECPublicKey(ecSystem, serverPubKeyBytes);

// Now can use with ECDHKeyAgreement
byte[] sharedSecret = ECDHKeyAgreement.generateSharedSecret(
    myPrivateKey,       // ECPrivateKey (our ephemeral private)
    serverEphemeralKey, // ECPublicKey (server's ephemeral public)
    false               // useCofactor
);
```

---

## Bytecode Sequence for ECPublicKey Construction

For bytecode in COD module:

```
; Assume: stack has server public key bytes (65 bytes for P-256)
; Local 0 = serverPubKeyBytes

; 1. Create ECCryptoSystem for P-256
new ECCryptoSystem
dup
ldc "EC256R1"
invokespecial ECCryptoSystem.<init>(String)
astore_1                    ; Local 1 = ecSystem

; 2. Create ECPublicKey from raw bytes
new ECPublicKey
dup
aload_1                     ; ecSystem
aload_0                     ; serverPubKeyBytes
invokespecial ECPublicKey.<init>(ECCryptoSystem, byte[])
astore_2                    ; Local 2 = serverEphemeralKey

; 3. Generate shared secret (requires our private key in Local 3)
aload_3                     ; ourPrivateKey (ECPrivateKey)
aload_2                     ; serverEphemeralKey (ECPublicKey)
iconst_0                    ; useCofactor = false
invokestatic ECDHKeyAgreement.generateSharedSecret(ECPrivateKey, ECPublicKey, boolean)
astore_4                    ; Local 4 = sharedSecret (byte[])
```

---

## Dependencies Required

1. **ECCryptoSystem** — Wraps curve parameters
   - Constructor: `ECCryptoSystem(String curveName)`
   - Internally uses `SoftwareECCryptoToken` for software crypto

2. **ECPublicKey** — Wraps public key point
   - Constructor: `ECPublicKey(ECCryptoSystem, byte[])`
   - Accepts compressed or uncompressed point format

3. **ECDHKeyAgreement** — Static methods for ECDH
   - `generateSharedSecret(ECPrivateKey, ECPublicKey, boolean useCofactor)`
   - Returns raw shared secret bytes (32 bytes for P-256)

4. **ECKeyPair** — For generating our ephemeral key pair
   - Use `ECCryptoSystem.createECKeyPair()`
   - `getECPublicKey()` and `getECPrivateKey()` accessors

---

## Notes on Internal Flow

When `new ECPublicKey(ecSystem, bytes)` is called:
1. Validates `ecSystem` and `bytes` not null
2. Checks `bytes.length <= ecSystem.getPublicKeyLength(false)` (65 for P-256 uncompressed)
3. Gets `ECCryptoToken` from `ecSystem.getAsymmetricCryptoToken()`
4. Calls `token.injectECPublicKey(cryptoSystemData, bytes)` → returns `CryptoTokenPublicKeyData`
5. Stores the token data internally

The `SoftwareECCryptoToken.injectECPublicKey()` creates a `SoftwareECCryptoToken$ECPublicKeyData` that simply stores a copy of the bytes.

---

## Validation of Public Key

The `ECPublicKey.verify()` method (line 224-325) performs full validation:
- Checks point is on curve via `NativeEC.verifyPublicKey(curveName, bytes)`
- Verifies X and Y coordinates are within field range
- Sets internal `_verified` flag

**For TLS**: May want to call `verify()` on server's ephemeral key before ECDH to prevent invalid curve attacks.

---

## Related Files in Decompiled Source

| Class | Location |
|-------|----------|
| ECPublicKey | `net/rim/device/api/crypto/ECPublicKey.java` |
| ECCryptoSystem | `net/rim/device/api/crypto/ECCryptoSystem.java` |
| ECDHKeyAgreement | `net/rim/device/api/crypto/ECDHKeyAgreement.java` |
| ECKeyPair | `net/rim/device/api/crypto/ECKeyPair.java` |
| SoftwareECCryptoToken | `net/rim/device/api/crypto/SoftwareECCryptoToken.java` |
| SoftwareECCryptoToken$ECPublicKeyData | `net/rim/device/api/crypto/SoftwareECCryptoToken$ECPublicKeyData.java` |

---

## Conclusion

**No workaround needed** — `ECPublicKey` can be constructed directly from raw `04||X||Y` bytes using:

```java
new ECPublicKey(new ECCryptoSystem("EC256R1"), serverPubKeyBytes)
```

This unblocks the ECDHE ServerKeyExchange implementation.
