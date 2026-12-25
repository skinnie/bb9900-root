# ECDHE + AES-GCM + SHA-384 Implementation Plan V2

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25 05:30 UTC  
**Status**: Detailed implementation design with exact offsets

---

## 1. Host Compatibility Summary

### CBC-Accepting Hosts (M1 targets)
| Host | Suite Accepted | KEX Type |
|------|----------------|----------|
| anchor.fm | ECDHE-RSA-AES128-SHA256 | ECDHE_RSA |
| rss.art19.com | ECDHE-RSA-AES128-SHA256 | ECDHE_RSA |
| content.production.cdn.art19.com | ECDHE-RSA-AES128-SHA256 | ECDHE_RSA |
| d3ctxlq1ktw2nl.cloudfront.net | ECDHE-RSA-AES128-SHA256 | ECDHE_RSA |
| github.com | ECDHE-ECDSA-AES128-SHA256 | ECDHE_ECDSA |
| microsoft.com | ECDHE-RSA-AES128-SHA256 | ECDHE_RSA |
| apple.com | ECDHE-RSA-AES128-SHA256 | ECDHE_RSA |
| pscrb.fm | ECDHE-ECDSA-AES128-SHA256 | ECDHE_ECDSA |

### GCM-Required Hosts (need M2)
| Host | Suite Required | Notes |
|------|----------------|-------|
| feeds.megaphone.fm | ECDHE-*-AES128-GCM-SHA256 | Rejects all CBC |
| en.wikipedia.org | ECDHE-ECDSA-AES128-GCM-SHA256 | Rejects RSA-CBC, ECDHE-CBC |
| audio.ausha.co | ECDHE-*-GCM | Rejects CBC |
| dcs-cached.megaphone.fm | GCM only | |
| prfx.byspotify.com | GCM only | |

**Conclusion**: M1 (ECDHE-CBC) unlocks ~60% of targets. GCM required for Wikipedia and Megaphone podcast feeds.

---

## 2. Critical Discovery: NativeBlockCipher

**Location**: `net_rim_cldc-6.cod`, Class ID #65

```java
package net.rim.device.api.crypto;

abstract final class NativeBlockCipher {
    // Native AES initialization
    static NativeBlockCipher initializeAES(byte[] key, int keyLen, boolean encrypt);
    
    // RAW BLOCK CIPHER - exactly what GCM needs!
    public final crypt(byte[] input, int inOfs, byte[] output, int outOfs);
    
    // Bulk operations
    public final cryptBulkData(byte[] in, int inOfs, byte[] out, int outOfs, int len);
    public final cryptCBC(byte[] in, int inOfs, byte[] out, int outOfs, int len, byte[] iv, boolean encrypt);
}
```

**GCM Implementation Path**:
1. `NativeBlockCipher.initializeAES(key, 128, true)` → AES encryptor
2. For CTR: `cipher.crypt(counter, 0, keystream, 0)` per 16-byte block
3. For GHASH: `cipher.crypt(zeroBlock, 0, H, 0)` once to get H
4. GHASH multiplication in bytecode (~200 bytes)

**This eliminates ARM stub requirement!** GCM can be pure bytecode + native AES.

---

## 3. M1 ECDHE-CBC Exact Patch Design

### 3.1 Module Class Ordinals

| Class | Module | Class ID | Method/Field |
|-------|--------|----------|--------------|
| ECDHKeyAgreement | net_rim_crypto-2 | #42 | `generateSharedSecret(ECPrivateKey, ECPublicKey, boolean)` |
| ECKeyPair | net_rim_crypto | #33 | `<init>(ECCryptoSystem)`, `getECPublicKey()`, `getECPrivateKey()` |
| ECPublicKey | net_rim_crypto | #35 | `getEncoded()` → byte[] |
| ECPrivateKey | net_rim_crypto | #34 | (internal use) |
| ECCryptoSystem | net_rim_crypto | (TBD) | `getInstance(String curveName)` |
| TLSCipherSuites | net_rim_crypto-10 | #21 | `addCipherSuite(int, int)`, `KEY_EXCHANGE_MAP` at ofs 16356 |
| SSLHandshakeProtocol | net_rim_crypto-10 | #11 | `serverKeyExchange`, `clientKeyExchange` |

### 3.2 KEY_EXCHANGE_MAP Values

**Existing values** (from TLSCipherSuites clinit):
```
KEX 0 = NULL (suite 0)
KEX 1 = RSA (suites 1,2,4,5,9,10,47,53,60,...)
KEX 2 = DHE_RSA (suite 3 partial)
KEX 3 = DHE_DSS
KEX 4 = DH_anon (suites 16,49,55)
KEX 6 = Fortezza (suites 18,19,50,56)
KEX 7 = DHE_DSS (suite 17)
KEX 8 = DH_RSA (suites 21,22)
```

**New values to add**:
```
KEX 9  = ECDHE_RSA   (suites 0xC027, 0xC02F)
KEX 10 = ECDHE_ECDSA (suites 0xC023, 0xC02B)
```

**Runtime patch via IntHashtable.put()**:
```java
// Access via reflection or direct field access
IntHashtable map = TLSCipherSuites.KEY_EXCHANGE_MAP;
map.put(0xC027, new Byte((byte)9));   // ECDHE_RSA_AES128_CBC_SHA256
map.put(0xC023, new Byte((byte)10));  // ECDHE_ECDSA_AES128_CBC_SHA256
map.put(0xC02F, new Byte((byte)9));   // ECDHE_RSA_AES128_GCM_SHA256
map.put(0xC02B, new Byte((byte)10));  // ECDHE_ECDSA_AES128_GCM_SHA256
```

### 3.3 ClientHello Patches

#### 3.3.1 Cipher Suite List (stage_cipher.js)

**Current location**: P7+0x1bf (CH cipher_suites)

**Current**: `00 3C` (TLS_RSA_WITH_AES_128_CBC_SHA256) + others

**Patch**: Insert before 0x003C:
```
C0 27    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
C0 23    // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
```

**Length adjustment**: cipher_suites length += 4

#### 3.3.2 Extensions (stage_snitrust.js)

**Current extensions**: SNI + signature_algorithms + renegotiation_info

**Add supported_groups (10 bytes)**:
```
00 0a    // extension type = supported_groups
00 06    // extension length = 6
00 04    // list length = 4
00 17    // secp256r1 (P-256)
00 18    // secp384r1 (P-384)
```

**Add ec_point_formats (6 bytes)**:
```
00 0b    // extension type = ec_point_formats
00 02    // extension length = 2
01       // list length = 1
00       // uncompressed
```

**Modify signature_algorithms**:
- Current: `00 0d 00 04 00 02 04 01` (RSA-SHA256 only)
- New: `00 0d 00 06 00 04 04 01 04 03` (RSA-SHA256 + ECDSA-SHA256)

**Total extension addition**: +16 bytes

**Length field updates**:
| Field | Offset | Change |
|-------|--------|--------|
| extensions_length | P7+0x2e9 | +16 |
| handshake_length (3 bytes) | P7+0x06 | +16 |
| record_length (2 bytes) | P7+0x03 | +16 |

**Stub budget**: Current ~318 instructions + ~25 new = ~343 (OK, under 360)

### 3.4 ServerKeyExchange Handler

**SSLHandshakeProtocol.serverKeyExchange** (line 1301 in decompiled):

**Current structure**:
```
iload_3                    // KEX type
tableswitch:
  case 0: Label12          // NULL - error
  case 1: goto Label16     // RSA - parse DH params
  case 2: goto Label16     // DHE_RSA
  ...
  default: Label12         // error
```

**Add ECDHE case** (need to extend tableswitch or add if-else):
```
// At tableswitch or via if-else after:
if (kex == 9 || kex == 10) {
    // Parse ECDHE ServerKeyExchange
    int curve_type = dataBuffer.readUnsignedByte();  // expect 0x03
    if (curve_type != 3) throw alert(47);
    
    int named_curve = dataBuffer.readUnsignedShort(); // 0x0017 or 0x0018
    int point_len = dataBuffer.readUnsignedByte();    // 65 or 97
    byte[] point = new byte[point_len];
    dataBuffer.readFully(point);
    
    // Parse but skip signature verification (trust bypass)
    int sig_hash = dataBuffer.readUnsignedShort();
    int sig_len = dataBuffer.readUnsignedShort();
    byte[] signature = new byte[sig_len];
    dataBuffer.readFully(signature);
    // Skip verification - trust bypass already in place
    
    // Store server ephemeral pubkey
    // Need new field: _serverECPoint = point;
    // Or construct ECPublicKey from point bytes
}
```

**Bytecode estimate**: ~150 bytes

### 3.5 ClientKeyExchange Builder

**TLSHandshakeProtocol.clientKeyExchange** needs ECDHE branch:

```java
// After checking kex type:
if (kex == 9 || kex == 10) {
    // Get curve from ServerKeyExchange (stored earlier)
    ECCryptoSystem curve = ECCryptoSystem.getInstance("secp256r1"); // or from named_curve
    
    // Generate ephemeral keypair
    ECKeyPair kp = new ECKeyPair(curve);
    
    // Compute shared secret Z
    byte[] Z = ECDHKeyAgreement.generateSharedSecret(
        kp.getECPrivateKey(),
        serverECPublicKey,  // from SKE
        false               // no cofactor
    );
    _premasterSecret = Z;  // 32 bytes for P-256, 48 for P-384
    
    // Write ClientKeyExchange
    byte[] clientPoint = kp.getECPublicKey().getEncoded();
    DataBuffer db = new DataBuffer();
    db.write(16);  // handshake type
    db.writeShort(0); // length placeholder
    db.write(clientPoint.length);
    db.write(clientPoint);
    // Fix length, send
}
```

**Bytecode estimate**: ~200 bytes

### 3.6 Premaster Length Fixes

**Problem**: Multiple locations hardcode `bipush 48` for premaster length.

**Locations in SSLHandshakeProtocol.java**:
- Line 590: PRF calculation
- Line 2471, 2477: Key expansion
- Line 2767, 2770: Master secret
- Line 2885, 2888: Finished verify
- Line 3291, 3382: Session resumption

**Fix strategy**:
1. Change `bipush 48` to `aload _premasterSecret; arraylength`
2. Or: Pad ECDH output to 48 bytes with leading zeros (simpler but wastes entropy)

**Recommended**: Dynamic length via `arraylength` - more correct for P-384 (48 bytes) vs P-256 (32 bytes).

---

## 4. GCM Implementation via NativeBlockCipher

### 4.1 Architecture

```
┌─────────────────────────────────────────────────────┐
│                   GCM Record Layer                   │
├─────────────────────────────────────────────────────┤
│  Input: ciphertext + tag (from TLS record)          │
│  1. Extract nonce: implicit_IV (4B) || explicit (8B)│
│  2. CTR decrypt: NativeBlockCipher.crypt() per block│
│  3. GHASH verify: bytecode 128-bit multiply         │
│  4. Compare tag                                      │
│  Output: plaintext or error                          │
└─────────────────────────────────────────────────────┘
```

### 4.2 Bytecode Size Breakdown

| Component | Size (bytes) | Notes |
|-----------|--------------|-------|
| NativeBlockCipher init | 20 | One-time per connection |
| CTR mode loop | 80 | Counter increment + XOR |
| GHASH block | 200 | 128-bit GF multiply |
| GCM glue | 80 | Nonce, AAD, tag |
| Record layer | 100 | Stream integration |
| **Total** | **~480** | Fits in WTLS code cave |

### 4.3 GHASH Implementation (CLDC bytecode)

```java
// 128-bit state as 4 ints (big-endian)
int[] X = new int[4];  // accumulator
int[] H = new int[4];  // hash key

void ghashBlock(int[] block) {
    // X = X XOR block
    X[0] ^= block[0]; X[1] ^= block[1]; 
    X[2] ^= block[2]; X[3] ^= block[3];
    
    // X = X * H in GF(2^128)
    int[] Z = new int[4];  // result
    int[] V = new int[4];  // working copy of X
    System.arraycopy(X, 0, V, 0, 4);
    
    for (int i = 0; i < 128; i++) {
        // If bit i of H is set, Z ^= V
        int word = i / 32;
        int bit = 31 - (i % 32);
        if ((H[word] & (1 << bit)) != 0) {
            Z[0] ^= V[0]; Z[1] ^= V[1]; 
            Z[2] ^= V[2]; Z[3] ^= V[3];
        }
        
        // V = V >> 1; if LSB was 1, V ^= R
        int carry = V[3] & 1;
        V[3] = (V[3] >>> 1) | (V[2] << 31);
        V[2] = (V[2] >>> 1) | (V[1] << 31);
        V[1] = (V[1] >>> 1) | (V[0] << 31);
        V[0] = V[0] >>> 1;
        if (carry != 0) {
            V[0] ^= 0xE1000000;  // R = x^128 + x^7 + x^2 + x + 1
        }
    }
    System.arraycopy(Z, 0, X, 0, 4);
}
```

### 4.4 CTR Mode Implementation

```java
void ctrDecrypt(byte[] ciphertext, int ctOfs, int ctLen, 
                byte[] plaintext, int ptOfs,
                byte[] nonce, NativeBlockCipher aes) {
    byte[] counter = new byte[16];
    byte[] keystream = new byte[16];
    
    // Initialize counter: nonce (12B) || counter (4B)
    System.arraycopy(nonce, 0, counter, 0, 12);
    counter[15] = 2;  // Start at 2 for GCM (1 is for tag)
    
    int blocks = (ctLen + 15) / 16;
    for (int i = 0; i < blocks; i++) {
        aes.crypt(counter, 0, keystream, 0);
        
        int blockLen = Math.min(16, ctLen - i * 16);
        for (int j = 0; j < blockLen; j++) {
            plaintext[ptOfs + i * 16 + j] = 
                (byte)(ciphertext[ctOfs + i * 16 + j] ^ keystream[j]);
        }
        
        // Increment counter (big-endian)
        for (int k = 15; k >= 12; k--) {
            if (++counter[k] != 0) break;
        }
    }
}
```

### 4.5 Code Space: WTLS Classes

**WTLS is obsolete (WAP 1.x era)**. These classes can be overwritten:

| Class | Lines | Est. Bytes | Usable |
|-------|-------|------------|--------|
| WTLSHandshakeProtocol | 3401 | ~8000 | Yes |
| WTLSRecordProtocol | 2003 | ~5000 | Yes |
| WTLSCipherSuites | 1182 | ~3000 | Yes |
| WTLSCipherSuiteFactory | 540 | ~1500 | Yes |
| **Total** | | **~17500** | Plenty |

**GCM needs ~480 bytes** - easily fits.

---

## 5. Test Server Configurations

### 5.1 Local Test Servers

```bash
# Generate test CA and certs
mkdir -p test_certs && cd test_certs

# RSA cert
openssl genrsa -out rsa.key 2048
openssl req -new -x509 -key rsa.key -out rsa.pem -days 365 \
  -subj "/CN=test.local"

# ECDSA cert (P-256)
openssl ecparam -genkey -name prime256v1 -out ec.key
openssl req -new -x509 -key ec.key -out ec.pem -days 365 \
  -subj "/CN=test.local"

# Start test servers
# Port 8464: ECDHE-RSA-CBC
openssl s_server -port 8464 -cert rsa.pem -key rsa.key \
  -cipher ECDHE-RSA-AES128-SHA256 -tls1_2 -www

# Port 8465: ECDHE-ECDSA-CBC  
openssl s_server -port 8465 -cert ec.pem -key ec.key \
  -cipher ECDHE-ECDSA-AES128-SHA256 -tls1_2 -www

# Port 8460: ECDHE-RSA-GCM
openssl s_server -port 8460 -cert rsa.pem -key rsa.key \
  -cipher ECDHE-RSA-AES128-GCM-SHA256 -tls1_2 -www

# Port 8461: ECDHE-ECDSA-GCM
openssl s_server -port 8461 -cert ec.pem -key ec.key \
  -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -tls1_2 -www
```

### 5.2 Expected Wire Formats

**ServerKeyExchange (ECDHE)**:
```
Curve Type: 03 (named_curve)
Named Curve: 00 17 (secp256r1)
Point Length: 41 (65 decimal)
Point: 04 || X (32 bytes) || Y (32 bytes)
Signature Hash: 04 01 (RSA-SHA256) or 04 03 (ECDSA-SHA256)
Signature Length: varies
Signature: ...
```

**ClientKeyExchange (ECDHE)**:
```
Point Length: 41 (65 decimal)
Point: 04 || X (32 bytes) || Y (32 bytes)
```

**GCM Record**:
```
Type: 17 (application_data)
Version: 03 03
Length: N
Nonce Explicit: 8 bytes
Ciphertext: N - 8 - 16 bytes
Auth Tag: 16 bytes
```

---

## 6. Remaining Unknowns

| Item | Status | Resolution Path |
|------|--------|-----------------|
| ECCryptoSystem class ID | TBD | Grep decompiled crypto.cod for "secp256r1" |
| ECPublicKey.fromBytes() | TBD | Check if constructor takes raw point bytes |
| Tableswitch modification | TBD | May need if-else fallback if tableswitch too hard |
| SUPPORTED_CBC_CIPHER_SUITES | TBD | Need to add 0xC027/0xC023 to IntHashSet |
| SSLCipherSuiteFactory.getConnectionState | TBD | May need GCM case for cipher setup |

---

## 7. Implementation Milestones

### M1: ECDHE-CBC (Target: 1-2 weeks)
- [ ] Add EC class refs to crypto-10 data section
- [ ] Patch ClientHello extensions + suites
- [ ] Patch KEY_EXCHANGE_MAP runtime
- [ ] Implement SKE ECDHE parser
- [ ] Implement CKE ECDHE builder
- [ ] Fix premaster length assumptions
- [ ] Test against local servers
- [ ] Test against anchor.fm, github.com

### M2: AES-GCM (Target: 2-3 weeks after M1)
- [ ] Implement GHASH in bytecode
- [ ] Implement CTR mode wrapper
- [ ] Create GCM record layer class
- [ ] Allocate code space in WTLS
- [ ] Add GCM cipher suite handling
- [ ] Test against local GCM servers
- [ ] Test against feeds.megaphone.fm, wikipedia

---

## 8. Conclusion

**ECDHE-CBC (M1)** is feasible with ~350 bytes of new bytecode + runtime table patches. All required primitives exist in `net_rim_crypto-2`.

**AES-GCM (M2)** is feasible with ~480 bytes using `NativeBlockCipher` for AES + bytecode GHASH. WTLS code provides ample space.

**Next step**: Implement M1 starting with ClientHello extension patches in `stage_snitrust.js`.
