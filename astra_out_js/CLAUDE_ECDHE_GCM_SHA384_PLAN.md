# ECDHE + AES-GCM + SHA-384 Implementation Plan for BB9900 342 TLS Stack

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25 04:30 UTC  
**Scope**: Static analysis, patch design, implementation milestones

---

## Executive Summary

After comprehensive analysis of the `net_rim_crypto` module family (342 build), ECDH and SHA-384 primitives **exist and are accessible**. However, **AES-GCM does not exist** — only AES-CBC is available. This fundamentally changes the approach:

| Primitive | Status | Location |
|-----------|--------|----------|
| ECDH (P-256, P-384, P-521) | **EXISTS** | net_rim_crypto-2 |
| SHA-384 Digest | **EXISTS** | net_rim_crypto-3 |
| HMAC-SHA384 | **EXISTS** | net_rim_crypto-2 |
| AES-CBC | **EXISTS** | net_rim_crypto-1 |
| AES-GCM / GHASH | **DOES NOT EXIST** | — |
| AES-CTR | **DOES NOT EXIST** | — |
| ECDSA Verify | **EXISTS** | net_rim_crypto-2 |

**Recommended path**: 
1. **M1**: ECDHE-RSA with AES-CBC-SHA256 (`0xC027`) — validates ECDH with working record layer
2. **M2**: ECDHE-ECDSA with AES-CBC (`0xC023`) — adds ECDSA cert support
3. **GCM**: Defer or use external BouncyCastle library — bytecode GCM implementation is infeasible (~1500+ bytes)

---

## Part A: Module/Class Inventory

### A.1 ECDH Key Agreement (net_rim_crypto-2)

**Evidence**: String scan of `net_rim_crypto-2.cod`:
```
ECDH
ECDHSha
ECDH 160 R1
ECDH 256 R1    ← secp256r1 / P-256
ECDH 384 R1    ← secp384r1 / P-384
ECDH 521 R1    ← secp521r1 / P-521
ECDH Cofactor 521 R1
ECDH Cofactor 571 K1
```

**Available primitives** (class ordinals TBD from full decompilation):
- `ECDHKeyAgreement` - shared secret computation
- `ECKeyPairGenerator` - ephemeral keypair generation  
- `ECPublicKey` / `ECPrivateKey` - key containers
- `ECDomainParameters` - curve definitions

**Usage from net_rim_crypto-10**:
- Requires adding classref entries to module data section
- Cross-module invocation via `invokestatic_lib` / `new_lib` bytecode patterns

### A.2 SHA-384 Digest (net_rim_crypto-3)

**Evidence**: String scan confirms:
```
SHA384
SHA384D
HMAC SHA-384
```

**Available classes**:
- `SHA384Digest` - implements `Digest` interface
- `HMAC` with SHA-384 key

**TLS PRF implications**:
- Current TLSPRF uses SHA-256 after classref reroute
- SHA-384 PRF for `0xC030`/`0xC02C` suites requires:
  - New `TLSP_hash` instance with SHA-384
  - `finished` seed length 48 (vs 32 for SHA-256)
  - Different key expansion lengths

### A.3 AES Cipher Modes (net_rim_crypto-1)

**Evidence**: String scan confirms:
```
AES_
AESCBCEncryptorEngine
AESCBCDecryptorEngine
net.rim.device.api.crypto.AESCBCDecryptorEngine
net.rim.device.api.crypto.AESCBCEncryptorEngine
```

**What exists**:
- `AESCBCEncryptorEngine` - CBC encryption with IV
- `AESCBCDecryptorEngine` - CBC decryption
- `AESKey` - key container (128/192/256 bit)

**What does NOT exist**:
- `AESCTREngine` / `AESGCMEngine` - no counter mode
- `GaloisFieldMultiplier` / `GHASH` - no GCM authentication
- `AEADCipher` interface - no authenticated encryption

**GCM implementation cost** (if implemented in bytecode):
- GHASH field multiply: ~400 bytes
- Counter mode wrapper: ~200 bytes  
- Tag computation/verification: ~200 bytes
- Nonce management: ~100 bytes
- **Total**: ~1000+ bytes new code — exceeds any available code cave

### A.4 ECDSA Signature Verification (net_rim_crypto-2)

**Evidence**: WTLS module references confirm:
```
ECDH ECDSA
ECDH anon
```

**Available classes**:
- `ECDSASignatureVerifier` - signature verification
- `ECDSASignerEngine` - signing (not needed for client)

**Usage for ServerKeyExchange**:
- ServerKeyExchange contains ECDSA signature over params
- Must verify before trusting server's ephemeral pubkey
- Current trust bypass (`0e 1f`) can defer this initially

### A.5 Current Handshake Structure

**SSLHandshakeProtocol fields** (from decompilation):
```java
protected byte[] _premasterSecret;      // 48 bytes for RSA
protected byte[] _masterSecret;         // 48 bytes always
protected PublicKey _publicKey;         // server cert pubkey (RSA only)
protected PrivateKey _privateKey;       // client cert (unused)
protected KeyPair _keyPair;             // client auth
protected SHA1Digest _clientSHAHash;    // handshake hash
protected MD5Digest _clientMD5Hash;     // handshake hash
// ... 6 total digest fields for client/server/verify
```

**Missing for ECDHE**:
- Server EC ephemeral pubkey field
- Client EC ephemeral keypair field
- ECDH shared secret field (premaster will be 32/48/66 bytes, not 48)

### A.6 Cipher Suite Tables

**TLSCipherSuites.java** contains static arrays:
- `_supportedNonExportCipherSuites` - non-export suites
- `_supportedCipherSuites` - full list
- `KEY_EXCHANGE_MAP` - IntHashtable mapping suite → KEX algorithm

**SSLCipherSuiteFactory.getConnectionState()** handles:
- Cipher type dispatch (ARC4, DES, TripleDES, AES)
- Block size, IV size, key size
- MAC type (MD5, SHA1, null)
- **NO SHA-256 MAC** in stock code — the working SHA-256 MAC is from classref reroute

**Suite metadata format** (from tableswitch analysis):
```
Label31: NULL cipher (suite 0)
Label50: ARC4-40 export
Label69: ARC4-128
Label88: DES-CBC-40 export
Label107: DES-CBC
Label126: 3DES-CBC
Label145: default (throw alert 47)
```

AES handling is NOT in the base SSLCipherSuiteFactory — it's in a subclass or via `invokestatic_lib` to `net_rim_crypto-2`.

---

## Part B: Incremental Implementation Plan

### M0: Test Infrastructure

**Host-side test servers**:

1. **ECDHE_RSA_CBC test server** (port 8444):
```bash
openssl s_server -port 8444 \
  -cert server-rsa.pem -key server-rsa.key \
  -cipher ECDHE-RSA-AES128-SHA256 \
  -tls1_2 -servername_callback
```

2. **ECDHE_ECDSA_CBC test server** (port 8445):
```bash
# Generate P-256 ECDSA cert first
openssl ecparam -genkey -name prime256v1 -out server-ec.key
openssl req -new -x509 -key server-ec.key -out server-ec.pem -days 365
openssl s_server -port 8445 \
  -cert server-ec.pem -key server-ec.key \
  -cipher ECDHE-ECDSA-AES128-SHA256 -tls1_2
```

3. **Reference capture**:
```bash
openssl s_client -connect 192.168.1.75:8444 \
  -cipher ECDHE-RSA-AES128-SHA256 -tls1_2 -msg -debug \
  > handshake_capture.txt 2>&1
```

**Expected wire formats**:

ClientHello extensions for ECDHE:
```
00 0a  // supported_groups
00 04  // length 4
00 02  // list length 2
00 17  // secp256r1 (P-256)

00 0b  // ec_point_formats
00 02  // length 2
01     // list length 1
00     // uncompressed
```

ServerKeyExchange (ECDHE_RSA):
```
03     // curve_type = named_curve
00 17  // named_curve = secp256r1
41     // point length = 65 (uncompressed P-256)
04 XX..// 65 bytes: 04 || X || Y

04 01  // SignatureAndHashAlgorithm (RSA-SHA256)
01 00  // signature length (256 for RSA-2048)
XX..   // RSA signature over client_random + server_random + ECParameters + ECPoint
```

### M1: ECDHE Key Exchange with CBC Record Layer

**Target suites**: `0xC027` (ECDHE_RSA_AES128_CBC_SHA256), `0xC023` (ECDHE_ECDSA_AES128_CBC_SHA256)

**Why CBC first**: Reuses working record layer from `0x003C`. Validates ECDHE before tackling GCM.

#### M1.1: ClientHello Patches

**Location**: `stage_snitrust.js` extensions section (around logical 0x315b)

**Current**: SNI + signature_algorithms + renegotiation_info

**Add**:
```javascript
// supported_groups (supported_elliptic_curves) extension
var EXT_GROUPS = [0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18];
// 000a: type, 0006: len, 0004: list len, 0017: P-256, 0018: P-384

// ec_point_formats extension
var EXT_POINTS = [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00];
// 000b: type, 0002: len, 01: list len, 00: uncompressed
```

**Patch points**:
- CH extension writer at P7+0x2eb (SNI start)
- Need to adjust handshake length bytes (2 locations)
- Need to adjust record length bytes (1 location)
- **Stage stub budget**: SNI is 318 instr; adding 16 bytes ~ +20 instr → 338, OK

**Add cipher suite to list**:
- CH cipher_suites at logical ~0x3030 (P7+0x1bf confirmed from stage_cipher.js)
- Insert `C0 27` before `00 3C` in suite list
- Adjust suite list length (+2)

#### M1.2: ServerHello + Certificate Parsing

**Current behavior**: Stock code parses ServerHello selected suite, Certificate chain.

**Changes needed**:
- Accept `0xC027` as valid selected suite
- **If ECDHE**: set KEX algorithm byte to ECDHE (need to add to KEY_EXCHANGE_MAP)
- Certificate parsing: RSA pubkey extraction works; ECDSA pubkey needs new code path

**Patch strategy**:
- Add `0xC027` → KEX_ECDHE_RSA entry in KEY_EXCHANGE_MAP (data section patch)
- Add `0xC023` → KEX_ECDHE_ECDSA entry

#### M1.3: ServerKeyExchange Handler (MAJOR WORK)

**Current**: Stock 342 has minimal/no SKE handler for ECDHE.

**New code needed** (~250-300 bytes):
```
parse ECParameters:
  read curve_type (1 byte, expect 0x03 = named_curve)
  read named_curve (2 bytes, expect 0x0017 or 0x0018)
  validate curve is in our supported_groups

parse ECPoint:
  read length (1 byte, expect 65 for P-256, 97 for P-384)
  read point bytes (04 || X || Y)
  construct ECPublicKey from bytes

store server_ephemeral_pubkey:
  add field to SSLConnectionState or SSLHandshakeProtocol

parse Signature:
  read SignatureAndHashAlgorithm (2 bytes)
  read signature length (2 bytes)
  read signature bytes

verify signature (can bypass initially):
  construct data = client_random || server_random || ECParameters || ECPoint
  call RSASignatureVerifier.verify() or ECDSASignatureVerifier.verify()
  OR: bypass with existing trust bypass for initial testing
```

**Code cave candidates**:
- Unused DHE_RSA handler (if present)
- Repurpose debug/logging code
- EXPORT cipher code (~200 bytes unused)

#### M1.4: ClientKeyExchange Builder

**Current**: RSA EncryptedPreMasterSecret (48 bytes encrypted with server RSA pubkey)

**New for ECDHE** (~150 bytes):
```
generate ephemeral EC keypair:
  ECKeyPairGenerator.generateKeyPair(curve)
  
compute ECDH shared secret:
  ECDHKeyAgreement agreement = new ECDHKeyAgreement(clientPrivateKey)
  byte[] Z = agreement.generateSecret(serverEphemeralPubKey)
  // Z is 32 bytes for P-256, 48 for P-384

set premaster secret:
  _premasterSecret = Z
  // NOTE: Length is 32, not 48! PRF must handle this.

write ClientKeyExchange:
  byte[1] length = 65 (or 97 for P-384)
  byte[65] = 04 || client_X || client_Y
```

**Premaster length issue**:
- Stock code may assume `_premasterSecret.length == 48`
- ECDH P-256 produces 32 bytes
- Scan for hardcoded `48` / `0x30` / `bipush 48` in PRF/key expansion code

#### M1.5: Key Derivation / PRF

**Current**: TLS 1.2 SHA-256 PRF works (from existing patches)

**ECDHE changes**:
- Premaster secret is ECDH output (32 bytes for P-256)
- `master_secret = PRF(premaster_secret, "master secret", ClientRandom + ServerRandom)[0..47]`
- PRF handles variable premaster length correctly IF no hardcoded lengths

**Verification needed**:
- Check TLSPRF constructor for length assumptions
- Check key_expansion for correct output lengths

#### M1.6: Record Layer

**NO CHANGES for M1** — reuse existing CBC record layer from `0x003C`.

The existing `SSLBlockDecryptor`/encryptor with explicit IV handles AES-128-CBC-SHA256.

#### M1.7: Testing

**Test sequence**:
1. Local `openssl s_server` with ECDHE_RSA_AES128_CBC_SHA256
2. Device browser → `https://192.168.1.75:8444/`
3. Expected beacons:
   - S2xx_LOADED
   - S2xx_HANDSHAKE_START
   - S2xx_SKE_PARSED (new beacon)
   - S2xx_CKE_SENT (new beacon)
   - S2xx_FINISHED_OK
4. Verify bidirectional data flow (HTTP 200 response)

**Rollback**: If handshake fails, server falls back to lower suite or connection times out. Device browser retries. No permanent state change.

---

### M2: AES-GCM Record Layer via ARM Stubs

**Problem**: GCM primitives don't exist in bytecode. **Solution**: ARM assembly.

See detailed design: **`CLAUDE_GCM_ARM_DESIGN.md`**

**Key insight**: We already execute ARM code via D.zzz triggers. Create a **persistent GCM crypto stub**:

1. **Setup stub** (~350 ARM instructions, run once per session):
   - Derive AES round keys from TLS key material
   - Compute H = AES(K, 0^128) for GHASH
   - Build 256-byte lookup table, store in persistent DBUF

2. **Decrypt stub** (~350 ARM instructions, run per record):
   - AES-CTR decrypt using precomputed keys
   - GHASH verify using precomputed H-table
   - Write plaintext to DBUF output area

3. **JS glue** (new `SSLGCMDecryptor` class):
   - Extract GCM record (nonce, ciphertext, tag)
   - Marshal to DBUF, trigger ARM stub, read result

**Instruction budget**:
| Component | Instructions |
|-----------|--------------|
| AES-128 (T-table) | 180 |
| GHASH (256B table) | 100 |
| CTR wrapper | 40 |
| GCM glue | 60 |
| **Per-stub** | **~350** ✓ |

**Advantages**:
- Native ARM performance (faster than bytecode)
- Fits within 360-instruction limit per stub
- Reuses existing D.zzz trigger mechanism

**Risk**: Per-record trigger overhead. **Mitigation**: Batch records if possible.

**Estimated effort**: 2-3 weeks (ARM code + integration + testing)

**Fallback**: BouncyCastle SocketTLS as app-level wrapper

---

### M3: SHA-384 PRF (For 0xC030/0xC02C Suites)

**Changes for SHA-384 PRF**:
1. TLSPRF hash selection: route to SHA384Digest instead of SHA256Digest
2. Finished seed length: 48 bytes (not 32)
3. Key expansion output: larger MAC keys if applicable

**Patch approach**:
- Similar to existing SHA-256 reroute
- Add `SHA384Digest` classref
- Conditional dispatch based on suite (0xC030/0xC02C vs others)

**Can defer**: SHA-256 suites (0xC027, 0xC02F) cover most hosts. SHA-384 is for AES-256-GCM which we can't do anyway.

---

## Part C: Risks and Unknowns

### C.1 Critical Unknowns

| Risk | Mitigation |
|------|------------|
| ECDH classes not accessible from -10 | Add classrefs via data section patch |
| Premaster length hardcoded as 48 | Scan for `bipush 48` in TLSPRF/TLSP_hash |
| SKE signature verify required | Initially bypass; add later if needed |
| Code cave too small | Chain multiple stage patches or trim existing code |

### C.2 Stage Stub Limits

| Stage | Current | After M1 |
|-------|---------|----------|
| stage_baseline | 312 | 312 (no change) |
| stage_encdec | 294 | ~350 (SKE+CKE code) |
| stage_snitrust | 318 | ~345 (extensions) |
| stage_cipher | 346 | ~360 (suite table) |

**Warning**: stage_encdec will exceed 360. Options:
- Split into two stages
- Optimize existing code
- Use data-table pattern (put bytecode in data, copy+execute)

### C.3 Certificate Handling

**RSA certs**: Work today (server pubkey extracted)

**ECDSA certs**: 
- Certificate public key is EC point, not RSA modulus
- Must extract and construct `ECPublicKey` from SubjectPublicKeyInfo
- Needed for SKE signature verify and (later) for ECDSA client auth

### C.4 Session Resumption

ECDHE suites should work with session resumption (master secret is cached, no new SKE). Verify stock resumption code doesn't have suite-specific assumptions.

---

## Part D: Prioritized Recommendations

### Immediate (This week)
1. **Set up M0 test servers** — confirm openssl configs work
2. **Add supported_groups + ec_point_formats to ClientHello** — small patch, validates extension mechanism
3. **Add 0xC027 to cipher suite list** — observe server selection

### Short-term (1-2 weeks)  
4. **Implement SKE parser** — biggest code addition
5. **Implement CKE builder** — ECDH key generation
6. **Test against local server**

### Medium-term (2-4 weeks)
7. **Test against podcast hosts** — verify CBC suites accepted
8. **Add ECDSA cert support** — for 0xC023
9. **Optimize stub sizes** — may need stage split

### Long-term / Optional
10. **GCM implementation** — only if CBC rejected by all target hosts
11. **SHA-384 PRF** — only needed for AES-256-GCM suites
12. **Full SKE signature verification** — replace trust bypass

---

## Appendix: Key File Locations

| File | Purpose |
|------|---------|
| `/tmp/opencode/web/templates/stage_*.js` | Current stage templates |
| `tls342/net_rim_crypto-10_342_code.bin` | 342 code section |
| `tls342/net_rim_crypto-10_342_data.bin` | 342 data section |
| `crypto_signed_patched/net_rim_crypto-*.cod` | Full module CODs |
| `opencode_work/dec10/decompiled/` | Decompiled Java |
| `tls342/TLS342_PATCH_PLAN.md` | Existing TLS 1.2 patch notes |

---

## Conclusion

ECDHE with CBC suites is **feasible with medium effort**. The critical primitives (ECDH, SHA-256/384, AES-CBC) exist in `net_rim_crypto-2` and `-3`. GCM is **not feasible via runtime patching** without an external library.

**Next step**: Implement M1 (ECDHE_RSA_CBC_SHA256) and test against podcast hosts before deciding on GCM.
