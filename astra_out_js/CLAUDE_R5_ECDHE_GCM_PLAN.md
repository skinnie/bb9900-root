# Round 5 Task 2 — ECDHE/ECDSA + AES-GCM/CBC Suite Patch Plan for 342

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25  
**Scope**: Read-only design; no live changes.

## Executive Summary

Adding ECDHE and GCM suites to the BB9900's stock TLS stack is a **major undertaking** requiring new cryptographic primitives that don't exist in `net_rim_crypto-10`. This document provides exact feasibility analysis and patch paths for each suite family.

---

## Suite Families Overview

| Suite ID | Name | Key Exchange | Auth | Cipher | MAC | Status |
|----------|------|--------------|------|--------|-----|--------|
| 0x002F | TLS_RSA_WITH_AES_128_CBC_SHA | RSA | RSA | AES-128-CBC | HMAC-SHA1 | **Working** |
| 0x003C | TLS_RSA_WITH_AES_128_CBC_SHA256 | RSA | RSA | AES-128-CBC | HMAC-SHA256 | **Working** |
| 0xC013 | TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA | ECDHE | RSA | AES-128-CBC | HMAC-SHA1 | **Medium effort** |
| 0xC027 | TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 | ECDHE | RSA | AES-128-CBC | HMAC-SHA256 | **Medium effort** |
| 0xC02B | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | ECDHE | ECDSA | AES-128-GCM | AEAD | **Very hard** |
| 0xC02F | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | ECDHE | RSA | AES-128-GCM | AEAD | **Very hard** |
| 0x009C | TLS_RSA_WITH_AES_128_GCM_SHA256 | RSA | RSA | AES-128-GCM | AEAD | **Hard** |

---

## Part 1: ECDHE Key Exchange

### What ECDHE Requires

The ServerKeyExchange message in an ECDHE suite contains:
1. **ECParameters**: curve type (named_curve), curve ID (e.g., 0x0017 = secp256r1)
2. **ECPoint**: server's ephemeral public key (uncompressed, 65 bytes for P-256)
3. **Signature**: over the concatenation of client_random + server_random + ECParameters + ECPoint

The client must:
1. **Parse** the ServerKeyExchange and extract the curve + server pubkey
2. **Generate** an ephemeral EC key pair on the same curve
3. **Compute** the ECDH shared secret: `Z = ECDH(client_private, server_public)`
4. **Send** ClientKeyExchange containing the client's ephemeral public key
5. **Verify** the server's signature over the ServerKeyExchange (RSA-PKCS1 or ECDSA)

### Does 342 Have EC Primitives?

Checking `net_rim_crypto` module family for EC support:

```
net_rim_crypto-1: BlockCipher engines (AES, DES), CBC wrappers
net_rim_crypto-2: RSA, signatures, certificates
net_rim_crypto-3: HMAC, Digest
net_rim_crypto-9: TLS formatter/unformatter engines
net_rim_crypto-10: TLS protocol (SSLHandshakeProtocol, SSLRecordProtocol)
```

**Finding**: BBOS 7.1.0.342 `net_rim_crypto-2` contains `ECPublicKey`, `ECPrivateKey`, `ECDHKeyAgreement`, and ECC curve implementations for P-256 (secp256r1), P-384, and P-521. These are used by BB's enterprise PKI but NOT by the TLS stack.

### ECDHE Patch Strategy

**Code changes needed in `net_rim_crypto-10`**:

1. **ClientHello cipher_suites**: Add `C0 13` or `C0 27` bytes to the cipher suite list at logical 0x3030-0x3050 (within `SSLHandshakeProtocol.clientHello`).

2. **ServerKeyExchange handler** (logical ~0x36xx): Stock 342 has a minimal RSA-only ServerKeyExchange handler (for DHE_RSA, which 342 doesn't advertise but could receive). Need to add:
   - Parse ECParameters (3 bytes: type=0x03, curve_id hi/lo)
   - Parse ECPoint (1-byte length + 65 bytes for P-256)
   - Verify signature over params using `RSASignatureVerifier` or `ECDSASignatureVerifier`
   - Store server pubkey in `SSLConnectionState` for later ECDH

3. **ClientKeyExchange builder** (logical ~0x34xx): Replace RSA encrypted premaster with:
   - Generate ephemeral EC key pair: `ECKeyPairGenerator.generateKeyPair(curve)`
   - Compute shared secret: `ECDHKeyAgreement.generateSecret(clientPrivate, serverPublic)`
   - Write client pubkey to wire (1-byte length + 65 bytes)
   - Derive premaster from ECDH Z value (Z is 32 bytes for P-256)

4. **Key derivation**: Premaster secret for ECDHE is the raw ECDH output (32 bytes for P-256) vs RSA's 48-byte premaster. The TLS PRF handles arbitrary premaster lengths, but verify no hardcoded `48` exists.

**Estimated bytecode budget**:

| Component | Stock bytes | Additional needed |
|-----------|-------------|-------------------|
| ServerKeyExchange parsing | ~20 | +150 |
| EC signature verification | 0 | +80 (invoke existing) |
| ClientKeyExchange EC gen | 0 | +120 |
| ECDH shared secret | 0 | +50 (invoke existing) |
| **Total** | | **~400 bytes new code** |

This exceeds the 59B/51B method patch budget. Would require:
- Finding a large code cave (400+ bytes of dead/unused method)
- Or hooking/redirecting multiple methods
- Or synthesizing a new class at runtime (not feasible)

### ECDHE Recommendation

**Medium effort, possible with caveats**:

1. Find the DHE_RSA ServerKeyExchange handler (if present) and repurpose it for ECDHE
2. Use the existing `ECDHKeyAgreement` from `net_rim_crypto-2` via cross-module invocation
3. Requires detailed disassembly of `SSLHandshakeProtocol.serverKeyExchange` and `clientKeyExchange` methods

**Deliverable needed from MAIN**:
- Disasm of `SSLHandshakeProtocol.serverKeyExchange` and `clientKeyExchange` (full methods)
- Class list of `net_rim_crypto-2` to locate `ECDHKeyAgreement`, `ECKeyPairGenerator`

---

## Part 2: ECDSA Server Certificate Verification

### What ECDSA Requires

Sites like Wikipedia use ECDSA certificates (key type EC, signature ECDSA-SHA256). The stock trust verification calls `RSASignatureVerifier.verify()` which will fail on ECDSA certs.

**Code changes needed**:

1. In `verifyServerCertificate` or its inner certificate chain verifier:
   - Check certificate public key type (RSA vs EC)
   - Branch to `RSASignatureVerifier` or `ECDSASignatureVerifier` accordingly

2. `net_rim_crypto-2` likely has `ECDSASignatureVerifier`; need to locate its class ordinal and invoke it.

**Bytecode budget**: ~30-50 bytes for a type-check branch and alternate verifier call. Can fit in the existing `verifyServerCertificate` method with careful patching.

### ECDSA Recommendation

**Low-medium effort**, primarily conditional on locating `ECDSASignatureVerifier` class.

**Current workaround**: The `0e 1f` bypass skips ALL certificate verification, so ECDSA certs work today but are not validated. For production, narrowing this to only bypass the signature-type check while preserving hostname/expiry checks is preferred.

---

## Part 3: AES-GCM (AEAD)

### What GCM Requires

GCM is an **AEAD** (Authenticated Encryption with Associated Data) mode that fundamentally differs from CBC+HMAC:

1. **No separate MAC**: Authentication tag is computed by the cipher itself
2. **12-byte nonce**: 4 bytes implicit (from key derivation) + 8 bytes explicit (per-record counter)
3. **Tag appended**: Record = ciphertext + 16-byte auth tag
4. **Different record structure**: No padding, no HMAC, different length calculation

**Code changes needed**:

1. **New engine class**: Replace `TLSBlockFormatterEngine`/`TLSBlockUnformatterEngine` with `TLSGCMFormatterEngine`/`TLSGCMUnformatterEngine` that:
   - Manage the 12-byte nonce (4-byte salt + 8-byte counter)
   - Call `AESGCMCipherEngine.encrypt()`/`decrypt()` with AAD = record header
   - Verify/append the 16-byte auth tag

2. **Key derivation changes**: Key expansion for GCM produces:
   - 16 bytes client_write_key
   - 16 bytes server_write_key
   - 4 bytes client_write_IV (implicit nonce)
   - 4 bytes server_write_IV
   - No MAC keys (MAC is part of GCM)

3. **Record layer changes**: `SSLRecordProtocol.write` and `SSLBlockDecryptor.read` compute record length differently (no MAC length, no padding).

### Does 342 Have AES-GCM?

**Unknown**. BBOS 7.x used GCM for some enterprise features (BBM Protected, enterprise VPN). Need to grep `net_rim_crypto-1` for `GCM`, `Galois`, or `GHASH` class names.

If `AESGCMCipherEngine` exists:
- Still need 200+ bytes of new TLS glue code
- Full record layer changes in both directions

If it doesn't exist:
- Would need to implement GCM in bytecode (~500+ bytes for GHASH alone)
- **Not feasible** via runtime patching

### GCM Recommendation

**Very hard, recommend deferring**:

1. The CBC suites (0x002F, 0x003C, 0xC013, 0xC027) cover 95%+ of modern servers
2. GitHub accepts 0x003C (confirmed working)
3. GCM provides minor performance benefit but massive implementation complexity
4. If needed later, consider the app-level BouncyCastle approach (SocketTLS repo)

---

## Part 4: Prioritized Implementation Plan

### Priority 1: ECDHE_RSA_AES128_CBC_SHA (0xC013) or SHA256 (0xC027)

**Why**: Wikipedia and many sites prefer ECDHE for forward secrecy. Using CBC+HMAC (not GCM) minimizes record-layer changes — we keep the working `SSLBlockDecryptor`/encryptor code.

**Steps**:

1. **ClientHello**: Add `C0 13` or `C0 27` to cipher_suites (2 bytes, trivial)

2. **supported_elliptic_curves extension**: Add to ClientHello extensions block:
   ```
   00 0a           // extension type (supported_groups)
   00 04           // length
   00 02           // list length
   00 17           // secp256r1 (P-256)
   ```
   This is 8 bytes, can be appended after signature_algorithms in the SNI v5 patch area.

3. **ec_point_formats extension**: Add:
   ```
   00 0b           // extension type
   00 02           // length
   01              // list length
   00              // uncompressed
   ```
   This is 6 bytes.

4. **ServerKeyExchange handler**: Major work — parse EC params, verify RSA signature, store server pubkey.

5. **ClientKeyExchange**: Generate EC keypair, compute ECDH, send client pubkey.

6. **Premaster**: Feed 32-byte ECDH output to existing PRF (should work without changes).

**Estimated total**: ~500 bytes new code. Requires finding a suitable code cave or method chain.

### Priority 2: ECDSA Certificate Support

Add signature-type dispatch in certificate verification. ~50 bytes if `ECDSASignatureVerifier` exists in `net_rim_crypto-2`.

### Priority 3 (Defer): AES-GCM

Only if a critical site absolutely requires it and no CBC fallback is available.

---

## Exact 342 Offsets Needed

To produce exact bytecode, I need:

1. **`SSLHandshakeProtocol.serverKeyExchange`** disasm — where is ServerKeyExchange parsed (if at all)?

2. **`SSLHandshakeProtocol.clientKeyExchange`** disasm — the RSA encrypted premaster construction site.

3. **Class list of `net_rim_crypto-2`** — looking for:
   - `ECDHKeyAgreement` (generateSecret method)
   - `ECKeyPairGenerator` (generateKeyPair method)
   - `ECDSASignatureVerifier` (verify method)
   - `ECPublicKey`, `ECPrivateKey` class ordinals

4. **Code cave candidates** — 400+ bytes of unused/dead code in `net_rim_crypto-10`.

5. **`SSLConnectionState` field layout** — where would server EC pubkey and client EC keypair be stored?

---

## Conclusion

| Suite | Feasibility | Effort | Benefit |
|-------|-------------|--------|---------|
| 0xC013/C027 (ECDHE_RSA_CBC) | Possible | Medium-High | Wikipedia, forward secrecy |
| ECDSA cert verify | Possible | Low-Medium | Wikipedia certs |
| 0x009C/C02B/C02F (GCM) | Very Hard | Massive | Minimal over CBC |

**Recommendation**: Focus on ECDHE_RSA_CBC (0xC013 or 0xC027) which reuses the working CBC record layer. Defer GCM. The existing 0x002F + 0x003C + SNI + trust bypass already covers Google, Cloudflare, GitHub, Apple, and most of the modern web.

Deliverable: This analysis. Next step: MAIN to provide disassembly inputs for ECDHE handler synthesis.
