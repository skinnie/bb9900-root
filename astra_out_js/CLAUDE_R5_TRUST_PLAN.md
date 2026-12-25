# Round 5 Task 3 — Trust Store Narrowing and Modern Root Installation

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25  
**Scope**: Read-only design; no live changes.

## Current State

- **Working**: `verifyServerCertificate` bypass via 2-byte patch `0e 1f` (enter; return)
- **Effect**: ALL certificate validation is skipped — no hostname check, no expiry check, no signature verification, no chain validation
- **Risk**: Vulnerable to trivial MITM with any self-signed or expired certificate

---

## Goal

Replace the full bypass with a **narrower patch** that:
1. Accepts modern CA roots not in the 2011-era stock trust store
2. Preserves hostname verification
3. Preserves expiry date checking
4. Optionally preserves signature chain verification (if modern roots are injected)

---

## Part 1: Audit of `verifyServerCertificate`

### Method Location

From AGENT_SYNC and contex.md:
- **Logical code offset**: `0x4db5` in `net_rim_crypto-10`
- **Runtime address** (boot #15): `0x45a45f45` (VSC marker)
- **Class**: Likely `SSLHandshakeProtocol` or a trust manager helper

### Current Bypass

```
Stock:   0e ... (enter + verification logic + return)
Patched: 0e 1f   (enter; return)
```

The `0e 1f` patch makes the method immediately return without executing any verification. This was confirmed safe (no stack/frame issues) on boot #15.

### What Verification Does (Inferred from TLS Standards)

A typical `verifyServerCertificate` implementation:

```java
void verifyServerCertificate(Certificate[] chain) {
    // 1. Check leaf certificate validity period
    if (chain[0].getNotBefore() > now || chain[0].getNotAfter() < now)
        throw CertificateExpiredException;
    
    // 2. Check hostname matches certificate CN or SAN
    if (!hostnameVerifier.verify(hostname, chain[0]))
        throw CertificateHostnameMismatchException;
    
    // 3. Build chain to a trusted root
    for each cert in chain {
        issuer = findIssuer(cert);
        if (issuer == null) throw CertificateChainException;
        verifySignature(cert, issuer.publicKey);
    }
    
    // 4. Check root is in trust store
    if (!trustStore.contains(root))
        throw UntrustedRootException;
}
```

### Narrowing Options

| Option | Preserves | Skips | Risk Level |
|--------|-----------|-------|------------|
| A. Full bypass (`0e 1f`) | Nothing | All | Critical |
| B. Skip trust store check only | Hostname, expiry, chain | Root lookup | Medium |
| C. Add modern roots to store | Everything | Nothing | Low |
| D. Whitelist specific hosts | Everything else | Per-host | Low |

---

## Part 2: Option B — Skip Trust Store Check Only

### Strategy

Find the specific branch where the trust store lookup fails and patch that branch to always succeed, leaving hostname/expiry checks intact.

### Implementation Approach

1. **Disassemble `verifyServerCertificate`** (need MAIN to provide this)
2. Find the `isTrusted()` or `findTrustAnchor()` call
3. Locate the exception-throw path after a failed trust check
4. Patch the conditional branch to skip the throw

**Example bytecode pattern to look for**:

```
aload trustStore
aload rootCert
invokevirtual isTrusted  ; returns boolean
ifeq +NN                  ; if false, jump to exception
...                       ; success path
athrow                    ; exception path at +NN
```

**Patch**: Change `ifeq +NN` to `goto +NN2` (skip exception), or change `athrow` to `pop; goto success`.

### Estimated Size

2-4 bytes changed within the method. Much safer than full bypass.

---

## Part 3: Option C — Inject Modern CA Roots

### Trust Store Architecture (Hypothesized)

BBOS likely stores trusted roots in one of:

1. **COD-embedded byte array**: A certificate blob in `net_rim_crypto-2` or `net_rim_crypto` containing DER-encoded root certificates
2. **NVS record**: Flash storage with root certificates loaded at boot
3. **Policy store**: IT Policy-managed list of additional roots

### Finding the Trust Store

**Search targets**:
- `tls342_layout_report.json`: Look for classes named `TrustAnchor`, `TrustManager`, `CertStore`, `RootCertificate`
- `net_rim_crypto-2` class list: Certificate handling classes
- `SimpleTrustManager`, `ITPolicyLegacyTrustManager` (mentioned in AGENT_SYNC as alternatives)

### Injection Approach

**If trust store is a byte array in COD data**:
1. Locate the array offset in `chevka_payload.bin` or data pages
2. Append modern roots (DigiCert Global Root G2, Let's Encrypt ISRG Root X1, etc.)
3. Update the array length field
4. Data patch at runtime (similar to D1/D6 patches)

**If trust store is an API-managed list**:
1. Find `TrustAnchor.add()` or equivalent registration method
2. Hook `SSLContext.init()` or `SSLHandshakeProtocol.<init>` to inject:
   ```
   trustStore.add(modernRoot1);
   trustStore.add(modernRoot2);
   ```
3. Modern roots as inline DER byte arrays in the patch code

### Modern Roots Needed

Based on current web PKI and what sites the 9900 is likely to visit:

| Root CA | Used By | DER Size |
|---------|---------|----------|
| DigiCert Global Root G2 | Google, Cloudflare, many | ~900 bytes |
| ISRG Root X1 | Let's Encrypt | ~1200 bytes |
| Baltimore CyberTrust Root | Microsoft/Azure | ~900 bytes |
| GlobalSign Root CA R3 | Amazon, many | ~900 bytes |

**Total**: ~4KB of root certificate data to inject.

This is feasible via data-page patching (similar to the D1/D6 string patches) if the trust store structure allows appending.

---

## Part 4: Alternative — SimpleTrustManager Patch

From AGENT_SYNC (20:52 UTC entry):

> R4 Task 2 audit notes: `verifyServerCertificate` is void and `0e 1f` safe; narrower alternative is `SimpleTrustManager` logical `0x6701: 08->00`, `0x6713: 1c->14` if desired later.

### Interpretation

`SimpleTrustManager` is a trust manager class that the SSL stack uses. The suggested patches:
- `0x6701: 08->00` — likely changes a method call or opcode
- `0x6713: 1c->14` — likely changes a field reference

This may achieve a narrower bypass that preserves some validation while accepting unknown roots.

**Action**: MAIN to disassemble `SimpleTrustManager` (find in layout report) and confirm what these byte changes accomplish.

---

## Part 5: Implementation Recommendation

### Immediate (Low Effort)

Keep the `0e 1f` bypass for now. It works and covers all modern certificates.

### Short-Term (Medium Effort)

1. Get disassembly of `verifyServerCertificate` and `SimpleTrustManager`
2. Identify the trust-store-only failure path
3. Patch that specific branch (2-4 bytes)
4. Confirm hostname and expiry checks still function

### Long-Term (Higher Effort)

1. Reverse the trust store data structure
2. Inject 4-6 modern root CAs as data patches
3. Remove all bypass patches
4. Full certificate validation works with modern web PKI

---

## Specific Deliverables Needed

To produce exact patch bytes, I need from MAIN:

1. **Full disassembly of `verifyServerCertificate`** (logical 0x4db5, ~100-200 bytes estimated)
   - Looking for the trust store lookup call
   - The exception-throw path after failed lookup

2. **Disassembly of `SimpleTrustManager`** (class + methods)
   - Understand what `0x6701: 08->00` and `0x6713: 1c->14` accomplish
   - Is this a safer narrower bypass?

3. **Trust store data location**:
   - `grep -i 'trust' tls342_layout_report.json`
   - Any class named `CertStore`, `TrustAnchor`, `RootCertificate`
   - Data blob locations in `chevka_payload.bin`

---

## Risk Assessment

| Approach | Security | Effort | Stability |
|----------|----------|--------|-----------|
| Full bypass (`0e 1f`) | Poor | Done | Proven |
| Trust-only skip | Medium | Low-Medium | Needs testing |
| Root injection | Good | Medium-High | Needs store reverse |
| Hostname whitelist | Good | Medium | Site-specific |

---

## Conclusion

The current `0e 1f` bypass is a working interim solution. For improved security:

1. **Priority 1**: Patch trust-store check only (preserves hostname/expiry)
2. **Priority 2**: Inject modern roots (restores full chain validation)

Both approaches require disassembly of the trust verification code path that MAIN will provide.

Deliverable: This analysis. Next step: MAIN to provide `verifyServerCertificate` and `SimpleTrustManager` disassembly.
