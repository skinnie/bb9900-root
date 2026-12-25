# TLS Stack Usage Audit — BB OS 7.1.0.342 Modules

**Author**: Claude (offline static analysis)  
**Date**: 2026-12-25  
**Scope**: Which modules inherit `net_rim_crypto-10` TLS patches vs use their own stack

---

## Summary

The TLS 1.2 patches in `net_rim_crypto-10` affect:
- **SSLHandshakeProtocol.clientHello** (class 17): SNI v5 + signature_algorithms extension
- **generateEncryptor / SSLBlockDecryptor.read**: Explicit-IV CBC framing
- **SSLCipherSuiteFactory**: 0x003C (TLS_RSA_WITH_AES_128_CBC_SHA256)
- **verifyServerCertificate**: Trust bypass (`0e 1f`)

**Key finding**: All system apps using `Connector.open("ssl://...")` or `Connector.open("https://...")` will inherit these patches because they instantiate `SSL30Connection` or `TLS10Connection` from `net_rim_crypto-10`. Third-party apps bundling BouncyCastle or other crypto libraries bypass the system stack entirely.

---

## 1. Modules/Apps Using `net_rim_crypto` TLS Classes

### 1.1 Core TLS Classes (net_rim_crypto-10)

| Package | Key Classes | Role |
|---------|-------------|------|
| `net.rim.device.api.crypto.tls.ssl30` | `SSL30Connection`, `SSLHandshakeProtocol`, `SSLRecordProtocol`, `SSLCipherSuiteFactory`, `SSLBlockEncryptor`, `SSLBlockDecryptor` | SSL 3.0 / TLS base |
| `net.rim.device.api.crypto.tls.tls10` | `TLS10Connection`, `TLSHandshakeProtocol`, `TLSRecordProtocol`, `TLSCipherSuiteFactory`, `TLSPRF` | TLS 1.0/1.1/1.2 extensions |
| `net.rim.device.api.crypto.tls.trust` | `SimpleTrustManager`, certificate validation | Trust chain verification |

**Inheritance**: `TLSHandshakeProtocol extends SSLHandshakeProtocol`. The `clientHello` method is in `SSLHandshakeProtocol` (class 17). Our SNI patch at logical `0x315b` affects both SSL 3.0 and TLS connections.

### 1.2 System Apps That Inherit Patches

| App/Module | Evidence | TLS Usage |
|------------|----------|-----------|
| **Browser** (`net_rim_bb_browser*`) | Opens HTTPS URLs via `Connector.open("https://...")` | Inherits: Yes |
| **BrowserField** (embedded browser) | Same as Browser, used by apps | Inherits: Yes |
| **Email** (`net_rim_bb_email*`) | IMAP/POP3/SMTP over TLS use standard `StreamConnection` | Inherits: Yes (see §3) |
| **BBM** (`net_rim_bb_im*`) | Uses HTTPS for some features | Inherits: Yes |
| **App World** (`net_rim_bb_appworld*`) | HTTPS for catalog/downloads | Inherits: Yes |
| **Enterprise/BES** push | May use BIS/MDS proxy (see §4) | Partial |

### 1.3 Connection API Flow

```
App calls: Connector.open("ssl://host:port") or "https://host/path"
    ↓
net_rim_cldc Protocol handler
    ↓
net_rim_crypto-10 creates SSL30Connection or TLS10Connection
    ↓
SSLHandshakeProtocol.clientHello() — OUR SNI PATCH
    ↓
SSLBlockEncryptor/Decryptor — OUR EXPLICIT-IV PATCH
    ↓
verifyServerCertificate() — OUR TRUST BYPASS
```

Any app using this flow inherits all patches.

---

## 2. Modules/Apps with Their Own TLS/Crypto

### 2.1 BouncyCastle Bundled Apps

**Detection**: Look for imports like:
```java
import org.bouncycastle.crypto.*;
import org.bouncycastle.asn1.*;
```

**Examples found in workspace**:

| File | Evidence |
|------|----------|
| `apps/tlstest/src/MiniTls.java` | `import org.bouncycastle.crypto.engines.AESEngine;` — Full TLS 1.2 implementation |
| `apps/tlstest/src/MiniTls13.java` | Custom TLS 1.3 implementation (not system stack) |

**MiniTls.java** (lines 1-20):
```java
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.engines.RSAEngine;
...
class MiniTls {
    // TLS_RSA_WITH_AES_128_CBC_SHA (0x002F) implementation
```

This is a **standalone TLS 1.2 client** that does NOT use `net_rim_crypto`. It:
- Opens a raw socket: `Connector.open("socket://host:port")`
- Implements handshake/record layer in pure Java
- Uses BouncyCastle for crypto primitives

**Our patches do NOT affect apps using this approach.**

### 2.2 Third-Party Apps

| App | Evidence | Stack |
|-----|----------|-------|
| **Discord J2ME** (`discord_blackberry_beta.cod`) | Strings include "Direct connection requires TLS 1.2", proxy mode available | Likely bundled/proxy hybrid |
| **BBSSH** (`BBSSH.cod`) | SSH client, no TLS references in strings | SSH, not TLS |

**How to detect bundled crypto**:
1. `strings app.cod | grep -i bouncycastle` — BouncyCastle classes
2. `strings app.cod | grep -i "org.apache.harmony"` — Android/Harmony crypto
3. `strings app.cod | grep -i openssl` — Native OpenSSL (rare on BB)
4. Look for custom handshake implementations (MiniTLS pattern)

### 2.3 WebWorks / Android Runtime

If the device has WebWorks or Android runtime:
- WebWorks apps use the WebKit engine which may have its own TLS
- Android apps use Android's SSL stack, not `net_rim_crypto`

**These do NOT inherit our patches.**

---

## 3. Email TLS Path

### 3.1 Stock Email App

The stock Email app uses these protocols:
- **IMAP/IMAPS**: TCP 993 or STARTTLS on 143
- **POP3/POP3S**: TCP 995 or STARTTLS on 110
- **SMTP/SMTPS**: TCP 465 or STARTTLS on 25/587

**TLS flow for email**:
```
Email app → MailConnection (internal)
    → Connector.open("ssl://mail.server:993")
    → SSL30Connection / TLS10Connection
    → SSLHandshakeProtocol.clientHello() ← OUR PATCHES
```

**Evidence**: The `net_rim_crypto-10` classes include `SSL30Connection` which wraps `javax.microedition.io.StreamConnection`. Email apps use the standard J2ME connector API.

### 3.2 Extra Certificate Checks

**SimpleTrustManager** (`net.rim.device.api.crypto.tls.trust`):
- Called from `SSLHandshakeProtocol` after receiving ServerCertificate
- Our `verifyServerCertificate` bypass (`0e 1f`) skips ALL checks in that method

**Hostname verification**: The stock TLS stack does minimal hostname checking. With our trust bypass, NO certificate validation occurs—the connection accepts any cert.

**App-level checks**: Individual apps (email, browser) may have additional UI prompts or checks:
- "Certificate not trusted" dialogs (bypassed at TLS layer)
- Hostname mismatch warnings (not in TLS layer, app-specific)

If the Email app has its own certificate dialog, it may still appear. But the TLS handshake will complete regardless.

---

## 4. Risk List / Behavior Differences

### 4.1 SNI Population

**Issue**: SNI writer at `0x315b` reads hostname from `SSLRecordProtocol._domainName` (field 14, `de 9c`).

| Connection Type | SNI Populated? |
|-----------------|----------------|
| `Connector.open("https://example.com/path")` | Yes — hostname from URL |
| `Connector.open("ssl://example.com:443")` | Yes — hostname from URL |
| `Connector.open("ssl://192.168.1.1:443")` | **No** — IP address, no hostname |
| BIS/MDS proxy connection | **N/A** — TLS terminates at proxy |
| App manually sets hostname after open | Depends on API used |

**Risk**: Connections to IP addresses won't have SNI. Some servers require SNI.

### 4.2 Trust Manager Bypass

**Current behavior**: `verifyServerCertificate` returns immediately (`0e 1f`), accepting any certificate.

**Risks**:
- MITM attacks with self-signed or expired certs succeed
- No hostname verification at TLS layer
- Enterprise environments may have stricter policies

**Mitigation**: See Round 5 Task 3 (`CLAUDE_R5_TRUST_PLAN.md`) for narrower trust-only patch that preserves hostname/expiry checks.

### 4.3 BIS/MDS Proxy Connections

**How BIS/MDS works**:
- Device connects to BlackBerry infrastructure
- BIS/MDS server makes the actual HTTPS connection
- Device-side TLS is to BIS/MDS, not the target server

**Implication**: Our patches affect device→BIS TLS, NOT BIS→target TLS. If BIS/MDS proxy is deprecated or offline, connections fail regardless of our patches.

**Detection**: Connection URLs with `;deviceside=false` or no suffix often use BIS/MDS.

### 4.4 Missing Cipher Suites

**What we have**:
- 0x002F: TLS_RSA_WITH_AES_128_CBC_SHA (stock)
- 0x003C: TLS_RSA_WITH_AES_128_CBC_SHA256 (patched)

**What some servers require** (not supported):
- ECDHE_RSA suites (Wikipedia, Cloudflare default)
- AES-GCM suites (modern TLS 1.2)
- TLS 1.3 (not feasible per Round 5 Task 4)

**Risk**: Some endpoints will fail with "no common cipher suite" despite our patches.

---

## 5. Practical Test Plan

### Test 1: Browser HTTPS (Inherits Patches)

1. Open stock Browser
2. Navigate to `https://www.google.com/`
3. **Expected**: Page loads (uses our TLS 1.2 + SNI + 0x003C patches)

### Test 2: TlsTest App (Custom Stack)

1. Run `tlstest` app from `apps/tlstest/`
2. It tries MiniTls13 first, then MiniTls (BouncyCastle TLS 1.2)
3. **Expected**: Success using bundled BouncyCastle, NOT system stack

### Test 3: ProbeApp Connection Test

1. Add to `apps/probeapp` a test that does:
   ```java
   HttpsConnection c = (HttpsConnection) Connector.open("https://www.google.com/");
   int rc = c.getResponseCode();
   log("HTTPS RC=" + rc);
   ```
2. **Expected**: RC=200 if patches work, error otherwise

### Test 4: Email Account Setup

1. Configure an email account with IMAPS (port 993)
2. Use a modern mail server (gmail IMAP requires TLS 1.2+)
3. **Expected**: Connection succeeds, inherits our patches

### Test 5: IP-Only Connection (SNI Risk)

1. Create test that connects to `https://1.1.1.1/` (Cloudflare)
2. **Expected**: May fail because:
   - No SNI sent (IP address)
   - Cloudflare may require SNI

---

## Appendix: Module Files

### net_rim_crypto Sibling Structure

```
/tmp/opencode/analysis_backup/coddec/decompiled/.../crypto_sibs/
├── net_rim_crypto/      (base crypto primitives)
├── net_rim_crypto-1/    (AES, DES, etc.)
├── net_rim_crypto-10/   (TLS/SSL stack - OUR PATCHES)
│   └── net/rim/device/api/crypto/tls/
│       ├── ssl30/       (SSL 3.0 / TLS base)
│       ├── tls10/       (TLS 1.0/1.1/1.2)
│       ├── trust/       (certificate validation)
│       └── ...
├── net_rim_crypto-11/   (more crypto)
└── ...
```

### Key Class Files (net_rim_crypto-10)

| Class | Role | Patched? |
|-------|------|----------|
| `SSLHandshakeProtocol` (class 17) | ClientHello, ServerHello, certificate handling | Yes (SNI, sigalgs) |
| `SSLBlockEncryptor` | Encrypt outgoing records | Yes (explicit IV) |
| `SSLBlockDecryptor` | Decrypt incoming records | Yes (explicit IV) |
| `SSLCipherSuiteFactory` | Create cipher suite objects | Yes (0x003C) |
| `SimpleTrustManager` | Certificate chain validation | Partial (bypass) |

---

## Conclusion

**Apps that inherit patches** (use `net_rim_crypto-10`):
- Browser, BrowserField
- Email (IMAP/POP/SMTP over TLS)
- BBM, App World, most system apps
- Any J2ME app using `Connector.open("ssl://")` or `"https://"`

**Apps with own stack** (patches don't affect):
- Apps bundling BouncyCastle (like `tlstest`)
- Apps using raw sockets with custom TLS (like MiniTls pattern)
- WebWorks/Android runtime apps

**Key risks**:
- Trust bypass accepts any certificate (MITM possible)
- No SNI for IP-only connections
- ECDHE/GCM suites not available
- BIS/MDS proxy connections unaffected by device patches
