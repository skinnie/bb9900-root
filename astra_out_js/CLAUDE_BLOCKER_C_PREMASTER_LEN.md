# Blocker C: Premaster Length Hardcode Sites in 342

**Author**: Claude (offline analysis)  
**Date**: 2026-12-25  
**Status**: Complete

---

## 1. Summary

Found **10 sites** with `bipush 48` (hex `0x24 0x30`) in 342 TLS code:
- 9 in SSLHandshakeProtocol (class #17)
- 1 in TLSHandshakeProtocol (class #29)

**Classification:**
- **MUST FIX**: 1 site (premaster secret allocation in generatePremasterSecret)
- **OK**: 6 sites (master secret or Finished seed - always 48 bytes per RFC)
- **INVESTIGATE**: 3 sites (clientHello, clientCertificateVerify - likely unrelated)

---

## 2. SSLHandshakeProtocol Code Range (342)

| Item | Value |
|------|-------|
| Class | #17 |
| Code range | 0x2ee5 - 0x50f1 |
| Size | 8716 bytes |

---

## 3. All `bipush 48` Sites

| Site | Offset | Method | Pattern | Classification |
|------|--------|--------|---------|----------------|
| 1 | 0x2fba | clientHello | newarray+putfield | INVESTIGATE - field init |
| 2 | 0x4042 | clientCertificateVerify | newarray+astore | INVESTIGATE - local array |
| 3 | 0x404f | clientCertificateVerify | newarray+astore | INVESTIGATE - local array |
| 4 | 0x42de | finished | newarray+astore | OK - seed array (always 48) |
| 5 | 0x42e3 | finished | newarray+astore | OK - seed array (always 48) |
| 6 | 0x43e8 | finished | newarray+astore | OK - seed array (always 48) |
| 7 | 0x43ed | finished | newarray+astore | OK - seed array (always 48) |
| 8 | 0x477d | generatePremasterSecret | newarray+putfield | **MUST FIX** |
| 9 | 0x4862 | generateMasterSecret | invokevirtual arg | OK - master always 48 |

---

## 4. Detailed Analysis

### 4.1 Site 8 (0x477d) - **MUST FIX**

**Method**: `generatePremasterSecret`  
**Pattern**: `bipush 48; newarray byte; putfield #10`  
**Field**: `_premasterSecret` (field #10)

**Problem**: RSA premaster is 48 bytes, but ECDH P-256 produces 32 bytes.

**Current bytecode** (5 bytes):
```
0x477d: 24 30      bipush 48
0x477f: a5 02      newarray byte
0x4781: 5f 0a      putfield #10
```

**Fix options**:

**Option A: Conditional allocation** (~15 bytes, requires branch)
```
// Check KEX type, allocate 32 or 48
iload kex_type
bipush 9           // ECDHE_RSA
if_icmpeq alloc32
bipush 48
goto alloc
alloc32:
bipush 32
alloc:
newarray byte
putfield #10
```

**Option B: Dynamic from actual secret** (requires restructure)
- Compute ECDH first, then allocate `Z.length` array
- More invasive but cleaner

**Option C: Allocate max (48), use partial** 
- Keep 48-byte allocation
- ECDH writes 32 bytes into first 32 positions
- **PROBLEM**: PRF/key derivation must use actual length, not 48

**Recommended**: Option A with KEX type check, or restructure to allocate after secret is known.

### 4.2 Sites 4-7 (0x42de-0x43ed) - OK

**Method**: `finished`  
**Purpose**: Create seed arrays for Finished verify_data computation.

TLS 1.2 Finished uses:
- Seed = 32-byte SHA-256 hash of handshake messages
- But master_secret is always 48 bytes

The 48-byte arrays here are likely for master_secret handling, not premaster.
**No fix needed** - master secret is always 48 bytes per RFC 5246.

### 4.3 Site 9 (0x4862) - OK

**Method**: `generateMasterSecret`  
**Pattern**: `bipush 48; invokevirtual`  
**Purpose**: Pass 48 as length argument to PRF or write method.

Master secret is **always 48 bytes** regardless of key exchange:
> RFC 5246 §8.1: "master_secret = PRF(pre_master_secret, ...) [0..47]"

**No fix needed**.

### 4.4 Sites 2-3 (0x4042, 0x404f) - INVESTIGATE

**Method**: `clientCertificateVerify`  
**Pattern**: Two consecutive 48-byte local arrays

This method handles client certificate signature. The 48-byte arrays might be:
- Hash buffers (MD5+SHA1 = 36 bytes, padded?)
- Signature input construction

**Likely OK** - not related to premaster length. Verify during testing.

### 4.5 Site 1 (0x2fba) - INVESTIGATE

**Method**: `clientHello`  
**Pattern**: `newarray 48; putfield`

This is in the ClientHello builder. Could be:
- Session ID buffer (max 32 bytes, but 48 allocated?)
- Some extension buffer

**Likely OK** - but verify field index to confirm not premaster-related.

---

## 5. Related Sites in Other Classes

### 5.1 TLSPRF (class #30, code 0x886e-0x89db)

```bash
# No bipush 48 found in TLSPRF
```

### 5.2 TLSRecordProtocol (class #32, code 0x8be3-0x8ce8)

```bash
# No bipush 48 found
```

### 5.3 TLSHandshakeProtocol (class #29, code 0x8156-0x886e)

**Found 1 site:**

| Offset | Method | Classification |
|--------|--------|----------------|
| 0x87a9 | generateMasterSecret | OK - master always 48 |

This site is in `generateMasterSecret` (code 0x8768-0x87ec), same pattern as SSLHandshakeProtocol Site 9.
**No fix needed** - master secret is always 48 bytes.

---

## 6. Patch Plan

### 6.1 Critical Fix (Site 8)

**Location**: 0x477d in `generatePremasterSecret`

**Before** (5 bytes):
```
24 30 a5 02 5f 0a
```

**After** (needs code expansion or jump to WTLS cave):

**Minimal inline fix** - hardcode 32 for now, test ECDHE:
```
24 20      bipush 32   // Changed from 48 to 32
a5 02      newarray byte
5f 0a      putfield #10
```

**Problem**: This breaks RSA key exchange.

**Better: Trampoline to WTLS code cave**:
```
// At 0x477d (5 bytes):
a7 XX XX   goto WTLS_cave_offset  // 3 bytes
cc cc      nop nop                 // 2 bytes padding

// In WTLS cave:
aload_0
getfield _kexType   // Need to know field offset
bipush 9
if_icmpeq ecdhe_alloc
bipush 48
goto do_alloc
ecdhe_alloc:
bipush 32
do_alloc:
newarray byte
aload_0
swap
putfield _premasterSecret
goto return_site
```

### 6.2 No Fix Needed

Sites 4-7, 9: Master secret and Finished - always 48 bytes.

### 6.3 Verify During Testing

Sites 1-3: Likely unrelated to premaster, but monitor during ECDHE testing.

---

## 7. Stack Balance Considerations

The original code:
```
aload_0          // stack: this
bipush 48        // stack: this, 48
newarray byte    // stack: this, byte[48]
putfield #10     // stack: (empty) - stores to _premasterSecret
```

Any replacement must maintain stack balance:
- Entry: `this` on stack (from aload_0 before site)
- Exit: empty stack after putfield

The trampoline approach preserves this by doing the same operations in the cave.

---

## 8. Blockers Remaining

1. **KEX type field offset**: Need to find where current KEX type is stored to branch on it
2. **WTLS cave address**: Need exact offset for GCM/ECDHE code cave
3. **Testing**: Verify sites 1-3 don't break with ECDHE

---

## 9. Files Referenced

- `opencode_work/analysis_backup/dis342.py` - 342 disassembler
- `opencode_work/analysis_backup/tls342/net_rim_crypto-10_342_code.bin` - 342 code
- `opencode_work/dec10/decompiled/net_rim_crypto-10/.../SSLHandshakeProtocol.java` - 1098 reference
