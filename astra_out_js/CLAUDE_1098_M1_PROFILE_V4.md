# 1098 M1 ECDHE-RSA/ECDSA Profile V4

**Date:** 2026-12-25
**Version:** 7.1.0.1098 — `net_rim_crypto-10` (`code_sha256 e4c9e74a932c8f9a…`, `len 0xcf04`)
**Author:** Claude (offline, read-only; no device, no `/tmp/opencode/web`, no staging edits)
**Status:** Cave problem SOLVED; clientHello + SKE jump points traced; inline patches validated against the live binary.

Deliverables with this doc:
- `astra_out_js/tls1098_m1_patch_table_v4.json` — machine-readable patch table (branch math verified).
- `opencode_work/claude_1098/validate_m1_1098_v4.py` — offline validator (12/12 checks pass).
- `opencode_work/claude_1098/net_rim_crypto-10_1098_code.M1v4_inline.bin` — image with the 3 byte-exact inline patches applied.
- Durable binaries/layout + tools in `opencode_work/claude_1098/` (mirrored to `astra_out_js/claude_1098/`, `/tmp/opencode/claude_1098/`).

---

## 0. Headline — the no-cave problem is solved

342 injected ~462 B of M1 handlers into a 0x1000 code gap. 1098 has no gap (V3). **Solution (confirmed): reuse `SSLHandshakeUtilities.verifyCertificateCapabilities` as a 465 B cave.** It is `static void` and is bypassed for M1 anyway, so a **1-byte early `return` at `0x3f70`** both performs the trust/capability bypass *and* turns its body `0x3f71..0x4142` into dead, reusable cave space — exactly the 342 pattern (342 reused the dead verifyCert body at `0x5140`).

One consolidated cave covers all injected handlers:

| Sub-cave | Entry | Budget | Purpose |
|----------|-------|--------|---------|
| cave_ext | `0x3f71` | 200 B | clientHello extension writer |
| cave_ske | `0x4039` | 64 B | EC ServerKeyExchange parser |
| cave_keyex | `0x4079` | 50 B | getKeyExchangeAlgorithm i2s remap |
| cave_ccs | `0x40ab` | 40 B | checkCipherSuite i2s |
| **total** | | **354 B** | ≤ 465 B available ✓ |

**Overflow caves** (dead on a TLS1.2 client; reach via 5-byte `goto_w`/s32): `WTLSRecordProtocol.read` `0xbe69..0xc231` (968 B), `WTLSHandshakeProtocol.serverCertificate` `0xa64d..0xa9ca` (893 B), `WTLSRecordProtocol.write` `0xc25a..0xc5c6` (876 B).

### Frame rule (critical for branch-into-cave)
The executing frame is the **source (patched) method's**, not the cave host's. So:
- bump the **source** method's `maxStack`/`maxLocals` (in its classdef) to cover its cave segment;
- cave code uses local slots within the source method's (bumped) `maxLocals`;
- keep the host `enter` at method entry; end each cave segment with the source method's return kind (`return`/`areturn`/`ireturn`) or a `goto_w` back to the source tail.

---

## 1. clientHello extension writer — TRACED & VALIDATED

`SSLHandshakeProtocol.clientHello` `[0x1d9d..0x2048]`. The native extension block is `0x1f9a..0x1fe4`: it is guarded by field `0x18`, writes the 2-byte total-extension-length at `0x1fa9`, emits only the renegotiation_info (0xff01) extension from field `0x19`, then finalizes at `0x1fe4`.

**Splice (validated against binary):**
| | value |
|---|---|
| jump site | `0x1f9a` |
| original bytes | `67 18 93` (`getfield field_18; ifeq…`) |
| new bytes | `a2 d6 1f` (`goto_w` disp `+0x1fd6` → `0x3f71`) |
| cave entry | `0x3f71` (cave_ext) |
| return target | `0x1fe4` (finalize; `goto_w` back from cave) |
| dead after | `0x1f9d..0x1fe3` (nothing branches into the interior; external branches only target `0x1fe4`) |

cave_ext must write renegotiation_info + supported_groups (0x000a: secp256r1=0x0017) + signature_algorithms (0x000d: rsa_pkcs1_sha256=0x0401, ecdsa_sha256=0x0403) + ec_point_formats (0x000b: uncompressed=0x00), with a correct total length, then `goto_w 0x1fe4`. Writer routines in module `0x0a` cls `0x40`: `rout 0x7112` (putShort/length), `0x712c`, `0x7154`. **Handler bytes PENDING** final verification of those routine signatures.

342 reference: jump `0x315b` → cave `0x36a0` → return `0x31a5`. 1098 equivalent now fixed above.

---

## 2. serverKeyExchange EC hijack — TRACED

`SSLHandshakeProtocol.serverKeyExchange` (mangled `sinitvinitKeyExchange`) `[0x2460..0x28fb]`, `void`.
Dispatch: `tableswitch @0x2477`, cnt 12, on `iload_3` = internal key-exchange id (`conn.getKeyExchangeAlgorithm()`, 0..11):

| id | arm | meaning |
|----|-----|---------|
| 0 | `0x2894` | fail (alert 47) |
| 1,3,4 | `0x2496` | fail (alert 10) |
| 2 | `0x24a2` | **RSA SKE** (reads modulus/exponent) |
| 5–9, 11 | `0x25d0` | **DH SKE** (reads p/g/Ys) |
| 10 | `0x2894` | fail |

**Success tail `0x289d`**: stores the parsed server key into field `0x7`, `return` at `0x28af`. (342 tail = `0x3a5e`; 1098 = `0x289d`.)

**Hijack:** repoint the arm selected by the ECDHE internal id into **cave_ske**, which reads `curve_type(1) + named_curve(2) + point_len(1) + point`, constructs an `ECPublicKey` (1098 ordinal 35) wrapped in `ECCryptoSystem` (30), `putfield 0x7`, then `goto_w 0x289d`. The ECDHE internal id must be assigned **consistently** across getKeyExchangeAlgorithm (§3), this switch, the CKE switch (`0x6fc3`), and getConnectionState. **Handler bytes PENDING** EC-constructor signature verification.

---

## 3. Exact patch set (updated 342 design)

### 3.1 Byte-exact inline — VALIDATED (12/12 checks, `validate_m1_1098_v4.py`)
| id | site | orig | new | effect |
|----|------|------|-----|--------|
| getCipherSuites ishr | `0x764a` | `8a` | `8c` | `ishl`→`ishr` high-byte fix |
| verifyCert bypass + cave | `0x3f70` | `41` | `1f` | `return`; trust bypass + opens 465 B cave |
| clientHello ext splice | `0x1f9a` | `671893` | `a2d61f` | `goto_w → 0x3f71` |

### 3.2 Branch-to-cave

**checkCipherSuite i2s — EMITTED & VALIDATED.** Method `[0x42ce..0x42e7]`. Keep `enter` at `0x42ce`; patch `0x42cf` (orig `3fa74f`) → `a2dbfd` (`goto_w → cave_ccs 0x40ab`). cave_ccs (25 B, self-contained, no lib tokens, no frame bump):
```
0x40ab: 3f a7 4f 23 50            aload_0; arraylength; istore_2; iconst_0; istore_3
0x40b0: 3a 39 99 0f               L: iload_3; iload_2; if_icmpge END(0x40c2)
0x40b4: 3f 3a af 72 38 94 03      aload_0; iload_3; iaload; i2s; iload_1; if_icmpne NEXT(0x40bd)
0x40bb: 2c 18                     iconst_1; ireturn
0x40bd: 78 03 01 a1 ef            NEXT: iinc s3,+1; goto L(0x40b0)
0x40c2: 23 18                     END: iconst_0; ireturn
```
full bytes: `3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318`. The `i2s` (0x72) normalizes `arr[j]` to signed before the compare so unsigned-positive priority data matches a signed `readShort()` suite.

**CKE ECDH — EMITTED (V2-inherited, lib tokens not re-verified this pass).** ECDHE arm `0x701c` (method `0x6fab`, switch `0x6fc3`) → cave; 130 B handler with 1098 EC ordinals applied at `+0x05` ECPublicKey `0x23`, `+0x2b` ECCryptoSystem `0x1e`, `+0x38` ECKeyPair `0x21`, `+0x4b` ECPublicKey `0x23`. Bytes in the patch-table JSON.

**SKE EC — site mapped, handler BLOCKED.** ECDHE arm (§2) → cave_ske → `goto_w 0x289d`. Needs the EC-ctor tokens confirmed (the existing SKE path uses `new_lib mod=03 cls=38/33`, `invokespecial_lib mod=03 rout=50e4/5d67`, `mod=07 cls=51 rout=7901`).

**getKeyExchangeAlgorithm — CORRECTION + OPEN QUESTION.** TLS body `0x5f14..0x5f22` (`dd6d155e003701ffff02c2ffff1b`), SSL `0x13e0..0x13f7`. `SSLRecordProtocol.getKeyExchangeAlgorithm(suite)` @`0x4f5a` does `invokestatic → 0x13e0` passing the suite value, so these *are* on the suite-value path and do a `KEY_EXCHANGE_MAP` lookup. **But** the map's key encoding (index-keyed vs suite-value-keyed) is ambiguous in the staggered coddec `<clinit>` dump. i2s here is only correct if the map is value-keyed and the lookup key is a signed `readShort()`. **Not emitted** until `TLSCiphinitSuites.<clinit>`/`SSLCiphinitSuites.<clinit>` map build is disassembled to confirm the keys.

### 3.3 Inline-literal — no cave
| id | range | notes |
|----|-------|-------|
| getConnectionState SSL | `0x0f1a..0x10f8`, switch `@0x0f52` | patch AES128-SHA256 arm literals (key/IV size + SHA256 MAC) in the arm 0xC027's priority index selects; equal-length |
| getConnectionState TLS | `0x5bf8..0x5ecf` | TLS10 counterpart |
| getPublicKeyAlgorithm | `0x635e..0x642d`, switch `@0x6360` | verify 0xC027 index lands on RSA(`ldc 0x2c54`)/ECDSA(`0x2b10`) arm, not null(`0x641d`); patch only if needed |

---

## 4. Ordinals — verified vs inferred

**Verified from 1098 COD (`ecdh_ordinals_1098.json`, V2):** ECCryptoSystem 30, ECKeyPair 33, ECPrivateKey 34, ECPublicKey 35 (all +1 vs 342); ECDHKeyAgreement 42 (unchanged).
**Inferred / to re-verify before emitting handler bytes:** AES key/engine ordinals and the module-token (`mod`) bytes used inside cave_ske/CKE (the disasm shows `new_lib mod=03 cls=38/33` for the EC classes used by the existing RSA/DH SKE paths — reuse those exact `mod/cls` pairs when building EC objects).

---

## 5. Blocker status

| Item | V3 | V4 |
|------|----|----|
| no code cave | **headline blocker** | **SOLVED** — verifyCert 465 B + WTLS overflow |
| clientHello jump point | TBD | `0x1f9a`→`0x3f71`, return `0x1fe4` (validated) |
| SKE hijack branch | TBD | switch `0x2477`, arms mapped, tail `0x289d` |
| maxStack/maxLocals rule | noted | frame-follows-source rule stated (§0) |

### Handler emission status (this pass)
| handler | status |
|---------|--------|
| cave_ccs (checkCipherSuite i2s) | **EMITTED + VALIDATED** (25 B, self-contained) |
| CKE ECDH | **EMITTED** (V2-inherited 130 B; lib tokens not re-verified this pass) |
| cave_keyex | **BLOCKED** — resolve `KEY_EXCHANGE_MAP` key encoding (`<clinit>` @`0x642d`/@`0x181c`) |
| cave_ext (ext writer) | **BLOCKED** — confirm `TLSNoCopyByteArrayOutputStream` writer sigs (`mod0a cls40 rout 7112/712c/7154` arg order) |
| cave_ske (EC SKE) | **BLOCKED** — confirm EC-ctor tokens build `ECPublicKey` from (namedCurve, point) |

The three BLOCKED handlers each turn on exactly one in-module fact (a routine/ctor signature or the map key values) — all present in this COD, resolvable offline in a focused next pass; I did not emit bytes while the fact was unconfirmed, to avoid shipping plausible-but-wrong bytecode. **Device-dependent (unchanged):** scan page bases/tokens, baseline SHA256 classref runtime addresses, encdec explicit-IV runtime offsets, snitrust/verify runtime sites. `@@P7@@`-style tokens preserved; no device action.

---

## 6. Changes vs V3
- Solved the cave problem (the V3 headline blocker) with a verified, validated reuse of `verifyCertificateCapabilities`.
- Traced and byte-validated the clientHello extension splice.
- Mapped the full serverKeyExchange dispatch switch and success tail.
- Added `validate_m1_1098_v4.py` (12/12) and an inline-patched image.
- Stated the frame-follows-source `maxStack`/`maxLocals` rule for branch-into-cave execution.

**END**
