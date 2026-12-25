# 1098 M1 ECDHE-RSA/ECDSA Profile V3

**Date:** 2026-12-25
**Version:** 7.1.0.1098 — `net_rim_crypto-10`
**Author:** Claude (offline extraction; read-only; no device, no `/tmp/opencode/web`, no live staging)
**Status:** Offsets re-verified against `net_rim_crypto-10_1098_code.bin`
(`code len = 0xcf04`, `sha256 e4c9e74a932c8f9a…`). One V2 error corrected (see §2).

Deliverables alongside this doc:
- `astra_out_js/tls1098_m1_patch_table_v3.json` — machine-readable patch table.
- `astra_out_js/claude_1098/dis_method.py` — method-accurate 1098 disassembler (class+method → `[start,end)` + decode).
- Underlying tools stay in `/tmp/opencode/claude_1098/` (`coddis_1098.py`, `tls1098_layout_tool.py`, `tls1098_layout_full.json`).

---

## 0. TL;DR for the next session

1. **HEADLINE BLOCKER — no code cave.** 1098 `net_rim_crypto-10` has **no 0x1000 code gap** (342 had one) and **1 trailing zero byte** in the code section. 342 M1 injects ~462 B of handler bytecode into code caves (clientHello 172 B + SKE 64 B + CKE 176 B + KEA 50 B). 1098 has no equivalent free code space in this module. Every cave-injected handler needs a **relocation strategy** before M1 can land. This is now the gating item, above any individual offset.
2. **V2 correction:** the `getCipherSuites` high-byte fix is `ishl`(0x8a) → **`ishr`(0x8c)**, *not* "NOP". `0x8c` is `ishr`; `nop` is `0xcc`. `ishr` is the intended fix and matches the updated 342 design.
3. Inline, equal-length, no-cave patches that are safe today: the `ishr` byte at `0x764a`, and literal edits inside the `getConnectionState` suite arms.
4. Everything else that needs injected bytecode is **LOCATED but BLOCKED** on item 1.

---

## 1. Module geometry (re-confirmed)

| Property | 1098 | 342 | Note |
|----------|------|-----|------|
| code_size | 0xcf04 (52,996) | 0xd108 (53,512) | −516 B |
| code gap | **NONE** | 0x1000 @ 0x0e6f | **blocker for caves** |
| code tail padding | **1 byte** | — | no append room in-section |
| data gap | 680 B @ end | 0x3000 @ 0x0b0c | |
| classes | 44 | 49 | −5 |
| TLSHandshakeProtocol | #23 | #29 | |

---

## 2. getCipherSuites high-byte bug — VERIFIED + V2 CORRECTION

`TLSHandshakeProtocol.getCipherSuites` `[0x762b..0x7669]`. Serialization loop:

```
0x7647: af   iaload        ; arr[i]  (suite value, unsigned-positive e.g. 0xC027 = 49191)
0x7648: 2408 bipush 8
0x764a: 8a   ishl          ; arr[i] << 8   <-- BUG
0x764b: 71   i2b           ; (arr[i]<<8) & 0xff  -> 0x00 for 0xC027  (high byte lost)
0x764c: b2   bastore       ; high byte
...      arr[i] ; i2b ; bastore  ; low byte
```

**Fix:** `0x764a: 8a → 8c` (`ishl` → `ishr`). `arr[i] >> 8` then `i2b` yields `0xC0`. One byte, inline, no cave.

> V2 said "Fix: NOP (0x8c)". That is wrong twice over: `0x8c` is **`ishr`**, and `nop` is `0xcc`. The byte V2 wrote (0x8c) happens to be the correct fix, but the rationale ("nop out the shift") was incorrect — the shift must stay and become a right shift. V3 supersedes the V2 label.

---

## 3. Verified / located M1 offsets

All ranges are `[method_start .. next_method_start)` from `tls1098_layout_full.json` (`code_offset` is section-absolute). Disassembly via `dis_method.py`.

### 3.1 checkCipherSuite — `SSLHandshakeUtilities.checkCipherSuite(int[],int)` `[0x42ce..0x42e7]`
Tight 25-byte linear-search loop. Compare site:
```
0x42da: af   iaload      ; arr[j]   (unsigned-positive priority value)
0x42db: 38   iload_1     ; suite    (signed, from readShort() -> e.g. -16345)
0x42dc: 94   if_icmpne   ; 49191 != -16345  ->  NEVER matches
```
**Fix (mirror 342 cave @0x5140):** normalize `arr[j]` with `i2s` (opcode `0x72`) before compare → `i2s(49191) = -16345`. +1 byte; no inline slack → **needs cave (BLOCKED, §5).**

### 3.2 clientKeyExchange ECDH switch — `TLSHandshakeProtocol` (VERIFIED, V2)
`method 0x6fab`, `lookupswitch 0x6fc3`, ECDHE arm `0x701c` (throws), default `0x7026`.
Redirect `0x701c` into the 176-byte ECDH handler built with 1098 EC ordinals (§4). **Handler needs cave (BLOCKED).**

### 3.3 getKeyExchangeAlgorithm (map lookup → needs explicit matcher)
| Class | Range | Body | Impl |
|-------|-------|------|------|
| `TLSCiphinitSuites` | `0x5f14..0x5f22` | 14 B | `getstatic KEY_EXCHANGE_MAP; iload_0; invokevirtual get; checkcast Byte; areturn` |
| `SSLCiphinitSuites` | `0x13e0..0x13f7` | ~14 B | SSL30 sibling, same shape |

342 remap = 50 B explicit `i2s` + signed-short match (`-16345`=C027, `-16349`=C023, `60`=003C). 14 B body cannot hold 50 B → **redirect + cave (BLOCKED).**

### 3.4 getPublicKeyAlgorithm — `TLSCiphinitSuites` `[0x635e..0x642d]` (VERIFIED)
`tableswitch @0x6360`, 85 arms → `ldc 0x2c54` (RSA) @0x6411 / `ldc 0x2b10` @0x6415 / `ldc 0x2b18` @0x6419 / `null` @0x641d.
No patch *if* the finalized priority index for 0xC027 lands on an RSA/ECDSA arm (not null). Verify once the priority array is fixed.

### 3.5 getConnectionState (per-suite cipher/key/MAC)
| Class | Range | Switch | Arms |
|-------|-------|--------|------|
| `SSLCiphinitSuiteFactory` | `0x0f1a..0x10f8` | `tableswitch @0x0f52`, cnt 29, def fallthrough | set bulk cipher (ldc/bipush), key size, IV size, MAC via `invokevirtual_short` setters on `astore_2` state |
| `TLSCiphinitSuiteFactory` | `0x5bf8..0x5ecf` | — | TLS10 counterpart (727 B) |

For AES128-SHA256 (0xC027) the selected arm must set AES128 key/IV + SHA256 MAC. **Literal edits inside an existing arm are equal-length and inline-safe (no cave).** Patch the specific arm once the priority index is fixed.

### 3.6 verifyCertificateCapabilities — `SSLHandshakeUtilities` `[0x3f6f..0x4142]`
Entry loads KEA (`iload_4`), then `tableswitch @0x3f7a`, cnt 18, `def_off=0` (fallthrough). New ECDHE KEA codes miss the table → default → likely failure. **Bypass:** force success at entry `0x3f6f` (`return`, or `iconst_1;ireturn` — confirm the signature's return type first) *or* add ECDHE arms. Inline bypass at entry is cave-free; adding arms is not.

### 3.7 clientHello extension writer — `SSLHandshakeProtocol` `[0x1d9d..0x2048]` (683 B)
Method located; **exact extension-list jump point not yet pinpointed.** 342 ref: jump `0x315b`, cave `0x36a0` (172 B), return `0x31a5`. Need an instruction-level trace of where 1098 writes the base extension block + the 2-byte extensions-length writeback, to splice supported_groups + signature_algorithms + ec_point_formats. **BLOCKED on trace + cave.**

### 3.8 serverKeyExchange EC hijack — `SSLHandshakeProtocol.serverKeyExchange` (mangled `sinitvinitKeyExchange`) `[0x2460..0x28fb]` (1179 B)
Method located; **hijack branch not yet pinpointed.** 342 ref: cave `0x3657` (64 B), tail `0x3a5e`. Need the SKE-parse branch that rejects EC curve params, to redirect into a named-curve + public-point parser. **BLOCKED on trace + cave.**

---

## 4. EC class ordinals (VERIFIED, V2 — `ecdh_ordinals_1098.json`)

| Class | Module | 1098 | 342 | Δ |
|-------|--------|------|-----|---|
| ECCryptoSystem | net_rim_crypto | 30 (0x1e) | 29 | +1 |
| ECKeyPair | net_rim_crypto | 33 (0x21) | 32 | +1 |
| ECPrivateKey | net_rim_crypto | 34 (0x22) | 33 | +1 |
| ECPublicKey | net_rim_crypto | 35 (0x23) | 34 | +1 |
| ECDHKeyAgreement | net_rim_crypto-2 | 42 (0x2a) | 42 | 0 |

The 176-byte CKE handler and any EC-constructing bytecode must use these 1098 ordinals (V2 §4.3 byte string already reflects +1 shifts).

---

## 5. Blockers

### 5.1 Headline: no code cave in 1098 crypto-10
342 placed M1 handlers in code caves; 1098 has no 0x1000 gap and ~0 tail slack in `net_rim_crypto-10`. All injected-bytecode items (§3.1, 3.2, 3.3, 3.7, 3.8) are blocked until a cave/relocation plan exists:
- grow the code section + relocate (cf. `stage_baseline_reloc.js`);
- reclaim per-class dead/alignment regions (none found in the methods examined);
- host the handlers in a sibling module with spare space and cross-call.

### 5.2 Semantic-trace items (offline-doable, not yet done)
- clientHello extension-list writeback point (§3.7).
- serverKeyExchange EC-reject branch (§3.8).
- exact `getConnectionState` arm + exact `verifyCertificateCapabilities` return type for the entry bypass.

### 5.3 Device-dependent (cannot be done offline)
Scan page bases/tokens; baseline SHA256 classref runtime data addresses; encdec explicit-IV runtime offsets; snitrust/verify runtime sites. Keep `@@P7@@`-style tokens; no device action taken.

---

## 6. What changed vs V2

| Item | V2 | V3 |
|------|----|----|
| getCipherSuites fix | "NOP (0x8c)" | **`ishr` (0x8c)** — label corrected, byte unchanged |
| checkCipherSuite | not located | compare site `0x42da/db/dc`; needs `i2s` (0x72) |
| getKeyExchangeAlgorithm | "TBD / not found" | TLS `0x5f14` (14 B), SSL `0x13e0`; both map lookups needing cave remap |
| getPublicKeyAlgorithm | — | `0x635e` 85-arm switch (RSA/ECDSA/ECDH/null) |
| getConnectionState | base only | SSL switch `@0x0f52`, TLS range `0x5bf8..0x5ecf` |
| verifyCertificateCapabilities | TBD | `0x3f6f`, KEA switch `@0x3f7a` |
| clientHello / SKE | TBD | method ranges fixed; jump points still to trace |
| **code cave** | noted "NONE" in passing | **elevated to headline gating blocker** |

---

**END OF DOCUMENT**
