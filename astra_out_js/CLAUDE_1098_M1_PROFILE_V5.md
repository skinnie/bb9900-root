# 1098 M1 ECDHE-RSA/ECDSA Profile V5

**Date:** 2026-12-25
**Version:** 7.1.0.1098 — `net_rim_crypto-10` (`code_sha256 e4c9e74a932c8f9a…`)
**Author:** Claude (offline, read-only; no device, no `/tmp/opencode/web`, no staging)
**Status:** **NOT READY** — 3 of 6 cave handlers emitted + validated as exact bytes; 3 pending one specific 1098 token each. All inline patches, entry redirects and cave layout validate (27/27).

Deliverables:
- `astra_out_js/tls1098_m1_patch_table_v5.json`
- `opencode_work/claude_1098/m1_assemble_1098_v5.py` (emits handler bytes + cave layout)
- `opencode_work/claude_1098/validate_m1_1098_v5.py` (27/27; writes `net_rim_crypto-10_1098_code.M1v5_partial.bin`)
- `opencode_work/claude_1098/emit_keyex.py`, `emit_handlers_1098.py`
- mirrored to `astra_out_js/claude_1098/` and `/tmp/opencode/claude_1098/`.

Authoritative reference: the device-verified 342 M1 (`/tmp/opencode/m1_assemble.py`, run R2158372). V5 translates its handlers to 1098, grounding every byte.

---

## 1. Design confirmation (resolves V4 open question)

The 342 `get_keyex_patch` shows the kex design precisely: `KEY_EXCHANGE_MAP` is **value-keyed**; the lookup key is **i2s-normalized**; and the three new suites — `0xC027` (−16345), `0xC023` (−16349), `0x003C` — are redirected to **synthetic map key `0x2f`** before `get`. So i2s *is* correct at `getKeyExchangeAlgorithm`, and the ECDHE kex entry is reached via key `0x2f`. (A `map.put(0x2f, …)` population belongs to the cipher/baseline data stage.)

---

## 2. Cave layout (freed `verifyCertificateCapabilities` body `0x3f71..0x4142`, 465 B)

| slot | range | len | status |
|------|-------|-----|--------|
| cave_ext (clientHello ext writer) | `0x3f71..0x4025` | 180 (reserved) | **PENDING** — splice target; return `0x1fe4` |
| cave_ske (EC ServerKeyExchange) | `0x4025..0x4075` | 80 (reserved) | **PENDING** — return `0x289d` |
| cave_keyex_tls | `0x4075..0x40aa` | 53 | **EMITTED+VALIDATED** |
| cave_keyex_ssl | `0x40aa..0x40df` | 53 | **EMITTED+VALIDATED** |
| cave_ccs | `0x40df..0x40f8` | 25 | **EMITTED+VALIDATED** |
| free | `0x40f8..0x4142` | 74 | spare |

`cke` (130 B) does not fit the 465 B budget → **WTLS overflow cave** `WTLSRecordProtocol.read` `0xbe69` (dead on a TLS1.2 client), reachable from arm `0x701c` by 3-byte `goto_w` (+0x4e4d, in s16).

---

## 3. EMITTED + VALIDATED handler bytes

### 3.1 cave_keyex (TLS `0x5f14`, SSL `0x13e0`) — 53 B each
Grounded: the `getstatic MAP` token and the `map.get; checkcast Byte; areturn` tail are **copied verbatim** from the live method (loader fixups apply identically); the i2s / iipush / branch logic is self-emitted.
```
TLS: 6d155e00 37722627c0ffff 9405 242f a11d  37722623c0ffff 9405 242f a110
     3772263c000000 9405 242f a103  3772 01ffff02 c2ffff 1b
SSL: 6d072100 …(identical tail/logic)…
```
Entry (keep `dd` at method start, redirect next byte):
- TLS `0x5f15` → `goto_w cave_keyex_tls 0x4075`; SSL `0x13e1` → `goto_w 0x40aa`.
- **Frame:** `maxStack → 3` (map held across i2s/iipush compare); `maxLocals` unchanged.

### 3.2 cave_ccs (checkCipherSuite i2s) — 25 B
`3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318` — linear search with `i2s`(0x72) on `arr[j]` before `if_icmpne`. Entry `0x42cf` (keep `enter` at `0x42ce`) → `goto_w cave_ccs 0x40df`. No frame bump (reuses slots 0–3).

### 3.3 Inline (verified against binary)
| id | site | orig | new |
|----|------|------|-----|
| getCipherSuites ishr | `0x764a` | `8a` | `8c` |
| verifyCert bypass + cave | `0x3f70` | `41` | `1f` |
| clientHello ext splice | `0x1f9a` | `671893` | `a2d61f` (→`0x3f71`, return `0x1fe4`) |

---

## 4. PENDING handlers — each blocked on one live-call-site token

342 logic is fully known; only the listed 1098 tokens remain. I did **not** emit bytes while a token was unconfirmed (avoids shipping plausible-but-wrong bytecode).

**cave_ext** — 342 `ext_writer`. Structure identical (SNI + signature_algorithms `0x0401`/`0x0403` + supported_groups `0x0017` + ec_point_formats). Verified token: `writeShort(DataBuffer,int)` = `080a401271` (mod0a cls40 rout0x7112, from clientHello `0x1f7e`). **Need:** `getDomainName` invokevirtual_short slot; `writeByte`/`writeString` slots (read from a live call site; `getDomainName` def at coddec L15713).

**cave_ske** — 342 `ske_ec_handler`, return `0x289d`. EC ordinals 30/35 verified. **Need:** the `_lib` module-import index + rout for `new ECCryptoSystem(String)` / `new ECPublicKey(curve,point)` and the DataBuffer read tokens — read from the existing SKE DH-parse at `0x25d0` and any in-module EC ctor. (`_lib` ops carry real tokens; the `0xffff` plain-invokevirtual/checkcast forms are fixup placeholders and not reusable except by verbatim copy.)

**cke** — 342 `cke_ec_rsa_handler` → arm `0x701c`; 130 B V2-inherited bytes exist. **Need:** confirm `ECKeyPair`(ord33) ctor, `getECPrivateKey`/`getECPublicKey`/`getPublicKeyData` routs, `ECDHKeyAgreement.generateSharedSecret` (`net_rim_crypto-2` ord42), `generatePremasterSecret` slot22, `this.write` slot29.

---

## 5. Inline specs still to fill (no cave)
- `getConnectionState` SSL (`0x0f1a`, switch `0x0f52`) / TLS (`0x5bf8`): patch the AES128 + SHA256-MAC arm literals for the index 0xC027 selects.
- `getPublicKeyAlgorithm` (`0x635e`, switch `0x6360`): confirm 0xC027 index → RSA(`ldc 0x2c54`)/ECDSA(`0x2b10`) arm, not null.
- priority data: unsigned values `0xC027/0xC023/0x003C/0x002F`; `"SHA256"`/`"EC256R1"` literals; EC/ECDH classrefs.

## 6. Device-dependent (unchanged)
scan page bases/tokens; baseline SHA256 classref runtime addresses; encdec explicit-IV runtime offsets; snitrust/verify runtime sites. `@@P7@@` tokens preserved; no device action.

---

## 7. Changes vs V4
- Emitted+validated cave_keyex (TLS+SSL) as exact bytes (verbatim-copied relocated tail).
- Confirmed the kex design (value-keyed map, i2s, synthetic key `0x2f`) from the device-verified 342 source — resolves the V4 ambiguity.
- Fixed cave allocation: reserved cave_ext at the clientHello splice target `0x3f71`; cke moved to WTLS overflow (130 B doesn't fit 465 B).
- Added `m1_assemble_1098_v5.py` + `validate_m1_1098_v5.py` (27/27) + partial patched image.

**Marked READY only when cave_ext/cave_ske/cke bytes are emitted and the full builder validates.**

**END**
