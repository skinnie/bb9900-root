# 1098 M1 ECDHE-RSA/ECDSA Profile V6

**Date:** 2026-12-25
**Version:** 7.1.0.1098 — `net_rim_crypto-10` (`code_sha256 e4c9e74a932c8f9a…`)
**Author:** Claude (offline, read-only; no device, no `/tmp/opencode/web`, no staging)
**Status:** **NOT READY** — **4 of 6** cave handlers emitted + validated as exact bytes; `cave_ske` + `cke` blocked on a hard structural fact (see §4). All inline patches, entry redirects, cave layout and the new handler validate (33/33).

Deliverables (mirrored to `astra_out_js/claude_1098/`, `opencode_work/claude_1098/`, `/tmp/opencode/claude_1098/`):
- `astra_out_js/tls1098_m1_patch_table_v6.json`
- `opencode_work/claude_1098/m1_assemble_1098_v6.py`, `emit_ext.py`, `emit_keyex.py`, `emit_handlers_1098.py`, `tok.py`
- `opencode_work/claude_1098/validate_m1_1098_v6.py` (33/33; writes `…code.M1v6_partial.bin`)

---

## 1. What V6 resolved

**Writer tokens verified from live 1098 code** (`tok.py` scanned every method body):
| op | token | meaning | evidence |
|----|-------|---------|----------|
| writeShort(stream,int) | `08 0a 40 12 71` (mod0a cls40 rout`0x7112`) | 2-byte append | clientHello `0x1f7e` (cipher-suites len), `0x1fae` |
| writeByte(stream,int) | `08 0a 40 2c 71` (rout`0x712c`) | 1-byte append | clientHello `0x1db0` `(buf,0)` |

`mod0a cls40` = `TLSNoCopyByteArrayOutputStream` (coddec L665). These are **self-contained `_lib` forms** (full tokens in the code), so they are relocatable into the cave.

**Fixup-form writers cannot be relocated.** The native byte / byte[] writes in clientHello use plain `invokevirtual` encoded as `01 ff ff 02` — the `0xffff` is a load-time fixup keyed by *code offset*, not stored in the bytes. Copying those bytes to a new offset would leave them unresolved. So `cave_ext` uses only the `_lib` writers above.

---

## 2. EMITTED + VALIDATED this pass

### cave_ext (clientHello extension writer) — 148 B @ `0x3f71`, returns `0x1fe4`
Reached by the clientHello splice (`0x1f9a: 671893 → a2d61f`). Writes, using only `writeShort 0x7112` / `writeByte 0x712c`:
- empty `renegotiation_info` (type `0xff01`, len 1, inner-len 0) — valid on an initial ClientHello;
- `supported_groups` (type `0x000a`) → secp256r1 `0x0017`;
- `signature_algorithms` (type `0x000d`) → `0x0401` (rsa_pkcs1_sha256), `0x0403` (ecdsa_sha256);
- `ec_point_formats` (type `0x000b`) → uncompressed `0x00`;
- total extensions length `29`; tail `goto_w → 0x1fe4`.

bytes: `40241d080a401271402601ff0000080a401271402401080a401271402400080a402c7140240a080a401271402404080a401271402402080a401271402417080a40127140240d080a401271402406080a401271402404080a401271402601040000080a401271402603040000080a40127140240b080a401271402402080a401271402401080a402c71402400080a402c71a2e1df`

14 writeShort + 3 writeByte calls (all tokens confirmed `7112`/`712c`). **Frame:** `maxStack ≥ 3` (clientHello already satisfies); no new locals. **SNI and variable renegotiation data are intentionally dropped** — they need a relocatable `byte[]`/`String` writer + `getDomainName` slot (the native forms are fixup-bound). The emitted extensions are the ones ECDHE actually requires; SNI can be added once a `_lib` byte[] writer is identified.

### cave_keyex ×2 (53 B each) and cave_ccs (25 B) — unchanged from V5, re-validated.

### Inline (verified vs binary): `getCipherSuites` `ishr` `0x764a` `8a→8c`; `verifyCert` bypass+cave `0x3f70` `41→1f`; clientHello splice `0x1f9a` `671893→a2d61f`.

---

## 3. Cave layout (465 B; no overlap, proven by validator)

| slot | range | len | status |
|------|-------|-----|--------|
| cave_ext | `0x3f71..0x4005` | 148 | **EMITTED** |
| cave_ske | `0x4005..0x4055` | 80 (reserved) | **PENDING** (§4) |
| cave_keyex_tls | `0x4055..0x408a` | 53 | **EMITTED** |
| cave_keyex_ssl | `0x408a..0x40bf` | 53 | **EMITTED** |
| cave_ccs | `0x40bf..0x40d8` | 25 | **EMITTED** |
| free | `0x40d8..0x4142` | 106 | spare |

`cke` (130 B) → WTLS overflow cave `WTLSRecordProtocol.read 0xbe69` (3-byte `goto_w` from arm `0x701c`, +0x4e4d in s16).

---

## 4. HARD BLOCKER for cave_ske / cke / clientKeyExchange-EC

**`net_rim_crypto-10` contains ZERO EC references.** `grep` for `ECCryptoSystem | ECKeyPair | ECPrivateKey | ECPublicKey | ECDHKeyAgreement | EC256R1 | generateSharedSecret` across the full resolved disassembly = **0 hits**. The module never constructs EC objects, so there is **no existing `_lib` call site to copy** for:
- `new ECCryptoSystem("EC256R1")`, `new ECPublicKey(curve,point)`, `new ECKeyPair(curve)`,
- `getECPrivateKey` / `getECPublicKey` / `getPublicKeyData`,
- `ECDHKeyAgreement.generateSharedSecret` (net_rim_crypto-2).

These tokens must be **synthesized**, not copied:
1. add import-table entries in `net_rim_crypto-10` for `net_rim_crypto` and `net_rim_crypto-2` (the module-ordinal bytes in `new_lib`/`invokespecial_lib`), exactly as the 342 M1 stage did;
2. read the EC classes' routine tables from the `net_rim_crypto` / `net_rim_crypto-2` binaries to get each `rout`.

EC **class ordinals** are already verified (30/33/34/35/42, `ecdh_ordinals_1098.json`); what is missing is the **import-module index** and **routine offsets** as encoded from crypto-10. **Next step:** an offline import-table parser over the EC module binaries — needs those two module files (not yet staged next to crypto-10) + a small tool. Until then, emitting `cave_ske`/`cke` bytes would require inventing tokens, which I did not do.

---

## 5. Remaining inline specs (no cave, offline-doable)
- `getConnectionState` SSL (`0x0f1a`, switch `0x0f52`) / TLS (`0x5bf8`): patch the AES128 + SHA256-MAC arm for 0xC027's index.
- `getPublicKeyAlgorithm` (`0x635e`): confirm 0xC027 index → RSA(`0x2c54`) arm.
- priority data: unsigned `0xC027/0xC023/0x003C/0x002F`; `map.put(0x2f,…)` population; `"SHA256"`/`"EC256R1"` literals.

## 6. Device-dependent (unchanged)
scan page bases/tokens; baseline SHA256 classref runtime addresses; encdec explicit-IV runtime offsets; snitrust/verify runtime sites. `@@P7@@` tokens preserved.

---

## 7. Changes vs V5
- Verified writeShort/writeByte tokens from live 1098 (`tok.py`); emitted + validated **cave_ext** (148 B).
- Established the **hard EC-token blocker** (0 EC refs in module) → `cave_ske`/`cke` need import-table synthesis, with the exact next step named.
- V6 assembler/validator (33/33) + partial patched image.

**READY only when cave_ske/cke emit and the full builder validates — gated on the EC import-table step (§4).**

**END**
