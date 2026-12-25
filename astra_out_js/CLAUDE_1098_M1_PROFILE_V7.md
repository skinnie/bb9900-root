# 1098 M1 ECDHE-RSA/ECDSA Profile V7

**Date:** 2026-12-25
**Version:** 7.1.0.1098 — `net_rim_crypto-10` (`code_sha256 e4c9e74a932c8f9a…`)
**Author:** Claude (offline, read-only; no device, no `/tmp/opencode/web`, no staging)
**Status:** **NOT READY** — EC call tokens fully resolved + verified; `cave_ske`/`clientKeyExchange` EC bodies gated on two precisely-identified structural needs (§4). 4/6 cave handlers emitted+validated (unchanged from V6).

Deliverables (mirrored to `astra_out_js/claude_1098/`, `opencode_work/claude_1098/`, `/tmp/opencode/claude_1098/`):
- `opencode_work/claude_1098/import_lib_1098.py` — the EC import/token resolver (prints the table below).
- `astra_out_js/tls1098_m1_patch_table_v7.json` — adds module-import map, rout mechanism, verified EC tokens, blockers.
- V6 assembler/validator/handlers carry forward unchanged (cave_ext/keyex×2/ccs still 33/33).

---

## 1. Module-import index map (verified)

From resolved cross-module refs in the crypto-10 disassembly (`c0 3 module:net_rim_crypto.class#29`, `b9 2 …crypto-1`, `b9 7 …crypto-2`, `8 a …crypto-9`):

| sibling module | `_lib` mod byte | holds |
|----------------|-----------------|-------|
| net_rim_crypto | **3** | EC classes 30/33/34/35 |
| net_rim_crypto-1 | 2 | |
| net_rim_crypto-2 | **7** | ECDHKeyAgreement 42 |
| net_rim_crypto-9 | 0x0a | TLS buffer helpers |
| net_rim_crypto-4/-6/-7 | 9 / 8 / 5 | |

**crypto-10 already imports base net_rim_crypto (mod 3)** — no import-table growth needed for the EC classes; only a data-pool literal (§4.1).

## 2. Routine-token mechanism (proven)

`_lib` calls encode `rout` = **the callee method's code offset in its module**. Proof: crypto-10's DH path calls `invokespecial mod3 rout=0x5d67`, and `net_rim_crypto #56 RSAPublicKey.<init>` is at `0x5d67`. One existing cross-module call decoded and matched exactly.

## 3. Verified EC call tokens (1098)

Variant disambiguation proven: **ascending method-table offset == source declaration order** (ECCryptoSystem's 1-arg ctor `0x2bff` delegates to the `(String)` ctor `0x2b82`, fixing the mapping).

| call | token | rout |
|------|-------|------|
| `new ECCryptoSystem` | `b9 03 1e` | ord 30 |
| `ECCryptoSystem.<init>(String)` | `06 03 82 2b 02` | 0x2b82 parm2 |
| `new ECKeyPair` | `b9 03 21` | ord 33 |
| `ECKeyPair.<init>(ECCryptoSystem)` | `06 03 80 2f 02` | 0x2f80 parm2 |
| `ECKeyPair.getECPrivateKey` | `04 03 f9 2e 01` | 0x2ef9 |
| `ECKeyPair.getECPublicKey` | `04 03 e7 2e 01` | 0x2ee7 |
| `new ECPublicKey` | `b9 03 23` | ord 35 |
| `ECPublicKey.<init>(ECCryptoSystem,byte[])` | `06 03 d6 34 03` | 0x34d6 parm3 (decl#2 = byte[]) |
| `ECPublicKey.getPublicKeyData(boolean)` | `04 03 e8 31 02` | 0x31e8 parm2 |
| `checkcast ECPublicKey` | `c2 03 23` | |
| `instanceof ECPublicKey` | `c0 03 23` | |
| `ECDHKeyAgreement.generateSharedSecret` | `08 07 2a a7 39` | mod7 cls0x2a rout0x39a7 (static) |

All offsets verified against the actual 1098 `net_rim_crypto.cod` / `net_rim_crypto-2.cod` (sha256 in the V7 task); class ordinals 30/33/34/35/42 confirmed from the COD class tables.

## 4. Why cave_ske / clientKeyExchange EC bodies are not yet emitted

The EC *object* tokens are solved. Two **other** structural facts block a correct, relocatable handler:

### 4.1 `EC256R1` curve-name literal is absent from crypto-10
`grep EC256R1` over the full disassembly and `data.bin` = **0 hits**. The only no-string ctor (`0x2bff`) hard-codes **`EC163K1`** (a 163-bit curve, not P-256). So `new ECCryptoSystem("EC256R1")` needs the literal in **crypto-10's** constant pool. 342 solved this in its cipher/baseline stage (its `ldc 0x15c8` → "EC256R1"). **Fix:** staging adds the literal; the cave uses `ldc @@EC256R1_LDC@@` (symbolic, `@@`-token convention).

### 4.2 DataBuffer read/write calls are fixup-form (non-relocatable)
The SKE parser and CKE writer must read/write the handshake buffer. In 1098 those calls are plain `invokevirtual` encoded `01 ff ff 0x` — the `0xffff` is a **load-time fixup keyed by code offset**, so copying the bytes to a cave leaves them unresolved → crash. (342's verified handlers used **resolved** operands like `0x0036`, because 342 worked from a linked image.) **Fix:** resolve 1098's fixup table to the real `invokevirtual` operands for the DataBuffer read/write methods. The coddec already resolves these to names, so a fixup-table parser can extract the operand values offline — this is the concrete next step.

Both are offline-doable; neither is a device dependency.

## 5. Carried forward from V6 (still valid, 33/33)
- cave_ext 148 B @ `0x3f71` (writeShort 0x7112 / writeByte 0x712c; empty reneg + groups + sigalgs + pointfmt).
- cave_keyex_tls/ssl 53 B, cave_ccs 25 B.
- Inline: `ishr 0x764a`; verifyCert bypass+cave `0x3f70`; clientHello splice `0x1f9a`→`0x3f71`.
- keyex synthetic key `0x2f`; EC ordinals 30/33/34/35/42.
- cke (130 B) → WTLS overflow cave `0xbe69`.

## 6. Exact next step to reach READY
1. Write a fixup-table parser for 1098 crypto-10 → resolved `invokevirtual` operands for DataBuffer `readByte`/`readFully`/`write`/`writeShort` as used by SKE/CKE (§4.2).
2. Have staging add the `EC256R1` literal to crypto-10's pool; record its `ldc` index (§4.1).
3. Then assemble `cave_ske` + `clientKeyExchange` EC path with the §3 tokens + resolved I/O operands + `ldc` index, and validate branch/stack/cave-fit. Only then mark READY.

## 7. Device-dependent (unchanged)
scan page bases/tokens; baseline SHA256 classref runtime addresses; encdec explicit-IV runtime offsets; snitrust/verify runtime sites. `@@P7@@`/`@@EC256R1_LDC@@` tokens preserved.

**END**
