# TLS 1.2 interoperability patch plan — 7.1.0.342 `net_rim_crypto-10`

Static, offline analysis. Maps the proven 7.1.0.1098 reference patch
(`/tmp/opencode/tlsedit/build_tls12_cod2.py`) onto the 342 build of the
`net.rim.device.api.crypto.tls.tls10` stack so the stock browser negotiates
**TLS 1.2** with the module's existing RSA / AES-CBC / SHA-256 classes.

- Patcher: `tls342/build_tls12_342.py`
- Machine-readable patch list: `tls342/patch_report.json`
- Output: `tls342/net_rim_crypto-10_342_tls12.cod` (+ standalone `_code.bin`/`_data.bin`)
- SNI (optional task): `tls342/TLS342_SNI_NOTES.md`

---

## 0. Headline finding — which image to patch (read first)

**Patch the full, gap-present image, not `net_rim_crypto-10_342_logical.cod`.**

The authoritative, internally consistent 342 module is:

| section | size | note |
|---|---|---|
| code | `0xd108` | logical — the `0x1000`-byte flash gap at code offset `0x0e6f` **is** correctly removed |
| data | `0x8fac` | FULL — the data **must keep** its bytes; see below |

This is byte-identical to the reference file `net_rim_crypto-10_342.cod` and is
the image the coddec `Codfile` parser parses cleanly (49 classDefs, all routine
tables resolve).

`tls342/net_rim_crypto-10_342_logical.cod` additionally removes a `0x3000`-byte
block from the **data** section at data offset `0x0b0c` (producing `0x5fac`).
That removal is **incorrect**:

- The removed block is live `DataBytes`. It contains, among many strings, the
  encoded identifiers **`MD5Digest`** (data `0x17de`) and **`SHA1Digest`**
  (data `0x19b4`) — the exact identifiers that classrefs 15 and 16 point at —
  plus most of the module's debug strings (`MAC\0`, the `SSL:`/`CTGD:` strings,
  etc.).
- The module's classref / identifier / fixup offset tables are expressed in the
  **gap-present (`0x8fac`) coordinate system** (e.g. `classRefs` mini-header =
  `0x6a3a`, which only fits inside `0x8fac`). Deleting the `0x3000` block leaves
  every post-gap offset shifted by `0x3000` and makes the digest classrefs
  dangle into deleted bytes. A loadable module cannot have classref→identifier
  pointers into absent data, so the runtime must use the gap-present data image.

**Conclusion:** the "data block removal confirmed by runtime memory evidence"
premise does not hold for this `0x3000` data block; treat the 342 logical
*data* as `0x8fac`. The *code* gap removal is fine. Because the code section is
byte-identical in both images, all **code** patches below are valid regardless;
only the **data** patches depend on this and must be applied to the `0x8fac`
image. `build_tls12_342.py` rebuilds the correct base from the durable
`chevka_extract/chevka_payload.bin` (authentic 44-byte header at
`CODE_START-0x2c`), so it does not depend on any `/tmp` file.

> If your flashing pipeline currently re-splices `*_logical.cod` (gap-removed
> data) back into firmware, revisit `extract_342_tls.py`: drop the data-gap
> splice (`DATA_GAP_OFF/DATA_GAP_LEN`) and keep data at `0x8fac`.

---

## 1. Method → offset map (authoritative, from coddec `Codfile`)

Code offsets are logical (`0xd108` space), identical in both images.

| class | id | code range | key routine | code off |
|---|---|---|---|---|
| `TLSHandshakeProtocol` | 29 | `0x8156..0x886e` | `finished` (virt 2) | `0x836d` |
| | | | `getLocalVersion` (virt 7) | `0x8839` |
| `TLSPRF` | 30 | `0x886e..0x89db` | `xorBytes(byte[],int,int)` (virt 5) | `0x891c` |
| `TLSP_hash` | 31 | `0x89db..0x8be3` | P_hash / HMAC loop | `0x89e4..` |
| `TLSRecordProtocol` | 32 | `0x8be3..0x8ce8` | `getLocalVersion` (virt 3) | `0x8c61` |

Disassembly was done with a linear decoder driven by the VM `OpcodeSize`
table (`net/rim/tools/compiler/vm/OpcodeSize.java`) and cross-checked against
the coddec routine offsets and the 1098 decompiled source.

---

## 2. Patch sites

### 2a. Record/handshake version `0x0301 → 0x0303`
`getLocalVersion` is a single `ireturn_sipush <version>` (opcode `0x16`,
little-endian operand). Both TLS10 sites return `769 = 0x0301`; SSL30 sites
return `768 = 0x0300` and are left alone. A whole-code scan for `16 01 03`
returns **exactly** these two offsets (no false matches):

| # | code off | orig | patched | meaning |
|---|---|---|---|---|
| V1 | `0x8839` | `16 01 03` | `16 03 03` | `TLSHandshakeProtocol.getLocalVersion` → `0x0303` |
| V2 | `0x8c61` | `16 01 03` | `16 03 03` | `TLSRecordProtocol.getLocalVersion` → `0x0303` |

### 2b. `finished` verify_data: seed length & second-digest offset
`finished` builds the PRF seed by finalizing the handshake MD5 and SHA1 running
hashes into one array (MD5 at offset 0, SHA1 at offset 16, total 36). There are
two copies (send path + receive path). For TLS 1.2 the seed is a single 32-byte
SHA-256 hash, so the array shrinks to 32 and the second `getDigest` writes at
offset 0 (overwriting). Both digest objects are SHA-256 after the reroute
(§2d), so each copy ends up writing the 32-byte SHA-256 handshake hash.

| # | code off | orig | patched | meaning |
|---|---|---|---|---|
| F1 | `0x83d4` | `24 24` | `24 20` | send: `bipush 36 → 32` (seed array length) |
| F2 | `0x83e3` | `24 10` | `24 00` | send: `bipush 16 → 0` (2nd `getDigest` write offset) |
| F3 | `0x8450` | `24 24` | `24 20` | recv: `bipush 36 → 32` |
| F4 | `0x845f` | `24 10` | `24 00` | recv: `bipush 16 → 0` |

(`0x24` = `bipush`; the bytes are `opcode operand`, operand patched.)

### 2c. `TLSPRF.xorBytes`: drop the P_MD5 half of the PRF
The TLS1.0 PRF is `P_MD5(S1) XOR P_SHA1(S2)`. `xorBytes(byte[],int,int)`
(virt 5) makes two consecutive `P_hash.xorBytes` calls — first on the `P_MD5`
field, then on the `P_SHA1` field. TLS 1.2 uses a single `P_SHA256`. The first
(P_MD5) call is NOPed; the surviving P_SHA1 slot is rerouted to SHA-256 (§2d).
The 9-byte call sequence is stack-neutral (pushes `this`+3 args, `invokevirtual`
returns void) so 9 `nop`s preserve verifier stack balance, exactly as in 1098.

| # | code off | orig (9 B) | patched | meaning |
|---|---|---|---|---|
| P1 | `0x8937` | `67 00 40 39 3a 01 03 00 04` | `cc`×9 | NOP first `P_hash.xorBytes` (P_MD5) call |

Decodes as `aload_0_getfield P_MD5; aload_1; iload_2; iload_3; invokevirtual xorBytes`.
`0xcc` = `nop`.

### 2d. Route `MD5Digest` + `SHA1Digest` classrefs to `SHA256Digest`
Both digest classes are foreign classrefs (module ord 1, pkg
`net.rim.device.api.crypto`). Repointing each classref's `clsName` identifier
offset to an encoded `"SHA256Digest"` makes the VM bind the classref to
`net.rim.device.api.crypto.SHA256Digest` at load, so every construction and
`getDigest`/`getLength` call through those refs operates on SHA-256.

No `SHA256Digest` identifier exists in 342 data, so (mirroring the 1098
size-preserving variant) a harmless debug string is overwritten with the
encoded identifier. Encoding is the build-independent `decodeChars` VM codec:
`53 48 41 32 35 36 44 b1 65 1b` decodes to `SHA256Digest` (verified).

Data offsets are in the gap-present `0x8fac` space.

| # | data off | orig | patched | meaning |
|---|---|---|---|---|
| D1 | `0x39f4` | `"SSL: Sent e"…` | `53 48 41 32 35 36 44 b1 65 1b 00` | host debug string → `SHA256Digest\0` |
| D2 | `0x6ab6` | `de 17` (`0x17de`) | `f4 39` (`0x39f4`) | classref[15] `MD5Digest.clsName` → SHA256Digest |
| D3 | `0x6abe` | `b4 19` (`0x19b4`) | `f4 39` (`0x39f4`) | classref[16] `SHA1Digest.clsName` → SHA256Digest |

Host string = `"SSL: Sent empty client certificate message."` (43 B + NUL at
data `0x39f4`) — the same string the 1098 patch repurposes. 11 bytes written,
leaving the tail as harmless slack after a NUL. If that message is ever logged
it now reads `SHA256Digest`; cosmetic only.

---

## 3. Verification performed

- Every patch asserts the expected original bytes before writing; a mismatch
  aborts with nothing written. All 10 asserts pass on the reconstructed base.
- Output is 90336 bytes — **no size change, no offset shift**.
- coddec `Codfile` re-parses the patched module: 49 classDefs, TLSPRF/
  TLSRecordProtocol enumerate; classrefs 15 & 16 now decode to `SHA256Digest`.
- Code bytes re-read post-patch: `16 03 03` ×2, `24 20`/`24 00` ×2 each,
  `cc`×9.

---

## 4. Confidence & assumptions (flagged)

**High confidence**
- Method→offset map (coddec-authoritative) and the version/finished/xorBytes
  disassembly. The two `16 01 03` sites are the only ones in the whole code.
- Classref identities: only `MD5Digest` (cr15) and `SHA1Digest` (cr16) decode to
  those names; `AbstractDigest`/`Digest`/`DigestFactory` are untouched.
- Size-preserving data patch; identifier codec is a fixed VM table.

**Assumptions / risks inherited from the 1098 reference (verify on the wire)**
1. **Module-wide digest reroute.** The `MD5Digest`/`SHA1Digest` classrefs are
   referenced far beyond the PRF: MD5 at 17 routine-fixup + 19 class-code-fixup
   sites, SHA1 at 16 + 18. Rerouting is module-wide — this is **at parity with
   1098** (MD5 17+19, SHA1 15+17), so 342 adds no new risk versus the known-good
   patch, but it means SSL3.0 / TLS1.0 digest paths and any MD5/SHA1-based
   record MAC or signature path in this module now use SHA-256. For a
   SHA-256-MAC suite (`TLS_RSA_WITH_AES_128_CBC_SHA256`, `0x003C`) the record
   MAC becoming HMAC-SHA256 is consistent; for `TLS_RSA_WITH_AES_128_CBC_SHA`
   (`0x002F`, HMAC-SHA1) confirm the record MAC does not route through the
   `SHA1Digest` classref, or prefer `0x003C`. This is the single most important
   thing to validate against a real server handshake.
2. **PRF shape — second pass prepared.** After the primary patch the PRF is
   `P_SHA256` keyed with the *second half* of the master secret (the surviving
   P_SHA1 slot keeps its `TLSP_hash(secret, len-half, half, …)` construction
   from `TLSPRF.<init>`; that split is **not** modified — 1098 parity). RFC 5246
   keys `P_SHA256` with the *whole* secret. A size-preserving second pass is
   prepared and ready: `build_tls12_342.py --full-secret-prf` makes
   `TLSPRF.<init>` (class 30, code `0x8974`) compute `istore_4 = secret.length`
   instead of `len>>1`, which makes the unchanged P_SHA1 construction key with
   `keyoff = len-len = 0`, `keylen = len` (full secret), RFC-correct:
   - S1 `0x897b`: `40 a7 2c 8c 51` → `40 a7 51 cc cc`  (`aload_1; arraylength; istore_4; nop; nop`)
   - S2 `0x8987`: `78 04 01` → `cc cc cc`  (drop odd-length round-up)

   Both are stack-neutral and the patched module re-parses under coddec. P_MD5's
   construction then also keys full/offset-0 but is unused (its `xorBytes` call
   is NOPed) and does not throw. **Default off** (try 1098-parity first); enable
   if the Finished check or key derivation fails on the wire.
3. **Handshake running-hash digests — CONFIRMED.** The `finished` seed uses the
   fields loaded as `aload_2`/`aload_3`. `SSLHandshakeProtocol.<init>` (class 17,
   code `0x4f1d`) builds six running-hash digests, alternating
   `new_lib b91072` = `SHA1Digest` (cr16; operands `0x4f26/0x4f3e/0x4f56`) and
   `new_lib b9104c` = `MD5Digest` (cr15; operands `0x4f32/0x4f4a/0x4f62`), into
   fields `5f00..5f05`. `finished` loads field 1 (MD5) and field 0 (SHA1). Since
   both digest classes are rerouted (§2d), all six become `SHA256Digest`, so each
   `getDigest` writes the 32-byte SHA-256 handshake hash — the finished patch is
   correct. (Fields 0/1 client, 2/3 server, 4/5 the third/renegotiation pair.)

**342-specific differences from 1098 (all handled)**
- Offsets differ throughout (version `0x8839`/`0x8c61` vs `0x7678`/`0x7aa0`;
  finished `0x83d4…` vs `0x7213…`; xorBytes `0x8937` vs `0x7776`).
- Resolved operands differ (e.g. `getDigest` memberref `0c0003` vs `ffff03`;
  P_MD5 field byte `00` vs `ff`) — structural match, patched by structure.
- Classref ordinals differ (MD5=15/SHA1=16 vs 38/39); identifier offsets differ
  (`0x17de`/`0x19b4` vs `0x14c1`/`0x15e5`).
- The data-gap inconsistency (§0) is unique to the 342 extraction.

---

## 5. How to reproduce / flash

```
cd tls342
python3 build_tls12_342.py                     # primary (1098-parity) patch
python3 build_tls12_342.py --full-secret-prf   # + RFC 5246 full-secret PRF (§4.2)
```

`net_rim_crypto-10_342_tls12.cod` is the full patched module (header + `0xd108`
code + `0x8fac` data). Re-insert code + data into firmware the same way the
unpatched 342 module is placed (keep data at `0x8fac`; do **not** re-remove the
`0x3000` data block). Then re-run the autoloader chain used for the earlier AMSS
boot. Test against a TLS-1.2-only endpoint and capture the ClientHello /
ServerHello / Finished to validate the assumptions in §4.
