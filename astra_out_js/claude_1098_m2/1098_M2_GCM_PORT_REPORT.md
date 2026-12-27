# 1098 M2 (V12 GCM) offline port report

Date: 2026-12-27. Scope: offline port of the 342 "M2 V12 GCM" TLS 1.2 patch set onto
BlackBerry OS 7.1.0.1098 `net_rim_crypto-10.cod`, layered on the READY 1098 M1 patched cod.
No device/USB access; no live staging touched; no existing repo files modified outside
`astra_out_js/claude_1098_m2/`.

## Deliverables

- `m2_build_1098.py` — deterministic builder (reads M1 patched `.cod`, applies the ported M2 set, writes output `.cod` + patch table)
- `m2_validate_1098.py` — offline validator (prechecks, decode/CFI/stack, headers/tokens, fixup tables, routing/keyex semantics, BBVM AES-GCM writer/read oracles, runtime-write table)
- `tls1098_m2_patch_table.json` — `{off, old, new, label}` patch table (+ runtime-write table + fixup update log)
- `crypto-10_1098_M1M2_patched.cod` — size-neutral output `85504 B`
- `1098_M2_GCM_PORT_REPORT.md` — this report

## Key facts

- Base: `astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod`
  - sha256 `be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e`
- Output: `astra_out_js/claude_1098_m2/crypto-10_1098_M1M2_patched.cod`
  - sha256 `eea307e4ce200ceb2de36725b62418c7a86d3602d9af127bd54e3fd392007892`
  - size `85504` = 44 header + 52996 code + 31784 data + 680 trailing (stale) signature
- Stock 1098 `.cod` sha256: `13a28e8902761cbe1b2987d6b70d0901efb0f207724b2b8069a76d2e6e200d04`
- Patches: **34 code** + **4 data fixup-table** entries (38 total).
  - Code sizes/offsets are in the patch table as `.cod` file offset `off = 44 + code_off`
    (also `code_off`/`file_off`).
  - Data fixup tables use **identity data-section offsets** (`off = data_off`, `file_off = 53040 + data_off`).
- Trailing 680 B signature is unchanged from stock/M1 (STALE) — offline re-sign is not possible.

## Mapping 342 V12 -> 1098

Key structural result: 1098 and 342 share the same TLS class/method bytecode structure for the
affected region; 1098 TLS code offsets are uniformly **342 offset − 0x11c1**, and TLS class
ordinals are shifted by **−6** (e.g. 342 class18 `SSLHandshakeUtilities` -> 1098 class12;
342 class13 `SSLCipherSuites` -> 1098 class7; 342 class27 `TLSCipherSuites` -> 1098 class21;
342 class20 `SSLRecordProtocol` -> 1098 class14; 342 class30/31 `TLSPRF`/`TLSP_hash` -> 1098
class24/25). Token/import differences are mapped below.

| 342 V12 feature (tag) | 342 code offset | 1098 code offset / token | Notes |
|---|---|---|---|
| GCM cipher params cave | `0x6e96` (33B) | `0x5cd5` (33B) | Same bytes; AES `ldc` operand is 1098 `0x2a68` (`28 68 2a`); slot25=4, slot19=16; `goto_w` merge 1098 `0x5dda` |
| switch1 default cave | `0x6eb7` (20B) | `0x5cf6` (20B) | C02F/C02B -> GCM params, else CBC arm `0x5d8f` |
| switch2 default cave | `0x6ecb` (20B) | `0x5d0a` (20B) | C02F/C02B -> NULL MAC `0x5e90`, else SHA256 `0x5eb4` |
| getConnectionState switch defaults | `0x6e94`, `0x704f` | `0x5cd3` (`bc00->2300`), `0x5e8e` (`2600->7cfe`) | 2-byte disp edits, size-neutral |
| conn-state write/read caves | `0x2701`/`0x273e` | `0x4241`/`0x427e` (61B each) | In class12 dead helper space; AES engine `new_lib mod2 cls3` / ctor `06 02 8f 08 02`; slots 12/30/31/32/34/35/36/48 preserved from 342; returns `0x1301`/`0x11ed` |
| conn-state trampolines | `0x23ef`, `0x22d9` | `0x122e`, `0x1118` | `40 de 10` -> `goto_w` cave; non-GCM fallback resumes `0x1231`/`0x111b` |
| verifyCert caller skip | `0x3573` (`07 12 30 51`) | `0x23b2` (`07 0c 6f 3f` -> `cd cd cd cc`) | 1098 class12 static token form |
| GHASH header/entry/body | `0x5359`/`0x5367`/`0x526a` | header `0x4134`, entry `0x4142`, body `0xc043` (237B stripped) | Existing class12 static entry `0x4142`; header proto `0x4ff1` ret `0x4805` codesize 238 ml12 par3 ms6; token `07 0c 42 41` |
| CTR header/body | `0x2782`/`0x2790` | header `0x60f5`, body `0x6103` (112B) | Existing class21 static entry `0x6103` (removeCipherSuite); header proto `0x4ff1` ret `0x4805` codesize 112 ml10 par3 ms5; token `07 15 03 61` |
| write header bump | `0x5d07` | `0x4b46` | maxLocals 14->28, maxStack 6->8; all other header fields preserved |
| write trampoline + handler halves | `0x5df9`, `0x541c`/`0x54c2` | `0x4c38`, part2 `0x41e0` (97B), part1 `0x42d2` (324B) | 1098 `AES_CALL=04 02 e6 06 05`; `ACOPY=08 ff ff ff ff`; output write `01 ff ff 04`; resume `0x4c3c` |
| readTag header/body | `0x5122`/`0x5130` (314B direct) | header `0x4198`, entry `0x41a6` (4B tramp), body `0xbf0a` (313B stripped) | Existing class12 static entry `0x41a6`; token `07 0c a6 41`; header proto `0x4ff1` ret `0x4805` codesize 314 ml20 ms8 |
| readGcmOpen header/body/entry | `0x54b0`/`0x536b`/`0x54be` | header `0x41ce`, entry `0x41dc`, body `0xc130` (177B stripped) | Existing class12 static entry `0x41dc`; token `07 0c dc 41`; header proto `0x4ff1` ret `0x4809` codesize 178 ml21 ms8 |
| read trampoline + splice cave | `0x596f`, `0x50fa` (40B) | `0x47ae`, `0xc1e1` (40B) | CBC path reproduces `45 33 08 01 ff ff 02 50` then `goto_w 0x47b6`; GCM rejoin `0x4892`, badmac `0x48ee` (342 `0x5a53`/`0x5aaf` shifted) |
| ccs cave relocation + trampoline | `0x5493` (25B), `0x548f` | **not needed / preserved M1** | 1098 M1 `cave_ccs` lives at `0x410f..0x4128` outside M2 pools; M1 `checkCipherSuite` header `0x42c0..0x42ce` + trampoline `0x42cf` remain unchanged. Semantics preserved with no extra M2 patch. |
| keyex trampoline + GCM cave | `0x70d6`, `0x7425` (35B) | site `0x5f15` -> cave `0x4416` (30B) | 342 normalized C02F/C02B to map key `0x2f`; 1098 uses key **`0x01`** (uniform TLS/SSL M1 normalization; 1098 stock TLS map has 0x2f->1 and SSL map lacks it, both have 0x01->1). Cave: getstatic `6d155e00`, key 1, `goto_w 0x5f1a`; other suites -> M1 cave `0x40af`. |
| generateEncryptor GCM-safe | `0x63a7` (59B) | entry `0x51e6` -> body `0x4146` (59B stripped) | **Adapted**: 1098 M1 base left stock `generateEncryptor` (no 342 M1 explicit-IV wrapper). Wrapper preserves 1098 stock CBC/slot3/slot4/fallback path and adds `getMACLength(local1) slot9==0 -> NullEncryptor(mod7 cls46, ctor 0x62de)`. Header unchanged ml3 ms5; entry `0e a2` + 55 nop pad. |
| generateDecryptor GCM-safe | `0x634f` `de0ca00d -> de24960d` | `0x518e` same 4 bytes | slot9 getMACLength, `ifne 0x519e` |
| TLSP_hash len==0 guards | `0x8a31`, `0x8a92` `9e -> 9c` | `0x7870`, `0x78d1` same `9e -> 9c` | `getBytes(byte[],int,int)` & `xorBytes(byte[],int,int)` ifle->iflt; targets `0x787c`/`0x78dd` unchanged; same V12 PRF fix |
| Data fixup tables (1098-specific requirement) | (342 handlers used resolved direct tokens) | `routineFixups` 1378B, `staticRoutineFixups` 1132B, `virtualRoutineFixups` 3400B, `classCodeFixups` 1116B | See below |

### 1098 token substitutions / fixup requirements

342's handler code used direct resolved tokens (`08 1a 52 34 a6` arraycopy, `01 05 00 04` /
`01 04 00 02` virtual member calls, `04 03 e6 06 05` AES). 1098 uses load-time fixup
placeholders for cldc/DataBuffer members and a different module import index for
`net_rim_crypto-1`:

- AES block encrypt: `04 02 e6 06 05` (mod2 = `net_rim_crypto-1`; AESEncryptorEngine class3,
  `encrypt` routine `0x6e6` parm5 — same class/routine layout as 342 crypto-1).
- AES engine new/ctor: `b9 02 03` / `06 02 8f 08 02`.
- Internal static calls (existing routine-table entries):
  `07 0c 42 41` GHASH (class12 entry 0x4142), `07 0c a6 41` readTag (0x41a6),
  `07 0c dc 41` readOpen (0x41dc), `07 15 03 61` CTR (class21 entry 0x6103).
- `System.arraycopy`: placeholder `08 ff ff ff ff`; 17 new sites registered under
  `staticRoutineFixups` member **7** (`arraycopy`, ref `6e5c9c11cd520548`).
- virtual member writes/read: `01 ff ff 04` (2 sites in write part2) under
  `virtualRoutineFixups` member **105** (`write`); `01 ff ff 02` (1 site in read splice
  cave CBC path) under member **92** (`read`).
- Fixup tables kept size-neutral to original byte sizes; stale sites in overwritten code
  ranges were removed and the tables padded back with overlong ULEB128 continuation bytes:
  `routineFixups` -2, `staticRoutineFixups` -16/+17, `virtualRoutineFixups` -16/+3,
  `classCodeFixups` -12.

## Code placement / latent-overlap audit

New code occupies dead/preserved regions, all verified non-overlapping:

- `0x5cd5..0x5d1e`: 1098 getConnectionState dead low-suite case bodies (NULL/RC4/DES case
  slots; not in 1098 M1 offered set `{C027,C023,003C,002F}` or GCM `{C02F,C02B}`).
- `0x4128..0x42bb` class12 space: GHASH/readTag/readOpen headers+trampolines, wrapper body,
  write part2, conn state caves; overwrites dead helper methods `checkCertificateType`,
  `serverAcceptsCertChain`, both `checkForDH`, `findDHKeyPair`, `writeClientCertificate`
  (and part of their headers). Same latent debt class as 342 M2 class18 repack; normal
  server-auth handshake path does not call them. `checkCipherSuite` header/trampoline
  (`0x42c0..0x42d2`) and `class12 <clinit>` (`0x4449..0x4471` are preserved.
- `0x4416..0x4434` (inside remaining class12 region): keyex GCM cave.
- `0x60f5..0x6173`: class21 `removeCipherSuite` header/body (`0x6103` CTR entry) overwriting
  `removeCipherSuite`, `isCbcCipher`, `removeAll` header/body up to before `prioritize`
  header `0x6184` (same library/remove API latent debt as 342 M2 class13 overwrite;
  `getPriority` and earlier live methods preserved).
- `0xbf0a..0xc209`: unreachable tail of WTLS `WTLSRecordProtocol.read` after M1 `cave_cke`
  (`0xbe69..0xbf0a`); overwrites old WTLS code/fixup sites. `WTLSRecordProtocol.write`
  header starts `0xc223` and is preserved. Used for readTag/readOpen/GHASH bodies, read
  splice cave.
- `0x4b54..` write method: only header bump `0x4b46` and 3-byte trampoline `0x4c38`.
- `0x51e6..0x5221`: `generateEncryptor` body replaced solely by 4B trampoline + nop pad
  to its existing 59-byte extent; `0x518e` 4B `generateDecryptor` patch.
- M1 live regions preserved: all M1 1098 caves (`0x3f70..0x4128`), M1 keyex SSL cave
  `0x40df..0x410f`, M1 `checkCipherSuite` `0x42c0..0x42d2`, M1 SHA256 MAC arm `0x5eb4..0x5ec1`,
  M1 `getPriority` stub/pad `0x625c..0x6294`, M1 data literals `0x3228`/`0x3268`, M1
  `cave_cke` `0xbe69..0xbf0a`, class12 `clinit` `0x4449..0x4471`, WTLS write header
  `0xc223..0xc231`, and trailing signature bytes.

## Validation results (`m2_validate_1098.py`)

Offline validation run: **53/53 PASS / 0 FAIL** (plus 10 explicit device-only
residuals not claimed offline). Summary of verified checks:

1. M1 base sha matches `be26487a…`; builder exit 0 twice, deterministic output sha
   `eea307e4…` and deterministic JSON; header/signature unchanged; `.cod` size 85504.
2. Patch table: all 38 entry prechecks match M1; ranges non-overlapping; applying the patch
   table to fresh M1 reproduces output byte-for-byte; expected blob labels/addresses/lengths exact.
3. All 14 new/relocated blobs decode clean with internal branches on instruction boundaries
   and only declared external targets; GHASH/readTag/readOpen/CTR headers verify
   proto `0x4ff1`, ret `0x4805`/`0x4809`, codesize, nsm=0, ml/par/ms, preserved name/attrs;
   write header exact bump ml 14->28/ms 6->8; wrapper trampoline/header correct.
4. M1 protected regions/data literals unchanged; verifyCert caller skip applied.
5. Callable entries exist in class12/class21 static tables; all new static-call tokens
   resolve; no 342-only tokens in new blobs; expected token counts exact.
6. CFI/stack: all blobs clean; headers cover peaks (GHASH/readTag/readOpen/CTR;
   wrapper maxStack=5 maxLocals=3; write handlers use maxStack<=5 maxLocals=27 <= 28/8).
7. Data fixup tables: M1 base canonical no-op round-trip true; output tables parse with
   counts 70/58/183/51 and sizes 1378/1132/3400/1116; logical members unchanged after
   canonical reserialization; no stale sites remain inside overwritten ranges; new sites
   registered under members 7/105/92 with valid placeholder bytes.
8. Routing/keyex cave execution: C02F/C02B -> GCM params/NULL MAC; C027/C023/003C/002F ->
   CBC/SHA256; gcm_params setters exact (`0x2a68` AES, IVsize 4, type 2, export 0,
   key/keymaterial 16, merge 0x5dda); keyex C02F/C02B -> MAP+key1+tail `0x5f1a`, others ->
   M1 cave `0x40af`.
9. Runtime-write table reproduces output from M1 (section/cod_off/delta/bytes/precheck_old).
10. BBVM execution oracles (adapted for 1098 tokens/fixups): **PASS**.
    - writer oracle through `write` trampoline 0x4c38 / part1 / part2 / CTR / GHASH tokens
      vs AES-GCM oracle for sizes `0,1,15,16,17,31,32,255,4048,4063,4064,4080` (including
      large 4064/4080) — **12/12 exact**
    - read oracle via readOpen entry 0x41dc -> tag 0x41a6 -> GHASH/CTR for 30 random records
      (decrypt+seq++) and 30 tamper reject — **30/30 decrypt+seq++, 30/30 tamper reject**

## Unresolved / not offline-verifiable (honest residuals)

- **Device execution of the GCM record path**: write/read splice cave wiring into live
  stream/buffer fields, sequence-number increment in the real `read` caller, read-splice
  GCM rejoin `0x4892` / MAC-block bypass / badmac `0x48ee` alert behavior, and CCS timing
  are offline static/emulated only; analogous to 342 M2's documented device-hypothesis
  residuals. The 1098 read oracle executes `readGcmOpen` (entry 0x41dc) and crypto
  subroutines, not the inline `read` splice cave.
- **Connection-state vtable slots** (12 getIVLength/getIVSize, 30 getIV, 31 getEncryptorEngine,
  32 getDecryptorEngine, 34 setIV, 35 setEncryptorEngine, 36 setDecryptorEngine, 9
  getMACLength, 48 getClientMode, 3/4/7/8 KeyMaterial getters) are taken from the
  device-verified 342 M2 and 1098's matching `getConnectionState` setter slots; not
  re-verified on a 1098 device. 1098's `de24` (slot9 getter) has no stock call site
  (inferred from slot layout).
- **`generateEncryptor` wrapper runtime behavior** is static/CFI/stack-checked and token
  checked but not executed by BBVM (BBVM lacks `new_lib`/`invokespecial_lib` constructor
  semantics). Its CBC path preserves 1098 stock logic rather than 342 M1 explicit-IV
  logic; note 1098 M1 base does not contain the 342 M1 explicit-IV `generateEncryptor`
  wrapper. If 1098 M1 CBC needs explicit-IV later, this wrapper should be rebased to that
  body (GCM path remains `MAClen==0 -> NullEncryptor`).
- **Module loader acceptance of fixup placeholders and overlong ULEB128 padding** in the
  four data tables is inferred from coddec's parser (and earlier 1098 M1 data work), not
  device-tested. For **post-load RAM staging**, load-time fixups will not re-run: the new
  `08 ff ff ff ff` (17 sites), `01 ff ff 04` (2), `01 ff ff 02` (1) operands must be
  resolved from live VM / written resolved by the staging worker; the `runtime_write_table`
  is parameterized to the staging shape (`CODE`/`DATA` provisional sections, origin 0,
  `delta_within_section = cod_off`) and page splitting remains for the staging worker.
- **SSL30 / `SSLCipherSuites` path**: GCM normalized only on TLS `TLSCipherSuites`
  `getKeyExchangeAlgorithm` (class21, site 0x5f15), mirroring 342 M2 TLS-only keyex; the
  separate 1098 SSL30 M1 keyex caves at 0x40af/0x40df remain unchanged. TLS 1.2 uses the
  TLS path; if SSL30 GCM is desired, extend the SSL cave similarly.
- **Latent method overwrites** listed above (class12 dead helpers, class21
  removeCipherSuite/isCbcCipher/removeAll, WTLS read tail, low-suite cases); same
  "dead on server-auth normal handshake" assumption as 342 M2, not 1098 device-tested.
- **Trailing 680 B signature remains stale**; downstream re-sign is required (offline
  infeasible). The output `.cod` is a patch spec / RAM-staging source, not directly loadable.
- No device testing was performed (per task constraint).

## Reproduce

```bash
cd /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack
python3 astra_out_js/claude_1098_m2/m2_build_1098.py
python3 astra_out_js/claude_1098_m2/m2_validate_1098.py
```
