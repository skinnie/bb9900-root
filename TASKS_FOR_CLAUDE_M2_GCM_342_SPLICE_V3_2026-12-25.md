# M2 GCM 342 — splice V3: Main resolutions for dead space/C2/B2 + corrected conn-state design

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no live staging edits).

V2 routing caves in P7 (`gcm_params@0x6e96`, `cave1@0x6eb7`, `cave2@0x6ecb`) are accepted and
stay byte-safe/dormant. **V2 conn-state placement/design is withdrawn** — see section 4 below.
Use the exact regions and slots below; do not re-derive assumptions.

## 1. Ask 1 answer — dead P2 region (mapped, same page as both conn-state sites)

Page P2 = `0x1e70..0x2e70` (token `P2B`, origin `0x1e70`).

Dead region: **`0x2701..0x2879` = 376 B**, covering only class 13 `SSLCipherSuites`
(`net.rim.device.api.crypto.tls.ssl30`) static config API headers+bodies:

| method | header | body | region |
|---|---|---|---|
| `addCipherSuite` | `0x2701..0x270e` | `0x270f..0x2781` | `0x2701..0x2782` |
| `removeCipherSuite` | `0x2782..0x278f` | `0x2790..0x27da` | `0x2782..0x27db` |
| `removeAll` | `0x27db..0x27e3` (9B hdr) | `0x27e4..0x27fc` | `0x27db..0x27fd` |
| `prioritize` | `0x27fd..0x280a` | `0x280b..0x2878` | `0x27fd..0x2879` |

Byte-proven zero references in the complete 342 crypto-10 code image (all 578 method bodies
decoded): `addCipherSuite`, `removeAll`, `prioritize` = 0 refs; `removeCipherSuite` is called
only by `addCipherSuite` at `0x2722`, so it is dead with it. `verifyPriorities` starts at
`0x2887` (header `0x2879..0x2886`) and is live — do not cross `0x2879`. These methods belong
to `SSLCipherSuites` (ssl30 legacy API), not to the active TLS 1.2 `TLSCipherSuites` class 27 /
`TLSHandshakeProtocol` class 29. (If extra room is ever needed, `0x2649..0x2701` = the four
`getSupported*Export/FIPS*` methods are also 0-ref, giving 560 B total `0x2649..0x2879`;
keep `0x2879+` live.)

Use this raw region for inline conn-state caves (trampoline via `goto_w`; no method header or
method-table entry needed). Both trampoline sites are in P2, so goto_w is same-page valid.

## 2. Ask 2 answer — second dead P5 regions for crypto + handlers

Page P5 = `0x4e70..0x5e70` (token `P5B`, origin `0x4e70`). Both record protocol methods are
also in P5 (`read @0x5870`, `write @0x5d15`), so goto_w calls from record code into these
regions are same-page valid. All three regions below are in class 18
`SSLHandshakeUtilities`.

### Region A — verifyCertificateCapabilities region (453-byte code span)
- header `0x5122..0x512f`, original body `0x5130..0x52ae` (codesize `0x017f` = 383),
  original exception trailer `0x52af..0x52f4` (attributes `0x0059` includes `IsExceptional
  0x40`). Next method header (`checkCertificateType`) starts `0x52f5` — do not cross.
- Only internal caller: class 17 `serverCertificate` at **`0x3573`**, bytes `07 12 30 51`
  (`invokestatic` class ord 18, rout `0x5130`), with exactly 3 reference args pushed at
  `0x356f..0x3572`. Patch `0x3573..0x3576` to `cd cd cd cc` (3×`pop` + `nop`) to balance the
  stack. Then this static method entry (class18 static index1; classdef data offset
  `0x4b08 + 0x28 + 2 = 0x4b32`, entry value `0x5130`) is free to repurpose as the shared GCM
  crypto method.
- Patch verifyCert header: keep `name=0x2a3f`, `proto=0x5fd7` (3 ref args), `ret=0x571f`
  (void); set `codesize=actual` (≤400 B if M1 cave below stays at `0x52c0`); set
  `attrs=0x0019` (clear `0x40` so trailer bytes are not parsed as exception handlers); set
  `maxLocals`, `maxStack`, and `parmByte=3` per your stack checker. Code starts `0x5130`.
- M1 `checkCipherSuite` cave relocation: move the original 25-byte cave from
  `0x5140..0x5158` to **`0x52c0..0x52d8`** (inside the freed trailer), and change the
  `checkCipherSuite` trampoline at `0x548f` from `0e a2 af fc` (goto `0x5140`) to
  **`0e a2 2f fe`** (goto `0x52c0`; delta = `0x52c0 - 0x5491 = -0x1d1`). VerifyCert code must
  therefore end by `0x52bf` (max 400 B from `0x5130`).

### Region B — checkForDH region (228-byte code span, read handler)
- header `0x538f..0x539c` (class18 static index4, entry at data `0x4b30+2*4=0x4b38` = `9d 53`);
  code `0x539d..0x5480` before `checkCipherSuite` header `0x5481`.
- References: `checkForDH` overloads are called only from class17 `clientCertificate`
  (`0x3c37`, `0x3cef`) and from `findDHKeyPair` (`0x53bb`). `clientCertificate` only runs when
  the server requests client auth (our test servers do not), so this is dead in the tested
  TLS 1.2 client path. Repurpose entry `0x539d` for the read handler.

### Region C — findDHKeyPair + writeClientCertificate region (332-byte code span, write handler)
- header `0x54b0..0x54bd` (class18 static index7, entry at data `0x4b30+2*7=0x4b3e` = `be 54`);
  code `0x54be..0x5609` before `<clinit>` header `0x560a`.
- References: `findDHKeyPair` is called only from class17 `clientKeyExchange` DH branch
  (`0x3f00`); `writeClientCertificate` only from `clientCertificate` (`0x3bd1/0x3c4b/0x3e30`).
  Our advertised suites are ECDHE-RSA/ECDHE-ECDSA and RSA fallback (no DHE) and no client
  cert, so this is dead in the tested path. Repurpose entry `0x54be` for the write handler.
- `checkForDH2`/writeClientCertificate original headers/bytes inside these spans may be
  overwritten; no live execution reaches them.

## 3. Ask 3 answer — C2 method callability and B2 fields/slots

### C2 exact (verifyCertificateCapabilities)
- Static methods have **no virtual slot**. Class 18 static routine index1:
  classdef `0x4b08`, static table at `0x4b30` (10 entries × u16), entry index1 at raw data
  offset **`0x4b32`** = `30 51` (code offset `0x5130`).
- In-module static call encoding: `07 <classOrd> <routLo> <routHi>` (class ord 18 = `0x12`,
  so call bytes `07 12 30 51`). `invokestaticqc` is `db` with the same 3 operand bytes.
- Header layout (non-compact 14-byte header at code-14):
  `name u16, proto u16, ret u16, codesize u16, attrs u16, numStackMaps u8, maxLocals u8,
  parmByte u8, maxStack u8`.
  - verifyCert original header bytes: `3f 2a d7 5f 1f 57 7f 01 59 00 09 07 03 03`
    (`name=0x2a3f`, `proto=0x5fd7` = 3 args, `ret=0x571f` = void, `codesize=383`,
    `attrs=0x59`, `maxLocals=7`, `parmByte=3`, `maxStack=3`).
  - Existing 3-arg void template: use `proto=0x5fd7`, `ret=0x571f`, attrs `0x0019`.
  - If handlers are repurposed method entries `0x539d` and `0x54be`, patch their headers at
    `0x538f..0x539c` and `0x54b0..0x54bd` to `proto=0x5fd7`, `ret=0x571f`,
    `attrs=0x0019`, `parmByte=3`, `codesize=actual`, and your computed `maxLocals`/`maxStack`.
    Existing static entries then invoke them without data patches. Calls from class20 record
    code would be `07 12 9d 53` (read handler) and `07 12 be 54` (write handler), or embed the
    handlers inline via goto_w if you prefer existing record frames.

### B2 exact — SSLConnectionState DOES have getIV/setIV, and IV comes from KeyMaterial
Your V2 claim "SSLConnectionState has no getIV/setIV (CBC hands IV straight to engine ctor)"
is **wrong**; V1's slots 13/14 were wrong because slots 13/14 belong to the superclass.

- Class 14 `SSLConnectionState` extends `ConnectionState` (net_rim_crypto-9 class6).
  Object virtual base = 3 slots; `ConnectionState` has 26 virtual methods at slots 3..28;
  `SSLConnectionState`'s 8 declared virtual methods occupy:
  - **29 getCipherKey, 30 getIV, 31 getEncryptorEngine, 32 getDecryptorEngine**
  - **33 setCipherKey, 34 setIV, 35 setEncryptorEngine, 36 setDecryptorEngine**
- Inherited `ConnectionState` slots used by this code:
  - **3 getBulkCipherAlgorithm, 4 getCipherType, 12 getIVSize (your "getIVLength"),**
    **27 setEncryptor(EncryptorOutputStream), 28 setDecryptor(DecryptorInputStream)**.
- Instance field slots are absolute across inheritance: `ConnectionState` fields 0..12;
  `SSLConnectionState`: **13 `_cipherKey`, 14 `_iv` (type `InitializationVector`, normally
  unused/null), 15 `_encryptor`, 16 `_decryptor`**. Both `getIV` (slot30) and `setIV` (slot34)
  exist; direct field 14 is also possible but prefer accessors.
- `InitializationVector` (342 module `net_rim_crypto`, class ordinal 35): virtual
  **getLength=slot3, getData=slot4** (getData returns a byte[] copy; `_data` is field slot0).
- **`aload_3` in updateWriteConnectionState is the OutputStream arg, and in
  updateReadConnectionState is the InputStream arg — never an IV.** Do not stash aload_3.
- KeyMaterial (arg2/local2) virtual slots: **3 getClientCipher, 4 getServerCipher,
  5 getClientMAC, 6 getServerMAC, 7 getClientIV, 8 getServerIV**. Getters return
  `SymmetricKey` (runtime `AESKey` for AES suites) and `InitializationVector`.
- `SSLRecordProtocol.getClientMode` = **slot48** (recordProtocol = `this.field0`).
  - write: clientMode != 0 → KeyMaterial getClientCipher(slot3) + getClientIV(slot7);
    else getServerCipher(4) + getServerIV(8).
  - read: clientMode != 0 → getServerCipher(4) + getServerIV(8);
    else getClientCipher(3) + getClientIV(7).
- **B1/key correction:** `local5` at `0x2444/0x2448` is not a key object. It is the
  `BlockEncryptorEngine` returned by the CBC helper `invokestatic_lib` after the cipher name
  had `"/CBC"` appended; `0x2444` invokes **setEncryptorEngine slot35** (not setCipherKey),
  and `0x2448` builds a `BlockEncryptor` wrapper and calls **setEncryptor slot27**.
  The actual key object is KeyMaterial's `getClientCipher/getServerCipher` return (runtime
  `AESKey`; created via `SymmetricKeyFactory` in generateKeyMaterial). Pass that directly to
  `AESEncryptorEngine.<init>(AESKey)` at crypto-1 `0x088f` (if type issue, AESKey.getData is
  virtual slot9, AESKey ctor 0x0397; verify before using fallback).
- Therefore V2's write cave at `0x2448` is too late and uses the wrong object/slots: by then
  the CBC helper has already run with `"/CBC"` and a 4-byte GCM IV (can fail), `local5` is a
  CBC engine, and slot27 expects an EncryptorOutputStream. V2's read cave label "slot28
  setDecryptorEngine" is also wrong (slot28 = setDecryptor stream; engine setter is slot36).

## 4. Corrected conn-state cave design (write + read)

Use 3-byte trampolines in P2 before the CBC helper, not at 0x2448:
- **Write site `0x23f0`** bytes `40 de 10` (= `aload_1; invokevirtual_short getCipherType`),
  next instruction at `0x23f3`. Replace with `goto_w` to write cave inside `0x2701..0x2879`.
- **Read site `0x22d9`** same 3 bytes `40 de 10`, next instruction at `0x22dc`. Replace
  with `goto_w` to read cave in the same dead region.
- Each cave:
  1. `aload_1; invokevirtual_short slot12` (`getIVSize`, raw `de 30`); `bipush 4`;
     if `!=4` go non-GCM: execute the original 3 bytes (`aload_1; de 10`), then
     `goto_w 0x23f3` (write) / `goto_w 0x22dc` (read). This preserves M1 CBC/stream paths.
  2. GCM path: read recordProtocol getClientMode (slot48) via `this.field0` (or use the
     existing KeyMaterial branch logic), fetch key (`SymmetricKey/AESKey`) and IV object from
     KeyMaterial via slots 3/7 or 4/8 as above; construct raw
     `new AESEncryptorEngine(key)` (`new_lib` crypto-1 class3 + `invokespecial_lib` 0x088f p2);
     store engine with `state.setEncryptorEngine` slot35 (write) or `state.setDecryptorEngine`
     slot36 (read); store the IV object with `state.setIV` slot34; then
     `goto_w 0x24c2` (write method return) / `goto_w 0x23ae` (read method return).
     Do **not** append `"/CBC"` and do **not** run the CBC wrapper helper.
- GCM handlers later read the stored IV via `state.getIV` slot30 → `getData` slot4 (4-byte
  byte[]) and the engine via `getEncryptorEngine` slot31 / `getDecryptorEngine` slot32.
- Allocate write/read caves sequentially inside `0x2701..0x2879` (376 B is ample for ~60 B
  each); recompute all `goto_w` offsets.

## 5. Required V3 deliverables

1. Re-layout and emit:
   - corrected conn-state write+read caves + 3-byte trampolines at `0x23f0` / `0x22d9`;
   - verifyCert caller skip at `0x3573` (`cd cd cd cc`), verifyCert header patch and shared
     GCM crypto method (3 args/void, calls `07 12 30 51`), M1 checkCipherSuite cave moved to
     `0x52c0..0x52d8` with trampoline `0e a2 2f fe` at `0x548f`;
   - read handler at class18 entry `0x539d` (region B), write handler at entry `0x54be`
     (region C), headers patched as above, plus full record read/write handler bytecode
     (AES-GCM framing/AAD/tag/seq/decrypt-verify) and record-method trampolines in P5;
   - keep V2 P7 routing caves; no other M1 changes.
2. Update `m2_splice.py` / `m2_patch_image.py` / manifest / validator with exact patches +
   prechecks (original bytes at every patch site), page-token mapping (`P2B`, `P5B`, `P7B`),
   and a dormant candidate that passes the M1 CBC fallback expectation (:8464/:8465 and
   public probes) with GCM off. Plain `--emit` remains refused until device validation.
3. Verify offline: stack/CF for every cave/handler, header field consistency, branch ranges,
   no overlap, M1 cave bytes preserved at new location. Report any residual assumption
   honestly (especially record protocol entry/field offsets).
4. Mirror tools/report to `astra_out_js/`, `opencode_work/claude_m2/`,
   `/tmp/opencode/claude_m2/`; update design doc + task table; no device/staging edits.
