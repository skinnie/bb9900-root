# Offline task for Claude — 7.1.0.342 net_rim_crypto-10 TLS 1.2 patch plan

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

Scope: **offline, read-only static analysis and patch generation**. Do not
access USB devices, the network, or any live system. Write only under
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/`.
Use neutral wording: "protocol compatibility patch", "legacy TLS module",
"static binary review", "interoperability test plan".

## Goal

The device is a BlackBerry Bold 9900 running stock OS 7.1.0.342. The stock
browser uses the Java TLS stack in `net_rim_crypto-10`. We need a byte-level
patch plan (and patch script) that changes this module from TLS 1.0-era
behaviour to **legacy TLS 1.2 using the module's existing RSA / AES-CBC /
SHA-256 crypto classes**. We are not adding ECDHE/GCM yet; the immediate target
is TLS 1.2 with suites such as:

- `TLS_RSA_WITH_AES_128_CBC_SHA` (`0x002F`)
- or `TLS_RSA_WITH_AES_128_CBC_SHA256` (`0x003C`) if feasible.

The 1098 build already has a reference patch script and offsets; the 342 build
differs. Your job is to map those changes onto the **342 logical module**.

## Authoritative inputs (full paths)

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/extract_342_tls.py`
  — extracts logical 342 code/data from the firmware payload.
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/layout_342.json`
  — known logical offsets/ranges.
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_logical.cod`
  — logical 342 module image (44-byte header + code + compacted data).
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_code.bin`
  — logical code section, `0xd108` bytes.
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_data.bin`
  — logical data section, `0x5fac` bytes.
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/chevka_extract/chevka_payload.bin`
  — raw firmware payload (only for reference; prefer logical files above).
- `/tmp/opencode/tlsedit/net_rim_crypto-10.cod`
  — stock 7.1.0.1098 reference module (known-good coddec parsing).
- `/tmp/opencode/tlsedit/build_tls12_cod2.py`
  — 1098 patch script to adapt.
- `/tmp/opencode/tlsedit/cod_editor.py` or
  `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/cod_editor.py`
  — COD format helper.
- `/tmp/opencode/tlsedit/DumpDataClasses2.java`, `DumpClassRanges.java`,
  `DumpFixups342.java`, `net_rim_crypto-10_342.cod` (note: the older
  `net_rim_crypto-10_342.cod` may still contain the un-spliced data block;
  use the `tls342/*_logical.cod` path as authoritative).
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/build`
  — compiled coddec classes for Java analysis.
- Decompiled 1098 source directory:
  `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/decompiled/tmp/claude-1000/s/190104862997/scratchpad/crypto_sibs/net_rim_crypto-10/`
  (especially `net/rim/device/api/crypto/tls/tls10/TLSHandshakeProtocol*.java`,
  `TLSPRF*.java`, `TLSP_hash*.java`, `TLSRecordProtocol*.java`).

## What is already known

- 342 logical code size: `0xd108`; data size: `0x5fac`.
- The raw payload had two interleaved/omitted blocks that must be spliced out:
  - code: `0x1000` bytes at logical code offset `0x0e6f`
  - data: `0x3000` bytes at logical data offset `0x0b0c`
  Runtime memory evidence confirms data block removal.
- `TLSHandshakeProtocol` class 29 code range: `0x8156..0x886e`.
  Routine offsets:
  `0x816c, 0x821c, 0x836d, 0x851e, 0x8768, 0x87ec, 0x882a, 0x8839, 0x884a`.
  Virtual routine 2 at `0x836d` is `finished`.
- `TLSPRF` class 30 code range: `0x886e..0x89db`.
- `TLSP_hash` class 31 code range: `0x89db..0x8be3`.
- `TLSRecordProtocol` class 32 code range: `0x8be3..0x8ce8`.
- 342 `finished` starts with:
  `0e 67 10 3f de 4c 91 08 3f 40 05 77 42 02 1f 67 ...`
  (compare 1098 `finished` which starts
  `0e 67 10 3f de 4c 91 08 3f 40 05 b6 30 02 1f 67 ...`).
- 1098 patch script did:
  - classrefs 38/39 (`MD5Digest`/`SHA1Digest`) -> identifier at data offset
    `0x2d24`, overwritten with encoded `SHA256Digest\0`;
  - version bytes `16 01 03` -> `16 03 03` at code offsets
    `0x7678`, `0x7aa0` (1098);
  - `finished` seed length `bipush 36` -> `bipush 32` at `0x7213`, `0x728f`;
  - second digest offset `bipush 16` -> `bipush 0` at `0x7222`, `0x729e`;
  - NOP the first `xorBytes`/`P_MD5` call at `0x7776` (`67 ff 40 39 3a 01 ff ff 04`
    -> `cc` × 9).
- 342 code in flash has some unrelocated member/interface refs, so stock
  coddec may throw on unrelated early classes. You can analyze only the target
  classes/methods, patch coddec locally, or write a small decoder using
  `Opcodes`/`OpcodeSize` from
  `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/src/net/rim/tools/compiler/vm/`.

## Tasks

1. **Locate the 342 equivalents** of all 1098 patch sites:
   - version values / `getLocalVersion` constants in `TLSRecordProtocol` and
     `TLS10Connection` (look for `16 01 03` and `0x0301` constants; beware
     unaligned/false matches);
   - `TLSHandshakeProtocol.finished` digest setup, seed lengths, offsets, and
     PRF construction;
   - `TLSPRF`/`TLSP_hash` PRF/P_hash code, especially calls to MD5/SHA1 digest
     classes and the first xor/PRF call to disable/replace.
2. **Identify classrefs and identifiers** in 342 data for
   `MD5Digest`, `SHA1Digest`, and `SHA256Digest` (or equivalent class) and
   determine how the 342 classref table/identifier encoding differs. Produce
   the safe patch to route digest objects to SHA-256.
3. **Write a reproducible patch script** that reads the logical 342 COD and
   writes a patched logical 342 COD (and optionally standalone patched
   code/data binaries), without changing file sizes or shifting offsets.
   Validate that every patch offset matches an expected original byte pattern
   before applying it.
4. **Produce a report** listing every patch offset, original bytes, patched
   bytes, what it changes, and confidence/assumptions. Flag any 342-specific
   differences that may need a second pass (e.g. different instructions,
   branch offsets, register/fixup handling).
5. Optional if time: identify the exact code/data edits needed for **SNI**
   (`server_name` extension) in the 342 ClientHello path and note where free
   space/bytes exist. Do not attempt ECDHE/GCM unless you find existing suite
   classes.

## Deliverables (full paths)

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/TLS342_PATCH_PLAN.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/build_tls12_342.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/patch_report.json`
- optionally `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/TLS342_SNI_NOTES.md`

Do not modify `/tmp/opencode/web/reentry.html`, the test server, or any live
device state. Report unresolved points clearly rather than guessing.
