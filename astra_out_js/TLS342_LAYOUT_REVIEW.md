# TLS342 layout & relocation review — `net_rim_crypto-10`, OS 7.1.0.342

Offline, read-only analysis of local firmware files. No device, network, or
live state was touched. Nothing outside `astra_out_js/` was modified; the
`tls342/` inputs and the chevka payload were read only.

Deliverables produced alongside this note:

- `astra_out_js/tls342_layout_tool.py` — the layout/relocation tool (Tasks 3a–e).
- `astra_out_js/tls342_layout_report.json` — the machine-readable layout map.

All numeric claims below are reproduced by the tool from
`chevka_extract/chevka_payload.bin` and were cross-checked by running the
project's `coddec` (`gmaps-bb/tools/coddec`, main class
`net.rim.tools.a.coddec`) on a rebuilt `.cod`.

---

## 0. Headline correction to the working model

The single most important result is a **coordinate-space asymmetry** between
the two "gaps", which the earlier `extract_342_tls.py` model blurred:

| | code `0x1000` block @ logical `0x0e6f` | data `0x3000` block @ raw `0x0b0c` |
|---|---|---|
| Counted in the on-flash descriptor size? | **No** (`codeSize = 0xd108`) | **Yes** (`dataSize = 0x8fac`) |
| Entropy (bits/byte) | 1.015 (87.5 % `0xFF`) | 6.564 (string/identifier-rich) |
| Nature | genuine **foreign/interleaved** flash block | genuine **DataBytes** content of the module |
| Present in runtime RAM? | no | no (per prior S172/S176 observation) |
| Needed to parse the `.cod` offline? | no | **yes** |

Consequences:

- **Code offsets** stored in class defs, routine tables and fixup tables are
  **logical** (gap-removed) offsets — identical to `code.bin` and to the
  runtime code image. No translation is needed to use them against `code.bin`.
- **Data offsets** (class-def table, classref/identifier/typelist/fixup
  offsets) are **raw** (gap-included) offsets into the `0x8fac`-byte file data
  section. They are **not** valid in the gap-removed `data.bin`.
- Therefore `net_rim_crypto-10_342_logical.cod` (header + gap-removed code +
  gap-removed data) is **not a parseable `.cod`**: its internal pointers are
  raw-data offsets but its bytes are the gap-removed image, so `coddec` faults
  on the very first class def (`ClassDefLocal.read` → identifier offset
  `0xd407`, out of range). It is only valid as a *byte-window that matches
  runtime RAM*, not as a container. To disassemble the module offline, parse
  the **raw** image (gap included), which is what the tool does internally.

---

## 1. Verifying the logical extraction

Reproduced with `tls342_layout_tool.py verify`.

- Logical code: `0xd108` (53 512) bytes,
  SHA-256 `367283cb1b517c65f267a0ebb554d4776e57d74a8cecbda70703b1e190ccc096` ✔
- Logical data: `0x5fac` (24 492) bytes,
  SHA-256 `9edd22de5530ad08d0b8547c6861abd956ecf98e978cafac155adbdc14879ee8` ✔

Both match the bytes committed under `tls342/`.

### The two blocks

- **Code `0x1000` @ logical `0x0e6f`** — entropy 1.015, `0xFF`-padded tail
  (`…ffffffffffffffff`), header `20 7a da 02 02 00 1c 0f 00 ff ef 03 …`. This is
  not ARM/bytecode; it is a low-entropy control/pad block interleaved into the
  flash code stream and **excluded from `codeSize`**. Splicing it out is
  correct. The leading word `7a da` also appears just before the data section
  (`data_start-0x0e`: `…7ada ffff 5a02…`), suggesting a recurring
  inter-section flash separator rather than module content.
- **Data `0x3000` @ raw `0x0b0c`** — entropy 6.564, `0` × `0xFF` padding,
  349 ASCII runs incl. encoded identifiers and literals (`…SSL: Ser…` at its
  tail). This block **is** part of the module's DataBytes (it is inside
  `dataSize = 0x8fac` and holds identifier strings `coddec` dereferences). It
  is dropped from the *runtime* image only because the identifier/string table
  is link-time metadata the VM does not need once code is relocated — not
  because it is foreign. The `'TLS:->F'` marker sits just past it at raw
  `0x3d8c` / logical `0x0d8c`.

No *additional* omitted blocks were found: with these two splices the logical
sizes are exact (`len(code) == 0xd108`, `len(data) == 0x5fac`) and the
descriptor sizes agree (below). The only alignment rule in play is 2-byte
alignment of fixup-table entries (handled by the tool).

---

## 2. The 342 COD structures

Parsed by the tool directly from the raw data section; names decoded with the
`IdDecoding.decodeChars` table (`coddec vm/IdDecoding.java`).

- Format: codfile `version = 0x4f` (79); DataSection format `VERSION = 6`
  (printed by coddec), **aliases mode** — so mini-header slot `+28`
  (`classDataFixups`) holds an unrelated value (`0x00ea` here) and the routine
  fixup trio uses the 4-u16 `AdvancedMemberRef` header.
- `numClassDefs = 49`; class-def pointer table at data `+52` (raw file offset
  `0xd168` in the rebuilt `.cod`).
- Mini-header (raw data offsets): `initStaticData 0x441a`, `typeLists 0x571f`,
  `interfaceRefs 0x6832`, `classRefs 0x6a3a`, `routineFixups 0x6f6a`,
  `staticRoutineFixups 0x74f4`, `virtualRoutineFixups 0x7a20`,
  `classCodeFixups 0x8898`, `fieldsFixups 0x8ccc`, `staticFieldsFixups 0x8f0e`,
  `moduleOrNative 0x8faa`.

Class-def body layout (confirmed against `ClassDefLocal.read`): `+0` pkg-name
ident, `+2` class-name ident, `+18` codestart, `+20` codeend, `+22` attributes,
`+24/26/28` virtual/non-virtual/static routine-table offsets (class-def
relative), `+30` field defs. Routine-table entries are u16 **logical** code
offsets; a routine's name is the identifier at `code_off-3` (9-byte header, if
byte `code_off-5 > 1`) or `code_off-14` (14-byte header).

### Required classes (name → logical code offset)

Full per-method tables for all 49 classes are in
`tls342_layout_report.json → classes`. The requested five:

| ord | class | codestart | codeend | selected methods (logical code offset) |
|----:|-------|-----------|---------|-----------------------------------------|
| 24 | `TLS10Connection` | `0x6823` | `0x6bbd` | `close 0x682c`, `openDataInputStream 0x6876`, `getSecurityInfo 0x6940`, `isConnectionEstablished 0x6a6b`, `setSocketOptionEx 0x6ace`, `<init> 0x6b36/0x6b91/0x6bb3` |
| 29 | `TLSHandshakeProtocol` | `0x8156` | `0x886e` | `clientKeyExchange 0x816c`, `clientCertificateVerify 0x821c`, `finished 0x836d`, `generateKeyMaterial 0x851e`, `generateMasterSecret 0x8768`, `getCipherSuites 0x87ec`, `getRawCipherSuites 0x882a`, `getLocalVersion 0x8839`, `<init> 0x884a` |
| 30 | `TLSPRF` | `0x886e` | `0x89db` | `getAlgorithm 0x8877`, `getBytes 0x8885/0x88a0/0x88bf`, `xorBytes 0x88fd/0x891c`, `getAvailable 0x8953`, `getMaxAvailable 0x8961`, `<init> 0x8974` |
| 31 | `TLSP_hash` | `0x89db` | `0x8be3` | `getAlgorithm 0x89e4`, `getBytes 0x89f2/0x8a0d/0x8a2c`, `xorBytes 0x8a6a/0x8a8d`, `getAvailable 0x8b47`, `getMaxAvailable 0x8b55`, `<init> 0x8b68` |
| 32 | `TLSRecordProtocol` | `0x8be3` | `0x8ce8` | `macHeader 0x8bf1`, `getProtocol 0x8c34`, `getKeyExchangeAlgorithm 0x8c42`, `getLocalVersion 0x8c61`, `createNewHandshakeProtocol 0x8c6d`, `<init> 0x8c87` |

This reproduces `layout_342.json` exactly: `TLSHandshakeProtocol` codestart
`0x8156`, `finished` at `0x836d`, and `class29_routine_offsets =
[0x816c, 0x821c, 0x836d, 0x851e, 0x8768, 0x87ec, 0x882a, 0x8839, 0x884a]`.

### Why some type/classref entries differ from the 1098 reference

Running `coddec` on the raw image resolves all 166 classref names cleanly
(`TLS10Connection`, `SSLPRF`, `TLSP_hash`, `WTLSPRF`, …) but then **faults in
`TypeLists.read` / `TypeItem.read`** with `findClassDef` index `16 >= 15`: a
type-list entry references a class-def ordinal that does not exist in the
module graph when the module is parsed **in isolation**. In the 1098 reference
the module is resolved inside its full container, so those foreign class-def
ordinals resolve against sibling modules; standalone they are "unrelocated"
dangling ordinals. This is a parsing-context artifact, not corruption — the
class defs, routine tables and the three routine-fixup tables all parse fully
(the tool does not depend on type-list resolution for the name→offset map).

---

## 3. The relocation model (and the tool)

### How fixups update code operands

Three member-fixup tables patch **code** operands with resolved member
addresses at load time:

- `routineFixups` (78 entries) — non-virtual/static call targets.
- `staticRoutineFixups` (71 entries) — static-call/static-field style targets.
- `virtualRoutineFixups` (211 entries) — virtual dispatch sites.

Each entry (aliases/Version-6 layout) is `AdvancedMemberRef` = 4 × u16
`<classref, name, typeList, advTypeList>`, then a uvarint `extent` and `extent`
bytes of a little-endian varint **delta chain**. The running sum of the deltas
yields the list of **logical code offsets** where that member is wired in
(`FixupTableEntry.read`; `_aaBIaV` writes the member bytes at each offset;
`_aafvV` maps each offset back to its containing routine via `Module.find`).
Across the three tables there are **1 749 distinct code patch sites**.
All decoded targets lie within `codeSize` (`< 0xd108`), which validates the
parse.

Field/class/virtual-class fixups (`fieldsFixups`, `staticFieldsFixups`,
`classCodeFixups`) follow the same container shape but patch field slots /
class-structure references; the tool focuses the "targets" query on the three
routine tables, which are the ones that rewrite executable operands.

Static/data layout: the runtime data section is the **gap-removed** image
mapped at a loader-chosen base. The first `0x380` bytes after the data header
and the bytes around the `'TLS:->F'` marker were previously observed to match
the logical data byte-for-byte except for a few loader-clobbered slots, i.e.
the data section is **copied, not relocated** apart from those slots; the only
"relocation" of data is the base address itself.

### The tool — `tls342_layout_tool.py`

Read-only; writes only when `report --out <path under astra_out_js/>` is given.

- `verify` — (3a) re-extract, hash, and characterise both blocks.
- `classes [names…]` — (3b) list class/method logical code offsets.
- `fixups --code-offset 0xXXXX` — (3c) list fixup records whose delta chain
  targets that code offset (e.g. `0x8490` → `Arrays.equals` static fixup).
- `runs [--patch-width N --top K]` — (3d) longest runs of code **not** touched
  by any fixup site = a lower bound on bytes identical between file and
  runtime code. Largest run at pw=4: logical `[0x50ff, 0x5417)` (792 bytes).
  (A full predicted runtime image can't be emitted without the system-wide
  symbol addresses the loader supplies; the unchanged-run map is the
  achievable part and is exact given the patch-width bound.)
- `xlate` — (3e) the three-way translation:
  - data raw↔logical: `logical = raw` for `raw < 0x0b0c`, else
    `raw − 0x3000` (raw ≥ `0x3b0c`); the `[0x0b0c, 0x3b0c)` block has no
    logical image.
  - data logical→runtime: `addr = runtime_base + logical`,
    `runtime_base = marker_addr − 0x0d8c`.
  - code raw↔logical: `logical = raw` for `raw < 0x0e6f`, else `raw − 0x1000`.
  - e.g. marker: raw `0x3d8c` → logical `0x0d8c` → (base `0xe10d5000`)
    runtime `0xe10d5d8c`.

---

## 4. Module-mapping clues in the container (Task 4)

**Positive — the on-flash module descriptor was located.** A valid RIM `.cod`
header sits at payload offset **`0xb966adc`** (44 bytes, immediately before the
code section at `0xb966b08`):

| field | value | meaning |
|---|---|---|
| `flashId` | `0xffffc0de` | RIM `.cod` magic |
| `timeStamp` | `0x4f5bee76` | matches the extract's timestamp |
| `maxTypeListSize` | `0x001f` | |
| `data_section` | `0x13b8` | module id/ordinal (not a RAM pointer) |
| `module_info` | `0x13b7` | module id/ordinal (not a RAM pointer) |
| `version` | `0x004f` | codfile version 79 |
| **`codeSize`** | **`0xd108`** | logical code size (gap excluded) |
| **`dataSize`** | **`0x8fac`** | raw data size (gap **included**) |
| `flags` | `0x004d` | |

This descriptor is authoritative for the whole model: it confirms the code/data
section geometry, the gap asymmetry (§0), and the splice points. Given a live
scan, the loaded code copy can be recognised by matching one of the long
fixup-free runs from `runs` (e.g. the 792-byte run at logical `0x50ff`) against
memory, then anchoring code offset 0 relative to it.

**Negative — no live allocation base in the payload.** `data_section`/
`module_info` are module identifiers, not addresses, and the chevka payload is
an autoloader flash image, not a RAM snapshot, so it contains no pointer to
where the VM later allocates this module's code/data. The runtime base must
come from a live scan. The prior S172 beacon run corroborates the orders of
magnitude (runtime data buffers `V=0xe10d5000`, `DBUF=0xe10d1008`; an `S172_*`
word `0x0000815a` sits right beside `TLSHandshakeProtocol.codestart 0x8156`),
but those addresses are session/spray-specific and are not derivable offline.

---

## Reproduce

```
cd /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack
python3 -I astra_out_js/tls342_layout_tool.py verify
python3 -I astra_out_js/tls342_layout_tool.py classes TLSHandshakeProtocol
python3 -I astra_out_js/tls342_layout_tool.py fixups --code-offset 0x8490
python3 -I astra_out_js/tls342_layout_tool.py xlate --data-raw 0x3d8c --runtime-base 0xe10d5000
python3 -I astra_out_js/tls342_layout_tool.py report --out astra_out_js/tls342_layout_report.json
```

Cross-check with coddec (raw image parses classrefs/members; faults later in
type-list resolution as described in §2):

```
java -cp /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/build \
     net.rim.tools.a.coddec <rebuilt-raw>.cod
```
