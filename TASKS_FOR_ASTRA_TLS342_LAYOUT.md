# Offline data-layout task for Astra — 342 net_rim_crypto-10 logical image and relocation map

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

Scope: **offline read-only review of local firmware files**. Do not access USB
devices, the network, or a live system. Do not modify anything outside
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/`.
Use neutral terminology: "container layout", "module image mapping",
"relocation table review", "compatibility mapping", "data snapshot".

## Inputs (full paths)

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/chevka_extract/chevka_payload.bin`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/extract_342_tls.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/layout_342.json`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_logical.cod`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_code.bin`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_data.bin`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/cod_editor.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/src/net/rim/tools/compiler/codfile/`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/src/net/rim/tools/compiler/vm/`
- `/tmp/opencode/web/beacons.log` (optional local prior run logs containing
  S172/S176 output snippets; treat as read-only data).

## Background

`net_rim_crypto-10` for OS 7.1.0.342 is stored in the raw autoloader payload
at:
- raw code start: payload offset `0xb966b08`
- raw data start: payload offset `0xe16ce6c`

Runtime memory observations show that the module image the VM uses is a
**compacted logical image**, not the raw payload byte stream:
- the raw code has an interleaved `0x1000`-byte block at raw code offset
  `0x0e6f` which is not part of the logical code; logical code size is `0xd108`.
- the raw data has a `0x3000`-byte block at raw data offset `0x0b0c` which is
  not present in runtime memory; logical data size is `0x5fac`.
- the runtime data-section base was observed at `marker - 0xd8c`, where the
  `TLS:->F` string marker is at logical data offset `0x0d8c` (raw `0x3d8c`).
- the first `0x380` bytes after the runtime data header matched the raw logical
  data header/body byte-for-byte; runtime memory around the marker matched the
  logical data exactly except for small loader-clobbered slots.

We need a reliable offline layout/relocation model so a live memory scan can
find the loaded code and map memory bytes back to logical code offsets.

## Tasks

1. **Verify the logical extraction**
   - Reproduce code/data extraction from `chevka_payload.bin` using the known
     offsets and splice points.
   - Check whether the `0x1000` code block and `0x3000` data block look like
     foreign/interleaved blocks (record their contents/entropy/strings) and
     whether there are any *additional* omitted blocks or alignment rules.
   - Confirm SHA-256 hashes of the logical files.

2. **Parse the 342 COD structures**
   - Parse class definitions, routine tables, classrefs, type tables, and
     fixup tables from the logical data section.
   - Produce a mapping from class/method name to logical code offset where
     possible. At minimum enumerate `TLSHandshakeProtocol`, `TLSPRF`,
     `TLSP_hash`, `TLSRecordProtocol`, and `TLS10Connection`.
   - Document why certain type/classref entries are unrelocated/different in
     this 342 build compared with the 1098 reference.

3. **Build a relocation model**
   - Explain how routine/static/virtual/class/field fixups update code
     operands and how runtime data layout relates to the raw logical image.
   - Produce a tool that can:
     a. extract logical code/data from the payload;
     b. list class/method code offsets;
     c. given a code offset, list fixup-table records that target it;
     d. emit a predicted *runtime-relocated* byte representation where
        possible, or at least identify the longest runs of unchanged bytes;
     e. give raw-data-offset <-> logical-data-offset <-> runtime-data-memory
        offset translations (including the `0x3000` omission).
   - The tool should be safe/read-only and must only write outputs under
     `astra_out_js/` if invoked with an output option.

4. **Locate module code mapping clues in the firmware container**
   - Search the 342 payload / module metadata for the descriptor or loader
     logic that maps this module’s code and data sections.
   - Report any pointers/offsets that could reveal where the live code copy
     is allocated (e.g., module descriptor fields, section sizes, a base
     address relationship, or block-chain rules).
   - If no direct pointer is found, report the search scope and negative result
     clearly.

## Deliverables (full paths)

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/TLS342_LAYOUT_REVIEW.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/tls342_layout_tool.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/tls342_layout_report.json`

Do not modify the `tls342/` inputs, `/tmp/opencode/web/`, or any live device
state. Keep the review factual and concise.
