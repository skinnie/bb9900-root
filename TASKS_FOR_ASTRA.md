# Offline data-review task for Astra

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

This is a narrow, read-only offline review of local files we own. Do not access
USB devices, the network, or any live system. Do not modify files outside
`astra_out_js/`. Use neutral wording such as "record layout", "table check",
"compatibility review", and "data snapshot".

## Inputs (local files only)

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_original.bin`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_dump.bin`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/NATIVE_VFS_NVS_REVIEW.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/KERNEL_RW_ROOT_PROGRESS.md`

## Task 1 — Verify the local configuration-record layout

Read the two local binary snapshots and compare their header and record layout
with the 28-byte header description and variable record description in
`astra_out_js/NATIVE_VFS_NVS_REVIEW.md`.

Report:

1. The exact header field values observed in each file (cookie/value, length,
   checksum field, reserved bytes).
2. Whether the checksum field matches the documented computation over the data
   region.
3. For each record in the data region: tag, length, and hex bytes (truncate very
   long records to the first 64 bytes but report the full length).
4. Any ambiguity in record framing (even-length padding, trailing bytes, nested
   or structured records).

## Task 2 — Small standalone parser

Create a small standalone Python 3 script:

`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/astra_record_parser.py`

It should take one file path as an argument, parse only the local files above,
and print the parsed header and records. It must not access the network, USB
devices, or write to any input file.

## Task 3 — String hash check

For the strings `media/mmc`, `sys/media/mmc`, and `tmp/mmc12`, verify whether the
ELF-style hash function `h=(h<<4)+c; g=h&0xf0000000; if(g) h^=g>>24; h&=~g`
produces `0x0af43183`, `0x01f641f3`, and `0x03644d02` respectively. Include a
short explanation and the computed values.

## Deliverables

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/ASTRA_RECORD_REVIEW.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/astra_record_parser.py`
