# Offline Firmware Image & Protocol Documentation — Task Brief for Astra 6.3

Date: 2026-12-19 23:25 UTC
Project root: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

## Scope and rules

Please do **offline static analysis only** on the existing files listed below
(read-only). Do not access USB devices or the network, and do not modify any
device or firmware file. The goal is documentation/interoperability: we need
clear maps of legacy BlackBerry 9900 firmware container fields and of the
serial recovery/debug protocol used by the companion utility, so that old
images, logs and captures can be interpreted consistently.

Preferred terminology in deliverables: "image container", "metadata table",
"diagnostic read command", "response encoding", "compatibility mapping".
No instructions for modifying the handset are needed.

Tools available: `python3` with `capstone` 5.0.7 (ARM) and PyCryptodome.
All addresses below are virtual addresses unless noted. Work through each task
and write results under:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out/`

---

## Task 1 — Map the firmware container metadata (highest priority)

Inputs:
- `.../bb9900hack/chevka_extract/chevka_payload.bin` — 288,895,600 bytes.
  Linear ARM image starts at file offset `0xC`; mapping used in our notes:
  `VA = 0x40000000 + file_offset - 0xC`.
- `.../bb9900hack/firmware/UMTS/rim0x07001204.sfi` — 69,103,172 bytes,
  same image family with a 0x14-byte wrapper (file offset `0x14` = ARM start).

Questions to answer with tables and hex offsets:
1. Header block around payload offset `0x2A0..0x2E0`:
   - 342 version string at `0x2A0` = "5.1.0.276"; 1098 SFI version at
     `0x2A8` = "5.1.0.705".
   - 342 has four u16 at payload `0x2AC`: `0x0042, 0x0017, 0x019A, 0x000C`;
     1098 SFI has at SFI `0x2B4`: `0x0045, 0x0017, 0x01A6, 0x0008`.
     What do these four fields most likely represent? Compare with surrounding
     fields and known file sizes/table sizes.
   - 342 pointer words at payload `0x2B4, 0x2B8, 0x2BC` are
     `0x005C46D8, 0x005C4710, 0x005C4730`.
     1098 SFI pointer words at `0x2BC, 0x2C0, 0x2C4` are
     `0x005C4798, 0x005C47D0, 0x005C47F0`.
     Note the 0xC0-byte shift between versions.
2. Characterise the data structures at those three pointer targets:
   - `0x5C46D8` / `0x5C4710` / `0x5C4730` in the 342 payload
   - equivalent 1098 offsets `0x5C4798` / `0x5C47D0` / `0x5C47F0`.
   Determine exact start, end, alignment and record layout (entry size,
   fields, likely meaning, relationship between the three structures).
   Identify any block/segment descriptors, hash-like tables, or text records.
   Sanity-check entry counts against the four header u16 counts if possible.
3. List any obviously identifiable neighbouring structures (0x100 bytes
   before/after) and note whether the 342 and 1098 regions are structurally
   identical.

Deliverable: `astra_out/SFI_METADATA_MAP.md` plus a small parser script
`astra_out/sfi_map.py` that prints the header fields and parses the three
structures for either input file.

---

## Task 2 — Document the diagnostic read command response encoding

Input:
- `.../bb9900hack/LDRAppend_full.bin` — 180,784 bytes, ARM code loaded at
  physical base `0x40000000` (so file offset = VA - 0x40000000).

Context from our notes:
- The utility protocol dispatcher is around `0x400112CC..0x400114F8`.
- Command byte `0xE4` and `0xE5` are handled by the function at `0x40001EF4`
  (case `0xE4` at `0x40001F28`; case `0xE5`/default path starts `0x40002080`).
- `0xE4` calls `0x40003850` -> `0x40003638`, operating on a state structure at
  `0x40048874` (size ~0xAF0). It fills buffers via `0x40004158` ->
  `0x4000426C` -> `0x40020408` (an RC4-style generator context in an object
  around `0x40049468`, magic `0xED919D92`), initialises an AES-like context
  at state+`0x64` (`0x4001E9E8`) and a hash context at state+`0x294`
  (`0x4001F984`), then returns 48 bytes: `0x30` length prefix in the outer
  reply followed by 16 bytes copied from state+`0x20` and 32 bytes passed
  through `0x40003504` from state+`0x30`.
- `0xE5` params are u32 `addr` and u32 `size`; the handler reads pages via
  `0x40012C1C` (`PageReadEx`) into `0x40036180`, copies to `0x40032180`,
  transforms with `0x40003864` (which calls `0x40003504` and `0x4001F9B0` on
  context+`0x294`), and replies command `0xE9` with `[u32 size][data]`.

Questions:
1. Produce a clear call/data-flow diagram (text) of the E4/E5 handlers with
   exact fields read/written in the `0x40048874` state structure. Explain
   every accessed offset (`+0x50`, `+0x60`, `+0x64`, `+0x294`, `+0x3E0`,
   `+0x3E4`, `+0xAEC`, etc.).
2. Document the actual response encoding applied by `0x40003504` /
   `0x4001EA3C` (block cipher mode, where key/IV live, whether the E4 reply
   contains enough public information for a host tool to recover the bytes
   returned by E5, and whether the RC4 generator state is seeded with a
   device-constant or a fresh value). If the returned bytes are recoverable
   by a documented host-side calculation without secret material, write the
   decoding routine in Python (`astra_out/decode_e5.py`). If recovery depends
   on state not present in the command replies, explain precisely what state
   is missing — a negative result documented clearly is still valuable.
3. Document the range-check helper `0x4001E3F4`: input register/stack args,
   the table at `0x4010BC6C`, the count at `0x40031108+4`, the meaning of the
   compared quantities (base/limit, units), and why addresses such as
   `0x10000` are accepted while `0x0` and `0x20000` return the error code 3.

Deliverable: `astra_out/DIAG_READ_PROTOCOL.md` (+ optional scripts).

---

## Task 3 — CRC block oracle reference implementation

Inputs (from our device session):
- `/tmp/opencode/dc_blocks_342.json` — per-block reply from command `0xDC`.
- `/tmp/opencode/dc_prefix100.json` — cumulative replies for start block
  0x100 with count 1..121.
- `.../bb9900hack/chevka_extract/chevka_payload.bin` as raw block data
  source: block N content = payload offset `0xC + (N-0x179)*0x10000`,
  64 KB per block.

What we established:
- Reply payload 4 bytes is CRC-32 (reflected table poly 0xEDB88320), initial
  value = `aux` argument (we used 0), **no final XOR**, serialised
  little-endian, computed over the 64 KB block bytes.
- Blocks in 0x179..0x198: DC equals this CRC; blocks 0x179/0x191/0x193 in our
  scan reflected the modified image currently on the device.

Deliverable:
- `astra_out/dc_oracle.py`: CLI that (a) computes the oracle value for a block
  range from a raw 64 KB block file, (b) reproduces the per-block CRC values
  from the prefix JSON for 0x100..0x178, and (c) emits a compact CSV/JSON of
  expected stock values for blocks 0x179..0x198 from `chevka_payload.bin`.
- `astra_out/DC_ORACLE_NOTES.md`: formula, test vectors (include block 0x17a
  expected `a8d59e38`, block 0x14a derived `8734129f`, 0x14b `a2b001b1`,
  0x178 `0d4a3d00`), and assumptions.

---

## Task 4 — Factory package image map (optional / lower priority)

Input: `/tmp/opencode/mfi_payload.bin` — 53,668,808 bytes, decompressed from
a factory utility package. First 12 bytes header then ARM vectors at 0xC
(comparable layout to the 342 payload but smaller).

Ask:
- List printable version/build strings and section-like boundaries (where
  code regions, string tables, and large data regions begin/end).
- Compare its header bytes/fields at offsets 0x290..0x2E0 with the 342 and
  1098 images from Task 1; document any structural differences.
- Produce a high-level map (`astra_out/FACTORY_IMAGE_MAP.md`). No code
  execution, no device interaction.

---

## Output checklist

When done, leave under
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out/`:
- `SFI_METADATA_MAP.md`
- `sfi_map.py`
- `DIAG_READ_PROTOCOL.md`
- `decode_e5.py` (if applicable)
- `dc_oracle.py`
- `DC_ORACLE_NOTES.md`
- `FACTORY_IMAGE_MAP.md`

Use neutral, factual language and cite exact file offsets, hex bytes, and
function addresses. If any task cannot be completed from the static files,
state the blocker and the evidence.
