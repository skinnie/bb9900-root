# Local Configuration Snapshot Parse and Hash Check

Parse results for `nvs_original.bin` and `nvs_dump.bin`, ELF hash
verification, and standalone parser reference.

---

## 1. `nvs_original.bin` — Full Parse

**File:** 732 bytes (0x2dc)
**Format:** Device-info record (non-NVFF serialization)

The file does NOT start with the NVFF cookie `0xa01b5001`. It uses a
different serialization format, likely extracted via DFTP or the debug
channel rather than a raw NVFF flash dump.

### Header (0x00-0x07)

| Field | Value | Notes |
|-------|-------|-------|
| Tag | 0x19 | Record type identifier |
| Flags | 0x00 | No flags set |
| Subtype | 0x0006 | Config subtype |
| Length | 0x2dc (732) | Matches total file size exactly |

### Device Info (0x08-0x7f)

| Field | Offset | Value |
|-------|--------|-------|
| Version bytes | 0x08-0x0f | `13 00 17 05 04 12 00 07` |
| Device name | 0x10-0x4f | `"RIM BlackBerry Device"` (NUL-padded to 64 bytes) |
| Agent | 0x50-0x5f | `"ec_agent"` (NUL-padded to 16 bytes) |
| Build date | 0x60-0x6f | `"Jul  7 2011"` (NUL-padded to 16 bytes) |
| Build time | 0x70-0x7f | `"14:26:50"` (NUL-padded to 16 bytes) |

The build date matches the BBOS 7.1.0 era. The agent `ec_agent`
(engineering config agent) was the builder.

### Config Block Header (0x80-0xb3)

| Offset | Value (LE) | Interpretation |
|--------|-----------|----------------|
| 0x80 | 0xffff0100 | Sentinel + format version 1 |
| 0x84 | 0x0000000d (13) | Tag-value entry count |
| 0x88 | 0x00000000 | Reserved |
| 0x8c | 0x000000b4 | Offset to tag-value table |
| 0x90 | 0x00000014 (20) | Size of tag-value table region |
| 0x94 | 0x000000dc (220) | Offset to variable records |
| 0x98 | 0x00000080 (128) | Offset to this header (self-reference) |
| 0x9c | 0x00000010 | Alignment or capability flags |
| 0xa0 | 0x80014074 | Hardware config base / bitfield |
| 0xa4 | 0x00020000 | Flash page size (128 KB) |
| 0xa8 | 0x00000000 | Reserved |
| 0xac | 0x00400001 | Capability flags |
| 0xb0 | 0x00000000 | Reserved |

### Tag-Value Table (0xb4-0xd1)

11 compact entries (1-byte tag + 1-byte value):

| # | Tag | Value | Interpretation |
|---|-----|-------|----------------|
| 1 | 0x01 | 0x13 (19) | Config version |
| 2 | 0x02 | 0xa6 (166) | Radio/AMSS module ID |
| 3 | 0x03 | 0x02 | Platform type (MSM7x30 dual-core) |
| 4 | 0x04 | 0x09 | FS type (FAT + eMMC) |
| 5 | 0x07 | 0x01 | NFC present |
| 6 | 0x0b | 0x01 | GPU present |
| 7 | 0x3b | 0x02 | eMMC partition count |
| 8 | 0x41 | 0x01 | USB MUX support |
| 9 | 0x43 | 0x06 | Display driver ID |
| 10 | 0x49 | 0x05 | Touchscreen type |
| 11 | 0x51 | 0x01 | Camera present |

**Terminator:** 0xff at offset 0xd0

### Padding and Checksum (0xd2-0xdb)

| Offset | Value | Notes |
|--------|-------|-------|
| 0xd2-0xd7 | all 0xff | Padding (erased flash) |
| 0xd8-0xdb | 0xffffffff | Checksum field (uninitialized / erased) |

CRC-32 (reflected poly 0xedb88320) tested over several regions:
none matches 0xffffffff. The checksum field appears to be in its
erased state, suggesting this record was extracted before finalization
or the CRC covers the outer NVFF container.

### Variable-Length Records (0xe0-0x1b7)

Property records with 2-byte or 4-byte headers, using handles matching
the in-memory property key table from `proptable_stage115.txt`.

**Record listing (LE word interpretation):**

```
0xe0: Header: tag=0x19, count=0x0001
0xe4: Property 0x0c1d = 0x00000000
0xec: Separator 0xffff0100
0xf0: Property 0x0c2b, type=3, value=0x00000000, flags=0x00000007
0xfc: Property 0x0c31, type=3, value=0x00000008
0x104: Separator 0xffff0100
0x108: Property 0x0c18, value=0x00000000, flags=0x00000007
0x114: Property 0x0832, value=0x00000008
0x11c: Property 0x0c1e, value=0x00000009, aux=0x00000048
0x128: Property 0x0c21, value=0x00000049
0x130: Property 0x200c(?) — unclear boundary
0x138-0x148: Properties 0x360c, 0x1908, 0x1a08
0x150-0x168: Properties with 0x0720/0x0820 addresses
0x16c: Separator 0xffff0100
0x170: Property 0x250c, value=0x00000008
0x178-0x188: Properties 0x260c (two entries, different subtypes)
0x18c-0x1b0: Properties 0x230c (three entries with range masks)
    0x230c: 0x00000000, mask 0x0fffffff
    0x230c: 0x00000020, mask 0x2fffffff
    0x230c: 0x00000040, mask 0x4fffffff
0x1b4: Property 0x0908, value 0xea10f740
```

The 0x230c entries with range masks suggest memory-region configuration
(base/limit pairs with region-ID bits in the high nibble).

**After 0x1b8:** All 0xff to end of file (292 bytes of erased space).

---

## 2. `nvs_dump.bin` — Parse

**File:** 4 bytes
**Content:** `46 4f 52 4d` = ASCII `"FORM"`

This is the IFF/AIFF magic word only. The dump is truncated or failed.
No useful NVS data can be extracted.

---

## 3. NVFF Header Format Reference

For reference, the NVFF flash format (from `NATIVE_VFS_NVS_REVIEW.md`
static analysis of the `NvStore_ValidateHeader` function at payload
0x2498bc):

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Cookie: `0xa01b5001` |
| 0x04 | 4 | Data length (even, max 0x3FFE4) |
| 0x08 | 4 | CRC-32 of data region (seed 0xFFFFFFFF, poly 0xEDB88320) |
| 0x0c | 16 | Reserved/metadata |
| 0x1c+ | var | NV data payload (may be encrypted per RIM_ENCRYPT_NV_RECORDS) |

The `nvs_original.bin` file does NOT use this format. It is a higher-level
serialization that may be one of the records stored inside an NVFF container.

---

## 4. ELF Hash Verification

Standard SysV ELF hash algorithm, as used by the BBOS VFS path-record
cache for path-name lookup:

```python
def elf_hash(name):
    h = 0
    for c in name:
        h = ((h << 4) + ord(c)) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h
```

| Path name | Computed hash | Expected hash | Status |
|-----------|-------------|---------------|--------|
| `media/mmc` | `0x0af43183` | `0x0af43183` | **MATCH** |
| `sys/media/mmc` | `0x01f641f3` | `0x01f641f3` | **MATCH** |
| `tmp/mmc12` | `0x03644d02` | `0x03644d02` | **MATCH** |

All three hashes verify correctly.

---

## 5. Parser

A standalone Python 3 parser is provided at:

```
astra_out_js/astra_record_parser.py
```

Usage:
```
python3 -I astra_record_parser.py [nvs_original.bin] [nvs_dump.bin]
```

The parser:
- Detects NVFF format (cookie 0xa01b5001) vs device-info format
- Parses the device-info header, config block, tag-value table, and
  variable-length records
- Computes CRC-32 (reflected poly) over candidate regions
- Verifies ELF hash values for the three VFS path names
- Handles truncated/minimal files gracefully

If called with no arguments, it looks for `nvs_original.bin` and
`nvs_dump.bin` in the project root directory.
