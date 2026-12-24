# Live NVS/Config Mapping — Record Layout Review

Offline static analysis of the live NVS cache dump from the BB 9900
(stock chevka 7.1.0.342 / OSBL 5.1.0.276). Sources:
`/tmp/opencode/web/beacons_stage111_success.log` (stage 111 NVS cache),
`/tmp/opencode/proptable_stage115.txt` (live property table),
`astra_out_js/CLAUDE_PERSISTENCE_SETTINGS.md` (nvs_original.bin),
`astra_out_js/ASTRA_RECORD_REVIEW.md` (NVS parser results),
`NOTES.md`.

---

## 1. NVFF Container Header

The live NVS cache (beacons S111_NVS0 through S111_NVS13) is in NVFF
format. Words are 32-bit ARM little-endian values displayed as hex in
beacons.

| Offset | Value (LE) | Interpretation |
|--------|------------|----------------|
| 0x000 | `0xa01b5001` | NVFF cookie (confirmed) |
| 0x004 | `0x00000344` | Data payload length = 836 bytes |
| 0x008 | `0xa5a5f4a7` | CRC-32 or integrity hash |
| 0x00c | `0xffffffff` | Reserved / erased |
| 0x010 | `0xffffffff` | Reserved / erased |
| 0x014 | `0xffffffff` | Reserved / erased |
| 0x018 | `0xffffffff` | Reserved / erased |

**Container structure:** 28-byte NVFF header (0x00-0x1b) followed by TLV
records starting at offset 0x1c. Total container = 28 + 836 = 864 bytes.

---

## 2. TLV Record Format

Each record: `{u16 LE tag, u16 LE data_length}` followed by `data_length`
bytes of data. Records are 2-byte aligned (odd-length data padded with 1
byte).

---

## 3. Complete Record Decode

25 records decoded from the live NVS cache dump:

### Cryptographic Material

| # | Offset | Tag | Length | Content |
|---|--------|-----|--------|---------|
| 1 | 0x01c | **0x24** | 32 | `4e99d096 268b2566 5b575739 9c19dd29 c38da31f 3324bb71 b8ee8d1c 3fd3fcaa` |
| 6 | 0x190 | **0x20** | 32 | `9b30540f af5d3faf ef20dd36 fb7ea223 b7c8eca3 ed50c153 ef121df7 847c9c6e` |
| 7 | 0x1b4 | **0x29** | 33 | 32-byte hash + 1 flag byte (0x47) |
| 11 | 0x1ee | **0x2a** | 20 | 20-byte value (SHA-1 sized) |
| 17 | 0x240 | **0x2b** | 32 | `e4cead6f 37630d99 7484250f 12d7d6f5 3d088c5d 911260cf e6922d1e 76ef7ad5` |
| 23 | 0x31c | **0x22** | 32 | `74bb3279 fd72093d f98c27ab 1bbe1100 1c5af079 901f61e2 b1206352 92e8c861` |

Five 32-byte tags (0x24, 0x20, 0x22, 0x29, 0x2b) and one 20-byte tag
(0x2a). These are likely SHA-256 and SHA-1 hashes or keys for firmware
integrity, device identity, or code-signing context.

### Hardware / Device Configuration

| # | Offset | Tag | Length | Value | Interpretation |
|---|--------|-----|--------|-------|----------------|
| 2 | 0x040 | **0x3c** | 304 | (see §4) | Structured hardware config block |
| 3 | 0x174 | **0x25** | 4 | 540,246 (0x83e56) | Flash offset or module count |
| 4 | 0x17c | **0x48** | 8 | [0x234a1e55, 0x1a2] | Timestamp / config pair |
| 5 | 0x188 | **0x49** | 4 | 0 | Input/touchscreen type |
| 8 | 0x1da | **0x01** | 4 | 32 (0x20) | Config version |
| 9 | 0x1e2 | **0x4b** | 4 | 0 | Unknown flag |
| 10 | 0x1ea | **0x04** | 0 | (empty) | Filesystem type (empty = default) |
| 12 | 0x206 | **0x07** | 32 | Structured: `01 08 00 00 01 a2 ...` + padding | NFC/radio config |
| 13 | 0x22a | **0x0a** | 2 | 265 (0x109) | Hardware revision or ID |
| 14 | 0x230 | **0x09** | 4 | 10 | eMMC partition/block config |
| 15 | 0x238 | **0x06** | 4 | 0 | Reserved/unused |
| 21 | 0x30c | **0x02** | 4 | 25,299,508 (0x1820a34) | Radio/AMSS module config |
| 22 | 0x314 | **0x26** | 4 | 428,599,959 (0x198bea97) | Unknown large value (hash?) |
| 24 | 0x340 | **0x30** | 4 | 5,305 (0x14b9) | Module count or flash page |
| 25 | 0x348 | **0x31** | 8 | [0xe035e, 0x0] | Flash extent or offset pair |

### Policy / Access Control

| # | Offset | Tag | Length | Content | Interpretation |
|---|--------|-----|--------|---------|----------------|
| 18 | 0x264 | **0x1a** | 73 | 8-byte hash + 65-byte table of {02,03,04,06} values | Permission/capability table A |
| 19 | 0x2b2 | **0x1b** | 73 | 8-byte hash + 65-byte table of {02,03,04} values | Permission/capability table B |
| 20 | 0x300 | **0x45** | 8 | [0xedf47c94, 0x394d844a] | Policy hash or key pair |

### Code-Signing Policy

| # | Offset | Tag | Length | Value | Interpretation |
|---|--------|-----|--------|-------|----------------|
| **26** | **0x354** | **0x32** | **8** | **[0x47cc11bc, 0x00000001]** | **Code-signing policy flag** |

**Tag 0x32 is the code-signing gate.** The first 4 bytes (`0x47cc11bc`)
appear to be a property key hash or magic. The second 4 bytes
(`0x00000001`) are the policy value: **1 = code signing ENABLED**.

From `NOTES.md`:
> Setting property 0x32 to 0 = signing bypass

The live NVS confirms this property exists with value 1 on this device.
However, as documented in `CLAUDE_PERSISTENCE_SETTINGS.md`, the actual
signing enforcement is hardware-fused on this platform — the hardware
register at the code-signing context struct (`0x4780463C + 0x70`) is the
authoritative gate. Whether writing tag 0x32 to 0 would override the
hardware fuse is unconfirmed.

---

## 4. Structured Record Tag 0x3c (304 bytes)

Tag 0x3c is the hardware configuration block. Its 304 bytes of data
(offsets relative to data start at 0x44):

### Integer configuration values (76 × u32 LE)

| Data offset | Value | Cross-ref to nvs_original.bin tag | Likely meaning |
|-------------|-------|-----------------------------------|----------------|
| +0x00 | 0 | | Reserved |
| +0x04 | 14 (0x0e) | | Config entry count |
| +0x08 | 739 (0x2e3) | | Build/version number |
| +0x0c | 0 | | Reserved |
| +0x10 | 72 (0x48) | tag 0x48 | Touchscreen param |
| +0x14 | 63 (0x3f) | | Display height param |
| +0x18 | 96 (0x60) | | Display width param |
| +0x1c | 72 (0x48) | | Key param |
| +0x20 | 0 | | Reserved |
| +0x24 | 4 | tag 0x04 | Filesystem type |
| +0x28 | 7 | tag 0x07 | NFC present |
| +0x2c-0x50 | all 0 | | Reserved block |
| +0x54 | 2 | | Platform type |
| +0x58 | 2 | | eMMC count |
| +0x5c | 2 | | Partition count |
| +0x60-0x74 | all 0 | | Reserved block |
| +0x78 | 0xb3 (179) | | Radio config A |
| +0x7c | 0xb3 (179) | | Radio config B |
| +0x80-0x98 | all 0 | | Reserved block |
| +0x9c | 3 | tag 0x03 | Platform type |
| +0xa0 | 0 | | Reserved |
| +0xa4 | 993 (0x3e1) | | Build config ID |
| +0xa8-0xac | 0 | | Reserved |
| +0xb0 | 1167 (0x48f) | | Flash config A |
| +0xb4 | 1572 (0x624) | | Flash config B |
| +0xb8 | 7 | | Config format |
| +0xbc | 0 | | Reserved |
| +0xc0 | 7 | | Duplicate of format |
| +0xc4 | 72 (0x48) | | Duplicate of param |
| +0xc8 | 2 | | Duplicate of count |
| +0xcc-0x100 | mostly 0 | | Reserved/sparse |
| +0x104 | 1 | | Flag A |
| +0x108 | 1 | | Flag B |
| +0x10c-0x120 | all 0 | | Reserved |
| +0x124 | 2 | | Mode |
| +0x128 | 1 | | Flag C |
| +0x12c | 0 | | Reserved |

This block consolidates the hardware configuration that in
`nvs_original.bin` appeared as separate tag-value pairs (tags 0x01-0x51).
Several values match: filesystem type 4, NFC present 7→1 (different
encoding), platform type 2/3, partition count 2.

---

## 5. Permission Tables (Tags 0x1a and 0x1b)

Both tags 0x1a and 0x1b are 73 bytes: an 8-byte prefix (likely a hash of
the table identity) followed by a 65-byte array of small integer values.

### Tag 0x1a — Table A
```
Prefix: 81f6cd20 236aa298
Values: c7 38 d2 4d f6 80 c0 31 aa 5e ca 10
        34 06 06 06 06 06 06 06 06 04 04 04
        06 04 04 04 04 04 04 04 04 04 04 04
        04 04 04 04 04 03 03 00 00 04 04 04
        04 03 00 00 04 04 04 04 04 04 04 04
        00 04 04 04
```

### Tag 0x1b — Table B
```
Prefix: 82c8 bbff 1b7c 3124
Values: 7a 99 78 b0 a2 0c cd 68 58 3b 22 ae
        34 03 03 03 03 03 03 03 03 04 02 02
        02 02 02 02 02 02 02 03 03 03 02 03
        03 03 03 03 00 03 03 04 04 04 03 00
        00 00 04 03 02 02 03 02 03 03 03 03
        02 02 02 00
```

The small-integer values (0-6) suggest **permission levels** or **capability
flags** per module or per API group. The 65-entry count could correspond to
a fixed set of system capabilities. These tables may control:
- Module-loading permissions per startup tier
- API access levels per security domain
- Policy override flags

If these tables control auto-start permissions, modifying entries from their
current values to a permissive level (e.g., 0→4 or 3→6) could bypass
restrictions for specific module slots.

---

## 6. Comparison with nvs_original.bin

| Aspect | nvs_original.bin | Live NVS cache (stage 111) |
|--------|------------------|---------------------------|
| Format | Device-info record (no NVFF cookie) | NVFF container (cookie 0xa01b5001) |
| Size | 732 bytes | 864 bytes (28 header + 836 data) |
| Origin | Extracted via DFTP or debug channel | Live kernel memory read |
| Config block | Tag 0x3c at offset 0x80 (nested) | Tag 0x3c at offset 0x40 (304 bytes) |
| Tag count | 11 compact tags (0x01-0x51) | 25 TLV records (0x01-0x45, plus 0x32) |
| CRC field | 0xffffffff (erased/uninitialized) | 0xa5a5f4a7 (computed) |

### Shared tags (overlapping values)

| Tag | nvs_original.bin | Live NVS | Match? |
|-----|------------------|----------|--------|
| 0x01 | 19 (config version) | 32 | **Mismatch** — live cache is newer |
| 0x04 | 9 (filesystem) | 0 (empty) | **Mismatch** — empty in live |
| 0x07 | 1 (NFC) | 32-byte struct | **Different format** |
| 0x49 | 5 (touchscreen) | 0 | **Mismatch** |

### Tags only in live cache

Tags 0x24, 0x3c, 0x25, 0x48, 0x20, 0x29, 0x2a, 0x4b, 0x2b, 0x1a, 0x1b,
0x45, 0x02, 0x26, 0x22, 0x30, 0x31, **0x32** are absent from
nvs_original.bin. The live cache has significantly more data, including
cryptographic material and the code-signing policy flag.

### Discrepancy analysis

The nvs_original.bin and live NVS cache represent **different NVS records**.
The nvs_original.bin is a device-info record (agent `ec_agent`, build
"Jul 7 2011") likely from the factory provisioning stage. The live cache
is the operational NVS from the running kernel, containing runtime
configuration, security policy, and cryptographic keys.

---

## 7. Property Table Cross-Reference

The live property table (`proptable_stage115.txt`) has 159 entries with
obfuscated 64-bit hash keys. These are runtime property handles, distinct
from the NVS flash tags.

| Property # | Hash key (obfuscated) | Handle | Note |
|------------|----------------------|--------|------|
| 21 | `b588f183 4c84cf26` | 0x2dc3 | "JVM startup key" |
| 151 | `6446540d 34ed12ca` | 0xd6 | "JVM config key?" |
| 152 | `67f24808 6aad3648` | 0xd5 | "JVM config key2?" |

The JVM startup key (property 21, handle 0x2dc3) may be the runtime
equivalent of an NVS tag that controls JVM initialization. Its relationship
to NVS tag 0x32 is indirect — the property table is populated from NVS at
boot and the handle serves as the runtime accessor.

---

## 8. Security-Relevant Findings

### Finding 1: Tag 0x32 — Code-signing policy in NVS

**Tag 0x32 at offset 0x354**, value `[0x47cc11bc, 0x00000001]`.

The value 1 means code signing is enabled. Writing 0 to the value portion
(bytes at offset 0x358-0x35b) would set the bypass flag. However:

- The hardware fuse gate may override NVS (documented in
  `CLAUDE_PERSISTENCE_SETTINGS.md`)
- Writing to NVS is confirmed possible via the live NVS write primitive
- **A definitive test requires writing tag 0x32 to 0 and observing
  whether unsigned modules gain auto-start**

### Finding 2: Permission tables 0x1a/0x1b

Two 73-byte tables with per-slot permission values (0-6). If these control
module-loading or API-access policy, targeted writes could elevate
permissions for a specific module slot.

### Finding 3: Cryptographic hashes

Five 32-byte tags (0x24, 0x20, 0x22, 0x29, 0x2b) contain what appear to
be SHA-256 hashes. These may serve as firmware integrity checks or device
identity keys. Modifying them could disable integrity verification, but
the consequences are unpredictable (could brick the device).

---

## 9. Recommended Persistent Write Target

### Primary target: NVS tag 0x32

**Record bytes (hex, LE byte order):**
```
Current at offset 0x354: 32 00 08 00 bc 11 cc 47 01 00 00 00
                              tag  len  key hash     value
Target write:            32 00 08 00 bc 11 cc 47 00 00 00 00
                                                   ^^
                                            change 01→00
```

**Readback signature:** After writing, re-read the NVFF record and verify:
- Tag 0x32 still present at same offset
- Value portion reads `00 00 00 00` instead of `01 00 00 00`
- NVFF CRC at offset 0x08 may need updating (or verify CRC is not
  re-checked on read)

**Risk assessment:**
- If the hardware fuse overrides NVS: no effect (safe, no harm)
- If NVS is authoritative: code signing disabled → unsigned modules gain
  auto-start and controlled API access
- If NVS is checked but fuse takes precedence: no effect (safe)
- If the write corrupts the NVFF record: unknown behavior; backup the
  original NVFF bytes before writing

### Secondary target: Permission tables 0x1a/0x1b

Lower priority — requires understanding which table slot corresponds to
the auto-start permission and what value grants it. A per-entry probe
would be needed.

---

## 10. Summary

The live NVS cache contains 25 TLV records including the code-signing
policy flag (tag 0x32, currently enabled), cryptographic material (5
SHA-256 hashes), a hardware configuration block (tag 0x3c, 304 bytes),
and two permission/capability tables (tags 0x1a/0x1b). The cache format
is NVFF with a confirmed cookie, computed CRC, and 2-byte-aligned records.

Tag 0x32 is the highest-priority write target for persistent signing
bypass. The live NVS write primitive is confirmed. The recommended next
step is to write the value portion of tag 0x32 from 1 to 0 and test
whether unsigned modules gain auto-start privileges.
