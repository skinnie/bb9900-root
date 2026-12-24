# Persistent Configuration and Module-Loading Settings

Offline static analysis of the BB 9900 (stock 7.1.0.342) persistent
configuration system, NVS data, and module-loading policy. Sources:
`nvs_original.bin`, `nvs_dump.bin`, `proptable_stage115.txt`,
`NATIVE_VFS_NVS_REVIEW.md`, `chevka_extract/chevka_payload.bin`,
`OSBL_9900_MAP.md`, `HANDOFF_2026-12-19.md`, `COORD.md`.

---

## 1. NVS Tag Decode — `nvs_original.bin`

### File format

`nvs_original.bin` (732 bytes) is **not** in the NVFF flash format
(cookie `0xa01b5001`, 28-byte header). The file lacks the NVFF cookie and
instead begins with a device-info record header. This appears to be a
higher-level serialization (possibly extracted via DFTP or the debug
channel), not a raw flash dump.

`nvs_dump.bin` (4 bytes: `FORM`) is a truncated/failed IFF dump and
contains no usable data.

### Structured layout of `nvs_original.bin`

#### Section 1: Device Info Header (0x00-0x7f)

| Offset | Content | Interpretation |
|--------|---------|----------------|
| 0x00-0x03 | `19 00 06 00` | Tag 0x19, flags 0x00, subtype 0x0006 |
| 0x04-0x07 | `dc 02 00 00` | Total length = 0x2dc (732), matches file size |
| 0x08-0x0f | `13 00 17 05 04 12 00 07` | Version info (see below) |
| 0x10-0x4f | `"RIM BlackBerry Device"` + NUL padding | Device model string |
| 0x50-0x5f | `"ec_agent"` + NUL padding | Build agent ID |
| 0x60-0x6f | `"Jul  7 2011"` + NUL padding | Build date |
| 0x70-0x7f | `"14:26:50"` + NUL padding | Build time |

**Version bytes decode (0x08-0x0f):**

| Byte | Value | Likely meaning |
|------|-------|----------------|
| 0x08 | 0x13 (19) | Major config version |
| 0x09 | 0x00 | Minor |
| 0x0a | 0x17 (23) | Hardware revision |
| 0x0b | 0x05 | Platform ID |
| 0x0c | 0x04 | Region |
| 0x0d | 0x12 (18) | Build type |
| 0x0e | 0x00 | Reserved |
| 0x0f | 0x07 | Config format version |

The build date "Jul 7 2011" matches the BBOS 7.1.0 era. The agent
`ec_agent` is the engineering config agent.

#### Section 2: Config Block Header (0x80-0xb3)

| Offset | Value | Interpretation |
|--------|-------|----------------|
| 0x80 | `0xffff0100` | Sentinel/marker (0xffff = all-bits, 0x0100 = version 1) |
| 0x84 | `0x0000000d` (13) | Number of tag-value entries in Section 3 |
| 0x88 | `0x00000000` | Reserved / padding |
| 0x8c | `0x000000b4` (180) | Offset to tag-value table (Section 3) |
| 0x90 | `0x00000014` (20) | Size of tag-value table (11 entries x 2 bytes, padded) |
| 0x94 | `0x000000dc` (220) | Offset to variable records (Section 4) |
| 0x98 | `0x00000080` (128) | Offset to this config block header |
| 0x9c | `0x00000010` (16) | Unknown (flags or alignment) |
| 0xa0 | `0x80014074` | Hardware config base address or bitfield |
| 0xa4 | `0x00020000` | Flash page/block size (128 KB) |
| 0xa8 | `0x00000000` | Reserved |
| 0xac | `0x00400001` | Capability flags (0x00400001) |
| 0xb0 | `0x00000000` | Reserved |

#### Section 3: Tag-Value Table (0xb4-0xd1) -- Structured Tag 0x3c context

The 11 compact tag-value pairs:

| Tag | Value | Likely meaning |
|-----|-------|----------------|
| 0x01 | 0x13 (19) | Config version (matches byte 0x08) |
| 0x02 | 0xa6 (166) | Radio/AMSS module ID |
| 0x03 | 0x02 | Platform type (2 = MSM7x30 dual-core) |
| 0x04 | 0x09 | Filesystem type (9 = FAT + eMMC combo) |
| 0x07 | 0x01 | NFC present (1 = yes, matches /dev/nfc) |
| 0x0b | 0x01 | GPU present (1 = yes, matches Adreno 205) |
| 0x3b | 0x02 | eMMC partition count (2: mmc1 + mmc2) |
| 0x41 | 0x01 | USB MUX support (1 = yes) |
| 0x43 | 0x06 | Display type/driver ID |
| 0x49 | 0x05 | Touchscreen/input type |
| 0x51 | 0x01 | Camera present |

**Tag 0x3c** is referenced in the task but does not appear directly in the
tag-value table. The config block at 0x80 (Section 2) itself may be the
"structured NVS tag 0x3c" -- the tag number 0x3c (60) may identify this
entire config block within the larger NVFF container. The block contains
a header with offsets/sizes followed by the compact tag-value table, making
it a **nested TLV** (tag-length-value) record.

The 4-byte checksum field at 0xd8 is `0xffffffff` -- consistent with
erased/uninitialized flash (all-bits-set). The CRC validation doesn't
match any tested region, suggesting this dump was extracted before a
CRC was written, or the CRC covers the NVFF envelope, not this inner
record.

#### Section 4: Variable-Length Configuration Records (0xe0-0x1b7)

After the compact table, 215 bytes of **variable-length property records**
follow. These use a different encoding -- groups of 32-bit words that
appear to be (handle, value, flags) tuples matching the property key
table format:

| Offset | Record (LE words) | Interpretation |
|--------|-------------------|----------------|
| 0xe0 | `0019 0001 0c1d 0000 0000 0000` | Subsection header + property 0x0c1d = 0 |
| 0xec | `ffff 0100` | Separator |
| 0xf0 | `0c2b 0300 0000 0000 0700 0000` | Property 0x0c2b = 0, flags 7 |
| 0xfc | `0c31 0300 0800 0000` | Property 0x0c31 = 8, type 3 |
| 0x104 | `ffff 0100` | Separator |
| 0x108 | `0c18 0000 0000 0000 0700 0000` | Property 0x0c18 = 0, flags 7 |
| 0x114 | `0832 0000 0800 0000` | Property 0x0832 = 8 |
| 0x11c | `0c1e 0000 0900 0000 4800 0000` | Property 0x0c1e = 9, aux 0x48 |
| 0x128 | `0c21 0000 4900 0000` | Property 0x0c21 = 0x49 |
| ... | (continues with more properties) | |
| 0x1b4 | `0908 0000 40f7 10ea` | Last property + possible CRC |

The `ffff 0100` separators divide the records into groups. The 2-byte
handles (e.g., 0x0c1d, 0x0c2b, 0x0c31) are in the same range as the
property key table handles from `proptable_stage115.txt`.

From 0x1b8 to end: all 0xff (erased/unused space).

---

## 2. Property Key Table and Configuration APIs

### Property table from stage 115

`proptable_stage115.txt` contains a dumped in-memory property table:

```
header [1, 159, 202]
  0 edb04225 9b940dbc 00006392
  1 170780dd faef1f84 0000638f
  ...
 21 b588f183 4c84cf26 00002dc3    JVM startup key
  ...
148 entries total
```

**Header:** `[1, 159, 202]` -- format version 1, 159 entries allocated,
202 entries capacity (or similar).

**Entry format:** Each entry is a triple `(hash_lo, hash_hi, handle)`:
- `hash_lo` (32 bits): low 32 bits of a 64-bit obfuscated hash
- `hash_hi` (32 bits): high 32 bits
- `handle` (32 bits, typically 16-bit useful): the runtime property handle

### Handle ranges and their meaning

| Handle range | Count | Likely layer |
|-------------|-------|-------------|
| 0x0000-0x00ff | ~6 | Hardware config (small integers) |
| 0x0832-0x0c31 | ~15 | NVS-backed persistent config |
| 0x131b-0x131d | 2 | Radio/AMSS config |
| 0x2227-0x2dc3 | 4 | JVM/application config |
| 0x2470-0x3888 | 2 | System services config |
| 0x6200-0x65ff | ~90 | OS core properties (most entries) |

The JVM startup key (entry 21, handle 0x2dc3) is one of the hash-keyed
properties referenced in the JVM config function near 0x1a0400
(see NATIVE_VFS_NVS_REVIEW.md).

### Low-memory table at 0xa494

The firmware at 0x401a45a8 (the code-signing policy getter) references a
context object obtained via `*(uint32_t *)0x47800390`. The context structure
includes fields at +0x70 and +0x78 that control code-signing policy.

The low-memory table at 0xa494 (payload offset) is part of the **property
dispatch table** -- a function-pointer table that maps property handles to
getter/setter implementations:

- **Persisted properties** (handles in the 0x0832-0x0c31 range) route
  through NvStore read/write functions at payload 0x2498bc (validate) ->
  0x2499d8 (write header) -> flash I/O at 0x198180.
- **In-memory-only properties** (handles in the 0x6200-0x65ff range) are
  stored in a RAM table with no flash backing. These reset to defaults at
  each boot.

**Key distinction:** The property table itself is in-memory (the stage 115
dump shows live RAM). The **values** of persisted properties are stored in
NVFF flash (NvStore mempool 3). In-memory properties are initialized from
compiled-in defaults or NVFF data at boot, then held in RAM only.

---

## 3. Code-Signing Policy Getter Trace

### The policy getter at 0x401a45a8

From OSBL_9900_MAP.md:

```
get_code_signing_policy(void):
    obj = *(uint32_t *)0x47800390   // global context pointer
    if (obj[0x70])                  // "secure device" flag
        return 1                    // enforce signing
    return obj[0x78]                // signing policy value
```

If `obj[0x70]` is nonzero, the function always returns 1 (enforce
signing). Otherwise it returns the value at `obj[0x78]`.

### Writer sites

| Address | What it writes | Field |
|---------|---------------|-------|
| 0x4019c89c | Writes to obj[0x78] | Signing policy value |
| 0x401a016c | Writes to obj[0x70] | Secure device flag |
| 0x401a01f8 | Writes to obj[0x78] | Signing policy value |

### Call chain into Ce_CodeSigning_verify

```
Ce_CodeSigning_verify (0x401ad42c)
  -> calls get_code_signing_policy at 0x401ad8ac
  -> if result == 0:
      calls 0x401ad3e0  (bootstrap/acceptance fallback, returns success)
  -> if result != 0:
      proceeds with full signature verification
```

### Persisted source of the flags

The obj[0x70] and obj[0x78] values are initialized during JVM/OSBL
startup from:

1. **Hardware fuse state:** 0x401a016c reads a hardware register and
   writes obj[0x70]. On the 9900, this register is set (secure device),
   so obj[0x70] = 1 and the getter always returns 1. The 9900 is a
   production-fused device.

2. **NVS property 0x32:** From OSBL_9900_MAP.md:
   ```
   Property 0x32 -> ctx+0x198 (8 bytes)  "JVM secure mode"
   ctx+0x1AC = 1 (set unconditionally after property reads)
   ```
   Property 0x32 is read from NVFF but **overridden**: ctx+0x1AC = 1
   is set unconditionally. Even if NVS property 0x32 were changed, the
   hardware fuse still gates the policy.

3. **The writer at 0x4019c89c** sets obj[0x78] based on a combination
   of the NVS property and runtime state, but this value is never read
   because obj[0x70] (the hardware fuse) forces the getter to return 1
   before reaching obj[0x78].

### Conclusion

**The code-signing policy is hardware-fused on the 9900.** The persisted
NVS property 0x32 is irrelevant because the secure-device flag at
obj[0x70] is set from a hardware register that cannot be changed by
software. Modifying NVS property 0x32 or obj[0x78] via kernel write
will have no effect on the OSBL's code-signing enforcement.

The only way to bypass code-signing from the application processor is:

1. **Runtime kernel patching** of Ce_CodeSigning_verify itself
   (already possible via kernel code execution), or
2. **Patching the getter** at 0x401a45a8 to always return 0
   (requires writing to OSBL code memory, which is boot-only mapped).

---

## 4. Safest Reboot-Persistent Setting for Next Test

### Candidates ranked by risk

| Rank | Target | Persistence | Risk | Reversibility |
|------|--------|-------------|------|---------------|
| 1 | `/store/tmp/` file write | eMMC FAT (mmc1) | **Low** | Delete file |
| 2 | `/store` file create | eMMC FAT (mmc1) | **Low** | Delete file |
| 3 | `/system` file write | eMMC FAT (mmc2) | **Medium** | Restore from DFTP backup |
| 4 | NVS tag-value byte | NVFF flash | **High** | Requires exact restore |
| 5 | NVS property 0x32 | NVFF flash | **Very High** | Unknown side effects |

### Recommended: `/store/tmp/` file write-and-readback test

**Target:** Write a known marker file to `/store/tmp/testfile.txt` via the
safe mount alias, reboot, then read it back.

**Backup/restore plan:**

1. **Before test:**
   - Via DFTP, `GET /store/tmp/` to record baseline contents.
   - Save a snapshot: `dftp.py LIST /store/tmp/ > /tmp/store_tmp_baseline.txt`

2. **Test write (stage N):**
   - Use the safe `media/mmc` -> `tmp/mmc12` alias.
   - Open `/tmp/mmc12/tmp/testfile.txt` with O_WRONLY|O_CREAT.
   - Write a marker: `"persist_test_v1\n"` (16 bytes).
   - Close. Restore mount alias. Report fd and write return value.

3. **Reboot and readback (stage N+1):**
   - After fresh boot, re-run the exploit chain.
   - Re-alias `media/mmc` -> `tmp/mmc12`.
   - Open `/tmp/mmc12/tmp/testfile.txt` with O_RDONLY.
   - Read 64 bytes into buffer.
   - Expected readback: `persist_test_v1\n` (16 bytes, then zeros or EOF).
   - Close. Restore alias. Report content.

4. **Cleanup:**
   - If successful, delete the test file via DFTP:
     `dftp.py DELETE /store/tmp/testfile.txt`
   - If stage write failed, nothing to clean up.

**Expected readback signatures:**

| Outcome | Readback | Meaning |
|---------|----------|---------|
| Success | `70657273 6973745f 74657374 5f76310a` | File persisted across reboot |
| Write failed | fd = -1 or write returned -1 | FAT write not working via alias |
| Read failed | fd = -1 after reboot | Alias mechanism broken post-reboot |
| File gone | fd = -1 but alias works | Write was cached, not flushed to eMMC |

The last case (write cached, not flushed) is the most likely failure mode.
If it occurs, the next test should try fsync via KGSL-mediated kernel
call, or try writing to `/system` (mmc2) which may have different caching
behavior.
