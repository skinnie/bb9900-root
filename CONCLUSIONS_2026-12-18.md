> **Update 2026-12-20:** Boot-chain verification findings here still
> stand, but subsequent tests (v9/v10/v11 up to 0.342) confirmed that any
> modified OSBL is rejected at boot. The active route is now the confirmed
> Olympia JavaScriptCore `Array.prototype.sort` UAF (CVE-2012-3748 class).
> See [STATUS.md](STATUS.md) and [FINDINGS_2026-12-20.md](FINDINGS_2026-12-20.md).

# BB 9900 bootloader/TLS 1.2 — consolidated conclusions (2026-12-18)

For sharing with Claude. This supersedes/corrects parts of `FINDINGS_2026-12-17.md`.
Everything below was verified on the live device or against the exact firmware image on it.

## Current device state

- BB Bold 9900, HWID `0x07001204`, running stock recovered firmware **5.1.0.276 / 7.1.0.342** (from `autoloader_9900_for_chevka.exe`).
- After the last test it was left in `0fca:0001` BootROM mode; battery pull returns it to `0fca:8004`.
- No NAND changes were made by the last (LDRAppend unsigned) test.

## Corrections to earlier assumptions

1. **The old "flip test proved SBL verifies AMSS" conclusion is invalid.**
   - The device was on **5.1.0.276**. `DC(0x179,1,0) = 0xC6026369`, which is exactly the CRC of the 5.1.0.276 block 0x179 from the chevka autoloader blob.
   - The flip test wrote block `0x179` data from the **7.1.0.1098 / 5.1.0.705** `rim0x07001204.sfi`, i.e. a different firmware build, then later "restored" that same mismatched block. That alone explains the boot failure (plus C0/group corruption).

2. **The v6/v7/v8 autoloader history is not reliable evidence.**
   - Windows Prefetch timeline: `v6.exe` ran 02:12:30, then stock `autoloader_9900_for_chevka.exe` ran at 02:21:59; `v8_exact.exe` started 02:35:00 with SmartScreen at 02:35:10.
   - `v6/v7/v8` are not in `C:\Users\Andre\bb9900` (only older v2/autoloader_patched, MD5 `DAF333...`). They were run from Desktop.
   - Therefore neither "v6 flashed patched firmware and booted" nor "v8 failed => SBL wall" was ever verified. The autoloader route remains unproven either way; use it for recovery only.

## Verified flash mechanics (LDR / RAMLoader 0fca:8001)

- Decompressing `autoloader_9900_for_chevka.exe`'s zlib blob gives 288,895,600 bytes (`.base_decomp.bin`).
  - Blob offset 0 = SFI file offset `0x08`.
  - The NAND stream written to block `0x179` starts at `blob[0x0c]` (`090000ea...`) and is loaded at VA `0x40000000`.
  - Mapping: `VA = blob_offset + 0x3FFFFFF4`; `NAND block = 0x179 + (blob_offset-0x0c)//0x10000`.
- `DC(block, 1, 0)` computes **CRC32 with init=0, no pre/post XOR** over the 64 KiB block; reply is cmd `0xCC` with CRC LE32 at reply offset 8.
- Verified stock 5.1.0.276 CRCs:
  - `0x179=c6026369`, `0x180=a5c1d0c8`, `0x191=5222948d`, `0x192=0fe064f5`, `0x193=4c380092`, `0x194=f07aff84`, `0x195=6aaa72eb`, `0x196=50ae3925`, `0x197=65eae894`, `0x198=7fab1e79`.
- **Erase semantics:** in LDRAppend EE frames, `mode=3` means **skip erase**; `mode=2` performs single-block erase. The stock pcap bulk-erases first, then uses `mode=3` in the write phase. A standalone group write MUST use `mode=2` per block.
- Write sequence that worked: per block normal EE `block|0x10000|zeros*20|mode=2|count=1`, then 5 FD frames `[block u32][0 u32][data]` with sizes `16364,16364,16364,16364,80`, then `C0(0x40C0)`, then `EF(0x80EF)` (EF does not actually reset; battery pull needed).

## Decisive experiment: patched SFI is rejected at boot

Patched 512 KiB group `[0x191..0x198]` from exact 5.1.0.276 image:

| Function | Blob offset | Block/offset | Original | Patch |
|---|---|---|---|---|
| `validate_code` (VA `0x4018D210`) | `0x18D21C` | blk `0x191` off `0xD210` | `681300e3 08402de9` | `0000a0e3 1eff2fe1` (return 0) |
| `hash_verify_loop` (VA `0x401AC46C`) | `0x1AC478` | blk `0x193` off `0xC46C` | `70402de9 0060a0e1` | `0100a0e3 1eff2fe1` (return 1) |
| `Ce_CodeSigning_verify` (VA `0x401AD42C`) | `0x1AD438` | blk `0x193` off `0xD42C` | `ff4f2de9 5ddf4de2` | `0100a0e3 1eff2fe1` (return 1) |
| secure-API gate (VA `0x401E68E0`) | `0x1E68EC` | blk `0x197` off `0x68E0` | `0000a0e3` | `0100a0e3` (return 1 instead of 0) |

Test result (`patched5_v2_run.log`, 09:45):
- Pre-write `DC` checks: all stock CRCs matched.
- Wrote with `mode=2` (erase each block), `C0` reply `02000c0008000640...` (matches pcap success).
- **Post-write `DC` readback matched every patched CRC exactly:**
  - `0x191=5fede654`, `0x193=53a7334a`, `0x197=09335478`; other blocks unchanged.
- Battery pull -> **red flashing LED**, device enumerates `0fca:0001` persistently instead of booting OS.

Conclusion: **the flash content was exactly the intended patched 5.1.0.276 image, and the boot chain rejected it.** This is the first clean, verified evidence of boot-time SFI integrity enforcement. (Patches themselves are semantically normal: validators replaced with success returns, secure-API deny path changed to allow.)

Restored to stock afterwards with chevka autoloader on Windows.

## Static analysis of the 5.1.0.276 SFI / boot chain

- SFI metadata/RIM header:
  - Metadata block at SFI file `0x164` (blob `0x15c`, length `0x1cc`).
  - RIM header magic `0xC3D0E193` at SFI file `0x200` (blob `0x1f8`); header size `0xf4`.
  - Fields: module info ptr `0x400f9470`, flags `0x0f`, key id `0x009c001f`, cert/key ptr `0x40680370`, record block offset `0x164` len `0x68`, field `0x479ffffc`.
  - Version block at SFI `0x2A8` ("5.1.0.276"), then fields at SFI `0x2B4 = 0x00170042`, `0x2B8 = 0x000c019a`, and three pointers at `0x2BC/0x2C0/0x2C4 = 0x5C46D8 / 0x5C4710 / 0x5C4730`.
  - 7.1.0.1098 SFI has the exact same layout with pointers `0x5C4798/0x5C47D0/0x5C47F0` and counts `0x00170045/0x000801a6` (low half `0x45`=69 equals the 69 entries in its hash table).
- `0x5C4730..~0x6108xx` (~300 KiB) is a high-entropy table. In 7.1 it is 69 records of `28-byte hash + u32 length(pages)`; in 5.1 there are **no small trailing u32 values** — likely fixed 32-byte hashes (format differs or counts differ). Pointer `0x5C4710` points to a 32-byte value immediately before the table; pointer `0x5C46D8` points to a 56-byte blob immediately before that (probable signature / root hash pair).
- RIM/CFP signature records in 5.1 blob:
  - At `0x123BD70` (EC512 tag `0xB5A60BFD`), `0x123BE2C` (EC256 `0xC6B71C0E`), `0x123BEE0` (RSA `0xD7C82D1F`): **signature fields are all `0xFF`** (unsigned per CFP `SignedFileImage` "not signed" rule).
  - At `0x313758A` / `0x3137646` / `0x31376FA`: another CFP record set (mostly `0xFF`), followed by real RIMOS records at `0x3137714` (`RIMOS-ECC-SHA512`), `0x31377D0` (`RIMOS-ECC-SHA256`), `0x313788C` (`RIMOSSA1`), with real signature bytes and trailer tags `B5A60BFD/C6B71C0E/D7C82D1F`.
  - D7A82D1F code/load blocks at blob `0x2C` (load `0x40000000`) and `0x1CB50D6` (load `0x49AD0000`); D7B02D1F table at `0x2B964`; D7CC2D1F addrtable at `0x188CD8`.
- OSBL (first SFI stage) analysis with Ghidra (project `/tmp/opencode/ghidra_boot`, 2 MiB slice):
  - Boot stub at VA `0x4000002C`; calls BootROM at `0xFFFE6A0C` via thunk `0x40000148`.
  - Boot init at `0x40004FE0` installs default auth/hash interface objects if the SMEM slots are unset: default auth install `0x40004160`, default hash install `0x400042DC`.
  - Interface getters: hash `0x40007E98` (returns object at `0x466052FC+4`), auth `0x40007F6C` / `0x40008040`. Default hash object ops-table pointer is `0x466051B4` (SMEM, platform/BootROM-provided).
  - `boot_sec_elf_loader`-related functions at `0x40007164`, `0x400073E8`, `0x400074C8`, `0x40007860` verify ELF segments via hash_if ops (`ops+4`, `ops+8`, `ops+0x10`); no direct callers (vtable dispatch).
  - No code in the SFI references the RIM header magic or the `0x5C46D8` hash table pointers — suggests **SFI verification is performed by the BootROM (or via BootROM-provided SMEM callbacks), not by SFI code**.

## Non-flash test: unsigned LDRAppend rejected by BootROM

- Built `/tmp/opencode/LDRAppend_nosig.bin`: stock `LDRAppend_full.bin` with signature bytes set to `0xFF`:
  - `0x2C000+0x28` len `0x88` (RIMOS-ECC-SHA512),
  - `0x2C0BC+0x28` len `0x88` (RIMOS-ECC-SHA256),
  - `0x2C178+0x28` len `0x80` (RIMOSSA1).
- Uploaded via BootROM BL protocol (`alloc 0x9F0`, `commit 0xDF0`, writes, `EOW 0xAF0`, `JUMP 0x5F0`) — upload completed; after `JUMP` the device **stayed at `0x0FCA:0001`** and never re-enumerated as `0x8001`.
- No NAND writes occurred. Test script `/tmp/opencode/test_ldr_upload.py`.
- Conclusion: simply blanking signatures to trigger the CFP "not signed" skip does **not** work on the BootROM RAM-image path (either the check is forced or a CRC/other field also covers those bytes).

## What is known / unknown now

Confirmed:
- LDRAppend write/erase/commit/readback protocol is fully controllable and reliable; `DC` CRC verification works.
- Boot chain enforces integrity of the above SFI code changes. Doing it on 5.1.0.276 with correct block mapping still fails boot.

Unknown / to determine:
- Whether the verifier is the mask-ROM/BootROM (likely) or BootROM-provided callbacks vs OSBL.
- Exact format of the `0x5C46D8/0x5C4710/0x5C4730` metadata signature/hash structures in 5.1.
- Whether the 2014 PSIRT 000036557 flaw ("load a modified kernel" via physical USB) is in the BootROM image parser (length/count/vacuous check or not-signed path), and how to trigger it.

## Suggested next steps

1. **Test SFI metadata-signature bypass** (one flash cycle, recoverable via chevka on Windows):
   - Write patched group `0x191..0x198` plus group containing the signature blob around `0x5C46D8` (blob `0x5C46D8` -> block `0x1D5` offset `0x46CC`; group `0x1D1..0x1D8`) with the 56-byte blob blanked to `0xFF` (and/or test zeroing the count fields at SFI `0x2B4/0x2B8`).
   - If it boots, hash/signature verification is skippable via that path.
2. **Dump/reverse the BootROM verifier**: explore channel1 opcodes for a read primitive (fuzz `0xF000..0xF0FF` on a cold `0001` boot for non-"unknown op" replies) or locate the eMMC BOOT0/BOOT1 image; the OSBL calls BootROM at `0xFFFE6A0C`.
3. **Audit `SignedFileImage` / RIMOS trailer parsing for the 2014 flaw**: lengths/counts, forced-vs-unforced "not signed" path, trailer scan bounds; apply to the SFI metadata header (counts at SFI `0x2B4/0x2B8` and table pointers).
4. If a BootROM read/exec primitive is found, use it to patch/disable the SFI verifier or load a modified kernel in RAM (tethered boot) and persist changes.

## Files/scripts created

- `bb_ldr_group.py` — LDR group flash with pre-DC stock checks, `mode=2` erase/write, C0, post-DC CRC verification, auto stock restore on mismatch.
- `stock5_group_0x191.bin`, `patched5_group_0x191.bin`, `stock5_group_0x179.bin` — exact 5.1.0.276 512 KiB groups.
- `stock5_group_0x191.bin` is the restore image for the patched group.
- `.base_decomp.bin` — decompressed chevka autoloader blob (288,895,600 B, gitignored).
- `/tmp/opencode/LDRAppend_nosig.bin`, `/tmp/opencode/test_ldr_upload.py` — unsigned RAM-loader test.
- Logs: `/tmp/opencode/patched5_v2_run.log`, `/tmp/opencode/test_ldr_nosig.log`.

## Operational note

Another Claude session was active on the same machine during this work (killed a running LDR script at 08:25 and grabbed USB). **Only one agent should touch USB at a time.** Also never flash without explicit user go-ahead.
