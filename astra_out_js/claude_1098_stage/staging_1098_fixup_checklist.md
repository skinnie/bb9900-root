# 1098 M1 cave runtime-fixup checklist (offline-generated)

Why this exists: the M1 cave bytes contain **11 two-byte `ff ff` placeholders** that the stock module loader
resolves at load time via the fixup tables (repointed in the offline patched `.cod`). RAM staging runs
post-load, so the loader already resolved the **stock** module; to fill these cave operands we copy the
resolved 2-byte value from a stock donor use-site of the **same member / classref** (the stock loader
resolved every stock use-site at boot). Copy donors AFTER writing the cave bytes, and verify all donor
candidates read identical bytes (majority/equality check).

| cave site (operand) | opcode@-1 | M1 bytes | semantic | table | donor candidates (stock use-sites) |
|---|---|---|---|---|---|
| 0x403d (page 4 +0x1cd) | 0x01 | ffff | readUnsignedByte | virtualRoutineFixups | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x4043 (page 4 +0x1d3) | 0x01 | ffff | readUnsignedByte | virtualRoutineFixups | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x4049 (page 4 +0x1d9) | 0x01 | ffff | readUnsignedByte | virtualRoutineFixups | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x404f (page 4 +0x1df) | 0x01 | ffff | readUnsignedByte | virtualRoutineFixups | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x405a (page 4 +0x1ea) | 0x01 | ffff | readFully | virtualRoutineFixups | 0x20e5, 0x20fa, 0x2275, 0x239e, 0x23ce, 0x24ea |
| 0xbe77 (page 12 +0x7) | 0x01 | ffff | write(int) | virtualRoutineFixups | 0x1dab, 0x29d1, 0x2cde, 0x2e6d, 0x3109, 0x6fee |
| 0xbefb (page 12 +0x8b) | 0x01 | ffff | write(int) | virtualRoutineFixups | 0x1dab, 0x29d1, 0x2cde, 0x2e6d, 0x3109, 0x6fee |
| 0xbf02 (page 12 +0x92) | 0x01 | ffff | write(byte[]) | virtualRoutineFixups | 0x1dc9, 0x1f6a, 0x1f86, 0x1f97, 0x1fd6, 0x2d18 |
| 0xbe6a (page 11 +0xffa) | 0xb9 | ffff | classref DataBuffer | classCodeFixups | 0x1d9f, 0x29c4, 0x2cd1, 0x2e60, 0x30fc, 0x3790 |
| 0x4062 (page 4 +0x1f2) | 0xb9 | ffff | classref String(ske) | classCodeFixups | 0x2abd, 0x3e8c, 0x3eb9, 0x3ee3, 0x3f09, 0x431c |
| 0xbe86 (page 12 +0x16) | 0xb9 | ffff | classref String(cke) | classCodeFixups | 0x2abd, 0x3e8c, 0x3eb9, 0x3ee3, 0x3f09, 0x431c |

## Rules
- Runtime address of a site uses the same code mapping: `page_base[(off+S)>>12] + ((off+S)&0xfff)`.
- With default S=0x190 the cave_cke window splits across code pages 11/12 (0xbe69..0xbe6f on page 11, 0xbe70.. on page 12);
  the stage must use the calibrated S from the scan markers, not assume 0x190.
- `stock_old` prechecks are for the STOCK .cod bytes; bytes at `stock_fixup_sites_inside` (see runtime_writes.json)
  are loader-resolved at runtime and MUST be skipped in prechecks (e.g. 0x701d/0x701e in the CKE arm patch,
  0x6264/0x627d/0x628f in the getPriority stub patch, and 11 stock WTLS fixup sites inside cave_cke).
- NOTE (offline patched-.cod install path only, not RAM staging): the offline M1 patched .cod still contains
  stock fixup-table entries pointing inside the cave_cke window (0xbe6d, 0xbe73, 0xbe91, 0xbe96, 0xbe9c, 0xbeac,
  0xbebb, 0xbec9, 0xbed2, 0xbef3, 0xbf08). A load of that .cod would have the loader overwrite cave bytes there.
  Irrelevant for RAM staging (stock module is loaded from flash and the RAM stage overwrites cave bytes after load),
  but relevant if a genuinely signed patched .cod is ever produced: those table entries must be removed/repointed.
