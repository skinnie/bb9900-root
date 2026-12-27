# 1098 runtime fixup-hole checklist — target `m1` (offline-generated)

These holes are `0xff` placeholders in the final patched `.cod` inside modified code ranges. The stock
loader resolves stock use-sites of the same member/classref at load. RAM staging must read the donor
operand bytes from the live stock module **before any writes** (all candidate donors must agree), then
write them into the holes **after** the write list. Width: routine/static fixups = 4 bytes,
virtual/classref fixups = 2 bytes.

| hole site | width | role | opcode@-1 | donor candidates (stock use-sites) |
|---|---|---|---|---|
| 0x403d (page 4 +0x1cd) | 2 | M1 virtual readUnsignedByte | 0x01 | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x4043 (page 4 +0x1d3) | 2 | M1 virtual readUnsignedByte | 0x01 | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x4049 (page 4 +0x1d9) | 2 | M1 virtual readUnsignedByte | 0x01 | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x404f (page 4 +0x1df) | 2 | M1 virtual readUnsignedByte | 0x01 | 0x20ef, 0x21a7, 0x24d4, 0x24da, 0x24ef, 0x24f6 |
| 0x405a (page 4 +0x1ea) | 2 | M1 virtual readFully | 0x01 | 0x20e5, 0x20fa, 0x2275, 0x239e, 0x23ce, 0x24ea |
| 0x4062 (page 4 +0x1f2) | 2 | M1 classref String(ske) | 0xb9 | 0x2abd, 0x3e8c, 0x3eb9, 0x3ee3, 0x3f09, 0x431c |
| 0xbe6a (page 11 +0xffa) | 2 | M1 classref DataBuffer | 0xb9 | 0x1d9f, 0x29c4, 0x2cd1, 0x2e60, 0x30fc, 0x3790 |
| 0xbe77 (page 12 +0x7) | 2 | M1 virtual write(int) | 0x01 | 0x1dab, 0x29d1, 0x2cde, 0x2e6d, 0x3109, 0x6fee |
| 0xbe86 (page 12 +0x16) | 2 | M1 classref String(cke) | 0xb9 | 0x2abd, 0x3e8c, 0x3eb9, 0x3ee3, 0x3f09, 0x431c |
| 0xbefb (page 12 +0x8b) | 2 | M1 virtual write(int) | 0x01 | 0x1dab, 0x29d1, 0x2cde, 0x2e6d, 0x3109, 0x6fee |
| 0xbf02 (page 12 +0x92) | 2 | M1 virtual write(byte[]) | 0x01 | 0x1dc9, 0x1f6a, 0x1f86, 0x1f97, 0x1fd6, 0x2d18 |

## Rules
- Runtime address uses calibrated S: `page_base[(off+S)>>12] + ((off+S)&0xfff)`.
- Read donor candidates FIRST (before writes); choose majority/equal value; copy `width` bytes.
- `stock_old` prechecks skip bytes listed in `stock_fixup_sites_inside` (loader-resolved at runtime;
  width given per entry).
- Offline patched-.cod only (not RAM staging): final cod may still carry stock fixup entries inside
  overwritten regions (e.g. M1 cave_cke WTLS sites); a real loader load would overwrite cave bytes there.
