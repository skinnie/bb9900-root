# Image container metadata

The header words A–C do not establish three separate tables at the proposed file offsets. The decisive comparison is that 342 bytes [0x575437,0x5FB41C) equal SFI bytes [0x57A01B,0x600000) exactly. This tested interval ends at the inspection limit. Its displacement is **0x4BE4**, whereas each header word increases by **0xC0**. Adding the ARM file origins changes the latter displacement to 0xC8 and still misses the match.

## Little-endian header

Offsets are hexadecimal file positions. VA = 0x40000000 + position − ARM origin for the linear image. Ranges exclude their upper endpoint.

|Field|342 chevka_payload.bin|1098 rim0x07001204.sfi|
|---|---|---|
|File bytes|288895600|69103172|
|ARM origin, first bytes 09 00 00 EA|0xC|0x14|
|Length word|0x4 → 0x03137948|0xC → 0x031289FC|
|Build date and time|0x180 Mar 10 2012, 0x18C 17:44:15|0x188 Oct 21 2013, 0x194 12:57:02|
|12-byte ASCII field|0x2A0 5.1.0.276|0x2A8 5.1.0.705|
|Four u16|0x2AC 0042 0017 019A 000C|0x2B4 0045 0017 01A6 0008|
|A|0x2B4 → 005C46D8|0x2BC → 005C4798|
|B|0x2B8 → 005C4710|0x2C0 → 005C47D0|
|C|0x2BC → 005C4730|0x2C4 → 005C47F0|
|Following u16 pair|0x2C0 001F 009C|0x2C8 0033 009C|
|Shared bytes|0x2C4 01000100 04230105 04000300|0x2CC same|
|Embedded address|0x328 43137938|0x330 431289EC|

The embedded address equals ARM base plus length word minus 0x10 in both. The length word describes a smaller extent than the complete file. The four u16 values change by +3, 0, +12, −4. The third is four times the first plus 146 in both samples. Two samples cannot distinguish coincidence from a size relationship. None equals the observed row counts, A–B or B–C spacing, or file sizes. Treat them as build-specific parameters of unknown units. Even the u16 grouping remains provisional.

## Raw interpretations

|Word|342 first eight bytes|1098 first eight bytes|1098 middle run, zero-based|
|---|---|---|---|
|A|3893e8d458870e44|57cd1b08e8856f08|row 936 + 8|
|B|ce3c61cc73631e8e|e4ba5ce7bb69410f|row 938|
|C|3d5c01e22baadc19|c4a4055367821bdf|row 939|

All six positions are 8-byte aligned. A is 8 modulo 16, B and C are 16-byte aligned. The inferred spans [A,B) and [B,C) have lengths 0x38 and 0x20. C has no established end. In 1098 the first span includes the tail of one row and a complete row. B and C end their respective rows with EC 00 00 00 and 22 00 00 00. In 342 the corresponding bytes at A, B and C recur in 1098 at 0x5C92BC, 0x5C92F4 and 0x5C9314.

Across [A−0x100,C+0x100) the SFI continues the same row pattern. The 342 window lies beyond the marker at 0x5C4470, in opaque data without that periodic zero padding. Neither window shows convincing text or base/length descriptors. The ARM-relative alternative puts SFI A at 0x5C47AC on the last word of row 936, B and C at +0x14 inside rows. No common three-structure layout follows from either interpretation.

## Nearby candidate metadata tables

Each run below starts immediately after 02 00 00 00 and ends at another such word. The grouping is inferred from repeated alignment and changes in the distribution of the final field. These are empirical bounds, independent of A–C.

|342 [start,end)|1098 [start,end)|Rows|Final word range, decimal|
|---|---|---:|---:|
|0x5B46E8–0x5B86A8|0x5B92CC–0x5BD28C|510|1–511|
|0x5B86AC–0x5C04AC|0x5BD290–0x5C5090|1008|0–509|
|0x5C04B0–0x5C4470|0x5C5094–0x5C9054|510|35–32621|

Rows are four-byte aligned, stride 0x20. Bytes +0..+0x1B are opaque and digest-like in appearance. At +0x1C a small LE u32 fits, as does a u16 plus two padding bytes. Repeated values rule out unique row IDs. No digest algorithm or semantic link to segments is established.

Run `python3 astra_out/sfi_map.py IMAGE` from the project root. Add `--records` to list all rows. The parser uses version-specific locations, checks boundary words, and prints samples at A–C. A sample size does not establish a structure length.
