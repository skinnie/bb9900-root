# Archived CRC comparisons

For each byte XOR it into the low byte of the register, then shift right eight times, XORing 0xEDB88320 after each shift whose discarded bit was one. Start at aux (default zero) with no final XOR. The equivalent Python expression is `zlib.crc32(data, aux ^ 0xffffffff) ^ 0xffffffff`.

For cumulative registers P[i] starting with P[0] = 0, the zero-seeded CRC of block base+i−1 is P[i] XOR CRC(65536 zero bytes, P[i−1]). This follows from linearity of the register update. It assumes contiguous counts, identical initial state zero and full 64 KiB blocks. Parse captured hex as four little-endian bytes.

|Block|Register hex|Wire bytes|Source|
|---|---|---|---|
|0x17A|389ed5a8|a8d59e38|stock and individual reply|
|0x14A|8734129f|9f123487|prefix|
|0x14B|a2b001b1|b101b0a2|prefix|
|0x178|0d4a3d00|003d4a0d|prefix|

The supplied examples use wire order for 0x17A and register order for the other three. All 74 individual data replies through 0x149 match. The remaining 47 prefix results lack individual data replies. Zero results for 0x14C–0x177 do not prove zero contents. Stock file offset = 0xC + (block − 0x179) × 0x10000. Of 32 stock values, 29 match. Differences at 0x179, 0x191 and 0x193 agree with the session notes. CRC alone cannot establish their cause.

From the project root, raw indices start at zero and the raw row covers the entire requested range.

```sh
python3 astra_out/dc_oracle.py raw blocks.bin --start 0 --count 1 --aux 0
python3 astra_out/dc_oracle.py --compare /tmp/opencode/dc_blocks_342.json prefix /tmp/opencode/dc_prefix100.json
python3 astra_out/dc_oracle.py --compare /tmp/opencode/dc_blocks_342.json stock chevka_extract/chevka_payload.bin
```

The latter outputs are saved as prefix.csv and stock.csv.
