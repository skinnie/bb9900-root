# Addendum — 1098 COD RSA verifier strictness (settles open item #1/#10)

Date: 2026-12-27. Offline disassembly of `firmware/UMTS/rim0x07001204.sfi` (1098 / 5.1.0.705).
Closes the "is the e=3 padding comparison lax?" question left open in
`1098_SIGNING_REAUDIT_2026-12-27.md` §4.2 / ranked hypothesis #10.

## Chain
- `0x40235a7c` (ARM wrapper) tail-calls `0x40260554` (verified via `dis_1098.py 0x40235a7c 0x40235b60`).
- `0x40260554` dispatches:
  - `(r7==0x16 && r5==0x2a)` -> `0x40260244` (non-RSA/PGP-style path)
  - `(r7==0x80 && r5==0x80)` -> `0x40260370` (RSA-1024 path; 128-byte recovered block)
- `0x40260370`: `0x402e4e9c/0x402e4df8/0x402e4f44` = raw RSA public op (e=3) into a 0x80-byte buffer at
  `sp+0x40`; `0x4026049c..0x40260544` = strict PKCS#1 v1.5 padding check.

## Padding check at `0x4026049c..0x40260540` (VERIFIED)
1. `block[0] == 0x00 && block[1] == 0x01` else fail (`0x402604a8`).
2. Scan `0xFF` from offset 2; if it reaches offset `0x80` -> fail (`0x402604c0..0x402604d8`).
3. First non-`FF` byte must be `0x00` (`cmp r1,#0` / `bne fail` at `0x402604e8`), hash start
   `r4 = r0 + 1`.
4. Remaining length `0x80 - r4` must be **exactly** `0x23` (35) or `0x14` (20) (`0x402604f0..0x40260524`):
   - `0x23`: 15-byte prefix at `0x4050ce65` must match (`0x402604fc..0x40260518`, 15 bytes =
     `30 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14`), then hash offset advances by 15.
   - `0x14`: raw 20-byte SHA-1 at `block + r4` (no DigestInfo) — this is the form RIM uses for COD
     signatures (matches `cod_sig_verify_1098.py`: `00 01 FF*105 00 || SHA1(file[0:0x14b58])`).
5. Constant-time-ish 20-byte compare against caller hash (`0x404898a0`), `*out=1` only on exact match
   (`0x40260528..0x40260544`).

## Verdict
The 1098 COD RSA-1024 verifier is **strict/canonical** (exact `00 01 FF..FF 00` + exact remaining
length 20 or 35 + exact hash match). No Bleichenbacher/lax-padding e=3 forgery path. Combined with
`cod_sig_verify_1098.py` (signature covers header+code+data with SHA-1), offline re-sign/forgery stays
**DEAD**. The 9930 session-17 "DigestInfo required" note was incomplete: 1098 accepts both DigestInfo
(0x23) and raw SHA-1 (0x14) forms; RIM CODs use the raw form.
