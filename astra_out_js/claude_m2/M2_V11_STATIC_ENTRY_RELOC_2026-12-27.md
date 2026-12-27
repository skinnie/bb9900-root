# M2 V11 — relocate callable GCM routines onto existing class18 static entries

Date: 2026-12-27. Offline build + validation PASS; device test ready.

## Why V10 failed
V8–V10 relocated GHASH/readGcmTag/readGcmOpen to new code offsets and wrote fake
14-byte headers at 0x50fe/0x51fa/0x52ba. Their call tokens (`07 12 0c 51`,
`07 12 c8 52`, `07 12 08 52`) referenced offsets 0x510c/0x5208/0x52c8, which are
NOT entries in class18's classdef static routine table. Only original routine
offsets (0x5130, 0x5367, 0x54be, etc.) are valid static-call targets. So the
first GCM write seal call to GHASH failed after CTR/AES, after CCS was sent and
before any Finished bytes were written — matching the capture.

## V11 layout (P5 page; non-overlapping)
- readGcmTag direct at existing entry 0x5130 (header 0x5122, 314B incl enter).
- GHASH: header 0x5359, entry 0x5367 trampoline `0e a2 -> 0x526a`, stripped
  body 0x526a..0x5357 (237B).
- readGcmOpen: header 0x54b0, entry 0x54be trampoline `0e a2 -> 0x536b`,
  stripped body 0x536b..0x541c (177B).
- write handler part2 0x541c..0x547d (97B), part1 0x54c2..0x5606 (324B).
- read splice cave 0x50fa..0x5122 (40B), ccs body 0x5493..0x54ac (25B) with
  live checkCipherSuite entry 0x548f = `0e a2 02 00` -> 0x5493.
- preserved: checkCipherSuite stackmap+header 0x547d..0x548f, class18 <init>
  9B header 0x50f1..0x50fa, class18 clinit 0x560a..0x5632.
- CTR stays at existing class13 entry 0x2790 (header 0x2782).
Tokens: GHASH `07 12 67 53`, readGcmTag `07 12 30 51`, readGcmOpen
`07 12 be 54`, CTR `07 0d 90 27` (all existing static entries).
Retains V10 GCM params (slot25=4/slot19=16), connstate ifeq fixes, V9 wrappers/J0 fix.

## Artifacts
- `code_candidate_v11.bin` sha256 `23e612e109c27a697292fb153afd56a8b71974639360cd897342b4c6b49ec03b`
  (53512B, 32 patches; `m2_build_v11.py`, `m2_candidate_v11_manifest.json`).
- `stage_cipher_v11_stageB.js` sha256 `7e6461615ed5d10e384082a6d0f9865cef57b30a80e37a729e2a588db082dc27`
  (stub 342/360).
- `m2_validate_v11.py` ALL PASS: reproducible emit, diff coverage, blob decode/branches,
  placement overlap, headers, static-entry token assertions, protected regions,
  writer oracle 0..4080 incl 4064, read oracle 30/30 decrypt+seq++ + 30/30 tamper.
