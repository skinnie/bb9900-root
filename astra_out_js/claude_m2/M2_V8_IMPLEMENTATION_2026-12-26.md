# M2 V8 implementation — relocated read handlers + optimized P5 packing (342)

Date: 2026-12-26. Status: offline generated; validation in progress.

## Problem resolved
V7's `stage_cipher_m2_plus_readgcmtag` and `plus_connstate`/`plus_ctr` bisection showed:
- only M2 #20-21 (readGcmTag) is pre-ClientHello fatal; #14-15 (CTR) and #5-8 (connstate) pass S290.
- The old readTag/readOpen placements overwrote live TLS/SSL method slots, and P5 dead-budget
  was 36B short after keeping the proven-dead cluster intact.

## V8 P5 packing (all inside class18 dead ranges; P5 page 0x4e70)
Span A: `[0x50fe,0x547d)` 895 B:
- GHASH header `0x50fe` / body `0x510c` (238 B) -> ends `0x51fa`
- readGcmOpen header `0x51fa` / body `0x5208` (178 B) -> ends `0x52ba`
- readGcmTag header `0x52ba` / body `0x52c8` (**314 B compact**, optimized) -> ends `0x5402`
- write-handler output half `0x5402` (97 B) -> ends `0x5463`
- relocated checkCipherSuite cave `0x5463` (25 B) -> ends `0x547c` (1 B spare to `0x547d`)
Span B: `[0x5493,0x560a)` 375 B (starts after checkCipherSuite trampoline `0x548f..0x5492`):
- write-handler crypto half `0x5493` (324 B) -> ends `0x55d7`
- read-splice test cave `0x55d7` (40 B) -> ends `0x55ff` (11 B spare to clinit header `0x560a`)
Preserved untouched: checkCipherSuite stackmap/header `0x547d..0x548f` (and trampoline at `0x548f`),
class18 `<clinit>` `0x560a..0x5632`, keyex M1 cases/tail, getPriority/verifyPriorities, M1 data.

## Tokens / trampolines updated
- GHASH call: `07 12 0c 51` (class18, body 0x510c)
- readGcmTag call: `07 12 c8 52` (class18, body 0x52c8)
- readGcmOpen call: `07 12 08 52` (class18, body 0x5208)
- CTR call unchanged: `07 0d 90 27` (class13 body 0x2790)
- write trampoline at 0x5df9 -> 0x5493; read trampoline at 0x596f -> 0x55d7;
  ccs trampoline at 0x548f -> 0x5463 (`0e a2 d2 ff`).

## readGcmTag compact optimization
- Same algorithm/contract as old readGcmTag. Replaced the 3-byte type/ver baload/bastore loop
  with `arraycopy(fld8, 0, ghIn, 8, 3)` and reused short locals 6/7/8 for k / ghlen / nblk+seq.
- Body length: 341 B -> **314 B** (saves 27 B), still valid 3-arg/void 14-byte normal header.
- Executed offline against AES-GCM oracle (30/30 decrypt+seq++, 30/30 tamper reject).

## Artifacts
- `astra_out_js/claude_m2/m2_candidate_v8_manifest.json` (28 patches)
- `/tmp/opencode/code_candidate_v8.bin` + synced `astra_out_js/claude_m2/code_candidate_v8.bin`
  sha256 `82f71c632ede09d8abc0c3b996565cb55740838d96ce4c6a1985612ff695dd2e` (53512B)
- `astra_out_js/claude_m2/stage_cipher_v8_full.js` (raw template, 28 M2 segments, updated prechecks;
  render-substitution `node --check` PASS; all code-page checkByte values verified against candidate)
  and `/tmp/opencode/web/templates/stage_cipher_v8_full.js`.
- `astra_out_js/claude_m2/m2_validate_v8.py` (reproducible emit, diff coverage, branch targets,
  header/layout, protected M1 regions, relocated read oracle, template checks, NIST validator).

## Known residual live-method overlap debt (documented)
- #5-8 connstate still overwrites `SSLCipherSuites.addCipherSuite` header/body; device-verified
  passing on S290 (`plus_connstate`). Kept because needs P2 space; no pre-ClientHello call.
- #14-15 CTR still overwrites `SSLCipherSuites.removeCipherSuite/removeAll/header prioritize`;
  device-verified passing on S290 (`plus_ctr`). Kept for P2 budget.
- Relocated readGcmTag at 0x52c8..0x5402 overwrites dead cert/DH helper area including
  `serverAcceptsCertChain @0x5359` (raw callers only in `clientCertificate @0x3b7d`, not used in
  server-only-auth handshakes). Latent debt; test S290 will confirm on the normal path.
