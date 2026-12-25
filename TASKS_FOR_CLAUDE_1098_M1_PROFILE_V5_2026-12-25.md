# 1098 M1 profile V5 — emit exact cave handler bytes + full offline builder (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/` changes, no staging edits).

## Context

- V4 solved the no-cave blocker: `verifyCertificateCapabilities` @ `0x3f6f..0x4142` becomes `0x3f70: 41->1f` return + frees `0x3f71..0x4142` (465B cave); `clientHello` splice at `0x1f9a` `671893 -> a2d61f` (returns `0x1fe4`); `serverKeyExchange` tableswitch `0x2477`, tail `0x289d`; inline checks validated 12/12. Tools/deliverables mirrored under `astra_out_js/claude_1098/`, `opencode_work/claude_1098/`, `/tmp/opencode/claude_1098/`.
- 342 M1 is fresh-boot verified (device run R2158372): working 342 design uses unsigned priority data + `getCipherSuites` `ishr` + `getKeyExchangeAlgorithm` `i2s` normalization + `checkCipherSuite` `i2s` cave. See `/tmp/opencode/patch_image.py`, `/tmp/opencode/m1_assemble.py`, `/tmp/opencode/validate_m1.py`, `/tmp/opencode/web/templates/stage_cipher.js` (and `opencode_work/` mirrors).
- Durable 1098 binaries/layout: `opencode_work/claude_1098/net_rim_crypto-10_1098_code.bin`, `..._data.bin`, `tls1098_layout_full.json` (also in `/tmp/opencode/claude_1098/`). Use actual 1098 COD bytes, not 342 guesses.

## Required work (next pass)

1. **Emit exact cave handler bytecode for 1098** (assembled, not pseudocode):
   - `cave_ext` (clientHello extension writer; entry/cave/return and frame/maxStack/maxLocals rules; equivalent to 342 `ext_writer` at `0x36a0`; return `0x1fe4`).
   - `cave_ske` (EC `serverKeyExchange` parser; exact 1098 class/module tokens, EC ordinals 30/33/34/35, field 7, return tail `0x289d`).
   - `cave_keyex` (TLS `0x5f14` and SSL `0x13e0` i2s-normalized signed-short remap to internal kex ID; exact bytes for both siblings).
   - `clientKeyExchange` EC/RSA replacement (method `0x6fab`; exact alternative branch/bytes verified against 1098 ordinals/tokens and proper `goto_w`/branch targets).
   - `checkCipherSuite` i2s normalization (`0x42da/db/dc` compare site) — exact minimal bytes/cave if needed.
   - Verify all `mod/cls/rout` tokens for DataBuffer writers, EC constructors, ECDH `generateSharedSecret`, AES/other calls directly from 1098 code/layout; list each verified token with source offset. Do not leave inferred tokens unflagged.

2. **Complete 1098 M1 patch set and builder:**
   - Fill remaining inline specs: `getConnectionState` SSL/TLS switches/literals (AES128 + SHA256 MAC) and `getPublicKeyAlgorithm` switch check; priority data offset and unsigned values; `"SHA256"`/`"EC256R1"` literals/data references; EC/ECDH classrefs; `verifyCertificateCapabilities`; `serverKeyExchange` hijack arm/tail.
   - Keep `frame-follows-source` maxStack/maxLocals updates for every branch-into-cave and record them.
   - Deliver `m1_assemble_1098_v5.py`, `patch_image_1098.py` (or equivalent), complete patch table JSON (`astra_out_js/tls1098_m1_patch_table_v5.json`), and offline validator that verifies all bytes/prechecks/branch targets/stack control-flow and emits a patched logical 1098 image. Include required scan tokens/pages/anchors and what remains device-dependent (runtime addresses/tokens only).
   - Note 1098 prerequisite stages (baseline/encdec/snitrust/verify) where offline mapping is possible; leave `@@` tokens for runtime bases.

3. **Deliverables**
   - `astra_out_js/CLAUDE_1098_M1_PROFILE_V5.md` (status/blockers/verified table; only mark READY when all handler bytes and builder validate).
   - `astra_out_js/tls1098_m1_patch_table_v5.json`, code mirrored to `/tmp/opencode/claude_1098/`, `astra_out_js/claude_1098/`, and `opencode_work/claude_1098/`.
   - No live/device changes.
