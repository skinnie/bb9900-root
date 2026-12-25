# M2 GCM 342 — record splice candidate for device loop (offline assembly, no live edits)

Task owner: Claude (offline/read-only w.r.t. live staging/device; no phone, no `/tmp/opencode/web/`, no live staging edits).

## Context

Your last pass resolved items 1–3 byte-exact; only the **record splice** remains:
- routing caves + GCM connection-state blocks + validated `gfmul`/`ghash`/`ctr` + record transform (NIST/pycryptodome tested),
- key expansion already sizes from state (16B key / 4B implicit IV / 0 MAC),
- sequence number = `SSLRecordProtocol` field 4, auto-incremented at 342 `0x5db4`; 13-byte AAD built at `0x5d76`.

Because execution validation requires the device record/buffering path, this next pass must emit a **complete, device-testable candidate** (full M2, not half-GCM), even though you cannot execute the stream/buffer path in your BBVM. Main will integrate into staging and run the S292-style device test loop.

## Required work

1. **Assemble the actual record splice bytecode and patches** for 342:
   - `updateWriteConnectionState` (`0x23cf`) and `updateReadConnectionState` (`0x22b9`): add clean AEAD/GCM branches detected by connection-state IV length == 4 (or another robust marker you specify); create/store raw `AESEncryptorEngine` (`net_rim_crypto-1` class #3) + 4-byte implicit IV + any needed GHASH/H value; preserve CBC/M1 paths exactly.
   - `SSLRecordProtocol.write` (`0x5d15`) and `.read` (`0x5870`): hook GCM framing:
     - write: explicit_nonce(8)=seq? or your specified deterministic nonce strategy; nonce = implicitIV(4)||explicit_nonce(8); ciphertext via CTR starting J0+1; tag = GHASH(H, AAD, ct)^AES(J0); payload=explicit_nonce(8)||ct||tag(16); update record header length and increment record sequence exactly once; keep handshake/CCS/Finished working.
     - read: parse explicit_nonce/ct/tag, reconstruct AAD from sequence+type+version+plaintext_length (record payload length - 8 - 16), verify tag constant-time before releasing plaintext via CTR; on mismatch route to existing bad-record-MAC/alert path; increment sequence consistently with CCS/Finished.
   - Provide exact code bytes, cave layout (WTLS dead-code cave(s) or other proven safe 342 cave), `goto_w`/branch math, maxStack/maxLocals/header changes, and all target offsets/prechecks. Include how existing 13-byte AAD/macHeader path is reused or replaced.
   - Handle buffer/length assumptions explicitly: record lengths, `field10`/`field14` size calculations, stream reads, explicit-IV/CBC code paths, pending buffers; identify anything the device test should log first if it fails.
2. **Suite enablement + M1 compatibility**:
   - Extend priority data for `0xC02F` (`-16337` signed) and `0xC02B` (`-16341` signed), keeping M1 unsigned 4-suite priority working. **Watch the data-slot pitfall:** M1's `getPriority` is `arrayinit len=16` at raw `0x378`; adding two suites needs 6 ints (24 bytes) at a safe data slot (you can reserve/choose another data offset/cave or carefully prove overwriting raw `0x378+16` is safe). Give exact `getPriority`/data patch bytes and `getKeyExchangeAlgorithm` i2s-normalized mapping (both unsigned and signed short forms) + `checkCipherSuite` compatibility.
   - Confirm `getConnectionState` routing cave values and any `SSLCipherSuiteFactory`/`SSLMAC` details; route GCM to NULL MAC/AEAD without affecting M1 CBC suites.
3. **Emit device-test candidate artifacts**:
   - Extend `m2_assemble.py` / `m2_patch_image.py` to support an explicit candidate flag, e.g. `--emit-candidate` (still refuse plain `--emit` unless you have fully validated); candidate should apply on current M1 342 image and emit:
     - complete patch table (target, original bytes, replacement bytes, prechecks, header/maxStack/locals, cave map),
     - patched `code_candidate.bin`/`data_candidate.bin` + byte-diff manifest suitable for the browser staging SEGS payload table,
     - required extra scanned pages/anchors if any (prefer only existing files/offsets where possible).
   - Include static checks: stack/control-flow for all new/modified methods, branch range math, cave no-overlap, M1 CBC path unchanged.
   - Update `CLAUDE_M2_GCM_342_DESIGN.md`, `CLAUDE_M2_GCM_342_PATCH_TABLE.json`, and mirror tools under `astra_out_js/claude_m2/`, `opencode_snapshot_2026-12-24/claude_m2/` (and `opencode_work/claude_m2/` if convenient).
   - Mark status clearly as `DEVICE-TEST CANDIDATE` (not READY until device passes); no live edits/device actions.

## Testing notes for main

- Main will then build a static no-reboot test page (or fresh-boot stage) applying the candidate on top of current M1, probe local ECDHE-GCM servers (new `:8466` etc.) and capture wire bytes; include a quick fallback probe (`:8464`/`:8465`) to ensure M1 still works.
- If write and read paths can be staged independently safely, note exact split; otherwise keep full candidate and give the first diagnostics to log (sequence value, AAD bytes, key/IV lengths, payload length).

No live edits or device actions.
