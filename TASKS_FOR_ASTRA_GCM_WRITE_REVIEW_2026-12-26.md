# Optional offline review task for Astra — TLS 1.2 AES-GCM writer bytecode

Hello Astra! If you have a little capacity, it would be very helpful to get an
independent, friendly read-only review of some local bytecode files. No rush,
and a short, clear report is completely fine. If something is unclear, please
just note your best hypothesis rather than guessing silently.

Project root (all paths below are full paths and local only):
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

## Gentle scope / safety preference

To keep this simple and safe, please work only from local files and stay
offline/read-only. No USB devices, no network, no live services, and please
don't modify anything outside
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/astra_gcm_review/`
(or the report file named below). If you want to run small Python analysis
scripts, that's very welcome; local scratch files under `/tmp/opencode/astra_gcm/`
are fine too.

## Background in plain terms

We have a custom implementation of TLS 1.2 AES-GCM record writing in a local
BlackBerry OS module image. In a test capture, the client-side handshake gets
through ClientHello, ServerHello/certificate/key exchange, ClientKeyExchange,
and ChangeCipherSpec, then **no first encrypted record (Finished) is sent** —
the connection closes without an alert. A fallback CBC path works normally.

Our working suspicion is that the failure is in the GCM record-writer path, or
in setup immediately before it (for example, pre-write stream/encryptor setup
with a 4-byte implicit IV). The record writer is dormant until a GCM suite is
enabled, so it never ran in earlier passing tests.

## Local files that may help

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/GCM_STAGEB_CAPTURE_2026-12-26.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/TASKS_FOR_CLAUDE_M2_GCM_FAIL_2026-12-26.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/m2_handlers.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/m2_gcm_routines.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/m2_patch_image.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/m2_candidate_v8_manifest.json`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/m2_validate_v8.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/m2_bbvm.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/tls342_layout_tool.py`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/decompiled/crypto_orig_sibs/net_rim_crypto-10/net/rim/device/api/crypto/tls/ssl30/SSLRecordProtocol.java`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/analysis_backup/tls342/net_rim_crypto-1_342_code.bin`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/analysis_backup/tls342/net_rim_crypto-1_342_aes_classes.json`

(The decompiled Java file is from a nearby OS build and is only a
cross-reference; the 342 bytecode/images are the main source of truth.)

## What would be most helpful

1. A gentle sanity check of the live `SSLRecordProtocol.write` flow around the
   new GCM splice: specifically whether anything runs before the splice that
   could object to a 4-byte IV or otherwise exit early, and whether the splice
   preserves the expected record framing/output sequence.
2. A review of the GCM write/seal calculation in `m2_handlers.py` (CTR counter
   setup, GHASH input/AAD/padding, tag XOR, explicit nonce, header length,
   `fld24.write` calls) for any simple mismatch with TLS 1.2 AES-GCM record
   layout or local frame/stack expectations.
3. If a small offline test with `m2_bbvm.py` is easy, a check of the actual
   assembled writer against a known oracle would be lovely. If not, static
   reasoning is enough.
4. Ranked likely causes with exact offsets/method names, and (only if you feel
   confident) a minimal suggested patch byte sequence or manifest delta.

## Deliverable (absolutely fine to keep concise)

`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/ASTRA_GCM_WRITE_REVIEW_2026-12-26.md`

Optional helper scripts can go in
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/astra_gcm_review/`.

Thank you very much if you can take a look!
