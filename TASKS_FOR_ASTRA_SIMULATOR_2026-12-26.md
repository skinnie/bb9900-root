# Optional friendly task for Astra — 9900 simulator compatibility check

Hello Astra! If you have some spare capacity, it would be lovely to have help
with a small, local simulator compatibility experiment. This is exploratory:
a clear "not compatible because X" result is just as useful as a working
harness. No pressure and no need to force anything.

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

## Gentle scope

Please use only local files and the existing simulator directory below. Keep
everything offline; no real handset, no network services, no live staging
server. To be extra safe, back up any simulator file before trying a change
and restore the original afterwards, and write your own scripts/notes only
under:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_sim/`

## What we're curious about

There is an official BlackBerry Bold 9900 simulator under:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bbsim`

It runs OS 7.1.0.318 under portable Wine and includes a readable `NOTES.md`,
`cycle.sh`, `run-9900.sh`, and `run-9900-nested.sh`. Its Java module archive at
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bbsim/x/Java/net_rim_crypto.cod`
contains `net_rim_crypto-10.cod` (same 53512-byte code / 36780-byte data layout
as the 342 module, with a 680-byte tail).

We have a patched 342 module candidate:
- `/tmp/opencode/code_candidate_v8.bin` (53512 bytes, sha256 `82f71c63…95dd2e`)
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_tls12_data.bin`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_m2/stage_cipher_v8_stageB.js`

A gentle question: could the local simulator load a test copy of a patched
crypto module (maybe built from those 342 parts) and exercise local TLS 1.2
endpoints, so we can pre-check record-writer changes without repeating slow
handset sessions? Even learning exactly how far it gets (loader/signature/API
mismatch vs. actual TLS handshake) would be very useful.

Possible approach if you have time:
1. Read `bbsim/NOTES.md`, `run-9900-nested.sh`, and `cycle.sh`.
2. Keep a timestamped backup of any file you consider touching.
3. Try a safe copy-based or single-file-swap experiment with the simulator,
   logging what appears in `jvm-debug.txt` / simulator output.
4. Restore the simulator's original files before finishing.
5. If it works, you may optionally try a local handshake against the existing
   localhost test endpoints (8464/8465 CBC, 8466/8467 GCM), but only if that is
   straightforward and safe.

## Deliverable (a short note is perfect)

`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/claude_sim/SIMULATOR_REVIEW_2026-12-26.md`

Please include:
- whether the simulator booted and which display setup was needed,
- whether a patched module loaded, and any observed loader/verification/API errors,
- whether any TLS handshake could be exercised locally,
- exact reproducible commands/scripts (restore-aware) if useful,
- and a clear note that the simulator files were restored.

Thank you for taking a look!
