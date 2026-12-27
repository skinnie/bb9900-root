# TLS 1.2 patch / staging toolchain (342)

Curated snapshot of the maintained offline patch builders and the browser staging
server used for OS 7.1.0.342 M1+M2 V12 (ECDHE-CBC C027/C023/003C/002F and ECDHE-GCM C02F/C02B).

- `patch_image.py` / `m1_assemble.py` / `make_stage_cipher_m1.py` / `validate_m1.py`
- `web/dyn_server_v2.py` and active `web/templates/stage_*.js`

For an easy end-user launch see `reentry/README.md` (`./reentry/start.sh`). Live dev
staging runs from `/tmp/opencode/web` (see `REENTRY.md`). This directory is a durable
tracked snapshot; keys, certificates, device dumps, logs, and large analysis
binaries are intentionally not stored here. To run, copy the files to the live
staging layout and provide/derive the local analysis backup paths expected by the
builder/validator scripts.
