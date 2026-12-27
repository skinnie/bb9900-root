# BB9900 TLS 1.2 on-device staging pages (host side, port 8080)

> **Legacy snapshot (2026-12-25).** The maintained, ready-to-run kit is now in
> [`reentry/`](../reentry/README.md) with the M1+M2 V12 GCM/CBC patches and
> `./reentry/start.sh`. Files here are kept for research/history only.

Small HTTP staging server used by the BlackBerry 9900 Browser to apply the in-RAM
TLS 1.2 patches via the JSC exploit and verify HTTPS.

## Files
- `dyn_server_v2.py` — staging server (`:8080`); maintains run state, serves stage pages.
- `templates/stage_scan.js` (S286) — leak + discover module/data bases (P2,P5,P6,P8,P7,D1,D6,CH,SD,VSC).
- `templates/stage_baseline.js` (S287) — SHA-256 PRF/Finished, full-secret, page5 digest operands, D1/D6 classrefs.
- `templates/stage_encdec.js` (S288) — explicit-IV TLS1.2 record enc/dec (ENC/DEC bytecode at P6+0x537, P2+0x1ef).
- `templates/stage_snitrust.js` (S289) — SNI v5 + signature_algorithms (`000d 0004 0002 0401`) + trust bypass `0e 22 -> 0e 1f`.
- `templates/stage_cipher.js` (S292) — AES128-SHA256 `0x003C` (literal header `[06,00,24,d8]` + `SHA256\0` at D1+0xab0/0xab4, cipher/MAC switches, priority/KEX patches).
- `templates/stage_verify.js` (S290) — local SNI/plain XHR + Cloudflare/Google/GitHub probes.
- `templates/stage_mega.js` (S293) — EXPERIMENTAL merged 4-patch stub; **causes phone shutdown** (stub relocated to `DBUF+0x11000`, outside proven executable `V` page). Do not use.
- `templates/stage_seq.js` (S293) — EXPERIMENTAL one-page sequential 4 stubs at `V+0xA40`; BASE succeeds but 2nd-phase `writeDB` crashes browser after trigger #1 (re-arm state issue). Do not use yet.
- `build_mega.py`, `build_seq.py`, `dump_sc.js` — builders / Node stub-dump harness.

## Env switches for dyn_server_v2.py
- default (no env): proven sequential pages `scan -> baseline -> encdec -> snitrust -> cipher -> verify`
  (browser tab may close after 1-2 heavy pages; reopen `/reentry` to resume; server retries current stage).
- `MEGA_FLOW=1` + `SEQ_FLOW=1`: scan -> `stage_seq.js` -> verify (experimental).
- `MEGA_FLOW=1`: scan -> `stage_mega.js` -> verify (dangerous: phone reboot).
- `RELOC_BASELINE=1`: baseline stub relocated to `DBUF+0x11000` (dangerous: phone reboot; diagnostic only).
- `RESUME_VERIFY=1 RESUME_RUNID=<id>`: resume at idempotent verify stage.
