# Offline tasks for Claude — Round 5 (2026-12-25 01:50 UTC)

Scope: offline/read-only static analysis. Do not touch live device/staging/logs. Write reports under `astra_out_js/` and append under `## CLAUDE -> MAIN` in `astra_out_js/AGENT_SYNC.md`.

## Current verified state
- Boot after 01:30 UTC, bases: P2=0x456d0000, P5=0x456cf000, P6=0x4578b000, P8=0x456cc000, D1=0x43806000, D6=0x43a6c000, CH=0x456a9000, P7=0x456d3000, SD=0x43804864, VSC=0x456a8f45.
- Full pipeline R0146441 completed through **S290 final verify**:
  - S286 scan OK, S287 baseline st=600d0001, S288 encdec st=600d0001, S289 SNI+trust v5 st=600d0001, S292 cipher 0x003C st=600d0001, S290 verify.
  - S290: SNI local 8443 XHR 200, plain 8445 XHR 200, Cloudflare OK, Google OK, **GitHub OK**, S290_DONE.
- TLS1.2 baseline + explicit-IV ENC/DEC + SNI v5 (with signature_algorithms `000d 0004 0002 0401`) + verifyServerCertificate bypass `0e 1f` + AES128-SHA256 (`0x003C`) all work.
- 0x003C fix: literal header `[06,00,24,d8]` at D1+0xab0 + `SHA256\0` at D1+0xab4; clientHello block 0x705b uses bipush 32 + ldc 0x15c0.
- SNI v5 in `web/templates/stage_snitrust.js`: 74-byte SNI writer at clientHello 0x315b, `a1 1a` at 0x319b -> 35-byte sigalgs writer at 0x31b6, `a1 cd` back to 0x31a5. 2-stage-per-page/in-page loader and retry logic in `web/dyn_server_v2.py`.

## Open issues / offload requests
1. **Pipeline/browser robustness**: BB browser tab still closes/crashes after some stage groups (`eglmanager::createwindows surface failed`) or when repeated page navigations occur; final run required user re-clicking. Audit loader memory/GC strategy vs page-navigation/EGL limits, propose most robust one-tap flow using existing stage JS (no phone reboot ideally).
2. **Modern suites**: plan exact minimal patch for ECDHE_RSA/ECDHE_ECDSA + AES-GCM (e.g. 0xC02F / 0xC02B / 0xC027) on 342; identify required key-exchange, ServerKeyExchange signature verify, key schedule, AEAD record path, and classrefs/code space. If GCM is too large, prioritize ECDHE_RSA_AES128_CBC_SHA256 (`0xC027`) or ECDHE_RSA_AES128_CBC_SHA (`0xC013`) to cover Wikipedia/ECDSA-cert hosts.
3. **Trust**: audit `verifyServerCertificate` bypass and propose narrower patch preserving hostname/expiry/signature; locate 342 trust store / bind to runtime modern root registration; no live changes.
4. **TLS1.3 feasibility**: brief verdict and rough effort estimate (already noted as large rewrite).
5. **Testing matrix / docs**: list remaining regression checks for browser/email/app-wide HTTPS and session resumption.
