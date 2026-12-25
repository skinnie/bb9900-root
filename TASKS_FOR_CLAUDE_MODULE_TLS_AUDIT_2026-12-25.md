# Offline task — static TLS-stack usage audit across 342 modules/apps (2026-12-25 03:40 UTC)

Read-only / offline. Do not touch phone/staging/logs, do not edit `astra_out_js/AGENT_SYNC.md`.
Write only `astra_out_js/CLAUDE_MODULE_TLS_AUDIT.md`.

## Question

TLS 1.2 patches live in `net_rim_crypto-10` (`SSLHandshakeProtocol` SNI v5 + sigalgs,
explicit-IV record layer, `0x003C` AES128-SHA256, `verifyServerCertificate` bypass `0e 22 -> 0e 1f`).
Browser HTTPS works. We need to know which other system apps/modules will inherit the patches
and which use a different TLS implementation or extra checks.

## Deliverable

`astra_out_js/CLAUDE_MODULE_TLS_AUDIT.md` with:

1. **Modules/apps that reference `net_rim_crypto` TLS classes** (`SSLHandshakeProtocol`,
   `TLSHandshakeProtocol`, `SSLCipherSuiteFactory`, `TLSCipherSuiteFactory`, `SSLConnectionState`,
   `SSLBlockEncryptor/Decryptor`, etc.):
   - Email / messages modules (e.g. `net_rim_bb_email*`, `net_rim_bb_messaging*`, `net_rim_bb_im*`),
     Browser/BrowserField (`net_rim_bb_browser*`), BBM, App World, enterprise/push modules, etc.
   - Use the decompiled 342 sources / class lists available under `/tmp/opencode/analysis_backup/`
     and `/tmp/opencode/deccldc/`, repo extracted files, and module strings/imports in the workspace
     (`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/`).
2. **Modules/apps with their own TLS/SSL stack or crypto** (e.g. bundled BouncyCastle, miniTLS,
   OpenSSL, WebWorks/Android runtime, J2ME apps, third-party apps like the user's "Bold Podcasts"
   Astra-built app) — note how to recognize them from app cod/jar contents.
3. **Email TLS path specifically**: which classes the stock Email app uses for outbound/inbound
   HTTPS/IMAP/POP/SMTP TLS, whether it calls the same `net_rim_crypto-10` handshake/record classes
   patched by our stages, and any extra app-level certificate/hostname checks that bypass our
   `verifyServerCertificate` patch. Cite exact class/method references if found.
4. **Risk list / call sites where behavior may differ**:
   - hostname/SNI population differences (`clientHello` SNI writer relies on the connection's
     hostname field — apps connecting by IP or different API might omit/mis-set it),
   - separate trust managers/checks,
   - connection types using BIS/MDS proxy vs direct TCP,
   - missing suites (ECDHE/ECDSA/GCM/TLS1.3) for modern endpoints.
5. **Practical test plan**: 3–5 quick on-device checks (using stock Browser, a small test app
   already in the repo under `apps/probeapp`, `apps/tlstest`, or another app that uses the stock
   `ConnectionFactory`) to distinguish "inherits net_rim_crypto patches" vs "own stack".

Keep it concise; cite file paths/lines and module names. No device or staging actions.
