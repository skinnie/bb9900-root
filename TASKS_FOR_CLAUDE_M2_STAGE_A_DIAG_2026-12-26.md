# Task: Independently diagnose M2 V7 Stage A pre-ClientHello HTTPS failure (342)

Date: 2026-12-26. Owner: Claude M2 session (forked background worker).

## Ground truth
- Device: BB9900, OS 7.1.0.342, crypto-10 code image 53512B.
- M1 baseline `/tmp/opencode/code_patched_cur.bin` works on device (HTTPS/TLS12 verified).
- Candidate `/tmp/opencode/code_candidate_v7.bin` == M1 baseline + 28 patches listed in `astra_out_js/claude_m2/m2_candidate_v7_manifest.json`.
- Device staging applied exactly those bytes (`tv` template M2_SEGS verified byte-identical to candidate offline) in RAM over working M1.
- Result: every HTTPS XHR fails before any ClientHello is sent. Raw TLS proxy/capture shows phone opens TCP then sends ONLY `15 03 03 00 02 01 00` (close_notify), then server replies fatal unexpected_message. No ClientHello bytes on wire.
- Pre-patch same M1 baseline completed TLS handshakes to same servers successfully. Despite failure, the close_notify itself is written as a valid TLS record, so some record write path succeeds.
- Last stage logs: `S292_STATUS magic=5343414e st=600d0001`; no other patch error.

## Key facts already checked by Main
- Runtime page tokens map: P2B=code page origin 0x1e70, CHB=0x2e70, VSC=0x3e70, P5B=0x4e70, P6B=0x5e70, P7B=0x6e70, P8B=0x7e70.
- Initial `SSLRecordProtocol._currentWrite` (field28) is `new SSLConnectionState(OutputStream)` in `SSLRecordProtocol.initialize @0x57b6`; ConnectionState constructor sets no `_ivSize`, default 0. ConnectionState vtable base=3; slot12 = getIVSize, slot13=getMAC, slot9=getHashSize, slot31=getEncryptorEngine, slots34/35/36 setIV/setEncryptorEngine/setDecryptorEngine.
- M2 write group patches: header @0x5d07 maxLocals 14->28, maxStack 6->8; trampoline @0x5df9 goto_w 0x54be; write parts @0x54be (324B) and @0x539d (97B). Entry tests `this.fld28.getIVSize()==4`; CBC path reproduces `41 3a 33 09` then goto 0x5dfd.
- M2 patch 18 range 0x54be..0x5601 also overwrites `writeClientCertificate` header/body (not known to execute before ServerHello). Patch 21 range 0x7243..0x7397 overwrites several TLSCipherSuites static methods; patch 23 range 0x2605..0x26b6 overwrites SSLCipherSuites methods.
- Other M2 groups: TLSCipherSuiteFactory.getConnectionState routing 0x6e94..0x704f; connstate caves/tramps 0x2701/0x273e from 0x23ef/0x22d9; serverCertificate skip @0x3573; GHASH @0x5130; checkCipherSuite relocation @0x52c0/0x548f; CTR @0x2790; read trampoline/splice/caves; keyex cave @0x7425 from @0x70d6.

## Constraints
- Offline/read-only analysis only. Do NOT touch phone, live staging server, or live code memory.
- Do NOT modify git-tracked files except your new report under `astra_out_js/claude_m2/`.
- Use `/tmp/opencode/code_patched_cur.bin` and `/tmp/opencode/code_candidate_v7.bin` with `/tmp/opencode/coddis.py` to inspect bytes; `/tmp/opencode/dis_bbvm.py` defaults to stock code, so don't use it for patched bytes without passing the right image.

## Deliverable
Write concise report `astra_out_js/claude_m2/STAGE_A_DIAG_2026-12-26.md` with:
1. Exact likely failing instruction/address/path or ranked hypotheses with evidence.
2. Why ClientHello cannot reach wire while close_notify can be emitted.
3. Minimal concrete fix (template/manifest/patch byte change) ready for Main to apply and retest.
4. Any additional device facts needed if not offline-resolvable.

Focus on finding a real bug, not generic summaries. If you find nothing conclusive, report the strongest counterexample/evidence and propose next minimal device test.
