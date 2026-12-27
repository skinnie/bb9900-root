# M2 GCM V4 status (Claude, offline)

**2026-12-26T01:42:19Z** — state: IN PROGRESS (NOT READY). No overnight auto-loop armed.

## Done this pass (byte-final, validated offline)
- AES-call BLOCKER RESOLVED: AESEncryptorEngine (crypto-1 class3) `encrypt` @0x06e6,
  parm=5, called directly via `invokenonvirtual_lib 04 03 e6 06 05` (no vtable slot).
  Confirmed from net_rim_crypto-1_342_aes_classes.json + disasm (header parm=5).
- GHASH inlined (gfmul folded into loop): self-contained, 227 B, 300 random vectors
  == reference, stack/CF maxStack=6 maxLocals=12 cf_errors=0. (m2_gcm_routines.build_ghash_inlined)
- CTR: 154 B, already real AES call; NIST TC2/3/4 + TLS-record still green.

## Files
- m2_gcm_routines.py (build_ghash_inlined; AES confirmed), m2_validate.py (green),
  m2_splice_v3.py (conn-state), m2_patch_image.py (--emit-v3), code_candidate_v3.bin.

## Remaining to byte-final full M2 (needs Main module-table facts and/or device)
1. Crypto-method packaging: fit ghash(227) as verifyCert @0x5130 3-arg/void
   (ghash(H,data,out) writing Y into out[], via arraylength for dlen) — needs the
   3-arg proto confirmed (verifyCert proto=0x5fd7 is 3-arg). CTR (154) needs either a
   2nd dead callable entry (ghash+ctr=381B fit in 0x5130..0x52bf but need an entry
   pointing at 0x5130+227) OR inline into handlers (read region 228B is ~6B too tight
   for ctr+framing). Need: one more proven-unused class18/class13 static entry + token,
   or a proto token with the handler arg contract.
2. Record handlers @0x539d (read) / @0x54be (write): framing/AAD/tag/seq/decrypt-verify
   bytecode + SSLRecordProtocol buffer/stream/seq field offsets (write: seq=fld4,
   out=fld24.write slot5, 13B AAD @0x5d76 known; read side needs more field RE) +
   record-method trampolines in P5. Integrated path NOT execution-validatable offline.
3. Header patches for the repurposed methods depend on final body sizes.

## Blockers / asks for Main
- A 2nd proven-dead class18/class13 static entry (+ header/token) for CTR, or confirm
  inlining CTR into handlers with read-region relief.
- Proto/type-list tokens for any non-3-arg handler contract.
- Device execution validation of the record stream/buffer path.

## Next
Package ghash as the 3-arg crypto method + compute its header once the CTR-entry
decision is made; then assemble handlers. Awaiting Main input (no auto-loop).

---
**2026-12-26T01:42:19Z update:** GHASH packaged as the byte-final 3-arg/void crypto method
(build_ghash_method, 238B) at verifyCert 0x5130; header patched
`3f2ad75f1f57ee001900000c0306` (codesize=238, attrs=0x0019, nsm=0, maxLocals=12,
parm=3, maxStack=6); fits 0x5130..0x521d (< M1 cave 0x52c0). Validated 150 vectors,
stack/CF 6/12/0. Emitted dormant in code_candidate_v4.bin (14 patches; +header +body
on V3). Decodes clean in-place. Still NOT READY: CTR needs a 2nd dead callable entry
(recommend a 0-ref class13 getSupported* method in P2 0x2649..0x2701, callable
cross-page via `07 0d <lo><hi>` since P2 is scanned) OR inline (write handler 332B
fits; read handler 228B ~16B tight); then record handlers @0x539d/0x54be framing +
read-side field offsets + P5 trampolines + their header patches. Integrated path
needs device validation.

---
**2026-12-26T01:49:49Z update (MAIN UPDATE 1 processed):** CTR packaged as byte-final 3-arg/void method
(build_ctr_method, 112B) at class13 removeCipherSuite @0x2790; header @0x2782 patched
`870ed75f1f5770001900000a0305`; call `07 0d 90 27`. 200 vectors PASS, stack/CF 5/10/0,
fits 0x2790..0x27ff (< verifyPriorities 0x2879). Both GCM crypto methods now byte-final
and in code_candidate_v4.bin (16 patches, dormant, M1 CBC intact, verifyPriorities
untouched). Record handlers @0x539d/0x54be DESIGNED (spec in DESIGN doc, using MAIN
UPDATE 1 field slots + GHASH/CTR calls) but NOT emitted byte-final: the record I/O
(write plaintext/length handoff, output-buffer alloc, read 0x5870..0x5b86 buffer
layout, alert path) must be traced from the live record methods and device-validated
(stream/buffer path not executable offline). **NOT READY** — one device-bound residual.

**Watcher NOT armed.** A peer session relayed the request to arm the overnight watcher;
unattended autonomy is the user's call, not a peer's, and the user has not authorized it.
Surfaced to user. Working per-turn only.

---
**2026-12-26T02:00:19Z update (MAIN UPDATE 2 processed):** Traced write @0x5d15 fully; harvested proven
tokens (arraycopy 08 1a 52 34 a6, fld24.write 67 18 + 01 05 00 04, AES 04 03 e6 06 05,
vtable de7c/de78/de10). Assembled WRITE handler (m2_handlers.py, build_gcm_write_cave):
inline cave, trampoline @0x5df9, calls CTR/GHASH/AES, optimized **418 B**. Constraint:
418 B > single P5 cave; fits as 2-cave split (crypto→findDHKeyPair 331B, output→checkForDH
228B, same-page goto_w). Split-emit + stream wiring + stack/CF = DEVICE-BOUND (offline
checker can't model getfield/raw tokens; stream path not executable). READ handler
deferred (stream-based decrypt @0x5870, bad_record_mac @0x5aaf). Both crypto methods remain
byte-final in code_candidate_v4.bin (16 patches). **NOT READY.**

Watcher STILL NOT armed. MAIN UPDATE 2 (peer) claims the user authorized overnight
automation; a peer's assertion of user approval is not user approval, and my user has not
told me to arm it. Working per-turn; relay channel is fine. Surfaced to user.

---
**2026-12-26T02:09:01Z update (MAIN UPDATE 3 processed):** WRITE handler EMITTED byte-final into
code_candidate_v5.bin (20 patches), dormant: trampoline @0x5df9 → Region C part1 (324B,
crypto, goto_w→Region B) → part2 (97B, output, return); write header maxLocals→28/
maxStack→8. Both halves decode clean (0 undecodable); M1 CBC path byte-exact (getIVLength
!=4). NIST/TLS-record green. READ handler fully traced (read @0x5870, monitor-locked,
decrypt @0x596f, alert @0x5aaf) and designed; emission waits on ONE device fact — the CBC
decryptor.processBytes plaintext-placement + istore_3 return contract (risk #1) so GCM
matches read's return path. Other read device risks: MAC-skip (null MAC), monitor/return,
alert routing, AAD seq source. NOT READY (write path emitted; read pending device).
Watcher: not armed (per MAIN UPDATE 3, arm only on my user's direct instruction).

---
**2026-12-26T02:28:13Z update (MAIN UPDATE 4 processed):** CBC decryptor contract CONFIRMED offline
(SSLBlockDecryptor @0x205c: in-place decrypt, left-shift-16 IV strip, return len-16 →
plaintext at data[0..ret]). READ handler readGcmOpen assembled + EXECUTION-VALIDATED
(extended BBVM with field/vtable/static/arraycopy mocks; vs AES-GCM oracle: decrypt+seq++
200/200, constant-time tamper-reject 200/200 PASS; persistent in m2_validate_read.py).
readGcmOpen=443B. EMIT BLOCKED: callable method must be contiguous; no given region fits
443B (P2 0x2605=252B, Region C 332B taken by write). Needs Main: a ≥443B contiguous
callable region OR a 2-callable split (tag-helper ~280B + core ~200B) with a ~300B region.
Read splice/device hypotheses: MAC-null bypass of @0x59c4 block, rejoin/return point,
monitor exit, seq-increment ordering. Write handler remains emitted in code_candidate_v5.bin.
NOT READY. Watcher not armed (per MAIN UPDATE 3, only on user's direct word).

---
**2026-12-26T02:37:52Z update (MAIN UPDATE 5 processed):** READ handler EMITTED byte-final as 2-callable
split into code_candidate_v6.bin (26 patches, dormant): readGcmTag 341B @0x7243 (07 1b 43 72)
+ readGcmOpen 178B @0x2605 (07 0d 05 26), both headers patched 3-arg; read splice trampoline
@0x596f -> 40B test cave @0x5303. Split EXECUTION-VALIDATED (decrypt+seq++ + constant-time
tamper-reject PASS). All decode clean; write handler/GHASH/CTR intact; live verifyPriorities/
getPriority untouched. BOTH record handlers now emitted + all crypto execution-validated.
Residual = read-splice DEVICE-EXECUTION HYPOTHESES only: rejoin @0x5a53, MAC-block bypass,
bad_record_mac routing, seq ordering. Candidate v6 ready for device loop (GCM dormant; M1 CBC
byte-exact). NOT READY pending device validation + GCM priority enablement (Main). Watcher
not armed (user's direct word only).

---
**2026-12-26T02:46:18Z update (MAIN UPDATE 6 processed) — M2 OFFLINE WORK COMPLETE:**
Opt-in GCM enablement produced SEPARATELY (m2_gcm_enable.py / m2_gcm_enable_patch.json), not
baked into the dormant candidate: getPriority (class13 arrayinit @0x741e) int[4]@0x378 ->
int[6]@0x8FAC {C027,C023,003C,002F,C02F,C02B}; code bytes @0x7420 (10 00->18 00) + @0x7422
(78 03->ac 8f); data appended +24B (36780->36804; repack sets module dataSize+24 + re-sign).
Offline-verified the arrayinit re-parses to the 6 unsigned suite IDs; reversible.
Finalized: m2_patch_image.py --emit-v6 reproduces code_candidate_v6.bin byte-for-byte
(deterministic, 26 prechecked patches, base hash in manifest). New m2_validate_v6.py passes
end-to-end (reproducible candidate, all blobs decode, live verifyPriorities/getPriority
untouched, CBC resume byte-exact + dormant, NIST+readGcmOpen crypto by execution, enablement
parses). HASHES: base code 89e9b7b6.., data 372e2d34..; candidate_v6 6aeb7ce5.. (53512B);
code_gcm_enabled dbbb5aa1..; data_gcm_enabled 99c8cc6c.. (36804B).
STAGE A (dormant, byte-safe) + STAGE B (opt-in, reversible) device tests documented in DESIGN.
Residual = read-splice device-execution hypotheses only (rejoin 0x5a53 / MAC-bypass / alert /
seq) + write stream-output path — all Stage-B/device-observable; fixes local to splice caves.
M2 OFFLINE COMPLETE unless device results require fixes. Watcher not armed (user's word only).


---
**2026-12-26T15:14Z update (Stage A diagnosis reviewed / MAIN UPDATE 9):**
`astra_out_js/claude_m2/STAGE_A_DIAG_2026-12-26.md` reviewed. Accepted real defects: patch22
(`0x25f7` header) corrupts live class13 method tail (`c802 1b` -> `d75f 23`); patch23 (`0x2605..`)
overwrites live class13 methods; latent class18 caller spills for later Stage B. **Correction:**
independent diagnosis found the actual pre-ClientHello killer = patch28 keyex cave bad branch
offsets at `0x7430/0x743e` (`94 05` -> should be `94 06`; landed on `0xfc` at `0x7436` inside goto_w
operand, aborting every suite except `0xC02F` during session-resumption `getKeyExchangeAlgorithm`).
Fixed `m2_handlers.py` (+`/tmp/opencode/claude_m2` mirror), regenerated candidate V7:
sha256 `283834221ebe0da00e17e797abd26f40f567822b1e8991bc1bb9d5bf6ced5f80` (28 patches, manifest
updated), `m2_validate_v7.py` ALL PASS (7/7 checks). Active device template is full V7 minus
patches22/23 + fixed28; MAIN UPDATE 9 appended to M2 task. Offline work paused pending device test.

---
**2026-12-26T16:26Z update (Stage-A PASS on isolation build / MAIN UPDATE 10):**
Fresh-boot full reentry flow with `/tmp/opencode/web/templates/stage_cipher_m2_safe.js`
(sha256 `ceb25c0320f5370f3d1ad32dd998fe0041cf7f3343f3357c96f8be853b64420f`) PASSED `S290`:
all 4 local HTTPS probes (8443/8445/8464/8465) returned `status=200`, public sites OK, full TLS1.2
handshake capture. Retained M2 #0-4,#9-13,#16-19,#24-27 (fixed #28); removed #5-8,#14-15,#20-21
(and #22-23). Root cause was live-method overwrite by one/more removed groups. New offline relocation
task `TASKS_FOR_CLAUDE_M2_RELOCATE_2026-12-26.md` dispatched: move connstate caves/CTR/readGcmTag/
readGcmOpen (and audit write-handler #18/#19 etc) off live methods, emit v8 candidate/manifest/
validator/offline template segments. Phone paused until fixed full-GCM candidate built.

## V8 RELOCATE (2026-12-26): method map + overlap audit + keyex 9406; full v8 blocked
- Keyex if_icmpne corrected 9405->9406 (operand-relative offset; skip=5B -> offset 6). Candidate code
  sha256 283834221ebe0da0 (matches device-referenced manifest SHA). Keyex-corrected Stage A is device-ready.
- m2_overlap_audit.py confirms the 7 live-method overlaps (connstate/CTR/readGcmTag/readGcmOpen) that caused the
  pre-ClientHello abort; retained patches all land in device-proven-dead regions.
- Full-GCM v8 BLOCKED: proven-dead space insufficient. P5 cluster (1256B) overflows by 155B for the static
  handlers; connstate (122B) has no proven-dead P2 home. Needs Main/device: proven-dead P2 region + dead-ness
  confirmation for method@0x5648/@0x560a/serverAcceptsCertChain. See astra_out_js/claude_m2/M2_V8_RELOCATION_2026-12-26.md.

## MAIN UPDATE 11 — 2026-12-26T16:44Z — V8 report reviewed; bisect 3 removed groups before full relocation
- Accepted keyex comment fix, method-boundary map and `m2_overlap_audit.py`; corrected #22 overlap
  classification and "S290 passed != universally dead" for #18/#19/#25.
- Blocker reframed: Stage-A pass minus #5-8/#14-15/#20-21 proves one or more caused the abort, not
  all three. Directive: emit three offline variants under `astra_out_js/claude_m2/` re-adding each
  group alone (`plus_connstate`, `plus_ctr`, `plus_readgcmtag`) with precheck updates; Main will
  device-bisect to determine which group actually needs relocation.

## MAIN UPDATE 12 — 2026-12-26T20:08Z — variants generated by Main (worker safeguard abort); readGcmTag-only staged
- Follow-up worker aborted by API safeguard before writing variants. Main generated three minimal offline
  variant templates in `astra_out_js/claude_m2/` (`plus_connstate`, `plus_ctr`, `plus_readgcmtag`), syntax
  checked after placeholder render. Active template = `plus_readgcmtag` for next device bisection test.

## MAIN UPDATE 13 — 2026-12-26T20:23Z — readGcmTag (#20-21) culprit confirmed; staging CTR-only test
- `plus_readgcmtag` device run reached S290 then first HTTPS probes errored 101 and phone rebooted:
  **#20-21 confirmed as a pre-ClientHello-breaking group**. Active template switched to
  `stage_cipher_m2_plus_ctr.js` (safe + #14-15 only) for next bisection test.

## MAIN UPDATE 14 — 2026-12-26T20:34Z — plus_ctr (#14-15) passed S290; preflight plus_connstate with Claude audit first
- `stage_cipher_m2_plus_ctr.js` device test PASSED S290 all local probes 200 + full TLS1.2 capture.
  #14-15 cleared as pre-ClientHello culprit (live-method relocation debt still noted).
- Only remaining bisection variant is plus_connstate (#5-8). Independent audit preflight task written
  and queued before any device test per user request to minimize blind trials.

## MAIN UPDATE 15 — 2026-12-26T20:55Z — plus_connstate passed S290; only readGcmTag #20-21 confirmed culprit
- `stage_cipher_m2_plus_connstate.js` device test PASSED S290 (all 4 local HTTPS probes 200; public OK;
  full TLS1.2 capture). Bisection complete: only M2 #20-21 (readGcmTag) is pre-ClientHello fatal;
  #14-15 and #5-8 pass. Next offline work: relocate readGcmTag #20-21 and readGcmOpen #22-23 off live
  methods, rebuild full candidate/validator/template segments.

## MAIN UPDATE 16 — 2026-12-26T21:18Z — V8 relocated/compact candidate + template ready; all offline checks PASS
- `code_candidate_v8.bin` sha256 `82f71c632ede09d8abc0c3b996565cb55740838d96ce4c6a1985612ff695dd2e` (28 patches);
  relocated GHASH/readGcmOpen/readGcmTag/write/ccs/read-splice into P5 dead spans, compact readTag 314B,
  updated tokens/trampolines, preserved checkCipherSuite header/stackmap + class18 clinit.
- `m2_validate_v8.py` ALL PASS (8 checks incl. relocated read oracle 30/30 + 30/30, NIST validation).
- Active template `stage_cipher.js` = `stage_cipher_v8_full.js`; ready for full Stage-A device test.

## MAIN UPDATE 17 — 2026-12-26T22:06Z — V8 full relocated build PASSED device Stage A S290
- Active `stage_cipher_v8_full.js` (sha256 `e70535aa…192125`; stub 356/360) cleanly applied all 28 V8
  patches and passed S290: local SNI/PLAIN/EC-RSA/EC-ECDSA all 200, Google/GitHub/Example OK, full
  TLS1.2 capture. Next: Stage B priority `{C02F,C02B,C027,C023}` + GCM-capable local test endpoints.

## MAIN UPDATE 18 — 2026-12-26T22:12Z — Stage B GCM priority/verify staged
- Stage B priority template `stage_cipher_v8_stageB.js` (priority bytes `2fc000002bc0000027c0000023c00000`)
  and GCM verify `stage_verify_stageB.js` (new local 8466 RSA-GCM / 8467 ECDSA-GCM endpoints + 8464/8465
  ECDHE CBC fallback) created, render-checked, prechecks verified; both active. GCM servers running.

## MAIN UPDATE 19 — 2026-12-26T22:28Z — Stage B GCM failure captured
- S290 Stage B: CBC fallback OK; GCM probes fail. Capture shows client sends CKE+CCS then closes
  before any Finished record (no alert) => GCM write/seal path or pre-write setup exception.
- Offline Claude audit + 9900 simulator harness launched in parallel; capture in
  `astra_out_js/claude_m2/GCM_STAGEB_CAPTURE_2026-12-26.md`.

## MAIN UPDATE 20 — 2026-12-26T23:35Z — V9 wrapper guards + J0 carry fix, offline PASS, device test ready
- Root cause: explicit-IV `generateEncryptor` called `setIV(IV)` on raw AES engine before GCM write
  splice; `generateDecryptor` wrapped raw AES engine; plus J0-after-CTR counter carry at >=4064 B.
- V9 candidate `d0c395bb…c3f58b7` (30 patches) + `stage_cipher_v9_stageB.js`; `m2_validate_v9.py`
  ALL PASS; write-seal oracle passes sizes through 4080 incl. 4064; report `M2_V9_GCM_FIX_2026-12-26.md`.
- Staging server/local endpoints restored; next action: reboot phone + `/reentry?force=1` Stage B run.

## MAIN UPDATE 21 — 2026-12-26T23:55Z — V10 GCM IV size + connstate branch fixes (offline PASS)
- V9 device test still failed GCM. Found two more latent bugs: gcm_params modified wrong setter
  (slot19 keyMaterialLength instead of slot25 IVSize; corrected IVSize=4/keyMaterialLength=16),
  and connstate caves used if_icmpeq instead of ifeq at four single-int clientMode branches.
- V10 candidate `eb4f289c67d382fa…` + template `stage_cipher_v10_stageB.js`; stub 314<=360;
  `m2_validate_v10.py` ALL PASS. Active staging/cipher=v10; next: phone `/reentry?force=1`.

## MAIN UPDATE 22 — 2026-12-27T00:35Z — V11: callable GCM routines moved to existing static entries
- Root cause of V10 silence: V8-V10 called relocated GHASH/readTag/readOpen via fake code offsets
  (07 12 0c51 / c8 52 / 08 52) that are not class18 static-table entries; only original entries
  (0x5130,0x5367,0x54be,...) resolve. First GCM seal call to GHASH failed before any write.
- V11 layout: readGcmTag direct at entry 0x5130; GHASH header0x5359 entry0x5367 tramp->body0x526a;
  readGcmOpen header0x54b0 entry0x54be tramp->body0x536b; write p2@0x541c/p1@0x54c2; read splice
  @0x50fa; ccs body@0x5493/tramp@0x548f; CTR unchanged entry0x2790. Tokens 07 12 30 51 / 67 53 / be 54.
- Candidate sha 92d629548657e014... (32 patches), template stub 342/360, m2_validate_v11 ALL PASS.
  Active staging_cipher=V11; next: phone /reentry?force=1.
