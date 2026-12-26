# CLAUDE 1098 M1 V9 — status

- [2026-12-26 00:55 UTC] PARTIAL/BLOCKED (fallback delivered).
  - DONE: data-section round-trip parser/serializer (data_roundtrip_1098.py) — no-op BYTE-IDENTICAL
    for routineFixups(70)/static(58)/virtualRoutineFixups(183); v6 encoding fully verified
    (site=invokevirtual operand offset; readByte 12/12 land on 01ff).
  - BUDGET (byte proof): fixup growth +8B (surgical, post-virtual tables shift, mini-header updatable);
    EC256R1 = FULL RELINK (pool data-rel 13942; 19351 id +27178 typelist +3518 classref refs shift);
    no in-place slack (trailing 680B = signature; no pool zero-run >=9B).
  - BLOCKER (for Main): allocation decision — approve dataSize 31784->31792 + re-sign for fixups;
    pick EC256R1 option (1 build-time relink+resign / 2 reclaim unused pool entry / 3 runtime String).
    Handlers are coupled to the allocation and are NOT emitted as final bytes (symbolic read-sites/ldc).
  - NEXT (offline, no decision needed): option-2 feasibility = full identifier/string reference-coverage
    scan to find a reclaimable >=9B unused pool entry (only potential size-neutral path).
  - Files: data_roundtrip_1098.py, CLAUDE_1098_M1_PROFILE_V9.md, tls1098_m1_patch_table_v9.json,
    this status. Mirrored to all 3 dirs. 4/6 handlers still 33/33. No device edits.

- [2026-12-26 01:05 UTC] option-2 scan note: identifier-ref offsets are POOL-relative, not data-start
  relative (max 0xacee exceeds data section if mis-anchored). A correct reclaim scan needs the
  identifier-pool base (strings_l=13942) + per-entry length encoding (IdDecoding). Deferred as a
  bounded follow-up; quick heuristic gave no valid reusable slot.
- [2026-12-26 01:05 UTC] Overnight watcher ARMED on the V9 task file (polls sha256 every 8s, exits
  on change). Will re-read appended `## MAIN UPDATE` blocks, act, update deliverables, re-arm.

- [2026-12-26 01:40 UTC] MAIN UPDATE 1 executed (size-neutral routes).
  - Part 3 DONE: TLSUtilities (net_rim_crypto-9/mod0a) static readIntegerTwoBytes/ThreeBytes -> relocatable
    named_curve read, zero fixup growth.
  - Part 1 DONE/PROVEN: DH arm dead (no DHE offered: C027/C023/003C only). Dead registered sites:
    member59 readUnsignedByte x8, member58 readFully x4. cave_ske needs 2x readUnsignedByte + 1x readFully.
    Repoint 0x25d2->0x3f80 keeps member59 entry byteLen identical (69B, diff0), re-decodes OK; LEB128
    padding guarantees exact byteLen for any offset. 0 bytes growth; dataSize stays 31784.
  - Part 2 EC256R1: two size-neutral routes, neither emitted yet.
    (a) reclaim dead IdDecoding pool slot (needs DataBytes/identifier table parse);
    (b) RECOMMENDED: build "EC256R1" String at runtime in cave via bipush + _lib String/StringBuffer
        (java.lang imported, ModId 0x1) -> NO data patch at all. Needs cldc String _lib tokens.
  - BLOCKER/decision for Main: pick EC256R1 route (b recommended). Fixup side fully solved size-neutral.
    Handlers coupled to route choice -> not emitted as final bytes yet.
  - NEXT: route(b) -> extract java.lang.String/StringBuffer rout tokens from net_rim_cldc, emit cave_ske
    (reads via repointed mem59/58 + TLSUtilities 2-byte + runtime-built curve name), then CKE/SNI + validator.
  - Watcher RE-ARMED on V9 task file.

- [2026-12-26 02:30 UTC] MAIN UPDATE 2 (route b) — String token VERIFIED.
  java.lang.String = net_rim_cldc class#79 (ordinal 0x79). <init>(char[]) rout = 0xB962 (47458).
  Mechanism confirmed: coddec getOffset()==_lib rout (keystone net_rim_crypto RSAPublicKey.<init>
  STAT OF23911=0x5d67 == verified crypto-10 call rout). Tokens: new_lib String=b9 01 79;
  invokespecial_lib String.<init>(char[])=06 01 62 b9 02 (parm2). Building cave_ske next;
  extracting newarray(char) + TLSUtilities(crypto-9) readIntegerTwoBytes tokens.

- [2026-12-26 03:00 UTC] MAIN UPDATE 2 — ALL cave_ske tokens RESOLVED+VERIFIED; EC256R1 data-patch ELIMINATED.
  Convention locked: coddec trailing number = DECIMAL ordinal -> byte operand (EC 30/33/34/35/42 match;
  String 79 -> 0x4F, NOT 0x79). Tokens: new String b9 01 4f; String(byte[]) 06 01 84 ba 02 (rout 0xBA84);
  TLSUtilities.readIntegerTwoBytes 08 0a 40 f9 70 (cls64 rout 0x70F9); readUnsignedByte/readFully via
  repointed dead DH member59/58; newarray byte[] a5 02, bastore b2. Saved cave_ske_tokens_1098.json.
  No @@EC256R1_LDC@@ remains. EMISSION PHASE unblocked (zero unknown tokens): assemble cave_ske (ECDHE
  parse + runtime "EC256R1" String + client ECDH) + CKE + SNI, repack 5 handlers in 0x3f71..0x4142,
  apply dead-site repoint (size-neutral, dataSize 31784), full validator. Watcher re-armed.
