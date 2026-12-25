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
