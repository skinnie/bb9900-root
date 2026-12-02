# BB 9900 Root / TLS Revival — Handoff Notes for Claude

## Device
- BlackBerry Bold 9900, OS 7.1.0.1098, VM 7.1.4.74, Boot 5.1.0.705
- PIN 0x2a3919d9, HW 0x7001204, 693 modules
- USB: VID 0x0FCA, PID 0x8004 (OS session), bus/addr 2/76 (flaky)
- Repo: https://github.com/skinnie/bb9900-root (branch session/2026-12-01-crypto-swap)
- Working dir: /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack

## Goal
Revive the BB 9900 for modern HTTPS/TLS and new apps. RIM is dead; no cert signing.
Two sub-goals: (1) root access, (2) install modern root CAs system-wide.

## What was TESTED

### 1. Signed-code route (CLOSED)
- Patched CODs rejected (0x6F) for invalid RIM RSA-1024 signatures.
- Stripped-sig CODs load but hit VerifyError on secure API access.
- Forging RIM's RSA-1024 key is infeasible.

### 2. Crypto module swap (DONE, restored)
- Full 12-member net_rim_crypto swap executed with user approval.
- Result: "Module 'net_rim_crypto-6' attempts to access a secure API" + VerifyError.
- Original signed backup_orig/net_rim_crypto.cod restored; device healthy (693/693, verify_error_count=0).
- Dead end confirmed: certs are data, not signed code. RIM servers irrelevant.

### 3. BootROM
- Readable (GetVar, SetMode). No write commands found. Dead end.

### 4. NVS property 0x32
- Unverified. NvStoreDump (0x92) via JavaLoader returns transport ACK only (no data).
- RIM Bypass channel not available on this device.

### 5. OTA/WiFi exploit (OTA1_EXPLOIT*.py)
- Targets BlackBerry Curve 9300 / BBOS 6.0. Not applicable to Bold 9900 / BBOS 7.1.
- Requires monitor-mode WiFi (not available in this environment).

### 6. TKS direct-write (PROVEN)
- Desktop DB protocol fully mapped: 126 databases, IDs enumerated.
- 0x7e Trusted Key Store = 95 records (94 X509 + 1 WTLS), 300-1100 bytes each.
- ADD_RECORD (0x41) tagged upload layout decoded:
  socket/size/cmd(0x40)/tableCmd(0x01)/op(0x41)/dbId(LE u16)/rectype(u8)/uid(BE u32)/unknown2(1)/fields
- Barry Desktop::AddRecord used with custom Builder (mirrors perm_write.cc).
- Proof: minimal 5-byte payload → ADD SUCCEEDED (rc=0), record created at index 96 (uid 0xcafe0002).
- 24 modern root CAs injected (ISRG, DigiCert, GTS, GlobalSign, Microsoft, Amazon, etc.) — each cloned from X509 record structure with DER swapped.
- All reported rc=0 and appeared in btool -T (95 → 119 records).

### 7. TLS verification
- Google (pre-existing trusted root) → works.
- ISRG-anchored test site → "Unable to connect using current security settings".
- OS TLS stack uses DeviceKeyStore, NOT Trusted Key Store → TKS injection alone doesn't achieve TLS trust.

## What was WRONG (bugs found)

1. **Field-extraction truncation bug**: The dump parser regex required exactly 16 hex bytes per line, dropping the trailing partial line. This caused full payloads to have invalid trailing bytes → error code 2. Fixed by capturing variable-length tail lines. Corrected extractions (547 B WTLS, 1021 B X509) parse cleanly (END: walked==len, CLEAN) and ADDs SUCCEEDED.

2. **Device no-commit state**: After many operations, the device's Desktop session entered a state where ADDs/DELETEs report rc=0 but don't persist (even after full battery reboot). Reads work fine. Unknown cause — possibly record-count limit (~120) or session state.

3. **CN/DN mismatch**: Properly-formed records (CN/DN matching the cert) get silently dropped. Records with mismatched CN (Baltimore labels on modern DERs) persist but aren't trusted by OS TLS.

4. **OS TLS uses DeviceKeyStore, not TKS**: The Trusted Key Store injection doesn't achieve TLS trust. DeviceKeyStore (via CertFix app) is the sanctioned path.

## Current device state
- TKS: 119 records (95 original + 24 injected modern roots + 1 junk 0xcafe0002)
- Device: responsive (reads work), writes no-op
- 20/23 modern certs pushed to /SDCard/BlackBerry/ via DFTP (3 failed)
- certfix.cod built (unsigned, blocked by secure APIs)

## Tooling created
- tks_add (C++/Barry) — ADD_RECORD into any DB
- tks_del (C++/Barry) — DELETE_RECORD by state-table index
- tks_add_verify (C++/Barry) — ADD + dirty reconnect + state table read
- inject_one.py — builds cert record from any .cer (clones X509 structure, swaps DER)
- tks_fields_*.bin — staged field payloads
- modern_certs/*.cer — 23 modern root CAs

## Next steps
1. On-device import (CertFix/DeviceKeyStore) — sanctioned path for TLS trust
2. Push 3 failed certs (Amazon_Root_CA_3, USERTrust_ECC, USERTrust_RSA) to SD card
3. Verify TLS via BlackBerry Browser
4. Optional: clean up junk 0xcafe0002 record

## Key files
- NOTES.md — chronological findings
- bb9900_root.py — USB/JVM/Desktop toolkit
- policy_inject.py — working ADD_RECORD/DELETE_RECORD raw protocol
- certfix.cod / apps/certfix/src/CertFix.java — on-device cert installer
- bb9900_push_certs.py — DFTP cert push
- backup_orig/keystore/trusted_keystore_dump_2026-12-01.txt — full TKS dump
- /tmp/opencode/tks_add, tks_del, tks_add_verify — built binaries
- /tmp/opencode/tks_fields_*.bin — staged payloads
EOF
echo "written"