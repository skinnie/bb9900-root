#!/bin/bash
# Flash test variants for the vacuous-truth / SFI metadata bypass.
# Usage: ./flash_test.sh [A|B|C|D|FULL|RESTORE]
#
# PREREQUISITE: Device must be running 7.1.0.1098 (Claro Argentina autoloader)
# so firmware and CODs match. Flashing over 7.1.0.342 (chevka) causes Error 200.
#
# Recovery: chevka autoloader on P5Q Windows → then 1098 autoloader again.
#
# FLASHING PROCEDURE (proven working 2026-12-19):
#   1. Battery pull the BB, hold button combo for persistent 0fca:0001
#   2. Start this script FIRST (before plugging in) — it polls for 0001
#   3. Plug the USB cable in — the tool catches 0001 on its next poll
#   4. Tool uploads LDRAppend, device switches to RAMLoader, blocks written
#   For multi-group flashes (B, C): subsequent groups use BB_NOWAIT=1
#   (device stays in RAMLoader between groups, no re-plug needed)
#
# Key env vars in bb_ldr_group.py:
#   BB_DIRECT=1  — skip disappear-wait, go straight to find+claim
#   BB_NOWAIT=1  — device already in RAMLoader, skip LDR upload
#   FLASH_GROUP  — binary file with 8 blocks (512 KB) to write
#   START_BLOCK  — NAND block address for the first block of the group
#
# Test A: Zero hash entry counts at SFI 0x2B4/0x2B6 (group 0 only)
# Test B: Zero counts + blank sig blob/root hash/hash table (group 0 + 11)
# Test C: All of B + CeCodeSign/hash_verify/validate_code patches (group 0 + 11 + 3)
# Test D: Code signing patches ONLY (group 3) — matches v6 autoloader proof
#         This is the CORRECT minimal approach. v6 proved SBL doesn't check
#         deep AMSS code. Touching groups 0/11 breaks SBL-level verification.
# RESTORE: Write all stock groups back

set -e
cd "$(dirname "$0")"

TEST="${1:-A}"

# Stock CRC for DC check (group 0 = blocks 0x179..0x180)
# STOCK_CRC_0x179 needs to be populated after first successful DC read
# For now we skip pre-checks on group 0 since it may already be non-stock

case "$TEST" in
  A)
    echo "=== TEST A: Zero count fields (group 0 only) ==="
    echo "Start this BEFORE plugging in. Tool polls for 0001."
    echo "Flashing test_a_group0.bin to blocks 0x179..0x180"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x179 FLASH_GROUP=test_a_group0.bin \
      RESTORE_GROUP=stock_group0.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_a_$(date +%H%M%S).log"
    ;;
  B)
    echo "=== TEST B: Zero counts + blank sig/hash (group 0 + group 11) ==="
    echo "Start this BEFORE plugging in. Tool polls for 0001."
    echo "Step 1/2: group 11 (blocks 0x1D1..0x1D8) — blank sig/hash/table"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x1D1 FLASH_GROUP=test_b_group11.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_b_g11_$(date +%H%M%S).log"
    echo "Step 1 done → device fails boot → 0001."
    echo "Step 2/2: group 0 (blocks 0x179..0x180) — zero counts"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x179 FLASH_GROUP=test_b_group0.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_b_g0_$(date +%H%M%S).log"
    echo "Both groups written. Battery pull → observe boot."
    ;;
  C)
    echo "=== TEST C: Counts + sig + CeCodeSign patches (group 0 + 11 + 3) ==="
    echo "Start this BEFORE plugging in. Tool polls for 0001."
    echo "Each group: 0001 → LDR → RAMLoader → write → EF reboot → 0001 (failed boot)"
    echo ""
    echo "Step 1/3: group 11 (blocks 0x1D1..0x1D8) — blank sig/hash/table"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x1D1 FLASH_GROUP=test_b_group11.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_c_g11_$(date +%H%M%S).log"
    echo "Step 1 done → device fails boot (sig blanked, counts active) → 0001."
    echo "Step 2/3: group 3 (blocks 0x191..0x198) — CeCodeSign patches"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x191 FLASH_GROUP=test_c_group3.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_c_g3_$(date +%H%M%S).log"
    echo "Step 2 done → device fails boot (counts still active) → 0001."
    echo "Step 3/3: group 0 (blocks 0x179..0x180) — zero counts"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x179 FLASH_GROUP=test_b_group0.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_c_g0_$(date +%H%M%S).log"
    echo "All 3 groups written. Battery pull → observe boot."
    ;;
  D)
    echo "=== TEST D: Code signing patches ONLY on 1098 (group 3) ==="
    echo "This matches what v6 autoloader proved works."
    echo "SBL doesn't verify deep AMSS code — only the header+sig."
    echo "Start this BEFORE plugging in. Tool polls for 0001."
    echo "PREREQUISITE: device running 7.1.0.1098"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x191 FLASH_GROUP=test_c_group3.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_d_g3_$(date +%H%M%S).log"
    echo "Group 3 written. Battery pull → observe boot."
    echo "Expected: 0fca:8004 (clean boot with code signing disabled)."
    ;;
  D342)
    echo "=== TEST D342: Code signing patches on chevka/342 (group 3) ==="
    echo "Same approach as D but for 7.1.0.342 (chevka) firmware."
    echo "Baby-steps: chevka always recovers from 0001, no 1098 autoloader needed."
    echo "Start this BEFORE plugging in. Tool polls for 0001."
    echo "PREREQUISITE: device running 7.1.0.342 (chevka)"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x191 FLASH_GROUP=test_d_group3_342.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_d342_g3_$(date +%H%M%S).log"
    echo "Group 3 written. Battery pull → observe boot."
    echo "Expected: 0fca:8004 (clean boot with code signing disabled)."
    ;;
  E)
    echo "=== TEST E: DIAGNOSTIC — write STOCK group 3 (no patches) ==="
    echo "If this doesn't boot: write method is broken (ECC/spare)."
    echo "If this boots: write method works, SBL catches the patches."
    echo "Start this BEFORE plugging in. Tool polls for 0001."
    echo "PREREQUISITE: device running 7.1.0.342 (chevka)"
    PROBE_AFTER_PRE=1 BB_DIRECT=1 START_BLOCK=0x191 FLASH_GROUP=test_e_stock_group3_342.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "test_e_stock_$(date +%H%M%S).log"
    echo "Stock group 3 written. Battery pull → observe boot."
    echo "Expected: 0fca:8004 (clean boot — same stock data, just re-written)."
    ;;
  FULL)
    echo "=== FULL SFI FLASH: All 1055 blocks from 7.1.0.1098 with patches ==="
    echo "Patches: zeroed hash counts + CeCodeSign + hash_verify + validate_code"
    echo "This writes 66 MB to NAND (blocks 0x179-0x597). Estimated 20-40 min."
    echo "Recovery: chevka autoloader on P5Q Windows."
    FLASH_SFI=1 \
      python3 -u bb_ldr_group.py 2>&1 | tee "flash_sfi_$(date +%H%M%S).log"
    echo "Full SFI flash complete. Battery pull → observe boot."
    ;;
  RESTORE)
    echo "=== RESTORE: Stock firmware groups ==="
    echo "Restoring group 0 (blocks 0x179..0x180)"
    START_BLOCK=0x179 FLASH_GROUP=stock_group0.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "restore_g0_$(date +%H%M%S).log"
    echo "Group 0 done. Battery pull for group 3."
    read -r
    echo "Restoring group 3 (blocks 0x191..0x198)"
    START_BLOCK=0x191 FLASH_GROUP=stock_group3.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "restore_g3_$(date +%H%M%S).log"
    echo "Group 3 done. Battery pull for group 11."
    read -r
    echo "Restoring group 11 (blocks 0x1D1..0x1D8)"
    START_BLOCK=0x1D1 FLASH_GROUP=stock_group11.bin \
      python3 -u bb_ldr_group.py 2>&1 | tee "restore_g11_$(date +%H%M%S).log"
    ;;
  *)
    echo "Usage: $0 [A|B|C|D|D342|E|FULL|RESTORE]"
    exit 1
    ;;
esac

echo "=== Done. Battery pull and observe boot. ==="
echo "0fca:8004 = clean boot (SUCCESS)"
echo "0fca:0001 = boot failed (SBL rejected)"
echo "Recovery: chevka autoloader on P5Q Windows"
