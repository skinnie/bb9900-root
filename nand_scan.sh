#!/bin/bash
# NAND block scanner: uses DC_LIST to CRC-scan NAND blocks
# and find non-empty partitions outside the known SFI range.
#
# Usage: ./nand_scan.sh [start_sector [end_sector [step]]]
# Default: scan sectors 0x000..0x600 in steps of 1
#
# Known layout:
#   SFI starts at block 0x179 (from bb_ldr_group.py)
#   SFI is ~66 MB → ~1024 blocks of 0x10000 each → blocks 0x179..0x579
#   MCT/NVS/EFS expected OUTSIDE this range
#
# Output: nand_scan_results.log

set -euo pipefail
cd "$(dirname "$0")"

START=${1:-0x000}
END=${2:-0x600}
STEP=${3:-1}

# Build DC_LIST: each entry is sector:1 (1 sector each)
# Process in batches of 20 to avoid timeouts
BATCH=20
OUT=nand_scan_results.log

echo "=== NAND scan $(date -u +%Y-%m-%dT%H:%M:%SZ) ===" | tee "$OUT"
echo "Range: $START..$END step $STEP" | tee -a "$OUT"

sec=$(printf '%d' "$START")
end=$(printf '%d' "$END")

while [ $sec -lt $end ]; do
    # Build a batch of DC_LIST entries
    batch_items=()
    for ((i=0; i<BATCH && sec<end; i++, sec+=STEP)); do
        batch_items+=("$(printf '0x%X:1' $sec)")
    done

    dc_list=$(IFS=,; echo "${batch_items[*]}")
    echo "Scanning: $dc_list" | tee -a "$OUT"

    # Run DC_LIST via bb_ldr_group.py
    BB_NOWAIT=1 DC_NO_PRE=1 DC_LIST="$dc_list" \
        timeout 120 python3 -u bb_ldr_group.py 2>&1 | tee -a "$OUT" || true

    echo "--- batch done ---" | tee -a "$OUT"
    sleep 0.5
done

echo "=== Scan complete ===" | tee -a "$OUT"
echo ""
echo "Non-zero CRC blocks (data present):"
grep "reply=" "$OUT" | grep -v "reply=None\|reply=TX_TIMEOUT" | while read -r line; do
    # Extract sector and CRC
    sec=$(echo "$line" | grep -oP 'sector=\K0x[0-9a-fA-F]+')
    reply=$(echo "$line" | grep -oP 'reply=\K[0-9a-f]+')
    if [ -n "$reply" ]; then
        echo "  $sec: $reply"
    fi
done
