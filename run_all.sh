#!/usr/bin/env bash
# Master script: tries all BB 9900 root paths in order.
# Run after USB cable replug when device is at PID 0x8004.
set -euo pipefail
cd "$(dirname "$0")"

BARRY_LIBS=/home/skinnie/.local/share/bb-timesync/barry-build/barry/src/.libs
BARRY_TOOLS=/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/.libs
export LD_LIBRARY_PATH=$BARRY_LIBS

echo "=== Waiting for BB 9900 PID 0x8004 ==="
for i in $(seq 1 30); do
    if lsusb -d 0fca:8004 >/dev/null 2>&1; then
        echo "Device found!"
        break
    fi
    echo -n "."
    sleep 2
done
lsusb -d 0fca:8004 || { echo "No device after 60s"; exit 1; }

echo ""
echo "============================================"
echo "PATH 1: BbDevMgr via brawchannel (all modes)"
echo "============================================"
timeout 120 python3 -I -u bbdevmgr_braw.py all 2>&1 | tee braw_all.log
echo ""

echo "============================================"
echo "PATH 2: BbDevMgr via PyUSB (direct USB)"
echo "============================================"
timeout 60 python3 -I -u bbdevmgr_root.py 2>&1 | tee pyusb_root.log || true
echo ""

echo "============================================"
echo "PATH 3: RimUsb init + BbDevMgr"
echo "============================================"
timeout 60 python3 -I -u rimusb_init.py 2>&1 | tee rimusb_init.log || true
echo ""

echo "============================================"
echo "PATH 4: Deploy + run NvsHack (JVM class probe)"
echo "============================================"
$BARRY_TOOLS/bjavaloader -p 2a3919d9 erase -f nvshack 2>&1 || true
$BARRY_TOOLS/bjavaloader -p 2a3919d9 load nvshack/out/nvshack.cod 2>&1 || true
echo "NvsHack loaded — open it on the device and check results"
echo ""

echo "============================================"
echo "PATH 5: Deploy sigtest (FileConnection + dummy sigs)"
echo "============================================"
$BARRY_TOOLS/bjavaloader -p 2a3919d9 erase -f sigtest 2>&1 || true
$BARRY_TOOLS/bjavaloader -p 2a3919d9 load sigtest/out/sigtest-signed.cod 2>&1 || true
echo "sigtest loaded — check if it survived (uses FileConnection)"
sleep 5
$BARRY_TOOLS/bjavaloader -p 2a3919d9 dir 2>&1 | grep -i 'sigtest\|nvshack'
echo ""

echo "============================================"
echo "Done. Check logs above for results."
echo "============================================"
