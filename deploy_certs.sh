#!/usr/bin/env bash
set -euo pipefail
# Deploy modern root CAs to BB 9900:
# 1. Push .cer files to /SDCard/certs/ via DFTP
# 2. Load certfix.cod via bjavaloader
#
# Prerequisites:
# - BB 9900 connected via USB and booted
# - SD card present in the phone
# - cert_dump/modern_certs/*.cer files present
# - certfix.cod built

HERE="$(cd "$(dirname "$0")" && pwd)"
BJAVA="$HOME/bin/bjavaloader"
CERTS="$HERE/cert_dump/modern_certs"
COD="$HERE/certfix.cod"

usb_reset() {
    python3 -Ic "import usb.core; d=usb.core.find(idVendor=0x0fca); d and d.reset()" 2>/dev/null || true
    sleep 3
}

echo "=== BB 9900 Cert Deploy ==="
echo ""

# Check prerequisites
if [ ! -f "$COD" ]; then
    echo "ERROR: certfix.cod not found — run build first"
    exit 1
fi
if ! ls "$CERTS"/*.cer &>/dev/null; then
    echo "ERROR: No .cer files in $CERTS"
    exit 1
fi

echo "Waiting for BB 9900..."
until lsusb | grep -q 0fca; do sleep 2; done
echo "Found device"

# Step 1: Push certs to SD card
echo ""
echo "--- Step 1: Push certs to SD card ---"
python3 -Iu "$HERE/bb9900_push_certs.py"

# Reset USB between operations
echo ""
echo "Resetting USB..."
usb_reset

# Step 2: Load certfix.cod
echo ""
echo "--- Step 2: Load CertFix app ---"

# Try to erase existing version first (may fail if not installed)
"$BJAVA" erase -m certfix 2>/dev/null || echo "(certfix not previously installed)"
usb_reset

echo "Loading certfix.cod..."
"$BJAVA" load "$COD"

echo ""
echo "=== Deploy complete ==="
echo ""
echo "On the BB 9900:"
echo "  1. The CertFix app should appear in the app list"
echo "  2. Open it — it will read certs from /SDCard/certs/"
echo "  3. Check Security > Certificates for the new root CAs"
echo ""
echo "For HTTPS proxy (run on NAS or X230):"
echo "  python3 bb_https_proxy.py --rewrite --port 8080"
echo "  Then configure BB WiFi proxy to <host>:8080"
