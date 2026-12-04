#!/usr/bin/env bash
set -euo pipefail
# Deploy all BB 9900 revival apps in one shot.
# Run when the BB is connected and booted.

HERE="$(cd "$(dirname "$0")" && pwd)"
BJAVA="$HOME/bin/bjavaloader"

usb_reset() {
    python3 -Ic "import usb.core; d=usb.core.find(idVendor=0x0fca); d and d.reset()" 2>/dev/null || true
    sleep 5
}

wait_usb() {
    echo -n "  Waiting for device..."
    until lsusb | grep -q 0fca; do sleep 2; echo -n "."; done
    echo " found"
    sleep 2
}

echo "=== BB 9900 Full Deploy ==="
echo ""

# Apps to load
APPS=()
[ -f "$HERE/certfix.cod" ] && APPS+=("$HERE/certfix.cod") && echo "  certfix.cod — Root CA installer"
[ -f "$HERE/gpsfix.cod" ] && APPS+=("$HERE/gpsfix.cod") && echo "  gpsfix.cod — Autonomous GPS fix"
[ -f "$HERE/../bbotp/out/bb/bbotp.cod" ] && APPS+=("$HERE/../bbotp/out/bb/bbotp.cod") && echo "  bbotp.cod — TOTP 2FA"
[ -f "$HERE/BBSSH.cod" ] && APPS+=("$HERE/BBSSH.cod") && echo "  BBSSH.cod — SSH client"

if [ ${#APPS[@]} -eq 0 ]; then
    echo "No .cod files found — build first"
    exit 1
fi

echo ""
echo "--- Step 1: Push certs to SD card ---"
wait_usb
python3 -Iu "$HERE/bb9900_push_certs.py" || echo "(cert push skipped)"
usb_reset

echo ""
echo "--- Step 2: Load apps ---"
for cod in "${APPS[@]}"; do
    name=$(basename "$cod" .cod)
    wait_usb

    echo "  Erasing $name (if exists)..."
    "$BJAVA" erase -m "$name" 2>/dev/null || true
    usb_reset
    wait_usb

    echo "  Loading $cod..."
    "$BJAVA" load "$cod"
    usb_reset
done

echo ""
echo "=== Deploy complete ==="
echo "Apps loaded: ${APPS[*]}"
echo ""
echo "On the BB 9900:"
echo "  - CertFix: open it to install root CAs from SD card"
echo "  - bbOTP: open it to access TOTP codes"
echo ""
echo "For HTTPS/NAS access, also start the proxy on the NAS:"
echo "  python3 bb_https_proxy.py --rewrite --port 8080"
