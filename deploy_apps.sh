#!/usr/bin/env bash
# Deploy all working unsigned apps to BB 9900.
# Usage: deploy_apps.sh [app ...]   (default: all)
# Waits for USB to be ready between loads (BB goes flaky after each operation).
set -euo pipefail
DISK="/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c"

declare -A APPS=(
    [gpsfix3]="$DISK/bb9900hack/apps/gpsfix3/out/gpsfix3.cod"
    [tlstest]="$DISK/bb9900hack/apps/tlstest/out/tlstest.cod"
    [nettest]="$DISK/bb9900hack/nettest/out/nettest.cod"
)

# bbotp is in a separate repo
BBOTP="$DISK/bbotp/out/bb/bbotp.cod"
if [ -f "$BBOTP" ]; then
    APPS[bbotp]="$BBOTP"
fi

targets=("${@:-${!APPS[@]}}")

wait_usb() {
    local attempts=0
    while ! bjavaloader -s deviceinfo >/dev/null 2>&1; do
        attempts=$((attempts + 1))
        if [ $attempts -gt 30 ]; then
            echo "ERROR: BB not responding after 60s. Replug USB?" >&2
            return 1
        fi
        sleep 2
    done
}

for app in "${targets[@]}"; do
    cod="${APPS[$app]:-}"
    if [ -z "$cod" ]; then
        echo "Unknown app: $app (known: ${!APPS[*]})" >&2
        continue
    fi
    if [ ! -f "$cod" ]; then
        echo "SKIP $app — $cod not found (build it first)" >&2
        continue
    fi

    echo "--- Loading $app ---"
    # erase first (ignore errors — module may not exist)
    wait_usb
    bjavaloader -s erase -f "$app" 2>/dev/null || true
    sleep 3

    wait_usb
    if bjavaloader -s load "$cod" 2>&1; then
        echo "OK: $app loaded"
    else
        echo "FAIL: $app" >&2
    fi
    sleep 3
done

echo "Done. Device will reboot to register new modules."
