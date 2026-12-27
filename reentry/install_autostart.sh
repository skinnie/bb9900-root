#!/usr/bin/env bash
# Install/remove the per-user desktop autostart + launcher for the /reentry kit.
# Usage: ./reentry/install_autostart.sh [--remove]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
AUTO_DIR="${HOME}/.config/autostart"
APP_DIR="${HOME}/.local/share/applications"
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"

AUTO_FILE="$AUTO_DIR/bb9900-reentry.desktop"
APP_FILE="$APP_DIR/bb9900-reentry.desktop"
DESK_FILE="$DESKTOP_DIR/BB9900-Reentry.desktop"

if [ "${1:-}" = "--remove" ]; then
  rm -f "$AUTO_FILE" "$APP_FILE" "$DESK_FILE"
  echo "Removed autostart/launchers:"
  echo "  $AUTO_FILE"
  echo "  $APP_FILE"
  echo "  $DESK_FILE"
  exit 0
fi

chmod +x "$HERE/start.sh" "$HERE/autostart.sh" "$HERE/stop.sh"
mkdir -p "$AUTO_DIR" "$APP_DIR" "$DESKTOP_DIR" "$HERE/logs"

cat > "$AUTO_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=BB9900 Reentry Server
Comment=Starts the BB 9900 TLS 1.2 /reentry kit at login
Exec=/bin/bash "$HERE/autostart.sh"
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
cp "$AUTO_FILE" "$APP_FILE"

cat > "$DESK_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=BB9900 Reentry Kit
Comment=Start the BB 9900 TLS 1.2 /reentry kit and show the phone URL
Exec=/bin/bash -lc 'cd "$HERE" && ./start.sh'
Icon=utilities-terminal
Terminal=true
Categories=Network;Utility;
EOF
chmod +x "$DESK_FILE"
if command -v gio >/dev/null 2>&1; then
  gio set "$DESK_FILE" metadata::trusted true 2>/dev/null || true
fi

echo "Installed:"
echo "  autostart: $AUTO_FILE"
echo "  app menu:  $APP_FILE"
echo "  desktop:   $DESK_FILE"
echo
echo "The kit will start automatically at desktop login."
echo "URL files: $HERE/logs/url.txt (force start) and $HERE/logs/plain_url.txt (reopen)"
echo "Stop it with: $HERE/stop.sh"
echo "Remove autostart with: $HERE/install_autostart.sh --remove"
