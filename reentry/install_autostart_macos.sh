#!/usr/bin/env bash
# macOS: install/remove a LaunchAgent that starts the /reentry kit at login,
# and put a double-clickable GUI launcher on the Desktop.
# Usage: ./reentry/install_autostart_macos.sh [--remove]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PLIST="$HOME/Library/LaunchAgents/com.bb9900.reentry.plist"
LABEL="com.bb9900.reentry"
GUI_LINK="$HOME/Desktop/BB9900-Reentry.command"

if [ "${1:-}" = "--remove" ]; then
  launchctl unload "$PLIST" 2>/dev/null || true
  rm -f "$PLIST" "$GUI_LINK"
  echo "Removed macOS autostart ($PLIST) and Desktop launcher."
  exit 0
fi

PYBIN="$(command -v python3 || echo /usr/bin/python3)"
mkdir -p "$HOME/Library/LaunchAgents" "$HERE/logs"
chmod +x "$HERE/start.sh" "$HERE/stop.sh" "$HERE/autostart.sh" "$HERE/gui.py" "$HERE/start.command"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PYBIN</string>
    <string>$HERE/kit.py</string>
    <string>start</string>
  </array>
  <key>WorkingDirectory</key><string>$HERE</string>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>$HERE/logs/launchd.out</string>
  <key>StandardErrorPath</key><string>$HERE/logs/launchd.err</string>
</dict>
</plist>
EOF

launchctl unload "$PLIST" 2>/dev/null || true
launchctl load -w "$PLIST"

ln -sf "$HERE/start.command" "$GUI_LINK"
chmod +x "$GUI_LINK" 2>/dev/null || true

echo "Installed macOS autostart: $PLIST"
echo "Desktop GUI launcher: $GUI_LINK"
echo "Stop: $HERE/stop.sh"
echo "Remove autostart: $HERE/install_autostart_macos.sh --remove"
echo "Note: if the GUI does not open, install Python with Tk support: brew install python-tk"
