#!/usr/bin/env bash
# Background launcher for desktop login autostart (no terminal window).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$HERE/logs"
if [ -f "$HERE/config.env" ]; then
  # shellcheck disable=SC1090
  . "$HERE/config.env"
fi
PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "python3 not found" >&2
  exit 1
fi
# Start detached (kit.py spawns the servers and exits).
"$PY" "$HERE/kit.py" start >> "$HERE/logs/autostart.log" 2>&1
