#!/usr/bin/env bash
# Background launcher for desktop login autostart (no terminal window).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$HERE/logs"
exec "$HERE/start.sh" >> "$HERE/logs/autostart.log" 2>&1
