#!/usr/bin/env bash
# macOS launcher: double-click in Finder (ensure executable in file properties if needed).
cd "$(dirname "$0")"
exec python3 gui.py
