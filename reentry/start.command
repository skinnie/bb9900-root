#!/usr/bin/env bash
# macOS launcher: double-click in Finder (ensure executable in file properties if needed).
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 was not found."
  echo "Install it from https://www.python.org/downloads/macos/ or run: brew install python python-tk"
  read -r -p "Press Return to close..."
  exit 1
fi
if ! python3 -c "import tkinter" >/dev/null 2>&1; then
  echo "Python 3 is installed but Tkinter is missing."
  echo "Install it with: brew install python-tk (or the python.org macOS installer)."
  read -r -p "Press Return to close..."
  exit 1
fi
exec python3 gui.py
