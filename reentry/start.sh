#!/usr/bin/env bash
# Cross-platform launcher (foreground). Delegates to kit.py (Python 3).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
if [ -f "$HERE/config.env" ]; then
  # shellcheck disable=SC1090
  . "$HERE/config.env"
fi
PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "ERROR: python3 not found." >&2
  echo "  Linux:  sudo apt install python3 python3-tk openssl   (or your distro equivalent)" >&2
  echo "  macOS:  brew install python python-tk, or use the python.org installer" >&2
  echo "  Or set PYTHON=/path/to/python3" >&2
  exit 1
fi
exec "$PY" "$HERE/kit.py" run
