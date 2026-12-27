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
  echo "ERROR: python3 not found (install Python 3.9+ or set PYTHON=/path/to/python3)" >&2
  exit 1
fi
exec "$PY" "$HERE/kit.py" run
