#!/usr/bin/env bash
# Stop the /reentry kit (delegates to kit.py; works on the active Python install).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-python3}"
if [ -f "$HERE/config.env" ]; then
  # shellcheck disable=SC1090
  . "$HERE/config.env"
fi
if command -v "$PY" >/dev/null 2>&1; then
  exec "$PY" "$HERE/kit.py" stop
fi
# Fallback if python is absent
if pgrep -f "web/dyn_server_v2.py" >/dev/null 2>&1; then
  pkill -TERM -f "web/dyn_server_v2.py" 2>/dev/null || true
  sleep 0.5
  pkill -TERM -f "ecgcm_server.py|tls_proxy_log.py|sni_server_8443.py|tls12_server_8445.py|raw_tls12_capture.py" 2>/dev/null || true
  echo "Stopped /reentry kit processes."
else
  echo "/reentry kit is not running."
fi
