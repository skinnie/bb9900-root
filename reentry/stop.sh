#!/usr/bin/env bash
# Stop a running /reentry starter started by start.sh / autostart.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
PIDFILE="$HERE/logs/kit.pid"

if [ -f "$PIDFILE" ]; then
  PID="$(cat "$PIDFILE" 2>/dev/null || true)"
  if [ -n "${PID:-}" ] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    for i in $(seq 1 20); do
      kill -0 "$PID" 2>/dev/null || break
      sleep 0.2
    done
    echo "Stopped /reentry kit (pid $PID)."
    exit 0
  fi
fi

# Fallback: stop an older kit that predates the pid file.
if pgrep -f "web/dyn_server_v2.py" >/dev/null 2>&1; then
  pkill -TERM -f "web/dyn_server_v2.py" 2>/dev/null || true
  sleep 0.5
  pkill -TERM -f "ecgcm_server.py|tls_proxy_log.py|sni_server_8443.py|tls12_server_8445.py|raw_tls12_capture.py" 2>/dev/null || true
  echo "Stopped /reentry kit processes."
else
  echo "/reentry kit is not running."
fi
