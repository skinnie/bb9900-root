#!/usr/bin/env bash
# Start the self-contained BB 9900 / BB OS 7.1.0.342 /reentry staging kit.
# Requirements: bash, python3 (3.7+), openssl.  Same Wi-Fi LAN for phone + host.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

# Optional per-machine settings (untracked): HOST_IP=..., PYTHON=...
if [ -f "$HERE/config.env" ]; then
  # shellcheck disable=SC1090
  . "$HERE/config.env"
fi

PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "ERROR: python3 not found (set PYTHON=/path/to/python3)" >&2; exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl not found (needed once to generate local test certs)" >&2; exit 1
fi

mkdir -p certs logs
PIDFILE="$HERE/logs/kit.pid"

# If the kit is already running (e.g. autostart + manual launch), just show its URLs.
if [ -f "$PIDFILE" ]; then
  OLD_PID="$(cat "$PIDFILE" 2>/dev/null || true)"
  if [ -n "${OLD_PID:-}" ] && kill -0 "$OLD_PID" 2>/dev/null && \
     tr '\0' ' ' < "/proc/$OLD_PID/cmdline" 2>/dev/null | grep -q "start.sh"; then
    echo "BB 9900 /reentry kit is already running (pid $OLD_PID)."
    if [ -f "$HERE/logs/url.txt" ]; then
      echo "Phone (start/reload): $(cat "$HERE/logs/url.txt")"
    fi
    if [ -f "$HERE/logs/plain_url.txt" ]; then
      echo "Phone (reopen plain): $(cat "$HERE/logs/plain_url.txt")"
    fi
    echo "Logs: $HERE/logs/ and $HERE/web/beacons.log"
    exit 0
  fi
fi

# Generate throw-away self-signed certs for the local test endpoints (once).
if [ ! -f certs/server.key ] || [ ! -f certs/server.pem ]; then
  echo "[*] generating RSA test cert (certs/server.pem)"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout certs/server.key -out certs/server.pem \
    -subj "/CN=bb9900-reentry-test" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
  cp -f certs/server.pem certs/server_sni.pem
  cp -f certs/server.key certs/server_sni.key
fi
if [ ! -f certs/ec_server.key ] || [ ! -f certs/ec_server.pem ]; then
  echo "[*] generating ECDSA (P-256) test cert (certs/ec_server.pem)"
  openssl ecparam -name prime256v1 -genkey -noout -out certs/ec_server.key
  openssl req -x509 -new -key certs/ec_server.key -out certs/ec_server.pem -days 3650 \
    -subj "/CN=bb9900-reentry-test-ec" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
fi

# Pick the LAN IP the phone should use.
IP="${HOST_IP:-}"
if [ -z "$IP" ]; then
  IP="$("$PY" - <<'PY' 2>/dev/null || true
import socket
ip = ''
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(('8.8.8.8', 80))
    ip = s.getsockname()[0]
    s.close()
except Exception:
    pass
if not ip or ip.startswith('127.'):
    try:
        ip = socket.gethostbyname(socket.gethostname())
    except Exception:
        ip = '127.0.0.1'
print(ip)
PY
)"
fi
if [ -z "$IP" ]; then IP="127.0.0.1"; fi
URL="http://${IP}:8080/reentry?force=1"
PLAIN_URL="http://${IP}:8080/reentry"
printf '%s\n' "$URL" > "$HERE/logs/url.txt"
printf '%s\n' "$PLAIN_URL" > "$HERE/logs/plain_url.txt"

# Check required ports are free before starting anything.
if ! "$PY" - <<PY
import socket, sys
ports = [8080, 8443, 8444, 8445, 8464, 8465, 8466, 8467, 8468, 8469, 9464]
busy = []
for p in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(('0.0.0.0', p))
    except OSError:
        busy.append(p)
    finally:
        s.close()
if busy:
    print('ERROR: ports already in use: ' + ', '.join(map(str, busy)), file=sys.stderr)
    sys.exit(1)
PY
then
  echo "Stop the other staging server(s) first and re-run." >&2
  exit 1
fi

pids=()
echo "$$" > "$PIDFILE"
cleanup() {
  trap - EXIT INT TERM
  for p in "${pids[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
  rm -f "$PIDFILE"
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

start_bg() {
  local name="$1"; shift
  "$@" >> "logs/${name}.out" 2>&1 &
  pids+=("$!")
}

echo "[*] starting local test TLS servers..."
start_bg sni8443        "$PY" servers/sni_server_8443.py
start_bg tls8445        "$PY" servers/tls12_server_8445.py
start_bg cap8444        "$PY" servers/raw_tls12_capture.py
start_bg ecgcm9464      "$PY" servers/ecgcm_server.py 9464 ECDHE-RSA-AES128-SHA256 certs/server.pem certs/server.key
start_bg ecgcm8465      "$PY" servers/ecgcm_server.py 8465 ECDHE-ECDSA-AES128-SHA256 certs/ec_server.pem certs/ec_server.key
start_bg ecgcm8466      "$PY" servers/ecgcm_server.py 8466 ECDHE-RSA-AES128-GCM-SHA256 certs/server.pem certs/server.key
start_bg ecgcm8467      "$PY" servers/ecgcm_server.py 8467 ECDHE-ECDSA-AES128-GCM-SHA256 certs/ec_server.pem certs/ec_server.key
start_bg proxy8464      "$PY" servers/tls_proxy_log.py 8464 9464 logs/proxy8464.log
start_bg proxy8468      "$PY" servers/tls_proxy_log.py 8468 8466 logs/proxy8468.log
start_bg proxy8469      "$PY" servers/tls_proxy_log.py 8469 8467 logs/proxy8469.log
sleep 0.5

echo
echo "================================================================"
echo " BB 9900 TLS 1.2 /reentry kit is starting"
echo " Phone + this computer must be on the same Wi-Fi/LAN."
echo
echo " ON THE PHONE, open the BlackBerry Browser and go to:"
echo "    $URL"
echo
echo " Tap/load that ONCE. If the page closes or reloads, open plain:"
echo "    $PLAIN_URL"
echo " (do NOT use force=1 again during the same run)"
echo
echo " Tip: bookmark the plain URL (or use it as Browser homepage) for one-tap reentry."
echo
echo " Watch progress in: reentry/web/beacons.log and reentry/web/served.log"
echo " Press Ctrl-C here to stop the kit."
echo "================================================================"
echo

WEB_ROOT="$HERE/web" HOST_IP="$IP" "$PY" web/dyn_server_v2.py
