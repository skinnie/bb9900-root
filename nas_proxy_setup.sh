#!/usr/bin/env bash
# Set up BB 9900 proxy services on the NAS (DS220, 100.93.128.18).
# Run this once to install both proxies as background services.
#
# The NAS runs Python 3 and has Tailscale, so proxied traffic from
# the BB can reach all Tailscale nodes.
#
# Proxy ports:
#   8080 — HTTP proxy (browser, --rewrite mode: http→https)
#   1080 — SOCKS5 proxy (general TCP)

set -euo pipefail

PROXY_DIR="/opt/bb9900-proxy"
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "=== BB 9900 NAS Proxy Setup ==="
echo ""
echo "This will install to $PROXY_DIR on the NAS."
echo "Copy these files to the NAS first:"
echo "  scp bb_https_proxy.py bb_socks_proxy.py nas:$PROXY_DIR/"
echo ""

cat <<'EOF'
# --- Manual setup on the NAS (SSH in first) ---

# 1. Create directory
mkdir -p /opt/bb9900-proxy

# 2. Copy the proxy scripts (from the X230):
#    scp bb_https_proxy.py bb_socks_proxy.py nas:/opt/bb9900-proxy/

# 3. Start HTTP proxy (rewrite mode):
nohup python3 /opt/bb9900-proxy/bb_https_proxy.py \
    --rewrite --port 8080 --bind 0.0.0.0 \
    > /opt/bb9900-proxy/http.log 2>&1 &

# 4. Start SOCKS5 proxy:
nohup python3 /opt/bb9900-proxy/bb_socks_proxy.py \
    --port 1080 --bind 0.0.0.0 \
    > /opt/bb9900-proxy/socks.log 2>&1 &

# 5. On the BB 9900:
#    Options > Wi-Fi > select network > Edit
#      HTTP Proxy: 100.93.128.18 (or the NAS LAN IP)
#      HTTP Proxy Port: 8080
#
#    For apps that support SOCKS:
#      SOCKS host: 100.93.128.18
#      SOCKS port: 1080

# 6. Test: open the BB browser and go to http://example.com
#    The proxy will upgrade to https and return the page.

EOF
