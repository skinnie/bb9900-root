#!/bin/bash
# TLS 1.2 test server for BB 9900 firmware patch verification
# Run on the X230. The BB connects to this server via WiFi.
#
# Mode 'aes' tests AES-128-CBC-SHA. If the CCS handler's mode=3
# enables explicit IV natively, the full handshake should complete.
#
# Usage:
#   ./tls12_test_server.sh           # AES mode (default)
#   ./tls12_test_server.sh capture   # Just capture traffic, no server
#   ./tls12_test_server.sh any       # Accept any cipher the BB offers

set -e

PORT=4443
CERT_DIR="/tmp/tls12_test"
MODE="${1:-aes}"

mkdir -p "$CERT_DIR"

# Generate self-signed cert if needed (RSA 2048, SHA-256 sig)
if [ ! -f "$CERT_DIR/server.key" ]; then
    echo "=== Generating test certificate ==="
    openssl req -x509 -newkey rsa:2048 -keyout "$CERT_DIR/server.key" \
        -out "$CERT_DIR/server.crt" -days 365 -nodes \
        -subj "/CN=tls12test" 2>/dev/null
    echo "Certificate generated: $CERT_DIR/server.crt"
fi

MY_IP=$(hostname -I | awk '{print $1}')

case "$MODE" in
    aes)
        echo "=== AES MODE: TLS 1.2 + AES-128-CBC-SHA ==="
        echo "Cipher: TLS_RSA_WITH_AES_128_CBC_SHA (0x002F)"
        echo "Listening on port $PORT..."
        echo ""
        echo "If CCS handler mode=3 enables explicit IV natively:"
        echo "  → full handshake should complete"
        echo "If explicit IV is NOT handled:"
        echo "  → server reports bad_record_mac at Finished"
        echo ""
        echo "On the BB browser: https://$MY_IP:$PORT/"
        echo ""
        openssl s_server -accept "$PORT" \
            -cert "$CERT_DIR/server.crt" -key "$CERT_DIR/server.key" \
            -cipher AES128-SHA -tls1_2 \
            -msg -state -debug \
            -WWW
        ;;
    any)
        echo "=== ANY MODE: TLS 1.2 + any cipher ==="
        echo "Accepts whatever cipher the BB offers"
        echo "Listening on port $PORT..."
        echo ""
        echo "On the BB browser: https://$MY_IP:$PORT/"
        echo ""
        openssl s_server -accept "$PORT" \
            -cert "$CERT_DIR/server.crt" -key "$CERT_DIR/server.key" \
            -tls1_2 \
            -msg -state -debug \
            -WWW
        ;;
    capture)
        echo "=== CAPTURE MODE: tcpdump on port 443 and $PORT ==="
        IFACE=$(ip route show default | awk '{print $5}' | head -1)
        PCAP="$CERT_DIR/bb9900_tls12_$(date +%Y%m%d_%H%M%S).pcap"
        echo "Interface: $IFACE"
        echo "Output: $PCAP"
        echo "Capturing TLS traffic (port 443 and $PORT)..."
        echo "Press Ctrl+C to stop."
        sudo tcpdump -i "$IFACE" -w "$PCAP" "port 443 or port $PORT" -v
        ;;
    *)
        echo "Usage: $0 [aes|any|capture]"
        exit 1
        ;;
esac
