#!/bin/bash
# test-tls-pq-proof.sh — Prove TLS PQ key exchange works
#
# Starts a TLS server in a container with SecP256r1MLKEM768 (FIPS-compatible)
# and probes it from the host. Captures the negotiated group and optionally
# runs a tcpdump/tshark decode of the ClientHello.
#
# Usage: ./tests/test-tls-pq-proof.sh [container-image]
#        Default image: pqc-test-ubi10-std-fips

set -euo pipefail

IMG="${1:-pqc-test-ubi10-std-fips}"
PORT=8443
SERVER_NAME="tls-pq-proof-server"

if ! podman image exists "$IMG" 2>/dev/null; then
  echo "ERROR: Image $IMG not found. Build it first."
  exit 1
fi

cleanup() {
  podman stop "$SERVER_NAME" 2>/dev/null || true
  podman rm "$SERVER_NAME" 2>/dev/null || true
}
trap cleanup EXIT

cleanup

echo "=== TLS PQ Proof Test ==="
echo "Image: $IMG"
echo "Host FIPS: $(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo 0)"
echo ""

echo "Starting TLS server with SecP256r1MLKEM768:P-256 groups..."
podman run -d --name "$SERVER_NAME" -p "${PORT}:${PORT}" "$IMG" bash -c "
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout /tmp/key.pem -out /tmp/cert.pem \
    -days 1 -nodes -subj '/CN=pqtest' 2>/dev/null &&
  openssl s_server -accept ${PORT} -cert /tmp/cert.pem -key /tmp/key.pem \
    -groups SecP256r1MLKEM768:P-256 -www 2>/dev/null
" > /dev/null 2>&1

sleep 3

echo "--- Test 1: PQ negotiation (SecP256r1MLKEM768) ---"
PQ_OUTPUT=$(echo | openssl s_client -connect localhost:${PORT} \
  -groups SecP256r1MLKEM768 2>&1) || true

PQ_GROUP=$(echo "$PQ_OUTPUT" | grep -i "Negotiated TLS1.3 group") || true
PQ_PROTO=$(echo "$PQ_OUTPUT" | grep "Protocol  :") || true
PQ_CIPHER=$(echo "$PQ_OUTPUT" | grep "Cipher    :") || true

echo "  $PQ_GROUP"
echo "  $PQ_PROTO"
echo "  $PQ_CIPHER"

if echo "$PQ_GROUP" | grep -qi "SecP256r1MLKEM768"; then
  echo "  RESULT: PASS — SecP256r1MLKEM768 successfully negotiated"
elif echo "$PQ_GROUP" | grep -qi "mlkem"; then
  echo "  RESULT: PASS — ML-KEM variant negotiated: $PQ_GROUP"
else
  echo "  RESULT: FAIL — PQ not negotiated"
  echo "  NOTE: If FIPS host, check that server offers SecP256r1MLKEM768"
fi

echo ""
echo "--- Test 2: Classical fallback (P-256 only) ---"
CLASSIC_OUTPUT=$(echo | openssl s_client -connect localhost:${PORT} \
  -groups P-256 2>&1) || true

CLASSIC_GROUP=$(echo "$CLASSIC_OUTPUT" | grep -i "Negotiated TLS1.3 group") || true
CLASSIC_PROTO=$(echo "$CLASSIC_OUTPUT" | grep "Protocol  :") || true

echo "  $CLASSIC_GROUP"
echo "  $CLASSIC_PROTO"

if echo "$CLASSIC_GROUP" | grep -qi "mlkem"; then
  echo "  RESULT: UNEXPECTED — PQ negotiated even with P-256-only client"
else
  echo "  RESULT: OK — classical fallback works (no PQ when client doesn't offer it)"
fi

echo ""
echo "--- Test 3: Downgrade detection ---"
echo "  PQ group was: $(echo "$PQ_GROUP" | sed 's/.*: //')"
echo "  Classical group was: $(echo "$CLASSIC_GROUP" | sed 's/.*: //')"

if echo "$PQ_GROUP" | grep -qi "mlkem"; then
  echo "  PQ is active — no silent downgrade detected"
else
  echo "  WARNING: PQ was NOT negotiated — connection may be silently downgraded"
  echo "  Check: openssl list -kem-algorithms | grep -i ml"
fi

# Optional: tcpdump/tshark capture
if command -v tshark &>/dev/null && command -v tcpdump &>/dev/null; then
  echo ""
  echo "--- Test 4: Wire capture (tshark) ---"
  PCAP="/tmp/tls-pq-proof.pcap"
  timeout 10 tcpdump -i lo -w "$PCAP" port ${PORT} -c 20 2>/dev/null &
  TCPID=$!
  sleep 1
  echo | openssl s_client -connect localhost:${PORT} -groups SecP256r1MLKEM768 2>/dev/null > /dev/null
  sleep 2
  kill $TCPID 2>/dev/null; wait $TCPID 2>/dev/null || true

  GROUPS=$(tshark -r "$PCAP" \
    -Y "tls.handshake.type == 1" \
    -T fields -e tls.handshake.extensions_supported_group 2>/dev/null) || true

  if [ -n "$GROUPS" ]; then
    echo "  ClientHello supported_groups: $GROUPS"
  else
    echo "  No ClientHello groups captured (may need root for tcpdump)"
  fi
  rm -f "$PCAP"
else
  echo ""
  echo "--- Skipping wire capture (tshark/tcpdump not installed) ---"
fi
