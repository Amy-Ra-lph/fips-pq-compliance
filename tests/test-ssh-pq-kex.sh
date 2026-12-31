#!/bin/bash
# test-ssh-pq-kex.sh — Verify SSH PQ key exchange availability
#
# Checks which PQ KEX algorithms are available and optionally tests
# a live PQ SSH handshake to localhost.
#
# Usage: ./tests/test-ssh-pq-kex.sh [--live-test]

set -euo pipefail

HOST_FIPS=$(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo "0")
LIVE_TEST="${1:-}"

echo "=== SSH PQ KEX Test ==="
echo "Host FIPS: $HOST_FIPS"
echo "OpenSSH: $(ssh -V 2>&1)"
echo ""

echo "--- Available PQ KEX algorithms ---"
PQ_KEX=$(ssh -Q kex 2>/dev/null | grep -E "mlkem|sntrup") || true

if [ -z "$PQ_KEX" ]; then
  echo "NONE — no PQ KEX algorithms available"
  echo ""
  echo "RESULT: FAIL"
  echo "OpenSSH may be too old or crypto-policies are restricting PQ KEX."
  exit 1
fi

echo "$PQ_KEX"
echo ""

FIPS_SAFE=$(echo "$PQ_KEX" | grep -E "nistp256|nistp384") || true
X25519_PQ=$(echo "$PQ_KEX" | grep "x25519") || true
SNTRUP=$(echo "$PQ_KEX" | grep "sntrup") || true

echo "--- Analysis ---"
echo "FIPS-safe PQ KEX (NIST curves): ${FIPS_SAFE:-NONE}"
echo "X25519-based PQ KEX: ${X25519_PQ:-NONE}"
echo "sntrup (legacy PQ): ${SNTRUP:-NONE}"

if [ "$HOST_FIPS" = "1" ]; then
  echo ""
  echo "--- FIPS Host Assessment ---"
  if [ -n "$FIPS_SAFE" ]; then
    echo "PASS: NIST-curve PQ KEX available on FIPS host"
    if [ -n "$X25519_PQ" ]; then
      echo "NOTE: X25519 PQ variants also present — OpenSSH may not filter these"
      echo "      (OpenSSL filters X25519 at TLS level; SSH has its own filtering)"
    fi
  else
    echo "FAIL: No FIPS-safe PQ KEX on FIPS host"
  fi
fi

if [ "$LIVE_TEST" = "--live-test" ]; then
  echo ""
  echo "--- Live PQ KEX test to localhost ---"

  if [ "$HOST_FIPS" = "1" ]; then
    KEX_ALG="mlkem768nistp256-sha256"
  else
    KEX_ALG="mlkem768x25519-sha256"
  fi

  echo "Testing with: $KEX_ALG"
  RESULT=$(ssh -v -o KexAlgorithms="$KEX_ALG" \
    -o StrictHostKeyChecking=no \
    -o PasswordAuthentication=no \
    -o BatchMode=yes \
    root@localhost exit 2>&1 | grep "kex: algorithm:") || true

  if [ -n "$RESULT" ]; then
    echo "$RESULT"
    echo "PASS: PQ KEX negotiated successfully"
  else
    echo "Could not negotiate PQ KEX (may need key-based auth to localhost)"
    echo "To set up: ssh-keygen -t ed25519 && ssh-copy-id root@localhost"
  fi
fi

echo ""
echo "--- Proof commands for auditors ---"
echo "  ssh -Q kex | grep -E 'mlkem|sntrup'"
echo "  ssh -v -o KexAlgorithms=mlkem768nistp256-sha256 user@host exit 2>&1 | grep 'kex: algorithm'"
