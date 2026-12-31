#!/bin/bash
# test-mlkem-availability.sh — Check ML-KEM algorithm availability
#
# Runs against all built pqc-test-* container images and reports
# which ML-KEM hybrid key exchanges are available.
#
# Usage: ./tests/test-mlkem-availability.sh [image-name]

set -euo pipefail

HOST_FIPS=$(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo "0")
echo "Host FIPS: $HOST_FIPS"
echo "Host OpenSSL: $(openssl version 2>/dev/null)"
echo ""

check_image() {
  local img="$1"
  if ! podman image exists "$img" 2>/dev/null; then
    echo "SKIP: $img not built"
    return
  fi

  echo "--- $img ---"
  podman run --rm "$img" bash -c '
    echo "Policy: $(update-crypto-policies --show 2>/dev/null || cat /etc/crypto-policies/config 2>/dev/null || echo unknown)"
    echo "FORCE_FIPS: ${OPENSSL_FORCE_FIPS_MODE:-not set}"
    echo "FIPS proc: $(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo N/A)"
    echo "OpenSSL: $(openssl version 2>/dev/null || echo not installed)"
    echo ""
    echo "ML-KEM algorithms:"
    openssl list -kem-algorithms 2>/dev/null | grep -i ml || echo "  NONE"
    echo ""
    echo "All KEM algorithms:"
    openssl list -kem-algorithms 2>/dev/null || echo "  (openssl list -kem-algorithms not supported)"
  ' 2>/dev/null || echo "ERROR: failed to run $img"
  echo ""
}

if [ $# -gt 0 ]; then
  check_image "$1"
else
  echo "=== Host ML-KEM ==="
  echo "ML-KEM algorithms on host:"
  openssl list -kem-algorithms 2>/dev/null | grep -i ml || echo "  NONE"
  echo ""

  echo "=== Container ML-KEM ==="
  for img in $(podman images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep "pqc-test-" | sort); do
    # podman images returns full repo path; just use the name
    tag=$(echo "$img" | sed 's|.*/||')
    check_image "$tag"
  done

  if ! podman images --format '{{.Repository}}' 2>/dev/null | grep -q "pqc-test-"; then
    echo "No pqc-test-* images found. Build them first:"
    echo "  cd containerfiles && for f in Containerfile.*; do"
    echo "    podman build -f \"\$f\" -t \"pqc-test-\$(echo \$f | sed 's/Containerfile\.//')\" ."
    echo "  done"
  fi
fi
