#!/bin/bash
# run-local-tests.sh — Full PQ/FIPS container test suite
#
# Builds all 6 container variants, runs ML-KEM availability checks,
# TLS PQ proof, SSH PQ KEX verification, and RPM signing tests.
# Works on both FIPS and non-FIPS hosts (auto-detects).
#
# Usage: ./tests/run-local-tests.sh
# Results: written to ./results/

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RESULTS_DIR="${REPO_DIR}/results"
CONTAINERFILES_DIR="${REPO_DIR}/containerfiles"

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

HOST_FIPS=$(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo "0")

mkdir -p "$RESULTS_DIR"

log() { echo "[$(date -u +%H:%M:%S)] $*"; }
pass() { PASS_COUNT=$((PASS_COUNT+1)); log "PASS: $*"; echo "PASS: $*" >> "$RESULTS_DIR/summary.txt"; }
fail() { FAIL_COUNT=$((FAIL_COUNT+1)); log "FAIL: $*"; echo "FAIL: $*" >> "$RESULTS_DIR/summary.txt"; }
skip() { SKIP_COUNT=$((SKIP_COUNT+1)); log "SKIP: $*"; echo "SKIP: $*" >> "$RESULTS_DIR/summary.txt"; }

cat > "$RESULTS_DIR/summary.txt" <<EOF
TIMESTAMP: $(date -u +%Y-%m-%dT%H:%M:%SZ)
HOST_FIPS: $HOST_FIPS
OS: $(cat /etc/redhat-release 2>/dev/null || echo "unknown")
OPENSSL: $(openssl version 2>/dev/null || echo "not installed")
---
EOF

# ============================================================
# Phase 1: Build container images
# ============================================================
log "=== Phase 1: Building container images ==="

BUILD_PASS=0
BUILD_FAIL=0

for f in "$CONTAINERFILES_DIR"/Containerfile.*; do
  tag="pqc-test-$(basename "$f" | sed 's/Containerfile\.//')"
  log "Building $tag ..."
  if podman build -f "$f" -t "$tag" "$CONTAINERFILES_DIR" > "$RESULTS_DIR/build-${tag}.log" 2>&1; then
    BUILD_PASS=$((BUILD_PASS+1))
  else
    log "WARN: $tag build failed — see results/build-${tag}.log"
    BUILD_FAIL=$((BUILD_FAIL+1))
  fi
done

echo "BUILD: $BUILD_PASS built / $BUILD_FAIL failed" >> "$RESULTS_DIR/summary.txt"
log "Build complete: $BUILD_PASS built / $BUILD_FAIL failed"

# ============================================================
# Phase 2: ML-KEM availability (S1)
# ============================================================
log "=== Phase 2: ML-KEM availability ==="

for img in pqc-test-ubi10-std-default pqc-test-ubi9-std-default; do
  if ! podman image exists "$img" 2>/dev/null; then
    skip "S1-$img (image not built)"
    continue
  fi

  RESULT=$(podman run --rm "$img" bash -c '
    echo "Policy: $(update-crypto-policies --show 2>/dev/null || cat /etc/crypto-policies/config)"
    echo "OpenSSL: $(openssl version)"
    echo "ML-KEM algorithms:"
    openssl list -kem-algorithms 2>/dev/null | grep -i ml || echo "  NONE"
  ' 2>/dev/null) || true

  echo "--- $img (DEFAULT) ---" >> "$RESULTS_DIR/S1-mlkem.txt"
  echo "$RESULT" >> "$RESULTS_DIR/S1-mlkem.txt"
  echo "" >> "$RESULTS_DIR/S1-mlkem.txt"

  if echo "$RESULT" | grep -qi "mlkem"; then
    pass "S1-$img: ML-KEM algorithms present"
  else
    fail "S1-$img: no ML-KEM algorithms"
  fi
done

# S1b: FORCE_FIPS containers
for img in pqc-test-ubi10-std-fips pqc-test-ubi10-min-fips pqc-test-ubi9-std-fips; do
  if ! podman image exists "$img" 2>/dev/null; then
    skip "S1b-$img (image not built)"
    continue
  fi

  RESULT=$(podman run --rm "$img" bash -c '
    echo "Policy: $(update-crypto-policies --show 2>/dev/null || cat /etc/crypto-policies/config)"
    echo "FORCE_FIPS: $OPENSSL_FORCE_FIPS_MODE"
    echo "Host FIPS: $(cat /proc/sys/crypto/fips_enabled)"
    echo "ML-KEM algorithms:"
    openssl list -kem-algorithms 2>/dev/null | grep -i ml || echo "  NONE"
  ' 2>/dev/null) || true

  echo "--- $img (FORCE_FIPS) ---" >> "$RESULTS_DIR/S1b-forcefips.txt"
  echo "$RESULT" >> "$RESULTS_DIR/S1b-forcefips.txt"
  echo "" >> "$RESULTS_DIR/S1b-forcefips.txt"

  if echo "$RESULT" | grep -qi "SecP256r1MLKEM768\|SecP384r1MLKEM1024"; then
    pass "S1b-$img: FIPS-approved ML-KEM hybrids present"
  elif echo "$RESULT" | grep -qi "mlkem"; then
    pass "S1b-$img: ML-KEM present (non-FIPS hybrids too)"
  else
    fail "S1b-$img: no ML-KEM in FORCE_FIPS"
  fi
done

# S1c: UBI Micro policy check
if podman image exists pqc-test-ubi10-micro-fips 2>/dev/null; then
  POLICY=$(podman run --rm pqc-test-ubi10-micro-fips cat /etc/crypto-policies/config 2>/dev/null) || true
  if [ -n "$POLICY" ]; then
    pass "S1c: UBI-micro policy baked via multi-stage ($POLICY)"
  else
    fail "S1c: UBI-micro policy missing"
  fi
else
  skip "S1c: pqc-test-ubi10-micro-fips not built"
fi

# ============================================================
# Phase 3: TLS PQ Proof
# ============================================================
log "=== Phase 3: TLS PQ Proof ==="

TLS_IMG="pqc-test-ubi10-std-fips"
if ! podman image exists "$TLS_IMG" 2>/dev/null; then
  skip "TLS-PQ: $TLS_IMG not built"
else
  podman rm -f tls-pq-server 2>/dev/null || true

  podman run -d --name tls-pq-server -p 8443:8443 "$TLS_IMG" bash -c '
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
      -keyout /tmp/key.pem -out /tmp/cert.pem \
      -days 1 -nodes -subj "/CN=pqtest" 2>/dev/null &&
    openssl s_server -accept 8443 -cert /tmp/cert.pem -key /tmp/key.pem \
      -groups SecP256r1MLKEM768:P-256 -www 2>/dev/null
  ' > /dev/null 2>&1

  sleep 3

  TLS_OUTPUT=$(echo | openssl s_client -connect localhost:8443 \
    -groups SecP256r1MLKEM768 2>&1) || true

  echo "$TLS_OUTPUT" > "$RESULTS_DIR/TLS-pq-proof.txt"

  NEGOTIATED=$(echo "$TLS_OUTPUT" | grep -i "Negotiated TLS1.3 group") || true
  PROTOCOL=$(echo "$TLS_OUTPUT" | grep "Protocol") || true
  CIPHER=$(echo "$TLS_OUTPUT" | grep "Cipher") || true

  echo "Negotiated: $NEGOTIATED" >> "$RESULTS_DIR/TLS-pq-proof.txt"
  echo "Protocol: $PROTOCOL" >> "$RESULTS_DIR/TLS-pq-proof.txt"

  if echo "$NEGOTIATED" | grep -qi "mlkem\|SecP256r1MLKEM"; then
    pass "TLS-PQ: SecP256r1MLKEM768 negotiated"
  else
    fail "TLS-PQ: PQ key exchange not negotiated (got: $NEGOTIATED)"
  fi

  # Classical fallback test
  CLASSIC_OUTPUT=$(echo | openssl s_client -connect localhost:8443 \
    -groups P-256 2>&1) || true
  CLASSIC_GROUP=$(echo "$CLASSIC_OUTPUT" | grep -i "Negotiated TLS1.3 group") || true
  echo "Classical fallback group: $CLASSIC_GROUP" >> "$RESULTS_DIR/TLS-pq-proof.txt"

  podman stop tls-pq-server > /dev/null 2>&1 || true
  podman rm tls-pq-server > /dev/null 2>&1 || true
fi

# ============================================================
# Phase 4: SSH PQ KEX
# ============================================================
log "=== Phase 4: SSH PQ KEX ==="

PQ_KEX=$(ssh -Q kex 2>/dev/null | grep -E "mlkem|sntrup") || true

echo "Available PQ KEX algorithms:" > "$RESULTS_DIR/SSH-pq-kex.txt"
echo "${PQ_KEX:-NONE}" >> "$RESULTS_DIR/SSH-pq-kex.txt"

if [ -n "$PQ_KEX" ]; then
  pass "SSH-KEX: PQ KEX algorithms available"

  FIPS_SAFE=$(echo "$PQ_KEX" | grep -E "nistp256|nistp384") || true
  X25519_PQ=$(echo "$PQ_KEX" | grep "x25519") || true

  if [ "$HOST_FIPS" = "1" ]; then
    if [ -n "$FIPS_SAFE" ]; then
      pass "SSH-KEX-FIPS: NIST-curve PQ KEX available on FIPS host"
    else
      fail "SSH-KEX-FIPS: no NIST-curve PQ KEX on FIPS host"
    fi
  fi
else
  fail "SSH-KEX: no PQ KEX algorithms"
fi

# ============================================================
# Phase 5: RPM Signing
# ============================================================
log "=== Phase 5: RPM Signing Validation ==="

RPM_KEY="/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release"
if [ -f "$RPM_KEY" ]; then
  if rpm --import "$RPM_KEY" 2>&1; then
    pass "RPM-V6: key import succeeded"
  else
    fail "RPM-V6: key import failed"
  fi
else
  skip "RPM-V6: $RPM_KEY not found (not a RHEL host?)"
fi

# UBI 9 V6 key import
if podman image exists pqc-test-ubi9-std-default 2>/dev/null; then
  if podman run --rm pqc-test-ubi9-std-default bash -c \
    'rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release 2>&1'; then
    echo "RPM-V6-UBI9: import succeeded" >> "$RESULTS_DIR/summary.txt"
  else
    echo "RPM-V6-UBI9: import failed (expected on older RPM without V6 support)" >> "$RESULTS_DIR/summary.txt"
  fi
fi

# ============================================================
# Summary
# ============================================================
echo "---" >> "$RESULTS_DIR/summary.txt"
echo "TOTAL: $PASS_COUNT PASS / $FAIL_COUNT FAIL / $SKIP_COUNT SKIP" >> "$RESULTS_DIR/summary.txt"

echo ""
echo "============================================"
echo "PQC/FIPS TEST SUMMARY"
echo "============================================"
cat "$RESULTS_DIR/summary.txt"
echo "============================================"
echo ""
echo "Detailed results in: $RESULTS_DIR/"
ls -la "$RESULTS_DIR/"
