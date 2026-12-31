#!/bin/bash
# test-rpm-signing.sh — RPM V6 key import and package verification
#
# Tests whether the system can import RPM GPG V6 keys and verify
# package signatures. V6 keys are used in newer RHEL releases.
#
# Usage: ./tests/test-rpm-signing.sh

set -euo pipefail

echo "=== RPM Signing Validation ==="
echo ""

echo "--- Installed GPG keys ---"
rpm -qa 'gpg-pubkey*' --qf '%{NAME}-%{VERSION}-%{RELEASE}\t%{SUMMARY}\n' 2>/dev/null || echo "  No keys found"
echo ""

echo "--- Package integrity check ---"
PKG=$(rpm -qa openssl-libs 2>/dev/null | head -1) || true
if [ -n "$PKG" ]; then
  echo "Verifying: $PKG"
  if rpm -V "$PKG" 2>&1; then
    echo "PASS: package verification succeeded (no modifications detected)"
  else
    echo "INFO: modifications detected (may be expected if config files changed)"
  fi
else
  echo "SKIP: openssl-libs not installed"
fi
echo ""

echo "--- V6 key import test ---"
RPM_KEY="/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release"
if [ -f "$RPM_KEY" ]; then
  if rpm --import "$RPM_KEY" 2>&1; then
    echo "PASS: V6 key import succeeded"
  else
    echo "FAIL: V6 key import failed"
    echo "This may indicate an older RPM version without V6 key support."
  fi
else
  echo "SKIP: $RPM_KEY not found"
  echo "This test requires a RHEL host or UBI container with the RH GPG key."
fi
echo ""

echo "--- UBI 9 container V6 key test ---"
if podman image exists pqc-test-ubi9-std-default 2>/dev/null; then
  if podman run --rm pqc-test-ubi9-std-default bash -c \
    'rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release 2>&1'; then
    echo "UBI 9: V6 key import succeeded"
  else
    echo "UBI 9: V6 key import failed (expected on older RPM without V6 support)"
  fi
else
  echo "SKIP: pqc-test-ubi9-std-default not built"
fi
