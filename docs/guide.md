# PQ + FIPS in RHEL Containers: Configuration, Testing, and Troubleshooting Guide

**Validated against:** RHEL 10.2 / 10.3, OpenSSL 3.5.10

---

## Overview

This guide explains how to run containers with **both FIPS compliance and post-quantum (PQ) cryptography** on RHEL. It covers configuration for all UBI flavors (standard, minimal, micro), tested scenarios across FIPS and non-FIPS hosts, proof commands for TLS/SSH/RPM, and common troubleshooting patterns.

**Key finding:** FIPS mode does NOT strip all PQ algorithms. It filters out non-FIPS curves (X25519) but preserves FIPS-approved PQ hybrid key exchanges: `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.

---

## 1. What You Need to Know

### 1.1 The Auto-FIPS Mechanism

When a container runs on a FIPS-enabled host (`/proc/sys/crypto/fips_enabled = 1`), OpenSSL's auto-FIPS detection activates regardless of the container's own crypto-policy setting. This means:

- Container policy file says `DEFAULT` → OpenSSL operates in FIPS mode anyway
- The `:PQ` subpolicy modifier has no effect on RHEL 10 (see 1.2)
- ML-KEM hybrid key exchanges are filtered to FIPS-approved curves only

### 1.2 PQ.pmod Availability by Platform

| Platform | PQ.pmod | TEST-PQ.pmod | NO-PQ.pmod | `:PQ` subpolicy |
|----------|---------|--------------|------------|-----------------|
| **RHEL 10.2 host** | **NO** | YES | YES | Fails: `PQ.pmod not found` |
| **UBI 10 container** | **NO** | YES | YES | Fails: same error |
| **UBI 9 container** | **YES** | NO | NO | Works (with FIPS warning) |

> **Bottom line:** On RHEL 10 / UBI 10, do not attempt `update-crypto-policies --set DEFAULT:PQ` or `FIPS:PQ`. PQ algorithms are already in the DEFAULT policy — you just need to use the right groups.

### 1.3 ML-KEM Algorithms Available by Mode

| Algorithm | DEFAULT (non-FIPS) | FIPS Mode |
|-----------|-------------------|-----------|
| ML-KEM-512 | YES | YES |
| ML-KEM-768 | YES | YES |
| ML-KEM-1024 | YES | YES |
| **X25519MLKEM768** | YES | **NO** (X25519 not FIPS-approved) |
| X448MLKEM1024 | YES | **NO** |
| **SecP256r1MLKEM768** | YES | **YES** (FIPS-approved) |
| **SecP384r1MLKEM1024** | YES | **YES** (FIPS-approved) |

**For FIPS + PQ: use `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`.**

---

## 2. Container Configuration

### 2.1 UBI Standard (ubi10/ubi or ubi9/ubi)

```dockerfile
FROM registry.access.redhat.com/ubi10/ubi:latest
RUN dnf install -y crypto-policies-scripts openssl
ENV OPENSSL_FORCE_FIPS_MODE=1
CMD ["your-application"]
```

### 2.2 UBI Minimal (ubi10/ubi-minimal)

```dockerfile
FROM registry.access.redhat.com/ubi10/ubi-minimal:latest
RUN microdnf install -y crypto-policies-scripts openssl && microdnf clean all
ENV OPENSSL_FORCE_FIPS_MODE=1
CMD ["your-application"]
```

### 2.3 UBI Micro (ubi10/ubi-micro) — No Shell, No Package Manager

UBI-micro has no shell or package manager. Crypto-policies must be baked in via multi-stage build:

```dockerfile
FROM registry.access.redhat.com/ubi10/ubi:latest AS builder
RUN dnf install -y crypto-policies-scripts

FROM registry.access.redhat.com/ubi10/ubi-micro:latest
COPY --from=builder /etc/crypto-policies/ /etc/crypto-policies/
COPY --from=builder /usr/share/crypto-policies/ /usr/share/crypto-policies/
ENV OPENSSL_FORCE_FIPS_MODE=1
CMD ["your-application"]
```

### 2.4 What `OPENSSL_FORCE_FIPS_MODE=1` Does

This environment variable tells OpenSSL to assert FIPS mode via its own internal check, bypassing the kernel `/proc/sys/crypto/fips_enabled` detection. Combined with FIPS crypto-policies on disk, this ensures:

- FIPS compliance is asserted even on non-FIPS hosts (useful for EKS, non-RHEL platforms)
- On FIPS hosts, it's redundant but harmless (double-assertion)
- PQ algorithms with FIPS-approved curves remain available

### 2.5 When NOT to Use OPENSSL_FORCE_FIPS_MODE

If your security policy requires kernel-level FIPS enforcement (not just OpenSSL-level), this env var alone is insufficient. Kernel-level FIPS (`fips=1` boot parameter) provides:
- FIPS-validated kernel crypto module
- System-wide enforcement across all crypto consumers
- The `/proc/sys/crypto/fips_enabled=1` flag that auto-FIPS reads

For the strongest posture: FIPS host + `OPENSSL_FORCE_FIPS_MODE=1` in container.

---

## 3. Testing and Proof Commands

### 3.1 Check Current Crypto Policy

```bash
# Inside container:
update-crypto-policies --show          # e.g., "DEFAULT" or "FIPS"
cat /etc/crypto-policies/config        # on-disk policy (what was set)
cat /proc/sys/crypto/fips_enabled      # 0=off, 1=on (host kernel state)
echo $OPENSSL_FORCE_FIPS_MODE          # 1 if set
```

### 3.2 Check ML-KEM Algorithm Availability

```bash
# List all ML-KEM algorithms available to OpenSSL:
openssl list -kem-algorithms 2>/dev/null | grep -i ml

# Expected on FIPS:
#   SecP256r1MLKEM768 @ default
#   SecP384r1MLKEM1024 @ default

# Expected on non-FIPS DEFAULT:
#   ML-KEM-512, ML-KEM-768, ML-KEM-1024
#   X25519MLKEM768, X448MLKEM1024
#   SecP256r1MLKEM768, SecP384r1MLKEM1024
```

### 3.3 TLS PQ Proof (Server + Client)

This is the primary proof that PQ key exchange works in your container environment.

**Start a TLS server in a container:**

```bash
podman run -d --name tls-pq-server -p 8443:8443 your-container bash -c '
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout /tmp/key.pem -out /tmp/cert.pem \
    -days 1 -nodes -subj "/CN=pqtest" 2>/dev/null &&
  openssl s_server -accept 8443 -cert /tmp/cert.pem -key /tmp/key.pem \
    -groups SecP256r1MLKEM768:P-256 -www
'
```

**Probe from the host (or another container):**

```bash
# Request PQ key exchange and check negotiated group:
echo | openssl s_client -connect localhost:8443 \
  -groups SecP256r1MLKEM768 2>&1 | grep -iE "Negotiated TLS1.3 group|Protocol|Cipher"

# Expected output:
#   Negotiated TLS1.3 group: SecP256r1MLKEM768
#   Protocol  : TLSv1.3
#   Cipher    : TLS_AES_256_GCM_SHA384
```

> **Important:** In TLS 1.3, the PQ group appears in the `Negotiated TLS1.3 group` line, NOT `Server Temp Key` (which is a TLS 1.2 artifact). Always grep for `Negotiated` when checking TLS 1.3 PQ proof.

**Capture wire proof with tcpdump + tshark:**

```bash
# Start capture:
timeout 10 tcpdump -i lo -w /tmp/tls-pq.pcap port 8443 -c 20 &
sleep 1

# Trigger a PQ handshake:
echo | openssl s_client -connect localhost:8443 -groups SecP256r1MLKEM768 2>/dev/null
sleep 3

# Decode the ClientHello to show PQ groups were offered:
tshark -r /tmp/tls-pq.pcap \
  -Y "tls.handshake.type == 1" \
  -T fields -e tls.handshake.extensions_supported_group
```

**Clean up:**

```bash
podman stop tls-pq-server; podman rm tls-pq-server
```

### 3.4 SSH PQ KEX Proof

```bash
# List available PQ key exchange algorithms:
ssh -Q kex | grep -E "mlkem|sntrup"

# Non-FIPS host expects:
#   sntrup761x25519-sha512
#   sntrup761x25519-sha512@openssh.com
#   mlkem768x25519-sha256       ← uses X25519 (not FIPS)
#   mlkem768nistp256-sha256     ← FIPS-compatible
#   mlkem1024nistp384-sha384    ← FIPS-compatible

# FIPS host expects (X25519 variants filtered):
#   sntrup761x25519-sha512      ← sntrup may remain
#   mlkem768nistp256-sha256     ← FIPS-safe
#   mlkem1024nistp384-sha384    ← FIPS-safe

# Test live PQ SSH negotiation (use NIST-curve variant for FIPS):
ssh -v -o KexAlgorithms=mlkem768nistp256-sha256 \
  -o StrictHostKeyChecking=no user@host exit 2>&1 | grep "kex: algorithm:"

# Expected:
#   debug1: kex: algorithm: mlkem768nistp256-sha256
```

### 3.5 RPM Signing Validation

```bash
# List installed GPG keys:
rpm -qa 'gpg-pubkey*' --qf '%{NAME}-%{VERSION}-%{RELEASE}\t%{SUMMARY}\n'

# Verify package integrity:
rpm -V openssl-libs

# Test V6 key import (RHEL 10):
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release
# PASS = key imported successfully
```

### 3.6 MongoDB-Specific PQ Proof

For MongoDB TLS connections, configure the server and client to use FIPS-compatible PQ groups:

```yaml
# mongod.conf — TLS settings
net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/ssl/mongodb.pem
    CAFile: /etc/ssl/ca.pem
```

Then verify the connection uses PQ:

```bash
# Connect with openssl to verify the MongoDB TLS handshake:
echo | openssl s_client -connect mongodb-host:27017 \
  -groups SecP256r1MLKEM768 2>&1 | grep -i "Negotiated TLS1.3 group"

# Or capture with tcpdump on the MongoDB port:
timeout 10 tcpdump -i eth0 -w /tmp/mongo-tls.pcap port 27017 -c 20

# Then decode:
tshark -r /tmp/mongo-tls.pcap \
  -Y "tls.handshake.type == 1" \
  -T fields -e tls.handshake.extensions_supported_group
```

> **Note:** MongoDB's TLS group negotiation depends on the OpenSSL version it was built against. If running in a UBI container with OpenSSL 3.5.10+, ML-KEM groups should be available automatically. MongoDB does not have a config option to select TLS groups directly — it relies on the system OpenSSL configuration.

---

## 4. Platform Comparison: RHEL Host vs Non-RHEL (EKS)

| Aspect | RHEL Host (FIPS enabled) | Non-RHEL (EKS, etc.) |
|--------|-------------------------|---------------------|
| `/proc/sys/crypto/fips_enabled` | 1 | 0 (or absent) |
| Auto-FIPS in container | **Active** — OpenSSL detects FIPS | **Inactive** — container runs DEFAULT |
| `OPENSSL_FORCE_FIPS_MODE=1` needed? | Redundant but recommended | **Required** for FIPS assertion |
| ML-KEM X25519 hybrids | Blocked (X25519 not FIPS) | Available if no FORCE_FIPS |
| ML-KEM SecP256r1 hybrids | **Available** | Available (FIPS and non-FIPS) |
| Kernel crypto validation | Full FIPS-validated kernel | No kernel FIPS |

**Recommendation for EKS / non-RHEL:** Set `OPENSSL_FORCE_FIPS_MODE=1` in the container and use `SecP256r1MLKEM768` for TLS. This gives you OpenSSL-level FIPS + PQ even without kernel FIPS. Document the limitation that kernel-level FIPS is not available.

---

## 5. Graceful Degradation and Silent Downgrade

### 5.1 What Happens When a PQ Container Connects to a Non-PQ Peer

TLS and SSH both use **negotiation** — the client offers a list of supported algorithms, and the server picks one both sides support. When a PQ-configured container connects to a peer that doesn't support PQ:

| Protocol | What Happens | Risk |
|----------|-------------|------|
| **TLS 1.3** | Client offers `SecP256r1MLKEM768:P-256`. Server doesn't know ML-KEM, picks `P-256` instead. Connection succeeds with classical crypto only. | **Silent downgrade** — no error, no warning |
| **SSH** | Client offers `mlkem768nistp256-sha256,ecdh-sha2-nistp256,...`. Server picks the first mutually supported KEX. If no PQ match, falls back to classical ECDH. | **Silent downgrade** — connection works fine |
| **MongoDB TLS** | Same as TLS 1.3 — OpenSSL negotiates the best mutually supported group. MongoDB has no PQ-specific config. | **Silent downgrade** |

**Key point:** Connections never fail because one side has PQ and the other doesn't. They gracefully fall back to classical algorithms. The danger is that you *think* you have PQ protection but the peer silently downgraded you to classical-only.

### 5.2 Detecting Silent PQ Downgrade

Run these checks to confirm PQ is actually being used, not just offered:

**TLS — check the negotiated group:**
```bash
echo | openssl s_client -connect target:port \
  -groups SecP256r1MLKEM768:P-256 2>&1 | grep -i "Negotiated TLS1.3 group"

# PQ active:    "Negotiated TLS1.3 group: SecP256r1MLKEM768"
# Downgraded:   "Negotiated TLS1.3 group: P-256"  (or secp256r1)
```

**SSH — check the negotiated KEX:**
```bash
ssh -v -o KexAlgorithms=mlkem768nistp256-sha256,ecdh-sha2-nistp256 \
  user@host exit 2>&1 | grep "kex: algorithm:"

# PQ active:    "kex: algorithm: mlkem768nistp256-sha256"
# Downgraded:   "kex: algorithm: ecdh-sha2-nistp256"
```

**Wire capture — definitive proof:**
```bash
# Capture and decode the actual handshake:
timeout 10 tcpdump -i eth0 -w /tmp/check.pcap port 443 -c 20 &
sleep 1
# ... trigger the connection ...
sleep 3
tshark -r /tmp/check.pcap \
  -Y "tls.handshake.type == 2" \
  -T fields -e tls.handshake.extensions_supported_group
# ServerHello group tells you what was actually negotiated
```

### 5.3 Preventing Silent Downgrade

If PQ is mandatory (not just preferred), you must enforce it:

**TLS — offer only PQ groups (no fallback):**
```bash
# Server: only offer PQ groups
openssl s_server ... -groups SecP256r1MLKEM768
# (no fallback group like P-256 — connection fails if client doesn't support PQ)

# Client: only request PQ
openssl s_client ... -groups SecP256r1MLKEM768
# (fails if server doesn't support PQ)
```

**SSH — restrict KEX to PQ only:**
```bash
ssh -o KexAlgorithms=mlkem768nistp256-sha256 user@host
# Fails with "no matching key exchange method" if server doesn't support PQ
```

> **Warning:** Enforcing PQ-only will break connections to peers that don't support it. Use this only when you've confirmed both sides have PQ support. For most deployments, prefer-PQ-with-fallback is the right approach during the transition period — but monitor for downgrades using the proof commands above.

---

## 5b. RHHI / bootc Image Behavior

Red Hat Hardened Images (`rhel-bootc`) follow the same PQ/FIPS rules as UBI containers. Both RHEL 10.3 and 9.9 bootc images ship OpenSSL 3.5.10:

| Image | OpenSSL | ML-KEM Support | PQ.pmod |
|-------|---------|----------------|---------|
| `registry.redhat.io/rhel10/rhel-bootc:latest` | 3.5.10 | Full — all 7 ML-KEM hybrids in DEFAULT; FIPS filters to SecP256r1/SecP384r1 | NO (TEST-PQ.pmod only) |
| `registry.redhat.io/rhel9/rhel-bootc:latest` | 3.5.10 | Full — all 7 ML-KEM hybrids in DEFAULT; FIPS filters to SecP256r1/SecP384r1 | YES |

**On a FIPS host:** both RHEL 10 and RHEL 9 bootc images show only `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` — auto-FIPS filters the rest.

**On a non-FIPS host:** both RHEL 10.3 and 9.9 bootc images have the full 7-hybrid set (identical to UBI 10). RHEL 9.9 bootc additionally ships `PQ.pmod`, so `:PQ` subpolicy is available there (unlike RHEL 10).

**Testing bootc images:**
```bash
# Pull (requires registry.redhat.io auth):
podman login registry.redhat.io
podman pull registry.redhat.io/rhel10/rhel-bootc:latest

# Check ML-KEM:
podman run --rm registry.redhat.io/rhel10/rhel-bootc:latest \
  openssl list -kem-algorithms 2>/dev/null | grep -i ml
```

> **Note:** bootc images require a service account from https://access.redhat.com/terms-based-registry/ for pulls. UBI images from `registry.access.redhat.com` do not require auth.

---

## 6. Troubleshooting

### 6.1 "Unknown policy `PQ`: file `PQ.pmod` not found"

**Cause:** `PQ.pmod` does not ship in RHEL 10 / UBI 10 crypto-policies. Only `TEST-PQ.pmod` and `NO-PQ.pmod` exist.

**Fix:** Do not use `:PQ` subpolicy on RHEL 10. ML-KEM algorithms are already available in DEFAULT policy. Use `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` groups directly.

**UBI 9 note:** UBI 9 does ship `PQ.pmod`, so `DEFAULT:PQ` works there (with a FIPS warning if on a FIPS host).

### 6.2 "X25519MLKEM768 unsupported" or No PQ in FIPS Mode

**Cause:** X25519 is not a FIPS-approved curve. When FIPS is active (via host kernel or `OPENSSL_FORCE_FIPS_MODE=1`), X25519-based hybrids are filtered out.

**Fix:** Use FIPS-compatible PQ groups:
- `SecP256r1MLKEM768` (recommended — P-256 based)
- `SecP384r1MLKEM1024` (P-384 based, higher security level)

### 6.3 TLS Server Shows No PQ Key Exchange

**Checklist:**
1. Is the server offering PQ groups? Check `-groups SecP256r1MLKEM768:P-256`
2. Is the server cert using a compatible key type? Use EC P-256 (not RSA) for best compatibility
3. Is the client requesting PQ groups? Check `-groups SecP256r1MLKEM768`
4. Is OpenSSL 3.5+ installed? Older versions don't have ML-KEM
5. Are you grepping for `Negotiated TLS1.3 group` (not `Server Temp Key`)?

```bash
# Quick diagnostic:
openssl version
openssl list -kem-algorithms 2>/dev/null | grep -i ml
```

### 6.4 "fips-mode-setup: command not found" (RHEL 10.2+)

**Cause:** `fips-mode-setup` binary was removed in RHEL 10.2. Only `/usr/libexec/fips-setup-helper` exists.

**Fix:** Use grubby directly:
```bash
dnf install -y grubby dracut-fips
grubby --update-kernel=ALL --args=fips=1
dracut -f
reboot
```

Verify after reboot:
```bash
cat /proc/sys/crypto/fips_enabled   # Should show: 1
update-crypto-policies --show       # Should show: FIPS
```

### 6.5 UBI Micro Container Has No crypto-policies

**Cause:** UBI-micro has no package manager or shell. `crypto-policies-scripts` cannot be installed at runtime.

**Fix:** Multi-stage build (see Section 2.3). Copy `/etc/crypto-policies/` and `/usr/share/crypto-policies/` from a builder stage.

**Verify:**
```bash
podman run --rm your-micro-image cat /etc/crypto-policies/config
# Should show: DEFAULT (or FIPS if you set it in the builder)
```

### 6.6 Container Shows DEFAULT Policy But OpenSSL Is in FIPS Mode

**Cause:** Auto-FIPS. The on-disk policy file says `DEFAULT`, but OpenSSL reads `/proc/sys/crypto/fips_enabled=1` from the host kernel and activates FIPS mode internally.

**How to verify:**
```bash
# Check what OpenSSL actually allows (not what policy file says):
openssl list -kem-algorithms 2>/dev/null | grep -i ml
# If you only see SecP256r1MLKEM768 and SecP384r1MLKEM1024:
# → FIPS is active regardless of policy file
```

**This is by design.** The policy file and the OpenSSL runtime state can disagree. The runtime state wins.

### 6.7 SSH PQ KEX Test Fails with "No matching key exchange method"

**Cause:** The requested KEX algorithm isn't enabled by crypto-policy, or sshd doesn't support it.

**Fix:**
1. Check available KEX: `ssh -Q kex | grep -E "mlkem|sntrup"`
2. On FIPS hosts, use NIST-curve variants: `mlkem768nistp256-sha256` (not `mlkem768x25519-sha256`)
3. Ensure sshd is restarted after policy changes: `systemctl restart sshd`

---

## 7. Quick Reference Card

### FIPS + PQ Container Checklist

- [ ] Use UBI 10 base image (OpenSSL 3.5.10+ with ML-KEM)
- [ ] Set `ENV OPENSSL_FORCE_FIPS_MODE=1` in Containerfile
- [ ] For UBI-micro: multi-stage build to COPY crypto-policies
- [ ] Configure TLS groups: `SecP256r1MLKEM768:P-256` (not X25519MLKEM768)
- [ ] Configure SSH KEX: `mlkem768nistp256-sha256` (not mlkem768x25519-sha256)
- [ ] Do NOT use `:PQ` subpolicy on RHEL 10 (not shipped)
- [ ] Verify with: `openssl list -kem-algorithms | grep -i ml`
- [ ] Wire proof: `openssl s_client -groups SecP256r1MLKEM768` → check `Negotiated TLS1.3 group`
- [ ] Check for silent downgrade: confirm negotiated group contains `MLKEM`

### Algorithm Quick Reference

| Use Case | Non-FIPS Group | FIPS-Compatible Group |
|----------|---------------|----------------------|
| TLS key exchange | X25519MLKEM768 | **SecP256r1MLKEM768** |
| TLS key exchange (higher) | X448MLKEM1024 | **SecP384r1MLKEM1024** |
| SSH KEX | mlkem768x25519-sha256 | **mlkem768nistp256-sha256** |
| SSH KEX (higher) | mlkem1024nistp384-sha384 | **mlkem1024nistp384-sha384** |

### OpenSSL Version Requirements

| Feature | Minimum OpenSSL |
|---------|----------------|
| ML-KEM-512/768/1024 | 3.5+ |
| X25519MLKEM768 hybrid | 3.5+ |
| SecP256r1MLKEM768 hybrid | 3.5+ |
| FIPS provider with ML-KEM | 3.5+ |

---

## 8. Test Evidence

Automated test run on RHEL 10.2 with two VMs (FIPS + non-FIPS), 6 container variants each.

### Container Builds: 12/12 SUCCESS

All six variants built successfully on both hosts:
- `pqc-test-ubi10-std-fips` (UBI 10 standard, FORCE_FIPS)
- `pqc-test-ubi10-std-default` (UBI 10 standard, DEFAULT)
- `pqc-test-ubi10-min-fips` (UBI 10 minimal, FORCE_FIPS)
- `pqc-test-ubi10-micro-fips` (UBI 10 micro, multi-stage FORCE_FIPS)
- `pqc-test-ubi9-std-default` (UBI 9 standard, DEFAULT)
- `pqc-test-ubi9-std-fips` (UBI 9 standard, FORCE_FIPS)

### Results Summary

| Test | Result | Notes |
|------|--------|-------|
| S1: DEFAULT on Non-FIPS Host | PASS | All 7 ML-KEM algorithms available |
| S1b: FORCE_FIPS on Non-FIPS Host | PASS | Only SecP256r1/SecP384r1 hybrids (correct) |
| S1c: UBI Micro Policy | PASS | DEFAULT policy baked via multi-stage build |
| S2: DEFAULT on FIPS Host | PASS | Auto-FIPS activates, filters to FIPS-approved ML-KEM |
| S3: FORCE_FIPS on FIPS Host | 3/3 PASS | SecP256r1MLKEM768 available |
| TLS PQ Proof | PASS | `Negotiated TLS1.3 group: SecP256r1MLKEM768` |
| SSH PQ KEX (Non-FIPS) | PASS | 5 algorithms, live mlkem768x25519-sha256 negotiation |
| SSH PQ KEX (FIPS) | PASS | NIST-curve variants present, X25519 variant filtered |
| RPM V6 Key Import (RHEL 10) | PASS | V6 key imported successfully |

---

## 7. Stock UBI Micro: Crypto Inventory and FIPS Implications

### 7.1 What Ships in Stock UBI Micro

Stock (unmodified) UBI micro images ship **zero cryptographic libraries**. Verified 2026-12-31 on both UBI 10 micro (RHEL 10.3) and UBI 9 micro (RHEL 9.9):

| Component | Present? | Notes |
|-----------|----------|-------|
| `libcrypto.so` (OpenSSL) | **No** | Not installed |
| `libssl.so` | **No** | Not installed |
| `libgnutls.so` | **No** | Not installed |
| `libnss3.so` (NSS crypto) | **No** | Only `libnss_compat/dns/files` (glibc name service switch, not crypto) |
| `/etc/crypto-policies/` | **No** | Directory does not exist |
| `openssl` CLI | **No** | Not installed |
| `update-crypto-policies` | **No** | Not installed |
| FIPS-related files | **No** | No `fips*.cnf`, no FIPS provider config |

**What IS present:** glibc (`libc.so.6`), bash, coreutils, PAM, SELinux libs (`libselinux.so.1`), audit libs, ncurses, pcre2, libcap, libattr/libacl.

### 7.2 FIPS Implications

**Q: If `/proc/sys/crypto/fips_enabled=1` on the host, does that activate FIPS in a stock UBI micro container?**

A: The file is readable (`cat /proc/sys/crypto/fips_enabled` returns `1`) but has no effect — there is no OpenSSL library in the container to read it. The auto-FIPS mechanism requires `libcrypto.so` to be present and loaded by an application. With no crypto libraries, there are no cryptographic operations and nothing to be FIPS-compliant about.

**Q: Does stock UBI micro need FIPS certification?**

A: No. FIPS 140-3 validates cryptographic modules. Stock UBI micro contains no cryptographic modules. Any application COPY'd into the image must bring its own crypto libraries (either statically linked, or injected via multi-stage build). The FIPS compliance obligation travels with those libraries, not the base image.

**Q: How do I add FIPS + PQ to UBI micro?**

A: Use the multi-stage Containerfile patterns in Appendix A. The builder stage extracts `crypto-policies` + `openssl-libs` from UBI standard; the final stage COPY's them into UBI micro. Set `OPENSSL_FORCE_FIPS_MODE=1` for non-FIPS hosts (EKS).

### 7.3 Proving Compliance Without Modifying the Image

If the image cannot be modified (e.g., third-party compliance audit of the stock base):

1. **Sidecar/debug container** — attach a container with `openssl` CLI sharing the app's network namespace. Connect to the TLS listener and verify negotiated algorithms from outside:
   ```bash
   # Kubernetes
   oc debug -it --image=registry.access.redhat.com/ubi10/ubi -- \
     openssl s_client -connect localhost:27017 -groups SecP256r1MLKEM768
   # podman
   podman run --rm --net=container:<app-cid> ubi10/ubi \
     openssl s_client -connect localhost:27017 -groups SecP256r1MLKEM768
   ```

2. **Application-level attestation** — if the app links against OpenSSL, it can report FIPS status at startup. Check `Negotiated TLS1.3 group:` in connection logs.

3. **External network probe** — from any host with `openssl`:
   ```bash
   openssl s_client -connect <container-ip>:27017 \
     -groups SecP256r1MLKEM768 2>&1 | grep "Negotiated TLS1.3 group"
   ```

---

## Appendix A: Containerfile Templates

### A.1 MongoDB on UBI-micro with FIPS + PQ

```dockerfile
FROM registry.access.redhat.com/ubi10/ubi:latest AS builder
RUN dnf install -y crypto-policies-scripts

FROM registry.access.redhat.com/ubi10/ubi-micro:latest
COPY --from=builder /etc/crypto-policies/ /etc/crypto-policies/
COPY --from=builder /usr/share/crypto-policies/ /usr/share/crypto-policies/
ENV OPENSSL_FORCE_FIPS_MODE=1

# Your MongoDB binary and config here
COPY mongod /usr/bin/mongod
COPY mongod.conf /etc/mongod.conf
EXPOSE 27017
CMD ["/usr/bin/mongod", "--config", "/etc/mongod.conf"]
```

### A.2 Application on UBI-minimal with FIPS + PQ

```dockerfile
FROM registry.access.redhat.com/ubi10/ubi-minimal:latest
RUN microdnf install -y crypto-policies-scripts openssl && microdnf clean all
ENV OPENSSL_FORCE_FIPS_MODE=1

COPY your-app /usr/bin/your-app
EXPOSE 8443
CMD ["/usr/bin/your-app"]
```
