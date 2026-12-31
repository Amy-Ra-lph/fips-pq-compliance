# FIPS + Post-Quantum (PQ) Compliance for RHEL Containers

Testing, configuration, and troubleshooting tools for running containers with **both FIPS compliance and post-quantum cryptography** on RHEL 10.

## The Problem

Containers on a FIPS-enabled RHEL host have their crypto algorithms filtered by OpenSSL's auto-FIPS detection. The common assumption is that **FIPS strips all PQ algorithms** — but this is wrong.

**What actually happens:**
- FIPS filters out **non-FIPS curves** (X25519, X448) from ML-KEM hybrid key exchanges
- **FIPS-approved ML-KEM hybrids survive**: `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`
- PQ key exchange works in FIPS mode — you just need the right groups

## Quick Start

```bash
# Check ML-KEM availability in your container:
podman run --rm your-ubi-image openssl list -kem-algorithms 2>/dev/null | grep -i ml

# Run the full test suite locally:
./tests/run-local-tests.sh
```

## Repository Structure

```
├── README.md                  # This file
├── docs/
│   └── guide.md               # Full configuration, testing & troubleshooting guide
├── containerfiles/
│   ├── Containerfile.ubi10-std-fips       # UBI 10 standard + FORCE_FIPS
│   ├── Containerfile.ubi10-std-default    # UBI 10 standard, DEFAULT policy
│   ├── Containerfile.ubi10-min-fips       # UBI 10 minimal + FORCE_FIPS
│   ├── Containerfile.ubi10-micro-fips     # UBI 10 micro (multi-stage) + FORCE_FIPS
│   ├── Containerfile.ubi9-std-default     # UBI 9 standard, DEFAULT policy
│   └── Containerfile.ubi9-std-fips        # UBI 9 standard + FORCE_FIPS
└── tests/
    ├── run-local-tests.sh      # Run all tests locally (no CI needed)
    ├── test-mlkem-availability.sh   # Check ML-KEM algorithms per container
    ├── test-tls-pq-proof.sh         # TLS PQ key exchange proof
    ├── test-ssh-pq-kex.sh           # SSH PQ KEX verification
    └── test-rpm-signing.sh          # RPM V6 key import validation
```

## Key Findings (RHEL 10.2–10.3 / OpenSSL 3.5.10)

| Scenario | ML-KEM Available | Groups |
|----------|-----------------|--------|
| DEFAULT policy, non-FIPS host | All 7 hybrids | X25519MLKEM768, SecP256r1MLKEM768, etc. |
| FIPS host (auto-fips) | FIPS-approved only | **SecP256r1MLKEM768**, **SecP384r1MLKEM1024** |
| FORCE_FIPS on non-FIPS host | FIPS-approved only | **SecP256r1MLKEM768**, **SecP384r1MLKEM1024** |
| FORCE_FIPS on FIPS host | FIPS-approved only | **SecP256r1MLKEM768**, **SecP384r1MLKEM1024** |

### RHHI / bootc Image Results

Red Hat Hardened Images (bootc) tested alongside UBI containers:

| Image | Host | ML-KEM Algorithms |
|-------|------|--------------------|
| `rhel10/rhel-bootc:latest` (10.3) | Non-FIPS | 7 hybrids (full set, same as UBI 10 DEFAULT) |
| `rhel10/rhel-bootc:latest` (10.3) | FIPS | SecP256r1MLKEM768, SecP384r1MLKEM1024 only |
| `rhel9/rhel-bootc:latest` (9.9) | Non-FIPS | All 7 hybrids (OpenSSL 3.5.10, ships PQ.pmod) |
| `rhel9/rhel-bootc:latest` (9.9) | FIPS | SecP256r1MLKEM768, SecP384r1MLKEM1024 only |

Both RHEL 10.3 and 9.9 bootc images ship OpenSSL 3.5.10 with identical ML-KEM support. FIPS filtering matches UBI container behavior. RHEL 9.9 bootc ships `PQ.pmod`; RHEL 10.3 does not.

### PQ.pmod Availability

| Platform | PQ.pmod | `:PQ` subpolicy works? |
|----------|---------|----------------------|
| RHEL 10 / UBI 10 | **NO** (only TEST-PQ.pmod) | No — don't use it |
| RHEL 9 / UBI 9 | **YES** | Yes (with FIPS warning) |

> On RHEL 10, ML-KEM algorithms are already in DEFAULT policy. No `:PQ` modifier needed.

## For MongoDB on UBI-micro

If you're running MongoDB on UBI-micro and need FIPS + PQ:

1. Use the multi-stage Containerfile pattern (`containerfiles/Containerfile.ubi10-micro-fips`)
2. Set `OPENSSL_FORCE_FIPS_MODE=1` in your Containerfile
3. MongoDB TLS will use `SecP256r1MLKEM768` automatically if OpenSSL 3.5+ supports it
4. Verify with `openssl s_client -connect mongodb-host:27017 -groups SecP256r1MLKEM768`

See [docs/guide.md](docs/guide.md) for full details.

## Algorithm Quick Reference

| Use Case | Non-FIPS Group | FIPS-Compatible Group |
|----------|---------------|----------------------|
| TLS key exchange | X25519MLKEM768 | **SecP256r1MLKEM768** |
| TLS key exchange (higher) | X448MLKEM1024 | **SecP384r1MLKEM1024** |
| SSH KEX | mlkem768x25519-sha256 | **mlkem768nistp256-sha256** |
| SSH KEX (higher) | mlkem1024nistp384-sha384 | **mlkem1024nistp384-sha384** |

## Requirements

- RHEL 10.2+ or UBI 10 container images (OpenSSL 3.5.10+)
- `podman` for container builds and tests
- `openssl`, `ssh`, `tshark` (optional, for wire captures)
- Root access for FIPS enablement (`grubby --update-kernel=ALL --args=fips=1`)

## License

Apache-2.0
