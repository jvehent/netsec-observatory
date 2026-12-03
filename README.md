# NetSec Observatory

A modern, local-first TLS, Post-Quantum Cryptography (PQC), and WebPKI scanning and analysis platform—built as the successor to `cipherscan` and Mozilla's `tls-observatory`.

- **Architecture & Design:** [`DESIGN.MD`](DESIGN.MD)
- **Implementation Roadmap:** [`ROADMAP.md`](ROADMAP.md)

## Milestone Status

- **Milestone 1 (Complete):** Foundation, complete IANA TLS/SSLv2/NamedGroup/PQC registries (`internal/iana`, 361 cipher suites + SSLv2 + `ML-KEM`/`ML-DSA`), Tier-1 pure-Go raw wire-protocol TLS prober (`internal/tlsprobe` covering `SSLv2` through `TLS 1.3`, chunked cipher preference enumeration, ephemeral FFDHE prime inspection, PQC `key_share` probing, and middlebox intolerance checks), and `tools/diff-cipherscan` differential verification suite.

## Building & Testing

Requires Go 1.26+ (`CGO_ENABLED=0`, zero C dependencies):

```bash
# Run static analysis, unit/integration tests, and build
make all

# Run tests with the Go race detector
make test-race

# Run differential wire verification (Go 1.26 PQC, OpenSSL 3.x PQC/CCM, and legacy cipherscan 1.0.2-chacha if present)
make test-diff-cipherscan

# Cross-compile static linux/arm64 binary for Raspberry Pi
make build-pi
```
