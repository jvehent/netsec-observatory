# NetSec Observatory

A modern, local-first TLS, Post-Quantum Cryptography (PQC), and WebPKI scanning and analysis platform—built as the successor to `cipherscan` and Mozilla's `tls-observatory`.

- **Architecture & Design:** [`DESIGN.MD`](DESIGN.MD)
- **Implementation Roadmap:** [`ROADMAP.md`](ROADMAP.md)

## Milestone Status

- **Milestone 1 (Complete):** Foundation, complete IANA TLS/SSLv2/NamedGroup/PQC registries (`internal/iana`, 361 cipher suites + SSLv2 + `ML-KEM`/`ML-DSA`), Tier-1 pure-Go raw wire-protocol TLS prober (`internal/tlsprobe`), and `tools/diff-cipherscan` differential verification suite.
- **Milestone 2 (Complete):** DNS security prober (`internal/dnsprobe`: `A`, `AAAA`, `CNAME`, upward-walking `CAA`, `HTTPS`/`SVCB` with `ECHConfigList` decoding, `TLSA`, and DNS-rebinding guards), Tier-2 full handshake engine (`internal/tlshandshake`: multi-persona `default`/`rsa-only`/`ecdsa-only`/`no-sni`/`ech` sweep, raw TLS 1.3 decryption for `ML-DSA`/CCM/unparseable certs, `QUIC`/HTTP/3, Port-80 redirect walker, and HSTS/HPKP/`Alt-Svc` inspection), and standalone `netsecobs scan` CLI with `--save-chains` verbatim raw PEM/wire chain export.

## Usage (`netsecobs`)

```bash
# Build static binaries into ./bin/
make build

# Standalone full scan (DNS + SSLv2..TLSv1.3 + PQC + Multi-Persona + QUIC/HTTP/3 + HTTP/HSTS)
./bin/netsecobs scan cloudflare.com

# Save verbatim raw PEM & wire certificate chains to disk and emit JSON
./bin/netsecobs scan --save-chains ./chains --json cloudflare.com
```

## Testing & Cross-Compilation

Requires Go 1.26+ (`CGO_ENABLED=0`, zero C dependencies):

```bash
# Run static analysis, unit/integration tests, and build
make all

# Run tests with the Go race detector
make test-race

# Run differential wire verification (Go 1.26 PQC, OpenSSL 3.x PQC/CCM, and legacy cipherscan 1.0.2-chacha if present)
make test-diff-cipherscan

# Cross-compile static linux/arm64 binaries for Raspberry Pi
make build-pi
```
