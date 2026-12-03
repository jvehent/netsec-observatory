# NetSec Observatory — Implementation Roadmap

**Status:** Draft for Review  
**Companion Design:** [`DESIGN.MD`](file:///home/julien/Code/netsec-observatory/DESIGN.MD)  
**Target Environment:** Go 1.26 (`CGO_ENABLED=0`), Local Linux Orchestrator + 3x Raspberry Pi (`linux/arm64`) Scanners over Tailscale, ~100k-site campaigns

---

## Roadmap Philosophy

The implementation is structured into **7 incremental milestones (M1–M7)** ordered from the wire up:
1. **Standalone value early:** By the end of **M2**, `netsecobs scan <domain>` is already a working, zero-dependency replacement for `cipherscan` covering `SSLv2` through `TLS 1.3`, PQC KEMs, QUIC/HTTP/3, HSTS, DNS, and verbatim raw certificate chain capture.
2. **Offline re-parsability baked in from day one:** Raw wire certificate chains (`raw_chain_pem` + `raw_wire_cert_msg`) and raw scan observations are captured and stored verbatim before parsing or analysis, ensuring future parser/policy upgrades never require rescanning.
3. **Every milestone has an automated + empirical verification gate** before proceeding to the next.

```mermaid
flowchart LR
    M1["M1: IANA & Tier-1<br/>Raw Wire TLS Prober"] --> M2["M2: Tier-2 PQC/QUIC/HTTP/DNS<br/>+ Standalone netsecobs scan"]
    M2 --> M3["M3: WebPKI, SCTs, RefSync<br/>& Chrome/Firefox Simulators"]
    M3 --> M4["M4: Analyzer Engine<br/>(PQC/CNSA2, Mozilla, Vulns)"]
    M4 --> M5["M5: Multi-SQLite Store,<br/>Raw Chain Archive & Orchestrator"]
    M5 --> M6["M6: Stateless Raspberry Pi<br/>Agent over Tailscale"]
    M6 --> M7["M7: Analytics, SQL/DuckDB<br/>Cookbook & Web UI"]
```

---

## Milestone 1: Foundation, IANA Registries & Tier-1 Wire TLS Prober

**Goal:** Accurately enumerate *all* SSL/TLS versions (`SSLv2`–`TLS 1.3`), *all* ~350+ IANA ciphersuites, classical curves, FFDHE prime sizes, signature schemes, and middlebox intolerances in pure Go without relying on C OpenSSL.

### Deliverables
- **Repository & Build Scaffolding:**
  - Initialize `go.mod` (Go 1.26), `Makefile` (`build`, `build-pi`, `test`, `lint`), structured logging, and shared domain models (`internal/model`).
- **Complete IANA & PQC Codepoint Registries (`internal/iana`):**
  - All ~350+ TLS 2-byte cipher suites + SSLv2 3-byte cipher specs (`EXPORT`, `NULL`, `ANON`, `DES`, `3DES`, `RC2`, `RC4`, `IDEA`, `SEED`, `CAMELLIA`, `ARIA`, `SM4`, `GOST`, `AES-CBC`/`GCM`/`CCM`, `CHACHA20`, TLS 1.3 suites) annotated with KEX, auth, symmetric cipher, MAC/AEAD, and PFS metadata.
  - All `NamedGroup` / KEM IDs: classical NIST/Montgomery/Brainpool/Koblitz/binary curves (all 29 `cipherscan` curves + `X25519`/`X448`), `ffdhe2048`–`8192`, hybrid PQC (`X25519MLKEM768` `0x11ec`, `SecP256r1MLKEM768` `0x11eb`, `SecP384r1MLKEM1024` `0x11ed`), pure PQC (`ML-KEM-512`/`768`/`1024`), and legacy `Kyber` drafts (`0x6399`/`0x639a`).
  - Signature schemes (from `rsa_pkcs1_md5` through `mldsa44`/`65`/`87` and `slhdsa`) and TLS extensions.
- **Tier-1 Raw Wire-Protocol Prober (`internal/tlsprobe`):**
  - **SSLv2 Prober:** 45-byte `CLIENT-HELLO` builder + `SERVER-HELLO` parser (extracting supported 3-byte cipher specs + raw X.509 DER cert) + optional `CLIENT-MASTER-KEY` export check.
  - **SSLv3–TLS 1.2 Record & Handshake Framer/Parser:** Custom `ClientHello` builder and cleartext parser for `ServerHello`, `Certificate` (preserving exact raw wire message bytes + ordered DER slice), `CertificateStatus` (raw stapled OCSP), `ServerKeyExchange` (extracting exact FFDHE prime `p` bit length, known Oakley/RFC prime fingerprint, or curve + signature scheme), and `ServerHelloDone`.
  - **TLS 1.3 Wire Prober:** `supported_versions`, TLS 1.3 cipher suite enumeration (including `AES-CCM` and `SM4`), `key_share` + `HelloRetryRequest` detection across classical and PQC KEMs, compression (`DEFLATE`), and `renegotiation_info` checks.
  - **`cipherscan` Enumeration Heuristics:** Recursive preference-elimination loop per protocol version, 3-cipher rotation server-ordering test, curve ordering & fallback test, sigalg ordering test, and intolerance matrix (large `ClientHello`, version intolerance, and **PQC ~1.3 KB `key_share` MTU fragmentation intolerance**).
- **Differential Test Harness (`tools/diff-cipherscan`):**
  - Automated `x86_64` test runner spinning up local legacy TLS listeners with [`/home/julien/Code/cipherscan/openssl`](file:///home/julien/Code/cipherscan/openssl) (`1.0.2-chacha` `s_server`) and Go `crypto/tls` listeners, asserting 100% agreement between `tlsprobe` and legacy `cipherscan` on protocol versions, cipher preference order, curves, and DH prime sizes.

### Verification Gate
- `go test ./...` passes unit tests over recorded wire PCAP/hex fixtures (`SSLv2`, `SSLv3`, `EXPORT`, `DHE-512`, `TLS 1.2`, `TLS 1.3` HRR, malformed records).
- `make test-diff-cipherscan` passes with 100% cipher/order parity against `cipherscan/openssl`.

---

## Milestone 2: Tier-2 Full Handshakes (PQC + QUIC/HTTP/3), HTTP, DNS & `netsecobs scan`

**Goal:** Complete full encrypted TLS 1.2/1.3 + PQC + QUIC/HTTP/3 handshakes, harvest all multi-persona raw certificate chains, collect HTTP/HSTS and DNS records, and ship a working standalone `netsecobs scan` CLI.

### Deliverables
- **Tier-2 Full Handshake & Multi-Persona Cert Harvester (`internal/tlshandshake`):**
  - Go 1.26 `crypto/tls` + `cloudflare/circl` integration for full hybrid & pure PQC handshakes, RFC 8879 certificate decompression (`zlib`, `brotli`, `zstd`), session ticket hints, ALPN (`h2`, `http/1.1`), and custom TLS 1.3 `AES-CCM` AEAD support.
  - **Multi-Persona Sweep:** Executes `default/PQC`, `RSA-only`, `ECDSA-only`, and `no-SNI` handshakes to uncover dual/triple certificate deployments, capturing **verbatim raw PEM chains + raw wire `Certificate` records + raw stapled OCSP + raw TLS SCT extensions**.
  - **QUIC / HTTP/3 Prober (`quic-go`):** Probes `UDP/443` (plus `Alt-Svc` / DNS `HTTPS` RR ports) with `alpn=h3` and PQC `key_share`, recording QUIC version, cipher, group, raw certificate chain, and HTTP/3 response headers.
- **HTTP Redirect & HSTS Collector (`internal/tlshandshake/httpprobe`):**
  - Step-by-step HTTP redirect walker on `TCP/80` (auditing `http://host` -> `https://host` vs cross-host redirects) and `TCP/443` header extractor (`Strict-Transport-Security` directives, deprecated `Public-Key-Pins`, `Alt-Svc`, `Server`).
- **DNS Security Prober (`internal/dnsprobe`):**
  - Dual-stack `A` + `AAAA` lookup (scanning primary IPv4 + primary IPv6 by default, or all IPs via flag), `CNAME` chain, upward-walking `CAA` lookup (RFC 8659), `HTTPS`/`SVCB` (RFC 9460 `alpn`, `ipv4hint`/`ipv6hint`, and **`ech` Encrypted ClientHello** config decoding), `TLSA` (DANE), and mandatory RFC1918/bogon DNS-rebinding rejection.
- **Standalone CLI (`cmd/netsecobs`):**
  - `netsecobs scan <domain[:port]>` with colorized terminal output, `--json`, `--ipv4`/`--ipv6`, `--no-quic`, and `--save-chains <dir>` (writes raw `.pem` and `.wire.bin` chains to disk).

### Verification Gate
- Live CLI validation against test targets covering TLS 1.3 `X25519MLKEM768` + HTTP/3 + ECH, dual RSA+ECDSA endpoints, IPv6-enabled hosts, port-80 redirect chains, and legacy TLS 1.0/1.1 endpoints, confirming raw `.pem` chains written by `--save-chains` match `openssl s_client -showcerts` byte-for-byte.

---

## Milestone 3: WebPKI Parser, Reference Syncers & Chrome/Firefox Simulators

**Goal:** Parse any wild or PQC/MTC certificate permissively, verify SCTs and OCSP/revocation data, sync authoritative Chrome and Firefox root/policy feeds locally, and simulate exact Chrome and Firefox certificate trust behavior.

### Deliverables
- **Authoritative Reference Syncer (`internal/refsync`):**
  - Downloaders, parsers, and embedded fallback snapshots (`netsecobs sync-refs`) for:
    - **Chrome:** Chromium `root_store.textproto` + `root_store.certs`, Chrome Quantum-Resistant Root Store metadata, Chrome v3 `log_list.json` (CT logs + operator mappings), Chromium `transport_security_state_static.json` (HSTS Preload + static pins), and blocked SPKIs/CRSets.
    - **Firefox:** Mozilla NSS `certdata.txt` (`CKA_TRUST_SERVER_AUTH`, `CKA_NSS_SERVER_DISTRUST_AFTER`), CCADB Root & Preloaded Intermediate certificates, Mozilla OneCRL + CRLite status metadata, and `PreloadedHPKPins.json`.
    - **Network & Ranking:** Tranco Top 1M list + lightweight IP-to-ASN prefix table (for ASN tagging and per-ASN rate limiting).
- **Permissive X.509 / MTC / SCT / Linting Engine (`internal/webpki`):**
  - Permissive ASN.1/X.509 parser (`zmap/zcrypto/x509`) + OID decoders for `ML-DSA-44`/`65`/`87`, `SLH-DSA`, composite certs, and IETF PLANTS **Merkle Tree Certificates (MTCs)** / **Trust Anchor Identifiers (TAI)**.
  - In-process `zmap/zlint` runner (RFC 5280 + CA/B Forum Baseline Requirements).
  - 3-channel SCT extractor (embedded X.509 precert extension, TLS extension, stapled OCSP) + cryptographic SCT signature verifier against `log_list.json`.
  - Stapled OCSP parser/signature verifier + `must-staple` detector.
- **Chrome & Firefox Trust Simulators (`internal/trustsim`):**
  - **Chrome Simulator:** Root anchor + `distrust_after`/`sct_all_after`/`permitted_dns_names` enforcement, Chrome CT policy (≥2 distinct log operators, SCT count thresholds), **SC-081** max validity check (`≤ 200 days` for certs issued ≥ 2026-03-15), **cached AIA `caIssuers` intermediate chasing** (flagging incomplete server chains rescued by AIA), SAN/PSL wildcard validation, RSA ≥ 2048 / SHA-2+, and Chromium static pins.
  - **Firefox Simulator:** NSS trust bits + `CKA_NSS_SERVER_DISTRUST_AFTER`, **CCADB Preloaded Intermediates** lookup (no arbitrary live AIA chasing), OneCRL/CRLite + `must-staple` enforcement, Firefox CT policy, SC-081 validity cap, SAN/PSL validation, and Firefox static pins.
- **CLI Additions:** `netsecobs cert <pem-file>` (offline raw chain/cert inspector & Chrome/Firefox trust simulator).

### Verification Gate
- Comprehensive `testdata/` golden suite testing Chrome vs. Firefox divergences: incomplete chain rescued by Chrome AIA vs. failing Firefox; intermediate in CCADB passing both; certificate > 200 days issued after March 2026 rejected via SC-081; distrusted Entrust/Symantec roots; insufficient SCT operator diversity (`NET::ERR_CERTIFICATE_TRANSPARENCY_REQUIRED`); OneCRL-revoked cert; CN-only cert; expired cert; and PQC/MTC structures.

---

## Milestone 4: Pluggable Analyzer Engine & CI Assertions

**Goal:** Turn raw protocol, DNS, HTTP, and WebPKI observations into structured security findings, Mozilla compliance diffs, and NSA `PP-26-4956` / PQC readiness scores—100% deterministic and offline-replayable.

### Deliverables
- **Deterministic Analyzer Framework (`internal/analyzer`):**
  - Versioned pure functions `(RawObservation, ParsedChains, RefSnapshot) -> AnalysisBundle`:
    1. **`pqc_readiness`:** Scores key establishment (`PQC_PURE`, `PQC_HYBRID_STANDARD`, `PQC_HYBRID_DRAFT`, `CLASSICAL_FFDHE_STRONG`, `CLASSICAL_ECDHE_ONLY`, `WEAK_OR_STATIC`), certificate signature quantum/ECC exposure, PQC preference priority, and PQC middlebox fragmentation intolerance.
    2. **`mozilla_tls`:** Evaluates Mozilla `Modern`, `Intermediate`, and `Old` profiles and generates exact operator remediation steps (*"disable X, add Y, enable server cipher order"*).
    3. **`browser_trust`:** Summarizes Chrome & Firefox verdicts across all observed personas (`default`, `RSA`, `ECDSA`, `QUIC`).
    4. **`ct_auditor`:** Audits SCT sources, operator diversity, and retired/unqualified log reliance.
    5. **`http_dns_policy`:** Audits HSTS + Preload eligibility, HTTP->HTTPS redirect chain, CAA authorization against actual issuing CA, ECH config validity, and HTTP/3 `Alt-Svc`/`HTTPS` RR alignment.
    6. **`vuln_heuristics`:** Detects `SSLv2`/DROWN, `SSLv3`/POODLE, `TLS 1.0`/`1.1`, `RC4`, `3DES`/SWEET32, `EXPORT`/`NULL`/`ANON`, `CRIME`, insecure renegotiation, weak FFDHE (`<2048b`), static RSA, and MD5/SHA-1 signatures.
- **CI/CD Assertion Flag:** `netsecobs scan --assert <modern|intermediate|pqc-hybrid|cnsa2>` returning structured exit codes for deployment pipelines.

### Verification Gate
- Unit test coverage across all 6 analyzers + golden JSON output tests confirming identical outputs when re-evaluated offline.

---

## Milestone 5: Multi-SQLite Storage, Verbatim Raw Chain Archive & Local Orchestrator

**Goal:** Persist 100k-site campaigns, deduplicated certificates, and verbatim raw certificate chains into fast local SQLite databases, with full campaign scheduling and instant offline re-parsing/replay.

### Deliverables
- **Multi-SQLite Storage Engine (`internal/store` — pure-Go `modernc.org/sqlite`, WAL mode):**
  - `state.db`: `agents`, `campaigns`, `scan_jobs` (lease state machine with automatic expiry recovery), `do_not_scan` list.
  - `pki.db`:
    - **`certificate_chains`:** Content-addressed by `chain_sha256`, storing **uncompressed verbatim `raw_chain_pem` (TEXT) and `raw_wire_cert_msg` (BLOB)**, plus optional on-disk content-addressed file mirroring (`--mirror-chains-dir data/chains/`).
    - `certificates` (verbatim `raw_der` BLOB + parsed metadata), `cert_sans` (reversed-DNS B-tree index), `cert_edges` (CA path graph), `cert_scts`, and synced Chrome/Firefox reference tables.
  - `scans_YYYY_MM.db`: Auto-managed monthly SQLite shards (`scans`, `scan_ciphers`, `scan_groups`, `scan_chains`, `scan_findings`, plus Zstd-compressed `raw_observation_zstd`).
  - Single-writer-per-DB batching pipeline + concurrent read pool (`ATTACH DATABASE 'pki.db' AS pki`).
- **Local Orchestrator Service (`cmd/netsec-orchestrator`):**
  - Campaign loader (ingests 100k sites from Tranco CSV or custom lists, applies deterministic Feistel shuffle so co-hosted domains aren't hammered sequentially, supports `any-vantage` and `all-vantages` modes).
  - Per-IP and per-ASN rate-budget coordinator.
  - Tailscale/localhost HTTP API (`100.x.y.z:8080`, `127.0.0.1:8080`) with Zstd payload support for agent `/lease` and `/submit`, plus operator management endpoints.
  - **Offline Replay & Chain Re-Parser (`netsecobs replay`):** Re-parses stored `raw_chain_pem`/`raw_wire_cert_msg` in `pki.db` and re-runs analyzers across `scans_YYYY_MM.db` locally at >5,000 scans/sec.

### Verification Gate
- Stress benchmark inserting 25,000 simulated full scans + raw PEM chains across concurrent goroutines: verify zero `SQLITE_BUSY` errors, expected disk size (~200 MB), `SELECT raw_chain_pem` byte-for-byte integrity, and full offline `netsecobs replay --reparse-chains` execution in < 10 seconds.

---

## Milestone 6: Stateless Raspberry Pi Scanner Daemon over Tailscale

**Goal:** Package and verify the ultra-lightweight `linux/arm64` scanner daemon designed for 3 Raspberry Pis communicating with the local orchestrator over Tailscale, with zero microSD writes.

### Deliverables
- **Raspberry Pi Scanner Daemon (`cmd/netsec-agent`, `internal/fleet`):**
  - Outbound Tailscale HTTP+Zstd client (`lease` ~200 jobs -> bounded worker pool -> `submit` streaming batches of ~50 raw observations -> heartbeat).
  - Configurable local concurrency (default 35 workers for Pi 4/5), token-bucket connections/sec and Mbps rate limiter, and strict zero-disk-write operation.
  - Optional shared bearer token header + orchestrator Tailscale IP allowlist (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `127.0.0.0/8`).
- **Raspberry Pi Deployment Kit (`deploy/raspberrypi/`):**
  - Cross-compilation target (`make build-pi` -> static ~15 MB `bin/netsec-agent-linux-arm64`).
  - Hardened `netsec-agent.service` `systemd` unit (`DynamicUser=yes`, `ProtectSystem=strict`, `ReadOnlyPaths=/`, `MemoryMax=256M`, volatile logging).
  - Simple rollout/update script (`deploy/raspberrypi/push-agents.sh`) to copy the static binary to all 3 Pis over Tailscale SSH and restart the service.

### Verification Gate
- Spin up `netsec-orchestrator` + 3 local `netsec-agent` processes running a 500-domain campaign end-to-end; verify `linux/arm64` static cross-build (`file` + `CGO_ENABLED=0`), `< 64 MB` RSS under 35-worker load, clean lease failover when 1 of the 3 agents is killed mid-batch, and `strace`/filesystem check confirming zero disk writes by `netsec-agent`.

---

## Milestone 7: Research Analytics, SQL/DuckDB Cookbook & Embedded Web UI

**Goal:** Deliver the complete analysis toolkit—canned research reports, SQL/DuckDB queries, raw chain exporters, and the embedded local Web UI + *Certsplainer 2.0*—ready for your first 100k-site 3-Pi campaign.

### Deliverables
- **`netsecobs` Research & PKI Subcommands:**
  - `netsecobs campaign <create|list|status|pause|resume>`
  - `netsecobs chains <get|export>` (dump verbatim PEM/wire chains by scan ID, domain, issuer, or SQL filter into a directory or `.tar.zst` for external research scripts)
  - `netsecobs paths <sha256>` & `netsecobs issuereecount <sha256>` (CA graph exploration over `pki.db`)
  - `netsecobs query "<sql>"` (convenience wrapper auto-attaching `pki.db` + selected `scans_YYYY_MM.db` shards)
  - `netsecobs report <summary|pqc|protocols|ciphers|cas|trust-divergences|sc081|hsts>` (outputs publication-ready Markdown tables, CSV, or JSON).
- **Analytical SQL & DuckDB Query Suite (`queries/`):**
  - Ready-to-run `.sql` scripts for SQLite and DuckDB:
    - PQC KEM adoption breakdown (`X25519MLKEM768` vs `SecP256r1MLKEM768` vs pure `ML-KEM` vs classical-only ECDHE) by Tranco rank bucket (Top 1k, 10k, 100k).
    - Classical ECC exposure report (ECDHE-only KEX + ECDSA leaf certs) per NSA `PP-26-4956`.
    - Chrome vs. Firefox trust divergence report (AIA-rescued incomplete chains, CT violations, distrusted roots).
    - Certificate validity distribution & SC-081 (>200-day / >100-day) non-compliance tracker.
    - Multi-vantage comparison query (domains serving different certs, TLS versions, or PQC support across Pi #1, Pi #2, and Pi #3).
    - Protocol, cipher suite, QUIC/HTTP/3, ECH, CAA, and HSTS Preload adoption summaries.
- **Embedded Local Web UI (`internal/webui` via `embed.FS`):**
  - Served locally by `netsec-orchestrator` (`http://127.0.0.1:8080` / Tailscale hostname):
    - **Dashboard & Fleet Monitor:** Live throughput of the 3 Raspberry Pis, active 100k campaign progress/ETA, and top-line PQC & TLS charts.
    - **Domain Scan Inspector:** Complete protocol/cipher/KEM/QUIC/HSTS/DNS report, side-by-side multi-vantage diff, Chrome & Firefox trust breakdown, and one-click raw PEM chain download.
    - **Certsplainer 2.0:** Interactive X.509 / MTC extension decoder, `zlint` badge viewer, verified SCT table, and visual CA trust-path graph.

### Verification Gate
- Run an end-to-end 1,000-domain smoke campaign -> generate full Markdown research report via `netsecobs report summary` -> execute all `queries/*.sql` scripts against SQLite and DuckDB -> verify Web UI & Certsplainer 2.0 views.

---

## Summary Checklist Before Implementation

| Milestone | Key Output | Primary Verification |
| :--- | :--- | :--- |
| **M1** | `internal/iana`, `internal/tlsprobe` (`SSLv2`–`TLS 1.3` raw wire prober) | 100% parity with `cipherscan/openssl` in `diff-cipherscan` |
| **M2** | `internal/tlshandshake` (PQC + QUIC/H3 + HTTP), `dnsprobe`, `netsecobs scan` | Standalone scans + byte-exact raw PEM chain capture |
| **M3** | `refsync`, `webpki` (`zcrypto` + `zlint` + SCTs), Chrome & Firefox `trustsim` | Golden cert suite (SC-081, AIA vs CCADB, CT, Entrust, MTC) |
| **M4** | `internal/analyzer` (PQC/CNSA2, Mozilla TLS, Trust, CT, HTTP/DNS, Vulns) | Deterministic analyzer unit tests + `--assert` CI exit codes |
| **M5** | Multi-SQLite (`state.db`, `pki.db` raw chains, `scans_YYYY_MM.db`), Orchestrator | 25k-scan concurrent SQLite benchmark + lossless offline `replay` |
| **M6** | `netsec-agent` (`linux/arm64` static binary over Tailscale) + Pi `systemd` kit | 3-agent campaign test, `<64 MB` RSS, zero disk writes |
| **M7** | `netsecobs report/chains/paths`, `queries/*.sql` (SQLite/DuckDB), Embedded Web UI | Full 1,000-domain smoke campaign -> report + UI verification |
