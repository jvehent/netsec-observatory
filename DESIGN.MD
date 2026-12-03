# NetSec Observatory — Architecture & Design Plan

**Status:** Reviewed & Baselined  
**Date:** December 2026  
**Lineage:** Successor to [`cipherscan`](file:///home/julien/Code/cipherscan) and [`tls-observatory`](file:///home/julien/Code/tls-observatory)

---

## 1. Context, Motivation & Goals

A decade ago, `cipherscan` and Mozilla's `tls-observatory` gave operators and researchers an empirical lens into how TLS and the WebPKI were deployed across the internet—driving deprecation of SSLv3, RC4, SHA-1 certificates, and non-PFS ciphersuites, and establishing actionable configuration levels (`Modern`, `Intermediate`, `Old`).

In late 2026, network security faces an even larger structural transition:

1. **Post-Quantum & Post-ECC Urgency:** Recent disclosures demonstrating AI-assisted mathematical shortcuts against traditional elliptic-curve cryptography—combined with the December 2026 NSA/CSA advisory *Immediate Actions to Push Toward Post-Quantum* (`PP-26-4956`) and CNSA 2.0—require rapid visibility into where classical ECDHE/ECDSA are exposed and how quickly endpoints are adopting hybrid and pure Post-Quantum Cryptography (`ML-KEM`, `ML-DSA`, `SLH-DSA`, and IETF PLANTS **Merkle Tree Certificates**).
2. **A Radically Changed WebPKI:** Over the past 10 years, Certificate Transparency (SCTs) became mandatory, browser root programs diverged into active policy engines (Chrome Root Store vs. Mozilla NSS), OCSP was largely superseded by CRLite/CRSets and short-lived certificates (CA/B Forum Ballot **SC-081**: 200-day max validity as of March 2026, dropping to 100 days in March 2027 and 47 days in 2029), HTTP HPKP died while static browser pins and DNS `CAA`/`HTTPS` (RFC 9460, ECH, HTTP/3) took center stage.
3. **Long-Tail Legacy Debt Still Exists:** Despite TLS 1.3 and QUIC dominance on major CDNs, critical infrastructure, appliances, STARTTLS mail/messaging servers, and regional endpoints still expose TLS 1.0/1.1, static RSA, 3DES, RC4, weak FFDHE primes, or broken middlebox tolerances.

### Core Objectives

- **Complete Protocol & Cipher Visibility:** Detect *every* SSL/TLS version (`SSLv2`, `SSLv3`, `TLS 1.0`, `TLS 1.1`, `TLS 1.2`, `TLS 1.3`, plus `QUIC`/HTTP/3) and *every* ciphersuite, named curve/group, PQC KEM, and signature scheme enabled by an endpoint—including ancient/dangerous ciphers disabled in modern crypto libraries.
- **Deep WebPKI & Browser Trust Accuracy:** Capture and **preserve verbatim raw certificate chains** served by an endpoint across multiple personas (RSA, ECDSA, PQC/MTC, default/no-SNI) so certificates and chains can always be re-parsed offline in the future without rescanning; parse and lint X.509/ASN.1 permissively; verify SCTs against CT log lists; inspect revocation state; fetch HTTP HSTS/security headers and DNS (`A`/`AAAA`, `CAA`, `HTTPS`/`SVCB`, `TLSA`); and accurately simulate trust verdicts for **Chrome** and **Firefox**.
- **Local-First, Zero-Cloud-Bill Infrastructure:** Run the central orchestrator and analysis engine locally on modest hardware (a home lab server, workstation, or NAS) backed by a small set of purpose-partitioned **SQLite** databases, while dispatching scans over **Tailscale** to lightweight, stateless **Raspberry Pi** agents (initially 3 Pis running ~100k-site campaigns).
- **First-Class Analysis & Operator Tooling:** Provide a single `netsecobs` CLI for instant standalone scans (`cipherscan`/`tlsobs` workflow), raw chain export, and CI/CD assertions, rich SQL/DuckDB analytical query workflows for internet-wide research reports, and a lightweight embedded local web UI (including a modernized *Certsplainer*).

---

## 2. Lessons Carried Forward (and What We Change)

| Area | `cipherscan` & `tls-observatory` (2014–2018) | `netsec-observatory` (2026+) |
| :--- | :--- | :--- |
| **TLS Probing** | `tls-observatory` shelled out to `bash cipherscan`, forking custom `openssl s_client` (`1.0.2-chacha`) dozens of times per host. | **Pure-Go Two-Tier TLS Engine**: raw wire-level handshake prober (`SSLv2`–`TLS 1.3`, all ~350+ IANA ciphers + PQC KEMs) + native full-handshake engine (`crypto/tls` + `circl` + `quic-go`). Zero fork/exec, zero C memory-safety risk. |
| **IPv4 / IPv6 & Multi-Cert** | `retriever.go` discarded IPv6 (`ips[i].To4() != nil`) and stored only **one** `cert_id` per scan. | Full **dual-stack IPv4 + IPv6** probing; intentional multi-persona `ClientHello`s (RSA, ECDSA, PQC, no-SNI) capture **all** certificate chains per endpoint. |
| **Cert Linting** | Shelled out to external Ruby `awslabs/certlint`. | In-process pure-Go permissive X.509 parser + `zlint` (RFC 5280 + CA/B Forum BRs) + PQC/MTC decoders. |
| **Browser Trust** | Basic `x509.CertPool` chain check against static `.crt` bundles. | Policy-accurate **Chrome** & **Firefox** simulators: root store constraints (`distrust_after`), CT policy diversity, SC-081 validity caps, AIA chasing vs. CCADB preloaded intermediates, CRLite/OneCRL. |
| **Infrastructure & Storage** | Monolithic PostgreSQL (`pg_notify`, heavy `UPDATE` churn) + AWS/GCP/K8s services. | Single local `netsec-orchestrator` binary + **3-tier SQLite architecture** (`state.db`, `pki.db`, `scans_YYYY_MM.db`) + stateless pull-based Raspberry Pi agents. |
| **Analyzers** | Pluggable Go `worker.Worker` interface (`analysis` table) with replay support. | **Retained & modernized**: deterministic, pure-Go analyzers running on the orchestrator over immutable `RawScan` bundles so historical scans can be re-evaluated anytime rules change. |

---

## 3. High-Level Architecture

```mermaid
flowchart LR
    subgraph LocalHost["Local Host (Home Lab / Workstation)"]
        CLI["netsecobs CLI / DuckDB / Notebooks"]
        UI["Embedded Web UI & Certsplainer"]
        ORCH["netsec-orchestrator (Go)"]
        SYNC["Reference Syncer<br/>(Chrome/NSS Roots, CT Logs,<br/>CCADB, OneCRL/CRLite, HSTS)"]
        
        subgraph SQLite["Local SQLite Storage + Raw Chains (NVMe)"]
            DB_STATE[("state.db<br/>Queue, Campaigns,<br/>Agent Registry")]
            DB_PKI[("pki.db<br/>Verbatim Raw Chains & Certs,<br/>Graph, SCTs, Roots")]
            DB_SCANS[("scans_YYYY_MM.db<br/>Monthly Scan Shards,<br/>Ciphers, Findings")]
        end

        CLI <--> ORCH
        UI <--> ORCH
        SYNC --> DB_PKI
        ORCH <--> DB_STATE
        ORCH <--> DB_PKI
        ORCH <--> DB_SCANS
        CLI -. "Read-only SQL / ATTACH" .-> SQLite
    end

    subgraph RemoteAgents["Global Vantage Points (3x Raspberry Pis on Tailnet)"]
        PI1["netsec-agent (Pi #1)<br/>Stateless RAM-only"]
        PI2["netsec-agent (Pi #2)<br/>Stateless RAM-only"]
        PI3["netsec-agent (Pi #3)<br/>Stateless RAM-only"]
    end

    Internet(("Target Endpoints<br/>DNS / TCP / TLS / QUIC / HTTP"))

    PI1 -- "Tailscale HTTP+Zstd (Lease / Submit)" --> ORCH
    PI2 -- "Tailscale HTTP+Zstd (Lease / Submit)" --> ORCH
    PI3 -- "Tailscale HTTP+Zstd (Lease / Submit)" --> ORCH

    PI1 --> Internet
    PI2 --> Internet
    PI3 --> Internet
```

### Key Architectural Separation: Dumb/Stateless Edge, Smart Core
- **Remote Raspberry Pi Agents (`netsec-agent`)** are **pure observation sensors**. They hold zero database state, zero root-store/CT policy state, and write **nothing** to their microSD cards. They lease target batches outbound over **Tailscale** (relying on Tailscale's WireGuard encryption and node identity—no mTLS CA ceremony needed), execute raw DNS/TLS/QUIC/HTTP probes in memory with strict rate limits, and upload Zstandard-compressed `RawScanObservation` bundles (including verbatim wire certificate chains).
- **Local Orchestrator (`netsec-orchestrator`)** owns scheduling, verbatim storage and deduplication of raw certificate chains and X.509 certificates into `pki.db` (plus optional content-addressed `.pem` files on disk), synchronization of Chrome and Firefox WebPKI reference feeds, execution of all trust/CT/PQC/grading analyzers, and persistence into monthly SQLite shards.
- **Why this split matters:** If Chrome distrusts a CA tomorrow, NSA updates PQC guidance next month, or new X.509/MTC extensions appear, we can **re-parse the stored raw certificate chains and re-run analyzers locally across hundreds of thousands of stored scans in seconds** without re-scanning a single packet over the internet. And if a remote Raspberry Pi's SD card dies or the device is unplugged, zero data or credentials are lost.

---

## 4. Deep Dive: Scanning ALL TLS Versions & Ciphersuites (Legacy to PQC)

### 4.1 Evaluating `cipherscan`'s OpenSSL Binary Approach

We inspected `/home/julien/Code/cipherscan/openssl` directly on this workstation:
- **What it is:** `OpenSSL 1.0.2-chacha (1.0.2i-dev)` from Peter Mosmans's fork, dynamically linked against `libc.so.6`, `libdl.so.2`, and `libz.so.1` (`ELF 64-bit x86-64`).
- **Does it still run?** Yes—on `linux/amd64`, it still executes today and lists **179** ciphersuites (`ALL:COMPLEMENTOFALL`) across `SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`, and `TLSv1.2`.
- **Why we should NOT use it (or recompile OpenSSL 1.0.2) in production scanners:**
  1. **Raspberry Pi Architecture Gap:** The binary is `x86_64`-only. Compiling unmaintained 2016 OpenSSL 1.0.2 C and inline assembly on modern GCC 13/14+ for `linux/arm64` Raspberry Pis is brittle and requires ongoing build/header surgery.
  2. **Critical Attack Surface Risk:** A TLS scanner deliberately connects to arbitrary, untrusted internet hosts. Feeding untrusted `ServerHello` records and hostile X.509 ASN.1 structures into an unpatched 2016 C codebase (`1.0.2i-dev`, missing a decade of OpenSSL ASN.1/record-layer memory-corruption fixes) exposes remote Raspberry Pis on residential networks to RCE.
  3. **Incomplete Cipher Coverage (Even for Legacy!):** OpenSSL `s_client` can only advertise cipher IDs for which OpenSSL has compiled C crypto implementations (179 suites). The IANA TLS Cipher Suite Registry contains **350+ suites** (including `ARIA`, `SM4`/`SM2`/`SM3`, `Camellia-GCM`, `AES-CCM`/`CCM_8`, modern `GOST`, `KRB5`, `PSK`, `SRP`, and unallocated/draft codepoints).
  4. **Zero TLS 1.3, QUIC, ECH, or PQC Support:** OpenSSL 1.0.2 cannot speak TLS 1.3 (`RFC 8446`) or post-quantum `ML-KEM`/`ML-DSA`. Even pairing it with a custom-compiled OpenSSL 3.x + `oqs-provider` would require shipping multiple C libraries/binaries per architecture and spawning subprocesses per probe.
  5. **Subprocess Overhead:** Forking `openssl s_client` 30–150 times per target limited `tls-observatory` throughput and wastes CPU on ARM SBCs.

> **Best Role for `/home/julien/Code/cipherscan/openssl`:** Keep it in our **development & CI differential test harness on `x86_64`**! During development, we can run our new pure-Go scanner and `cipherscan` side-by-side against local legacy `openssl s_server` containers (`SSLv2` through `TLSv1.2`, EXPORT, NULL, RC4, 3DES, DHE-512, GOST) to mathematically verify 100% behavioral parity—while keeping the production scanner 100% memory-safe pure Go (`CGO_ENABLED=0`).

### 4.2 The Pure-Go Two-Tier TLS Engine

A crucial property of the SSL/TLS wire protocol is that **cipher suite, protocol version, curve/KEM group, compression, and server certificate selection all occur before symmetric encryption of client data is required**:

```mermaid
sequenceDiagram
    participant Prober as Tier 1: Wire Prober (Pure Go)
    participant Server as Target TLS Endpoint

    Note over Prober,Server: Legacy & TLS 1.0–1.2 Enumeration (Zero legacy symmetric crypto needed!)
    Prober->>Server: Raw ClientHello (Any uint16 Cipher IDs 0x0000..0xFFFF, extensions)
    Server-->>Prober: ServerHello (Chosen version, chosen uint16 cipher, compression, extensions)
    Server-->>Prober: Certificate (Raw DER X.509 chain — cleartext!)
    Server-->>Prober: CertificateStatus (Stapled OCSP — cleartext!)
    Server-->>Prober: ServerKeyExchange (Exact DH prime p bits / curve + sigalg — cleartext!)
    Server-->>Prober: ServerHelloDone
    Prober->>Server: TLS Alert close_notify / TCP FIN
```

We therefore split scanning into two cooperating pure-Go packages compiled into a single static binary:

#### Tier 1: Raw Wire-Protocol Handshake Prober (`internal/tlsprobe`)
Operates directly on TCP/STARTTLS byte streams with custom packet framers—zero reliance on `crypto/tls` cipher restrictions:

1. **SSLv2 Prober (`0x0002`):**
   - Sends a 45-byte SSLv2 `CLIENT-HELLO` advertising all standard SSLv2 3-byte cipher specs (`SSL_CK_RC4_128_WITH_MD5`, `SSL_CK_RC4_128_EXPORT40_WITH_MD5`, `SSL_CK_RC2_128_CBC_WITH_MD5`, `SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5`, `SSL_CK_IDEA_128_CBC_WITH_MD5`, `SSL_CK_DES_64_CBC_WITH_MD5`, `SSL_CK_DES_192_EDE3_CBC_WITH_MD5`, `SSL_CK_RC4_64_WITH_MD5`).
   - In SSLv2, a single `SERVER-HELLO` (`0x04`) returns the **entire list of supported SSLv2 cipher specs** plus the raw DER X.509 certificate in one RTT. Optional `CLIENT-MASTER-KEY` follow-up confirms export-key weak-material acceptance (DROWN).
2. **SSLv3, TLS 1.0, TLS 1.1, TLS 1.2 Prober (`0x0300`–`0x0303`):**
   - Crafts exact `ClientHello` records offering **any subset of all ~350+ IANA 2-byte cipher suites** (`NULL`, `EXPORT`, `ANON`/`ADH`/`AECDH`, `DES`, `3DES`, `RC2`, `RC4`, `IDEA`, `SEED`, `CAMELLIA`, `ARIA`, `SM4`, `GOST`, `AES-CBC`/`GCM`/`CCM`, `CHACHA20-POLY1305`, `KRB5`, `PSK`, `SRP`).
   - Parses cleartext `ServerHello`, `Certificate`, `CertificateStatus`, `ServerKeyExchange`, `CertificateRequest`, and `ServerHelloDone`:
     - Extracts exact ephemeral **FFDHE prime `p` length in bits** (e.g., 512-bit Logjam, 768, 1024, 2048, 4096), generator `g`, and fingerprints known common Oakley/RFC 3526/RFC 7919 primes.
     - Extracts exact negotiated `NamedCurve` and `ServerKeyExchange` signature scheme (`MD5`, `SHA1`, `SHA256`, `RSA-PSS`, `ECDSA`, etc.).
     - Detects `DEFLATE` TLS compression (`CRIME`), secure vs. insecure renegotiation (`0xff01` / SCSV `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`), `TLS_FALLBACK_SCSV` (`0x5600`) support, and session ticket lifetime hints.
3. **TLS 1.3 & Post-Quantum Wire Prober (`0x0304`):**
   - Tests all TLS 1.3 cipher suites (`TLS_AES_128_GCM_SHA256` `0x1301`, `TLS_AES_256_GCM_SHA384` `0x1302`, `TLS_CHACHA20_POLY1305_SHA256` `0x1303`, `TLS_AES_128_CCM_SHA256` `0x1304`, `TLS_AES_128_CCM_8_SHA256` `0x1305`, `TLS_SM4_GCM_SM3` `0x00c6`, `TLS_SM4_CCM_SM3` `0x00c7`, `TLS_SHA256_SHA256` `0x00c8` / `TLS_SHA384_SHA384` `0x00c9` integrity-only suites).
   - Enumerates `supported_groups` and `key_share` behavior (including `HelloRetryRequest` triggers) across:
     - **Standardized Hybrid PQC KEMs (FIPS 203 / IETF):** `X25519MLKEM768` (`0x11ec`), `SecP256r1MLKEM768` (`0x11eb`), `SecP384r1MLKEM1024` (`0x11ed`).
     - **Pure PQC KEMs:** `ML-KEM-512` (`0x0200`), `ML-KEM-768` (`0x0201`), `ML-KEM-1024` (`0x0202`).
     - **Legacy Pre-Standard PQC Drafts:** `X25519Kyber768Draft00` (`0x6399`), `SecP256r1Kyber768Draft00` (`0x639a`).
     - **Classical Curves & FFDHE:** `X25519`, `X448`, NIST `P-192`/`P-224`/`P-256`/`P-384`/`P-521`, `secp256k1`, `brainpoolP256r1`/`384r1`/`512r1`, binary/Koblitz `sect163k1`..`sect571r1` (all 29 curves from `cipherscan`), and `ffdhe2048`..`ffdhe8192`.
4. **Ported `cipherscan` Enumeration & Intolerance Algorithms:**
   - **Recursive Preference Elimination (per version):** Instead of 350 individual connections, send chunked `ClientHello`s (respecting large-`ClientHello` tolerance!) and iteratively remove each server-selected cipher (`!chosen:remaining`) until `handshake_failure`—recovering exact priority order in `O(k)` handshakes where `k` is the number of *enabled* ciphers on the target (typically 3–20).
   - **3-Cipher Rotation Ordering Check:** Port `cipherscan`'s rotation test (rotating top 3 ciphers to account for servers like Google/Cloudflare that conditionally prioritize `ChaCha20-Poly1305` when offered first by mobile clients) to classify `server`, `client`, or `conditional-chacha` ordering.
   - **Intolerance & Fallback Matrix:** Test `ClientHello` > 255 bytes / > 512 bytes intolerance, version intolerance (`TLS 1.4` / unknown version `0x0305` negotiation to `TLS 1.3`), **PQC `key_share` multi-packet MTU fragmentation intolerance** (~1.3 KB `ClientHello` stall/reset detection), unknown extension/GREASE tolerance, curve fallback, and signature-algorithm fallback.

#### Tier 2: Full Cryptographic Handshake & Application Prober (`internal/tlshandshake`)
Completes full encrypted handshakes to extract post-ServerHello encrypted data and application-layer policies:

- **Go 1.26 `crypto/tls` + `cloudflare/circl` + Custom TLS 1.3 CCM Hook:**
  - Completes full TLS 1.3 & TLS 1.2 handshakes (including `X25519MLKEM768` and `circl`-backed PQC KEMs) to decrypt TLS 1.3 `EncryptedExtensions` (ALPN `h2`/`http/1.1`), `Certificate` (including TLS 1.3 per-`CertificateEntry` stapled OCSP & SCT extensions, compressed certificates via RFC 8879 `zlib`/`brotli`/`zstd`, and Merkle Tree Certificate proofs), `CertificateVerify` signature scheme, and `NewSessionTicket` (resumption / 0-RTT early data flags).
- **Multi-Persona Certificate Sweep:**
  - Modern endpoints frequently deploy multiple certificates concurrently. Each scan runs targeted handshakes:
    1. **Default modern + PQC persona** (captures primary cert, e.g., ECDSA or PQC/MTC).
    2. **RSA-only `signature_algorithms` / cipher persona** (discovers secondary RSA fallback chain).
    3. **ECDSA-only persona** (discovers ECDSA chain if RSA was primary).
    4. **No-SNI persona** (discovers default catch-all IP certificate, often leaking origin hostnames behind CDNs or misconfigured vhosts).
- **QUIC / HTTP/3 Prober (`quic-go`) — First-Class in v1:**
  - Sends UDP QUIC Initial packet with TLS 1.3 `ClientHello` (`alpn=h3`, PQC `key_share`) on UDP/443 (or port advertised in `Alt-Svc` / DNS `HTTPS` RR) to capture QUIC version support, TLS 1.3 parameters over UDP, raw certificate chain, and HTTP/3 headers.
- **Future Extension Point — STARTTLS (Deferred out of v1):**
  - The connection dialer interface cleanly abstracts raw `net.Conn` transport so pre-TLS STARTTLS state machines (`smtp`, `imap`, `xmpp`) can be plugged in later without changing `tlsprobe` or `tlshandshake`.

---

## 5. Deep Dive: WebPKI, Certificate Transparency, HTTP & Browser Trust

### 5.1 Verbatim Raw Chain Preservation, Permissive Parsing & Linting
A core requirement is **never losing wire-level certificate data**: servers in the wild send out-of-order chains, duplicate certificates, unexpected intermediates, malformed ASN.1, and new TLS 1.3 `CertificateEntry` extensions (SCTs, stapled OCSP, Trust Anchor Identifiers, and MTC inclusion proofs). Furthermore, Go's standard `crypto/x509` rejects real-world certificates with legacy quirks.

Our certificate pipeline (`internal/webpki`) therefore **stores raw chains and raw certificates verbatim before any parsing**:
1. **Verbatim Raw Chain & Wire Storage:**
   - Every observed chain is saved in its **exact wire order** as both a standard multi-certificate PEM bundle (`raw_chain_pem`, ready for direct consumption by `openssl`, Python `cryptography`, or future scripts) and the exact raw TLS `Certificate` handshake payload bytes (`raw_wire_cert_msg`, preserving TLS 1.3 per-entry extensions, MTC proofs, and even completely unparseable certificates), plus optional mirroring/export as content-addressed `.pem` files on disk (`data/chains/<ab>/<cd>/<chain_sha256>.pem`).
   - Every individual certificate's exact `raw_der` bytes (and `raw_pem`) are stored uncompressed in `pki.db`.
2. **Permissive X.509 & ASN.1 Parser (`zmap/zcrypto/x509` + custom PQC/MTC OID decoders):** Decodes RSA, DSA, ECDSA, Ed25519/Ed448, `ML-DSA-44`/`65`/`87` (FIPS 204), `SLH-DSA` (FIPS 205), composite keys, and IETF PLANTS **Merkle Tree Certificate (MTC)** / **Trust Anchor Identifier (TAI)** structures—recoverable and re-runnable offline at any time from the stored raw chains.
3. **Embedded Linter (`zmap/zlint`):** Runs 250+ RFC 5280, RFC 6962, and CA/Browser Forum Baseline Requirement lints in-process (zero Ruby/external dependencies).
4. **Key & Fingerprint Indexing:** Computes `sha256_fingerprint` (DER), `sha1_fingerprint`, `spki_sha256` (raw SPKI), `subject_spki_sha256` (for cross-signed CA path graph linking!), and `pin_sha256` (base64 SPKI hash).

### 5.2 Certificate Transparency (CT) & SCT Verification
Extracts Signed Certificate Timestamps (SCTs) from all **three** delivery channels:
1. **Embedded X.509v3 Precertificate SCT List** (`OID 1.3.6.1.4.1.11129.2.4.2`).
2. **TLS Handshake Extension** (`signed_certificate_timestamp` `0x0012` in TLS 1.2 `ServerHello` or TLS 1.3 `CertificateEntry`).
3. **Stapled OCSP Response** (`SingleResponse` SCT extension).

For every SCT, the orchestrator verifies:
- Cryptographic signature (`ECDSA` / `RSA`) over the reconstructed `CertificateTimestamp` (`PrecertEntry` using issuer key hash + TBS precertificate, or `X509Entry`) against the public key in Google Chrome's synced `log_list.json` (v3) (used by both Chrome and Firefox CT enforcement).
- Log lifecycle state (`usable`, `qualified`, `readonly`, `retired`, `rejected`) relative to certificate `notBefore` and scan timestamp.
- Future-timestamp anomalies (`sct.timestamp > scan_time` or `sct.timestamp > cert.notAfter`).

### 5.3 Browser Trust Simulation (Chrome & Firefox)

In 2026, checking whether a chain terminates in a root `.crt` bundle is insufficient—browsers enforce dynamic root constraints, CT diversity, short-lived validity caps, and distinct intermediate-discovery rules. Our **Browser Trust Engine** (`internal/trustsim`) produces an explicit verdict (`TRUSTED`, `DISTRUSTED`, `UNTRUSTED_INCOMPLETE_CHAIN`, `CT_VIOLATION`, `VALIDITY_TOO_LONG`, `REVOKED`, `NAME_MISMATCH`, `WEAK_CRYPTO`) with exact browser error codes (e.g., `NET::ERR_CERT_SYMANTEC_LEGACY`, `NET::ERR_CERTIFICATE_TRANSPARENCY_REQUIRED`, `MOZILLA_PKIX_ERROR_ADDITIONAL_POLICY_CONSTRAINT_FAILED`):

| Policy Dimension | Google Chrome Simulator (`Chrome Root Store`) | Mozilla Firefox Simulator (`NSS / Mozilla Policy`) |
| :--- | :--- | :--- |
| **Root Store Source** | Chromium `root_store.textproto` + `root_store.certs` + Chrome Quantum-Resistant Root Store (MTCs). | Mozilla NSS `certdata.txt` (`CKA_TRUST_SERVER_AUTH`) + CCADB root metadata. |
| **CA Distrust / Sunsets** | Enforces per-root/per-SPKI `distrust_after`, `sct_all_after`, and `permitted_dns_names` directly from `root_store.textproto` (e.g., Entrust, TrustCor, e-Tugra, Camerfirma). | Enforces `CKA_NSS_SERVER_DISTRUST_AFTER` timestamps and Mozilla CA policy constraints. |
| **Missing Intermediate Handling** | **Simulates AIA (`caIssuers`) chasing** (with cached intermediate fetch) — marks chains as *"Trusted in Chrome via AIA, but server chain is incomplete"*. | **No arbitrary AIA chasing** — checks against synced **CCADB Preloaded Intermediates** (Firefox Remote Settings); fails if missing from both wire chain and preload set! |
| **Certificate Transparency** | Enforces **Chrome CT Policy**: e.g., ≥2 valid SCTs (≤180d cert) or ≥3 SCTs (>180d) from **≥2 distinct CT log operators**, with ≥1 log `usable`/`qualified` at check time. | Enforces **Firefox CT Policy** (SCT count, operator diversity, and log qualification rules). |
| **Max Validity (SC-081)** | Enforces CA/B Forum **SC-081** schedule by `notBefore`:<br/>• `< 2026-03-15`: ≤ 398 days<br/>• `2026-03-15 .. 2027-03-14`: **≤ 200 days**<br/>• `2027-03-15 .. 2029-03-14`: ≤ 100 days<br/>• `≥ 2029-03-15`: ≤ 47 days | Same **SC-081** validity enforcement for publicly trusted roots (exempting non-public/custom anchors). |
| **Revocation State** | Checks stapled OCSP + synced Chrome **CRSets** / blocked SPKIs. | Checks stapled OCSP (including `must-staple` enforcement!) + synced **Mozilla OneCRL** & **CRLite** filter/stash status. |
| **Key Pinning** | Enforces Chromium static preloaded pins (`transport_security_state_static.json`). | Enforces Firefox static preloaded pins (`PreloadedHPKPins.json`). |
| **Crypto & Identity** | Requires SAN (rejects CN-only), PSL-aware wildcard matching, RSA ≥ 2048, SHA-2+, rejects weak curves. | Requires SAN, PSL-aware wildcard matching, RSA ≥ 2048, SHA-2+, P-256/P-384/P-521/Ed25519/MTC rules. |

### 5.4 HTTP & DNS Security Context
Every HTTPS scan (unless `--tls-only` is set) also performs lightweight HTTP and DNS checks:
- **HTTP -> HTTPS Redirect & HSTS Audit:**
  - Requests `http://<domain>:80/` (no-follow step-by-step up to 5 hops) to verify whether port 80 redirects immediately to `https://<same-host>/` (a strict requirement for HSTS Preload) rather than `http://www.<domain>/`.
  - Requests `https://<domain>:443/` and parses `Strict-Transport-Security`: `max-age`, `includeSubDomains`, `preload`, syntax errors, and duplicate headers. Cross-checks domain against the synced **Chromium HSTS Preload List** (`preloaded`, `pending`, `eligible`, or specific disqualifying reasons).
  - Records `Alt-Svc` (HTTP/3 advertisement), legacy `Public-Key-Pins` / `Public-Key-Pins-Report-Only` (flagged as deprecated), `Server` banner, and TLS-relevant security headers.
- **DNS Security Prober (`internal/dnsprobe`):**
  - Resolves `A`, `AAAA`, `CNAME`, `CAA` (walking up labels to registered domain per RFC 8659 and checking whether observed issuer matches `issue` / `issuewild`), `HTTPS` / `SVCB` (detecting `alpn=h3`, `ipv4hint`/`ipv6hint`, and **`ech` Encrypted ClientHello** public configs!), and `TLSA` (DANE).

---

## 6. Post-Quantum & ECC Risk Framework (Dec 2026 / `PP-26-4956`)

To directly support research and remediation around AI-driven ECC weaknesses and NSA's December 2026 PQC push, `netsec-observatory` includes a dedicated **Crypto-Agility & PQC Analyzer** alongside modernized Mozilla TLS guidelines:

1. **Key Establishment Classification:**
   - `PQC_PURE` (`ML-KEM-768`, `ML-KEM-1024`) — immune to both classical ECC shortcuts and CRQCs.
   - `PQC_HYBRID_STANDARD` (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) — protected by `ML-KEM` even if the classical ECC share is broken, provided combiner integrity holds.
   - `PQC_HYBRID_DRAFT` (`Kyber` drafts) — quantum-resistant intent, requires upgrade to FIPS 203.
   - `CLASSICAL_FFDHE_STRONG` (`ffdhe3072`+) — avoids elliptic-curve structure, though still vulnerable to future Shor-capable CRQCs.
   - `CLASSICAL_ECDHE_ONLY` (`X25519`, `P-256`, `P-384`, `P-521`) — **flagged for immediate PQC hybrid/pure migration** under `PP-26-4956`.
   - `WEAK_OR_STATIC` (`Static RSA`, `FFDHE < 2048`, `P-192`/`P-224`/binary `sect*`, `ANON`, `EXPORT`) — critical failure.
2. **Authentication / Certificate Signature Classification:**
   - Distinguishes `PQC_MTC` (Merkle Tree Certificate), `PQC_X509` (`ML-DSA`/`SLH-DSA`/composite), `CLASSICAL_RSA_3072_PLUS`, `CLASSICAL_RSA_2048`, `CLASSICAL_ECDSA_EDDSA` (flagged for ECC exposure tracking), and `WEAK_SIG` (`SHA-1`/`MD5`/RSA<2048).
3. **PQC Downgrade & Middlebox Intolerance Detection:**
   - Compares handshake success and latency between a PQC-enabled `ClientHello` and a classical-only `ClientHello`, automatically identifying endpoints where middleboxes drop or reset oversized PQC `key_share` packets.

---

## 7. Local-First Storage Design: Multi-SQLite + DuckDB

Instead of a single monolithic database—or a costly cloud RDBMS—the orchestrator manages **three logical SQLite database tiers** on local NVMe storage (using pure-Go SQLite with `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, a single serialized writer per DB file, and a concurrent reader pool):

### 7.1 Database Topology

1. **`state.db` — Operational Control & Queue (Small, Hot, Mutable)**
   - Tables: `agents` (Raspberry Pi identity, Tailscale IP/hostname, geo/ASN, last heartbeat, rate stats), `campaigns` (recurring or one-off scan lists, e.g., 100k domains), `scan_jobs` (leased work queue with `pending`/`leased`/`completed`/`failed` states, lease expiry, target, port, vantage filter).
   - Completed jobs are pruned/compacted rolling after persistence into `scans_YYYY_MM.db`, keeping `state.db` tiny (< 100 MB) and fast forever.

2. **`pki.db` — Global Content-Addressed WebPKI & Raw Chain Archive (Long-Lived, Deduplicated)**
   - Every raw certificate chain and every individual X.509 / MTC certificate observed across any month or vantage point is stored **verbatim and uncompressed** (so standard SQL/CLI tools can inspect or re-parse raw PEM/DER directly with zero custom decompression dictionary):
     - **`certificate_chains` (Verbatim Wire Chains):** `id`, `chain_sha256` (UNIQUE hash over ordered wire bytes), `cert_count`, `leaf_cert_id`, `cert_ids_json` (ordered array of `cert_id`s), `raw_chain_pem` (TEXT — exact wire-ordered PEM bundle), `raw_wire_cert_msg` (BLOB — exact TLS `Certificate` handshake payload including TLS 1.3 `CertificateEntry` extensions, MTC inclusion proofs, or malformed ASN.1), `first_seen`, `last_seen`. (Optionally mirrored to content-addressed files under `data/chains/<ab>/<cd>/<chain_sha256>.pem` or exported anytime via `netsecobs chains export`.)
     - `certificates`: `id`, `sha256` (UNIQUE), `sha1`, `spki_sha256`, `subject_spki_sha256`, `pin_sha256`, `serial_hex`, `version`, `is_ca`, `cert_type` (`x509` | `mtc`), `parse_error` (if malformed), `subject_cn`, `subject_org`, `issuer_cn`, `issuer_org`, `not_before`, `not_after`, `validity_days`, `key_alg` (`RSA`, `ECDSA`, `Ed25519`, `ML-DSA-65`, ...), `key_size_or_param`, `sig_alg`, `must_staple`, `sct_embedded_count`, `zlint_errors_count`, `zlint_warnings_count`, `first_seen`, `last_seen`, `parsed_json` (JSON), `raw_der` (BLOB — verbatim DER bytes).
     - `cert_sans`: `(cert_id, san_type, san_value, reversed_dns)` — indexed on `reversed_dns` (e.g., `org.mozilla.%`) so wildcard/subdomain searches (`*.mozilla.org`) use fast B-tree prefix scans instead of full-table regexes!
     - `cert_edges`: `(child_cert_id, parent_cert_id, signature_valid)` — precomputed directed graph enabling instant `/paths` and `issuereecount` recursive CTE queries.
     - `cert_scts`: `(cert_id, source, log_id_hex, log_operator, sct_timestamp, sig_valid, log_status, raw_sct BLOB)`.
     - Reference tables (focused strictly on **Chrome** & **Firefox** in v1): `root_store_entries` (`chrome` | `firefox` + `distrust_after` / constraints), `ct_logs`, `ccadb_certs`, `revocations` (OneCRL/CRLite/CRSet metadata), `hsts_preload`.

3. **`scans_YYYY_MM.db` — Monthly Partitioned Scan Shards (Append-Only)**
   - Example: `data/scans_2026_12.db`, `data/scans_2027_01.db`.
   - Combines **hot indexed relational columns** (for fast SQL filtering/aggregations) with **normalized child tables** and a **compressed raw observation bundle** (for zero-loss replay):
     - `scans`: `id` (ULID/int64), `scanned_at`, `campaign_id`, `vantage_id` (which Pi), `target_domain`, `target_port`, `ip_addr`, `ip_version` (`4`|`6`), `target_asn`, `tranco_rank`, `has_tls`, `sslv2`, `sslv3`, `tls10`, `tls11`, `tls12`, `tls13`, `quic_h3`, `pqc_kex_status` (`pure`|`hybrid`|`draft`|`classical_only`|`weak`), `preferred_version`, `preferred_cipher`, `preferred_group`, `server_cipher_order`, `primary_chain_id` (FK -> `pki.certificate_chains`), `primary_cert_id` (FK -> `pki.certificates`), `chrome_verdict`, `firefox_verdict`, `ocsp_stapled`, `sct_valid_count`, `hsts_status`, `caa_present`, `ech_advertised`, `mozilla_level` (`modern`|`intermediate`|`old`|`non_compliant`), `pqc_ready`, `grade`, `raw_observation_zstd` (BLOB).
     - `scan_ciphers`: `(scan_id, priority, protocol_mask, iana_id, cipher_name, kex_type, kex_bits, pfs)`
     - `scan_groups`: `(scan_id, priority, group_id, group_name, is_pqc, is_hybrid, hrr_required)`
     - `scan_chains`: `(scan_id, transport, persona, chain_id, leaf_cert_id, raw_ocsp_staple BLOB, raw_sct_tls_ext BLOB, chrome_verdict, firefox_verdict, validation_details_json)`
     - `scan_findings`: `(scan_id, analyzer, severity, code, summary, details_json)`

### 7.2 Storage & Throughput Sizing (Calibrated for 100k Sites on 3 Raspberry Pis)
- **Campaign Wall-Clock Time (100k Sites / 3 Pis):**
  - At a polite concurrency of ~35 concurrent workers per Raspberry Pi (~15–20 domains/sec per Pi = **~45–60 domains/sec aggregate** across 3 Pis), a **100,000-site campaign** completes in **~30–38 minutes** in `any-vantage` mode (or ~1.5–2 hours in `all-vantages` mode scanning all 100k sites from all 3 geographic vantage points = 300k full scans).
- **Disk Footprint Estimate (With Uncompressed Raw Chains & Certs):**
  - One **100,000-site campaign** generates ~85k unique chains (~320 MB verbatim `raw_chain_pem` + `raw_wire_cert_msg`) + ~85k unique certs (~120 MB verbatim `raw_der`) in `pki.db`, plus ~350–450 MB in `scans_YYYY_MM.db` = **~800–900 MB total for the first 100k campaign**, and even less on subsequent campaigns because unchanged certs/chains deduplicate in `pki.db`. A single 1 TB local NVMe SSD easily holds **hundreds of 100k-site campaigns** alongside full verbatim raw certificate chains!
- **Zero-Infra Big-Data Analytics (SQLite `ATTACH` + DuckDB):**
  - Any single month + `pki.db` can be queried directly via `sqlite3` or the `netsecobs query` CLI using `ATTACH DATABASE 'pki.db' AS pki`.
  - For multi-month longitudinal studies (e.g., *"Plot monthly ML-KEM adoption and ECDSA vs. MTC certificate share across 100k sites over 12 months"*), **DuckDB** (`sqlite` extension) or `netsecobs report` scans across all `scans_*.db` shards in parallel across local CPU cores in milliseconds.

---

## 8. Distributed Raspberry Pi Scanner Fleet

### 8.1 Hardware & Runtime Profile
- **Target Hardware:** Raspberry Pi 4 / Raspberry Pi 5 (or Pi Zero 2 W / any `linux/arm64` or `linux/amd64` Linux box), 1 GB+ RAM.
- **Binary:** Single static `CGO_ENABLED=0 GOARCH=arm64` binary (`netsec-agent`, ~15 MB), deployed via `systemd` with `DynamicUser=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and **zero persistent disk writes** (logs kept in volatile journald RAM or summarized over Tailscale) to preserve microSD longevity.
- **Memory Budget:** `< 64 MB` RSS at 35–50 concurrent goroutine probes.

### 8.2 Network Transport & Security Model (Tailscale Mesh)
- **Outbound Pull-Only over Tailscale:** Both the local orchestrator and the 3 remote Raspberry Pis join the same **Tailscale** tailnet. Tailscale handles NAT/CG-NAT traversal, WireGuard encryption, and node authentication automatically—**no mTLS certificate authority or router port-forwarding required**. The orchestrator binds its agent API strictly to its Tailscale IP (`100.x.y.z` / `fd7a:115c:a1e0::/48`) and `127.0.0.1` (with an optional static bearer token per agent for defense-in-depth).
- **Least-Privilege Blast Radius:** Even if a remote Raspberry Pi is physically unplugged or compromised:
  - It has **no** database access and **no** historical scan data.
  - The agent API only exposes `POST /api/v1/agent/lease` (leasing ~200 targets at a time) and `POST /api/v1/agent/submit` (uploading Zstd-compressed `RawScanObservation` batches).
- **Multi-Vantage Research Capabilities:**
  - Campaigns can schedule 100k targets in **`any-vantage` mode** (~33.3k targets per Pi for 3x throughput and diversified residential source IPs) or **`all-vantages` mode** (scan the same targets from all 3 Pis around the world to study GeoDNS/Anycast CDN differences, regional PQC rollouts, or middlebox TLS interception).

### 8.3 Good Internet Citizenship & Rate Limiting
- **Shuffled Scheduling:** The orchestrator's campaign loader deterministically shuffles domain queues (e.g., Feistel permutation) and enforces **per-IP and per-ASN token buckets** so two domains hosted on the same small origin IP aren't hit back-to-back.
- **Per-Agent Bandwidth & Concurrency Caps:** Configurable max connections/sec and max Mbps per Raspberry Pi so residential hosts never notice scan traffic or trigger ISP NAT-table exhaustion.
- **Scanner Transparency & Opt-Out:** Configurable custom TLS SNI/HTTP `User-Agent` pointing to an informational page/contact, plus an orchestrator-enforced `do-not-scan` CIDR and domain exclusion list (`rfc1918`/bogon filtering always enforced so remote Pis can never be tricked via DNS rebinding into scanning their own local LANs!).

---

## 9. Analysis Engine & User Tooling

### 9.1 Pluggable Analyzer Pipeline (`internal/analyzer`)
Inspired by `tls-observatory/worker`, analyzers implement a clean Go interface over `(RawObservation, PKIContext) -> []Finding + Scores`, with deterministic version numbers so the orchestrator knows which scans need re-evaluation when an analyzer is updated:
1. **`pqc_readiness`:** Evaluates NSA `PP-26-4956` / CNSA 2.0 compliance, hybrid/pure ML-KEM support, classical ECC exposure, PQC middlebox intolerance, and MTC/PQC-cert adoption.
2. **`mozilla_tls`:** Evaluates compliance with Mozilla Server-Side TLS guidelines (`Modern`, `Intermediate`, `Old`) and generates exact remediation diffs (like `cipherscan/analyze.py` and `mozillaEvaluationWorker`: *"remove X, enable Y, prioritize Z"*).
3. **`browser_trust`:** Runs Chrome and Firefox trust simulations across all observed certificate personas.
4. **`ct_auditor`:** Evaluates SCT delivery channels, log diversity, and retired/unqualified log risks.
5. **`http_dns_policy`:** Evaluates HSTS, Preload eligibility, redirect hygiene, CAA compliance, ECH advertisement, and HTTP/3 availability.
6. **`vuln_heuristics`:** Flags protocol/crypto weaknesses: `SSLv2`/DROWN, `SSLv3`/POODLE, `TLS 1.0`/`1.1`, `RC4`, `3DES`/SWEET32, `EXPORT`/`NULL`/`ANON`, `CRIME` compression, insecure renegotiation, weak FFDHE (`<2048b`) / common primes, static RSA, SHA-1/MD5 signatures.

### 9.2 Tooling Suite

1. **`netsecobs` CLI (Unified Operator & Researcher Tool):**
   - `netsecobs scan <host[:port]>` — **Standalone zero-setup local scan** (replaces `./cipherscan` + `tlsobs` without needing an orchestrator running). Prints rich terminal tables or `--json`, supports `--ipv4`/`--ipv6`, `--save-chains <dir>` (writes raw PEM & wire chains directly to files), and `--assert <modern|intermediate|pqc-hybrid|cnsa2>` with non-zero CI/CD exit codes (preserving the *Securing DevOps* deployment-test workflow!).
   - `netsecobs campaign create/status/pause` — Load Tranco Top 100k or custom domain lists into the orchestrator with vantage rules and schedules.
   - `netsecobs cert <sha256|domain>`, `netsecobs chains <scan_id|chain_sha256|export>`, & `netsecobs paths <sha256>` — Inspect parsed certificates, export verbatim raw PEM/wire chains for external scripts, view zlint findings, SCTs, Chrome vs. Firefox trust verdicts, and CA trust graphs.
   - `netsecobs replay [--reparse-chains] [--since 2026-12-01]` — Re-parse stored raw certificate chains and/or re-run updated analyzers and Chrome/Firefox root-store rules across stored scans locally without rescanning.
   - `netsecobs report <pqc|protocols|ciphers|cas|trust-divergences|hsts>` — Generate instant Markdown/CSV/JSON statistical summaries for blog posts and longitudinal tracking.
2. **SQL Cookbook & DuckDB Integration (`queries/`):**
   - Shipped library of ready-to-run SQL queries (modernized successors to `tls-observatory/tools/monthly_report.sql`) covering PQC KEM market share, classical ECC-only exposure by Tranco rank, Chrome vs. Firefox trust divergences, SC-081 >200-day violations, CA market share (`issuereecount`), and multi-vantage anomalies.
3. **Embedded Local Web UI (`http://127.0.0.1:8080`):**
   - Compiled directly into `netsec-orchestrator` via Go `embed.FS` (server-rendered HTML + lightweight vanilla JS, zero Node build complexity required at runtime):
     - **Endpoint Report View:** Interactive breakdown of protocols, cipher preference, PQC KEMs, QUIC/HTTP/3, multi-vantage comparison, HSTS/DNS, raw PEM chain download, and actionable remediation steps.
     - **Certsplainer 2.0:** Visual ASN.1/X.509/MTC field inspector, SCT timeline, and interactive CA trust-path graph (`pki.db`).
     - **Observatory Fleet & Stats View:** Live 3-Pi fleet health, 100k-campaign progress/ETA, and macro WebPKI/PQC charts.

---

## 10. Proposed Repository Structure

```text
netsec-observatory/
├── cmd/
│   ├── netsecobs/            # Standalone scanner + orchestrator CLI + raw chain exporter + reports
│   ├── netsec-orchestrator/  # Local orchestrator, analyzer runner, SQLite manager, Web UI
│   └── netsec-agent/         # Ultra-lightweight stateless scanner daemon for Raspberry Pi
├── internal/
│   ├── iana/                 # Complete generated IANA registries (350+ ciphers, groups, KEMs, sigalgs, extensions)
│   ├── tlsprobe/             # Tier 1: Raw wire-protocol SSLv2/SSLv3/TLS1.0-1.3/PQC ClientHello & parser engine
│   ├── tlshandshake/         # Tier 2: Full TLS 1.2/1.3 + circl PQC + QUIC/HTTP/3 + HTTP engine
│   ├── dnsprobe/             # A, AAAA, CAA, HTTPS/SVCB (ECH/H3), TLSA resolver
│   ├── webpki/               # Verbatim raw chain handler, permissive X.509/MTC parser, zlint, SCT verifier
│   ├── trustsim/             # Chrome & Firefox root-store + CT + SC-081 + AIA/CCADB + CRLite/OneCRL simulators
│   ├── refsync/              # Syncers for Chrome/Firefox roots, CT log_list.json, CCADB, OneCRL, HSTS preload, Tranco
│   ├── analyzer/             # Pluggable deterministic analyzers (PQC/CNSA2, Mozilla TLS, Trust, CT, HTTP/DNS, Vulns)
│   ├── store/                # Multi-SQLite manager (state.db, pki.db, scans_YYYY_MM.db) + raw chain archive
│   ├── fleet/                # Tailscale HTTP+Zstd lease/submit API, DNS-rebinding guard, per-ASN/IP rate limiters
│   └── webui/                # Embedded local web dashboard & Certsplainer 2.0
├── deploy/
│   └── raspberrypi/          # Hardened RAM-only systemd unit & Tailscale rollout helper for Pi agents
├── queries/                  # Curated SQLite & DuckDB analytical queries for internet-wide studies
├── testdata/                 # Golden raw chains & certs (SC-081 >200d, Entrust distrusted, AIA-only, PQC, MTC)
└── tools/
    └── diff-cipherscan/      # x86_64 differential test harness comparing tlsprobe vs legacy cipherscan/openssl
```

---

## 11. Resolved Architectural Decisions (v1 Baseline)

1. **TLS Engine:** Confirmed **Pure-Go Two-Tier Engine** (`internal/tlsprobe` + `internal/tlshandshake`), using `/home/julien/Code/cipherscan/openssl` strictly as an `x86_64` dev/CI differential test oracle.
2. **Raw Certificate Chains:** Verbatim ordered raw chains (`raw_chain_pem` + `raw_wire_cert_msg` bytes) and raw certificates (`raw_der`) are always stored uncompressed in `pki.db` (with optional on-disk `.pem` file mirroring/export) for future offline re-parsing without rescanning.
3. **CLI Binary Name:** `netsecobs`.
4. **Orchestrator <-> Pi Connectivity:** Plain HTTP (+ Zstd payload compression) over **Tailscale** (`100.x.y.z` / `127.0.0.1`), leveraging WireGuard transport encryption and tailnet isolation without mTLS overhead.
5. **v1 Protocol Scope:** **TCP/443 HTTPS**, **UDP/443 QUIC/HTTP/3**, **TCP/80 HTTP redirect checks**, and **DNS (`A`, `AAAA`, `CAA`, `HTTPS`/`SVCB`, `TLSA`)** are in v1. STARTTLS is deferred.
6. **Browser Simulators:** Focused exclusively on **Google Chrome** and **Mozilla Firefox** in v1.
7. **Target Campaign Scale:** Tuned for **~100k-site campaigns** across **3 Raspberry Pis** (~30–40 minutes per 100k campaign at polite concurrency).
