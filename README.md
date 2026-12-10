# NetSec Observatory

**NetSec Observatory** is a modern, local-first TLS, Post-Quantum Cryptography (PQC), and WebPKI scanning and analysis platform—built from the ground up in pure Go (`CGO_ENABLED=0`) as the successor to [`cipherscan`](https://github.com/mozilla/cipherscan) and Mozilla's [`tls-observatory`](https://github.com/mozilla/tls-observatory).

It combines a custom wire-level SSL/TLS prober (`SSLv2` through `TLS 1.3`, 361 IANA cipher suites, finite-field DH prime inspection, NIST FIPS 203 `ML-KEM` hybrid & pure PQC key shares, and middlebox intolerance checks) with multi-persona full handshakes, `QUIC`/HTTP/3 probing, DNS security (`CAA`, `HTTPS`/`SVCB`, `ECH`, `TLSA`), `HTTP` redirect & `HSTS` Preload auditing, 3-channel RFC 6962 SCT signature verification, `zlint` CA/B Forum linting, policy-accurate **Google Chrome** and **Mozilla Firefox** trust simulation (including CA/B Forum **SC-081** 200-day validity limits, AIA chasing vs. CCADB preloaded intermediates, and root distrust cutoffs), and NSA `PP-26-4956` / CNSA 2.0 post-quantum readiness grading. Every observed certificate chain is archived **verbatim and uncompressed** (`raw_chain_pem` + `raw_wire_cert_msg`) in local SQLite storage so future parsers and browser policy updates can replay historical scans offline at >9,000 scans/sec without rescanning.

---

## Sample Run

```text
$ ./bin/netsecobs scan --ipv4 cloudflare.com
Target: cloudflare.com (hostname=cloudflare.com port=443 duration=6842ms)

--- DNS Security ---
A (IPv4)     104.16.133.229, 104.16.132.229
AAAA (IPv6)  2606:4700::6810:84e5, 2606:4700::6810:85e5
CAA (cloudflare.com)  iodef="mailto:tls-abuse@cloudflare.com" (flag=0), issue="comodoca.com" (flag=0), issue="digicert.com; cansignhttpexchanges=yes" (flag=0), issue="letsencrypt.org" (flag=0), issue="pki.goog; cansignhttpexchanges=yes" (flag=0), issue="ssl.com" (flag=0), issuewild="comodoca.com" (flag=0), issuewild="digicert.com; cansignhttpexchanges=yes" (flag=0), issuewild="letsencrypt.org" (flag=0), issuewild="pki.goog; cansignhttpexchanges=yes" (flag=0), issuewild="ssl.com" (flag=0)
HTTPS RR     prio=1 target="" alpn=[h3,h2] ech=no

=== Endpoint 104.16.133.229:443 (IPv4) ===
Protocols        TLSv1, TLSv1.1, TLSv1.2, TLSv1.3
Cipher Ordering  client
ALPN Selected    h2

--- Ciphersuites ---
prio  ciphersuite                    protocols              pfs                  group/dh        sigalg
1     TLS_AES_128_GCM_SHA256         TLSv1.3                PQC,X25519MLKEM768   X25519MLKEM768  -
2     TLS_AES_256_GCM_SHA384         TLSv1.3                PQC,X25519MLKEM768   X25519MLKEM768  -
3     TLS_CHACHA20_POLY1305_SHA256   TLSv1.3                PQC,X25519MLKEM768   X25519MLKEM768  -
4     ECDHE-ECDSA-AES128-GCM-SHA256  TLSv1.2                ECDH,X25519,253bits  X25519          ecdsa_secp256r1_sha256
5     ECDHE-ECDSA-CHACHA20-POLY1305  TLSv1.2                ECDH,X25519,253bits  X25519          ecdsa_secp256r1_sha256
6     ECDHE-ECDSA-AES128-SHA         TLSv1.2                ECDH,X25519,253bits  X25519          ecdsa_secp256r1_sha256
7     ECDHE-ECDSA-AES256-GCM-SHA384  TLSv1.2                ECDH,X25519,253bits  X25519          ecdsa_secp256r1_sha256
8     ECDHE-ECDSA-AES256-SHA         TLSv1.2                ECDH,X25519,253bits  X25519          ecdsa_secp256r1_sha256
9     ECDHE-ECDSA-AES128-SHA256      TLSv1.2                ECDH,X25519,253bits  X25519          ecdsa_secp256r1_sha256
10    ECDHE-ECDSA-AES256-SHA384      TLSv1.2                ECDH,X25519,253bits  X25519          ecdsa_secp256r1_sha256
11    ECDHE-RSA-AES128-GCM-SHA256    TLSv1.2                ECDH,X25519,253bits  X25519          rsa_pss_rsae_sha256
12    ECDHE-RSA-CHACHA20-POLY1305    TLSv1.2                ECDH,X25519,253bits  X25519          rsa_pss_rsae_sha256
13    ECDHE-RSA-AES128-SHA           TLSv1,TLSv1.1,TLSv1.2  ECDH,X25519,253bits  X25519          rsa_pss_rsae_sha256
14    AES128-GCM-SHA256              TLSv1.2                None                 -               -
15    AES128-SHA                     TLSv1,TLSv1.1,TLSv1.2  None                 -               -
16    ECDHE-RSA-AES256-GCM-SHA384    TLSv1.2                ECDH,X25519,253bits  X25519          rsa_pss_rsae_sha256
17    ECDHE-RSA-AES256-SHA           TLSv1,TLSv1.1,TLSv1.2  ECDH,X25519,253bits  X25519          rsa_pss_rsae_sha256
18    AES256-GCM-SHA384              TLSv1.2                None                 -               -
19    AES256-SHA                     TLSv1,TLSv1.1,TLSv1.2  None                 -               -
20    ECDHE-RSA-AES128-SHA256        TLSv1.2                ECDH,X25519,253bits  X25519          rsa_pss_rsae_sha256
21    AES128-SHA256                  TLSv1.2                None                 -               -
22    ECDHE-RSA-AES256-SHA384        TLSv1.2                ECDH,X25519,253bits  X25519          rsa_pss_rsae_sha256
23    AES256-SHA256                  TLSv1.2                None                 -               -
24    DES-CBC3-SHA                   TLSv1                  None                 -               -

--- Key Exchange Groups & Post-Quantum KEMs (ordering=server) ---
prio  group                  category    proto    hrr
1     X25519MLKEM768         pqc_hybrid  TLSv1.3  false
2     X25519Kyber768Draft00  pqc_draft   TLSv1.3  false
3     x25519                 ecdhe       TLSv1.3  false
4     secp256r1              ecdhe       TLSv1.3  false
5     secp384r1              ecdhe       TLSv1.3  false
6     secp521r1              ecdhe       TLSv1.3  false
7     x25519                 ecdhe       TLSv1.2  false
8     secp256r1              ecdhe       TLSv1.2  false
9     secp384r1              ecdhe       TLSv1.2  false
10    secp521r1              ecdhe       TLSv1.2  false

--- Protocol Features & Intolerance ---
OCSP Stapling: false | SCT TLS Ext: false | Secure Renegotiation: true | Compression: false
Fallback SCSV: true | >512B ClientHello Intolerant: false | TLS 1.4 Intolerant: false | PQC KeyShare Intolerant: false

--- Multi-Persona Handshakes & Certificates ---
[default   ] TLSv1.3 TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 alpn="h2" chain=34335899fe36 (3 certs) cn="cloudflare.com" issuer="WE1" key=ECDSA-256 sig=ECDSA-SHA256 valid=90d
[rsa-only  ] TLSv1.3 TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 alpn="h2" chain=9b6391341900 (3 certs) cn="cloudflare.com" issuer="WR1" key=RSA-2048 sig=SHA256-RSA valid=90d
[ecdsa-only] TLSv1.3 TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 alpn="h2" chain=34335899fe36 (3 certs) cn="cloudflare.com" issuer="WE1" key=ECDSA-256 sig=ECDSA-SHA256 valid=90d
[no-sni    ] TLSv1.3 TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 alpn="h2" chain=34335899fe36 (3 certs) cn="cloudflare.com" issuer="WE1" key=ECDSA-256 sig=ECDSA-SHA256 valid=90d

--- QUIC / HTTP/3 (UDP:443) ---
Supported: version=v1 cipher=TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 alpn="h3" http3_status=301

--- HTTP & HSTS ---
HTTP:80      open -> redirects_to_https=true (first_hop_same_host_https=false, final=https://www.cloudflare.com/)
HTTPS:443    HTTP/2.0 status=301 server="cloudflare" alt-svc="h3=\":443\"; ma=86400"
HSTS         valid=true max-age=15780000 includeSubDomains=true preload=false ("max-age=15780000; includeSubDomains")

Observed Verbatim Raw Certificate Chains: 2 unique chain(s)
  #1 sha256=34335899fe36b2b7fd1851cde22e52b251eba3a20943891a57b6fc10f9647f86 source=TLSv1.2/TLSv1.2 certs=3 wire_bytes=2570 pem_bytes=3629
  #2 sha256=9b63913419004897b31a3972cc61a04a436e78e99f75221f7e732429a864993e source=TLSv1.2/TLSv1.2 certs=3 wire_bytes=4073 pem_bytes=5667

--- WebPKI & Browser Trust Analysis (Chain #1 34335899fe36b2b7) ---
Leaf Subject : CN=cloudflare.com
Leaf Issuer  : CN=WE1,O=Google Trust Services,C=US
SANs         : cloudflare.com, ns.cloudflare.com, *.ns.cloudflare.com, *.secondary.cloudflare.com, secondary.cloudflare.com
Validity     : 2026-11-03 -> 2027-02-01 (90 days, type=DV)
Key & Sig    : ECDSA (256 bits P-256) / ECDSA-SHA256 | pin-sha256=ubNmbcKKA/c7K2ac9Murhf9coCNTFtokjqg49fWx+SY=
ZLint (Leaf) : errors=0 warnings=2 notices=0
  - [warn] w_ext_subject_key_identifier_not_recommended_subscriber (CABF_BR):
  - [warn] w_subject_common_name_included (CABF_BR):
Wire Chain   : 3 certificate(s)
  [0] Leaf         CN="cloudflare.com" -> Issuer="WE1" (ECDSA 256b, sha256=8c52547fd862...)
  [1] Intermediate CN="WE1" -> Issuer="GTS Root R4" (ECDSA 256b, sha256=1dfc1605fbad...)
  [2] Intermediate CN="GTS Root R4" -> Issuer="GlobalSign Root CA" (ECDSA 384b, sha256=76b27b80a580...)
SCTs (2)     :
  - [VALID] TrustAsia HETU2027 (TrustAsia, state=usable, source=embedded_x509, ts=2026-11-03T23:47:57Z)
  - [VALID] Geomys Tuscolo2027h1 (Geomys, state=usable, source=embedded_x509, ts=2026-11-03T23:47:58Z)
Trust Chrome : ✓ TRUSTED (root="GTS Root R4" scts=2/2 ops=[Geomys TrustAsia] sc081_max=200d)
Trust Firefox: ✓ TRUSTED (root="GTS Root R4" scts=2/2 ops=[Geomys TrustAsia] sc081_max=200d)

--- WebPKI & Browser Trust Analysis (Chain #2 9b63913419004897) ---
Leaf Subject : CN=cloudflare.com
Leaf Issuer  : CN=WR1,O=Google Trust Services,C=US
SANs         : cloudflare.com, ns.cloudflare.com, *.ns.cloudflare.com, *.secondary.cloudflare.com, secondary.cloudflare.com
Validity     : 2026-11-03 -> 2027-02-01 (90 days, type=DV)
Key & Sig    : RSA (2048 bits ) / SHA256-RSA | pin-sha256=p2v4BejUeuL3Wq6p0t3H0AnV1phlNsNCuYwyTRQpE5E=
ZLint (Leaf) : errors=0 warnings=2 notices=0
  - [warn] w_ext_subject_key_identifier_not_recommended_subscriber (CABF_BR):
  - [warn] w_subject_common_name_included (CABF_BR):
Wire Chain   : 3 certificate(s)
  [0] Leaf         CN="cloudflare.com" -> Issuer="WR1" (RSA 2048b, sha256=a633f4938e4b...)
  [1] Intermediate CN="WR1" -> Issuer="GTS Root R1" (RSA 2048b, sha256=b10b6f00e609...)
  [2] Intermediate CN="GTS Root R1" -> Issuer="GlobalSign Root CA" (RSA 4096b, sha256=3ee0278df71f...)
SCTs (2)     :
  - [VALID] Sectigo Tiger2027h1 (Sectigo, state=usable, source=embedded_x509, ts=2026-11-03T23:47:02Z)
  - [VALID] IPng Networks Gouda2027h1 (IPng Networks, state=usable, source=embedded_x509, ts=2026-11-03T23:47:04Z)
Trust Chrome : ✓ TRUSTED (root="GTS Root R1" scts=2/2 ops=[IPng Networks Sectigo] sc081_max=200d)
Trust Firefox: ✓ TRUSTED (root="GTS Root R1" scts=2/2 ops=[IPng Networks Sectigo] sc081_max=200d)

=== Security & Post-Quantum Readiness Assessment ===
Overall Grade     : B
PQC KEX Status    : PQC_HYBRID_STANDARD (score=60/100, pp_26_4956=false, cnsa2=false, leaf_auth=CLASSICAL_ECDSA_EDDSA)
PQC KEMs          : X25519MLKEM768, X25519Kyber768Draft00 (preferred=X25519MLKEM768)
Mozilla TLS Level : old
  -> remediation  : disable TLSv1, TLSv1.1
  -> remediation  : remove weak/CBC/static-RSA ciphers: ECDHE-ECDSA-AES128-SHA, ECDHE-ECDSA-AES256-SHA, ECDHE-ECDSA-AES128-SHA256, ECDHE-ECDSA-AES256-SHA384, ECDHE-RSA-AES128-SHA, AES128-GCM-SHA256, AES128-SHA, ECDHE-RSA-AES256-SHA, AES256-GCM-SHA384, AES256-SHA, ECDHE-RSA-AES128-SHA256, AES128-SHA256, ECDHE-RSA-AES256-SHA384, AES256-SHA256, DES-CBC3-SHA
Policy Hygiene    : hsts=enabled (preload_eligible=false) | caa=present (authorizes pki.goog = true) | ech=false/false | h3=true

--- Findings (6) ---
  [MEDIUM  ] VULN_DEPRECATED_TLS10_11         Deprecated TLSv1.0 / TLSv1.1 enabled (RFC 8996)
  [MEDIUM  ] VULN_SWEET32_64BIT_BLOCK         64-bit block cipher enabled (3DES/IDEA/RC2 — SWEET32 CVE-2016-2183)
  [LOW     ] MOZILLA_TLS_OLD                  Mozilla Server Side TLS classification: old
  [LOW     ] PQC_ECC_LEAF_SIGNATURE           Leaf certificate uses classical elliptic-curve signature (ECDSA/EdDSA)
  [LOW     ] VULN_STATIC_RSA_KEX              Non-forward-secret static RSA key exchange enabled (ROBOT attack surface)
  [INFO    ] PQC_KEX_ENABLED                  Standard FIPS 203 ML-KEM key establishment enabled
```

---

## Running the Entire Service on a Single Linux Machine

NetSec Observatory compiles to static pure-Go binaries (`CGO_ENABLED=0`) with zero external database servers, zero C/OpenSSL runtime libraries, and embedded Chrome/Mozilla/CT root snapshots baked in out of the box.

### 1. Build Static Binaries

Requires Go `1.26+` on Linux (`x86_64` or `arm64`):

```bash
git clone git@github.com:jvehent/netsec-observatory.git
cd netsec-observatory
make build
```

This produces three static binaries in `./bin/`:
- `./bin/netsecobs` — Standalone CLI scanner, offline certificate analyzer, campaign manager, SQL runner, raw chain exporter, and report generator.
- `./bin/netsec-orchestrator` — Local SQLite manager (`state.db`, `pki.db`, `scans_YYYY_MM.db`), campaign scheduler, embedded Web UI + *Certsplainer 2.0*, and optional built-in scanner worker pool.
- `./bin/netsec-agent` — Stateless pull-only scanner daemon (can run on the same host or on remote Raspberry Pis over Tailscale).

### 2. (Optional) Sync Fresh WebPKI Reference Feeds

Embedded snapshots of Chrome Root Store, Mozilla NSS `certdata.txt`, and Chrome v3 CT `log_list.json` work immediately offline. To pull the latest upstream feeds (including Mozilla OneCRL and CCADB Preloaded Intermediates):

```bash
mkdir -p ./data/refs
./bin/netsecobs sync-refs --dir ./data/refs
```

### 3. Start the Orchestrator, Web UI & Local Scanner Workers

On a single Linux machine, `netsec-orchestrator` can run both the SQLite storage/Web UI server **and** an embedded pool of scanner workers in a single process via `--local-workers`:

```bash
./bin/netsec-orchestrator \
  --listen 127.0.0.1:8080 \
  --data-dir ./data \
  --refs-dir ./data/refs \
  --mirror-chains-dir ./data/chains \
  --local-workers 100
```

*(Alternatively, omit `--local-workers` on `netsec-orchestrator` and run `./bin/netsec-agent --orchestrator http://127.0.0.1:8080 --workers 100` in a separate terminal or `systemd` unit.)*

Open **`http://127.0.0.1:8080`** in your browser (or via SSH port-forwarding `ssh -L 8080:127.0.0.1:8080 <host>`) to access:
- **Fleet & Campaign Dashboard:** Real-time campaign progress, throughput, grade distribution, and PQC readiness breakdown.
- **Domain Scan Inspector:** Protocol/cipher/KEM breakdowns, Chrome vs. Firefox trust verdicts, remediation diffs, and one-click verbatim `.pem` raw chain downloads.
- **Certsplainer 2.0:** Interactive X.509/PQC/MTC field inspector, `zlint` badges, verified SCT table, and CA trust-path graph.

### 4. Load & Run a Domain Campaign

Feed any plain domain list (`example.com` per line) or Tranco/Alexa CSV (`rank,domain`) into the running orchestrator. Targets are automatically deduplicated and deterministically Feistel-shuffled so co-hosted origin IPs are never hammered sequentially:

```bash
# Create a campaign (profiles: "standard", "fast" for 100k-1M surveys, or "exhaustive")
./bin/netsecobs campaign create \
  --orchestrator http://127.0.0.1:8080 \
  --name "top-sites-dec2026" \
  --profile fast \
  ./top-1m.csv

# Monitor live progress
./bin/netsecobs campaign list --orchestrator http://127.0.0.1:8080

# Pause or resume a campaign at any time
./bin/netsecobs campaign pause  --orchestrator http://127.0.0.1:8080 1
./bin/netsecobs campaign resume --orchestrator http://127.0.0.1:8080 1
```

### 5. Query Results, Generate Reports & Export Raw Certificate Chains

All data lives locally under `./data/`:
- `data/state.db` — Campaign queues, leases, agent heartbeats, and `do_not_scan` exclusions.
- `data/pki.db` — Deduplicated certificates (`raw_der`), **uncompressed verbatim wire chains** (`raw_chain_pem` + `raw_wire_cert_msg`), reversed-DNS SAN index (`cert_sans`), CA graph (`cert_edges`), and verified SCTs (`cert_scts`).
- `data/scans_YYYY_MM.db` — Monthly partitioned scan results, ciphers, groups/KEMs, findings, and Zstd-compressed `RawScanObservation` bundles.

```bash
# Generate a full publication-ready Markdown, CSV, or JSON research report
# (kinds: summary, pqc, protocols, ciphers, cas, trust-divergences, sc081, hsts)
./bin/netsecobs report --data-dir ./data --format markdown summary > report.md

# Execute curated analytical SQL scripts (auto-attaches pki.db as `pki` and state.db as `state`)
./bin/netsecobs query --data-dir ./data --file queries/01_pqc_adoption_by_rank.sql
./bin/netsecobs query --data-dir ./data "SELECT target_domain, preferred_group, grade FROM scans WHERE pqc_ready = 1 LIMIT 20"

# Explore the CA graph and count subscriber certificates per CA
./bin/netsecobs issuereecount --data-dir ./data --limit 25
./bin/netsecobs paths --data-dir ./data <cert_sha256_prefix>

# Retrieve or bulk-export verbatim wire-ordered raw PEM/wire certificate chains
./bin/netsecobs chains get --data-dir ./data cloudflare.com > cloudflare-chain.pem
./bin/netsecobs chains export --data-dir ./data ./exported-chains.tar.zst

# Re-parse all stored raw certificate chains and re-run analyzers offline without rescanning
./bin/netsecobs replay --data-dir ./data --reparse-chains

# Harvest net-new scannable SAN/CN hostnames from collected certificates for follow-on campaigns
./tools/compile_cert_domains.py --data-dir ./data --out ./data/cert-discovered-domains.txt

# Run zero-BLOB multi-million-domain SQLite analytics and render high-DPI PNG figures
./tools/corpus_analytics.py --data-dir ./data --out ./reports/corpus_deep_metrics.json
./tools/render_figures.py --metrics ./reports/corpus_deep_metrics.json --out-dir ./reports/figures

# Export sanitized Zstd-compressed Parquet tables + Hugging Face Dataset Card for public sharing
./tools/export_parquet.py --data-dir ./data --out-dir ./hf-dataset --hf-repo jvehent/netsec-observatory-dec2026
```

### Public 2.02M-Domain Parquet Dataset & Interactive Colab Notebook

The December 2026 empirical dataset (**2,022,330 unique domains** · **1,581,492 active TLS endpoints** · **895,260 unique X.509 certificates** · **1,921,215 verified SCTs**) is queryable directly over HTTPS via DuckDB Range requests without downloading multi-gigabyte archives:

- **Hugging Face Dataset:** [`jvehent/netsec-observatory-dec2026`](https://huggingface.co/datasets/jvehent/netsec-observatory-dec2026)
- **Interactive Notebook:** [`notebooks/explore_dec2026_2m_dataset.ipynb`](notebooks/explore_dec2026_2m_dataset.ipynb) ([![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/jvehent/netsec-observatory/blob/main/notebooks/explore_dec2026_2m_dataset.ipynb))

---

## CI/CD Deployment Assertions & Distributed Raspberry Pi Fleet

### Deployment Gate (`--assert`)
Use `netsecobs scan --assert` in CI/CD pipelines to enforce TLS & WebPKI baselines (exits `0` on pass, `2` on policy violation, `1` on network error):

```bash
./bin/netsecobs scan --assert intermediate j.vehent.org
./bin/netsecobs scan --assert pqc-hybrid   cloudflare.com
./bin/netsecobs scan --assert cnsa2        pqc-endpoint.internal
```

### Multi-Vantage Raspberry Pi Fleet over Tailscale
To distribute scanning across remote Raspberry Pis (`linux/arm64`) with **zero microSD disk writes**, bind `netsec-orchestrator --listen <tailscale-ip>:8080` and roll out the hardened `DynamicUser=yes` / `ReadOnlyPaths=/` systemd service across your tailnet:

```bash
ORCHESTRATOR_URL="http://100.64.0.1:8080" \
  ./deploy/raspberrypi/push-agents.sh pi@rpi-us:pi-us pi@rpi-eu:pi-eu pi@rpi-ap:pi-ap
```

---

## Documentation

- **System Architecture & Storage Schema:** [`DESIGN.MD`](DESIGN.MD)
- **Milestone Implementation Plan:** [`ROADMAP.md`](ROADMAP.md)
- **Analytical SQL & DuckDB Cookbook:** [`queries/`](queries/)
