#!/usr/bin/env python3
"""Export sanitized, Zstd-compressed Parquet tables and a Hugging Face Dataset Card from NetSec Observatory SQLite shards.

Uses the standalone DuckDB CLI (`sqlite` extension) to stream scalar columns out of
`scans_YYYY_MM.db`, `pki.db`, and `state.db` without reading multi-GB raw wire/DER BLOBs,
stripping internal scanner metadata (`vantage_id`, `job_id`, `campaign_id`, internal row IDs).

Produces:
  <out-dir>/README.md                  (Hugging Face Dataset Card with YAML configs)
  <out-dir>/data/domains.parquet       (Pre-joined 1-row-per-domain table + primary leaf cert columns)
  <out-dir>/data/certificates.parquet  (Unique X.509 leaf & CA certificates keyed by cert_sha256)
  <out-dir>/data/cert_sans.parquet     (SubjectAltName entries keyed by cert_sha256)
  <out-dir>/data/cert_scts.parquet     (Verified SCTs + RFC 9162 Static CT flag keyed by cert_sha256)
  <out-dir>/data/scan_groups.parquet   (Supported ECDHE / FFDHE / FIPS 203 ML-KEM groups per domain_id)
  <out-dir>/data/scan_ciphers.parquet  (Enumerated SSLv2-TLS 1.3 cipher suites per domain_id)
  <out-dir>/data/scan_findings.parquet (Analyzer findings & severity codes per domain_id)
"""

import argparse
import glob
import os
import re
import shutil
import subprocess
import tempfile
import time


def find_latest_shard(data_dir: str) -> str:
    shards = sorted(glob.glob(os.path.join(data_dir, "scans_*.db")))
    if not shards:
        raise FileNotFoundError(f"no scans_YYYY_MM.db shard found in {data_dir}")
    return shards[-1]


def _sql_quote(s: str) -> str:
    return s.replace("'", "''")


def build_export_sql(shard_db: str, pki_db: str, state_db: str, data_out: str, tmp_dir: str, camp_filter: str, mem_limit: str, threads: int) -> str:
    if camp_filter and not re.fullmatch(r"\d+(?:,\s*\d+)*", camp_filter):
        raise ValueError(f"invalid --campaigns filter {camp_filter!r}: expected comma-separated integers")
    if not re.fullmatch(r"\d+\s*(?:MB|GB|KB|MiB|GiB)", mem_limit, flags=re.IGNORECASE):
        raise ValueError(f"invalid --memory-limit {mem_limit!r}")
    where_camp = f"WHERE campaign_id IN ({camp_filter})" if camp_filter else ""
    shard_q = _sql_quote(shard_db)
    pki_q = _sql_quote(pki_db)
    state_q = _sql_quote(state_db)
    out_q = _sql_quote(data_out)
    tmp_q = _sql_quote(tmp_dir)
    return f"""
INSTALL sqlite;
LOAD sqlite;
SET memory_limit = '{_sql_quote(mem_limit)}';
SET threads = {int(threads)};
SET temp_directory = '{tmp_q}';
SET preserve_insertion_order = false;

ATTACH '{shard_q}' AS scans_db (TYPE SQLITE, READ_ONLY);
ATTACH '{pki_q}'   AS pki_db   (TYPE SQLITE, READ_ONLY);
ATTACH '{state_q}' AS state_db (TYPE SQLITE, READ_ONLY);

-- 1. Build canonical deduplicated domain mapping (internal scan_id -> public 1..N domain_id)
CREATE TEMP TABLE job_errors AS
SELECT
  lower(target_domain) AS dom_lc,
  arg_max(status, id) AS job_status,
  arg_max(last_error, id) AS last_error
FROM state_db.scan_jobs
{where_camp}
GROUP BY lower(target_domain);

CREATE TEMP TABLE canonical_scans AS
SELECT
  ROW_NUMBER() OVER (
    ORDER BY
      CASE WHEN tranco_rank > 0 THEN 0 ELSE 1 END ASC,
      CASE WHEN tranco_rank > 0 THEN tranco_rank ELSE 999999999 END ASC,
      target_domain ASC
  )::BIGINT AS domain_id,
  s.id AS internal_scan_id,
  s.target_domain AS domain,
  s.target_port::INTEGER AS port,
  CASE WHEN s.tranco_rank > 0 THEN 'tranco_top_1m' ELSE 'cert_discovered_san' END AS cohort,
  s.tranco_rank::INTEGER AS tranco_rank,
  CASE
    WHEN s.target_domain LIKE 'www.%' OR s.target_domain LIKE 'www2.%' OR s.target_domain LIKE 'm.%' THEN 'web_frontend'
    WHEN s.target_domain LIKE 'api.%' OR s.target_domain LIKE 'api-%' OR s.target_domain LIKE 'graphql.%' OR s.target_domain LIKE 'rest.%' OR s.target_domain LIKE 'ws.%' OR s.target_domain LIKE 'wss.%' OR s.target_domain LIKE 'rpc.%' OR s.target_domain LIKE 'gateway.%' OR s.target_domain LIKE 'webhook%' THEN 'api_microservice'
    WHEN s.target_domain LIKE 'cdn.%' OR s.target_domain LIKE 'cdn-%' OR s.target_domain LIKE 'static.%' OR s.target_domain LIKE 'assets.%' OR s.target_domain LIKE 'media.%' OR s.target_domain LIKE 'img.%' OR s.target_domain LIKE 'images.%' OR s.target_domain LIKE 'files.%' THEN 'cdn_static'
    WHEN s.target_domain LIKE 'auth.%' OR s.target_domain LIKE 'sso.%' OR s.target_domain LIKE 'login.%' OR s.target_domain LIKE 'id.%' OR s.target_domain LIKE 'idp.%' OR s.target_domain LIKE 'oauth.%' OR s.target_domain LIKE 'account.%' OR s.target_domain LIKE 'accounts.%' OR s.target_domain LIKE 'iam.%' THEN 'identity_sso'
    WHEN s.target_domain LIKE 'admin.%' OR s.target_domain LIKE 'portal.%' OR s.target_domain LIKE 'panel.%' OR s.target_domain LIKE 'cpanel.%' OR s.target_domain LIKE 'webdisk.%' OR s.target_domain LIKE 'cpcontacts.%' OR s.target_domain LIKE 'cpcalendars.%' OR s.target_domain LIKE 'whm.%' OR s.target_domain LIKE 'plesk.%' OR s.target_domain LIKE 'console.%' OR s.target_domain LIKE 'dashboard.%' OR s.target_domain LIKE 'manage.%' THEN 'admin_portal'
    WHEN s.target_domain LIKE 'dev.%' OR s.target_domain LIKE 'dev-%' OR s.target_domain LIKE 'staging.%' OR s.target_domain LIKE 'stage.%' OR s.target_domain LIKE 'test.%' OR s.target_domain LIKE 'uat.%' OR s.target_domain LIKE 'qa.%' OR s.target_domain LIKE 'sandbox.%' OR s.target_domain LIKE 'beta.%' OR s.target_domain LIKE 'preview.%' THEN 'dev_staging'
    WHEN s.target_domain LIKE 'mail.%' OR s.target_domain LIKE 'webmail.%' OR s.target_domain LIKE 'smtp.%' OR s.target_domain LIKE 'imap.%' OR s.target_domain LIKE 'pop.%' OR s.target_domain LIKE 'mx.%' OR s.target_domain LIKE 'autodiscover.%' OR s.target_domain LIKE 'owa.%' OR s.target_domain LIKE 'exchange.%' THEN 'mail_groupware'
    WHEN s.target_domain LIKE 'vpn.%' OR s.target_domain LIKE 'remote.%' OR s.target_domain LIKE 'citrix.%' OR s.target_domain LIKE 'ras.%' OR s.target_domain LIKE 'sslvpn.%' OR s.target_domain LIKE 'anyconnect.%' OR s.target_domain LIKE 'fw.%' OR s.target_domain LIKE 'ztna.%' THEN 'vpn_remote_gateway'
    WHEN (length(s.target_domain) - length(replace(s.target_domain, '.', ''))) = 1
         OR ((length(s.target_domain) - length(replace(s.target_domain, '.', ''))) = 2
             AND (s.target_domain LIKE '%.co.__' OR s.target_domain LIKE '%.com.__' OR s.target_domain LIKE '%.org.__' OR s.target_domain LIKE '%.net.__' OR s.target_domain LIKE '%.gov.__' OR s.target_domain LIKE '%.edu.__' OR s.target_domain LIKE '%.ac.__')) THEN 'bare_apex'
    ELSE 'enterprise_subdomain'
  END AS functional_role,
  s.scanned_at,
  s.ip_addr,
  s.ip_version::TINYINT AS ip_version,
  s.duration_ms::INTEGER AS duration_ms,
  CASE
    WHEN s.has_tls = 1 THEN 'tls_active'
    WHEN j.job_status = 'completed' THEN 'port443_closed'
    WHEN j.last_error ILIKE '%bogon%' OR j.last_error ILIKE '%private%' OR j.last_error ILIKE '%loopback%' OR j.last_error ILIKE '%rebinding%' OR j.last_error ILIKE '%non-public%' THEN 'bogon_or_private_ip'
    WHEN j.last_error ILIKE '%timeout%' OR j.last_error ILIKE '%deadline%' THEN 'timeout'
    ELSE 'dns_no_routable_record'
  END AS reachability_status,
  (s.has_tls = 1) AS has_tls,
  (s.sslv2 = 1) AS sslv2,
  (s.sslv3 = 1) AS sslv3,
  (s.tls10 = 1) AS tls10,
  (s.tls11 = 1) AS tls11,
  (s.tls12 = 1) AS tls12,
  (s.tls13 = 1) AS tls13,
  (s.quic_h3 = 1) AS quic_h3,
  s.pqc_kex_status,
  s.pqc_auth_status,
  (s.pqc_ready = 1) AS pqc_ready,
  (s.pp_26_4956 = 1) AS pp_26_4956,
  (s.cnsa2 = 1) AS cnsa2,
  (s.pqc_middlebox_intolerant = 1) AS pqc_middlebox_intolerant,
  s.preferred_version,
  s.preferred_cipher,
  s.preferred_group,
  s.server_cipher_order,
  s.primary_cert_id,
  s.primary_cert_sha256 AS cert_sha256,
  s.primary_chain_sha256 AS chain_sha256,
  (s.chrome_trusted = 1) AS chrome_trusted,
  s.chrome_verdict,
  (s.firefox_trusted = 1) AS firefox_trusted,
  s.firefox_verdict,
  (s.trust_divergence = 1) AS trust_divergence,
  (s.sc081_compliant = 1) AS sc081_compliant,
  (s.ocsp_stapled = 1) AS ocsp_stapled,
  s.sct_valid_count::INTEGER AS sct_valid_count,
  s.sct_operator_count::INTEGER AS sct_operator_count,
  s.hsts_status,
  s.hsts_max_age::BIGINT AS hsts_max_age,
  (s.hsts_preload_eligible = 1) AS hsts_preload_eligible,
  (s.redirects_https = 1) AS redirects_https,
  (s.caa_present = 1) AS caa_present,
  (s.ech_advertised = 1) AS ech_advertised,
  (s.ech_accepted = 1) AS ech_accepted,
  s.server_header,
  s.mozilla_level,
  s.grade
FROM (
  SELECT
    id, scanned_at, target_domain, target_port, ip_addr, ip_version, tranco_rank, duration_ms,
    has_tls, sslv2, sslv3, tls10, tls11, tls12, tls13, quic_h3,
    pqc_kex_status, pqc_auth_status, pqc_ready, pp_26_4956, cnsa2, pqc_middlebox_intolerant,
    preferred_version, preferred_cipher, preferred_group, server_cipher_order,
    primary_cert_id, primary_cert_sha256, primary_chain_sha256,
    chrome_trusted, chrome_verdict, firefox_trusted, firefox_verdict, trust_divergence,
    sc081_compliant, ocsp_stapled, sct_valid_count, sct_operator_count,
    hsts_status, hsts_max_age, hsts_preload_eligible, redirects_https,
    caa_present, ech_advertised, ech_accepted, server_header, mozilla_level, grade,
    ROW_NUMBER() OVER (
      PARTITION BY target_domain
      ORDER BY has_tls DESC, ip_version ASC, id DESC
    ) AS rn
  FROM scans_db.scans
  {where_camp}
) s
LEFT JOIN job_errors j ON j.dom_lc = lower(s.target_domain)
WHERE s.rn = 1;

-- Build cert_id -> metadata lookup table (scalar columns only, skipping raw_der and parsed_json!)
CREATE TEMP TABLE certs_meta AS
SELECT
  id AS internal_cert_id,
  sha256 AS cert_sha256,
  spki_sha256,
  serial_hex,
  version::TINYINT AS version,
  (is_ca = 1) AS is_ca,
  (is_self_signed = 1) AS is_self_signed,
  subject_cn,
  subject_org,
  subject_dn,
  issuer_cn,
  issuer_org,
  issuer_dn,
  not_before,
  not_after,
  validity_days::INTEGER AS validity_days,
  key_alg,
  key_bits::INTEGER AS key_bits,
  curve_or_param,
  (is_pqc_key = 1) AS is_pqc_key,
  sig_alg,
  (is_pqc_sig = 1) AS is_pqc_sig,
  validation_type,
  (must_staple = 1) AS must_staple,
  sct_embedded_count::INTEGER AS sct_embedded_count,
  zlint_errors_count::INTEGER AS zlint_errors_count,
  zlint_warnings_count::INTEGER AS zlint_warnings_count,
  first_seen,
  last_seen
FROM pki_db.certificates;

-- 1/7: Export domains.parquet (pre-joined with primary leaf certificate metadata)
SELECT 'Exporting domains.parquet...' AS step;
COPY (
  SELECT
    d.domain_id,
    d.domain,
    d.port,
    d.cohort,
    d.tranco_rank,
    d.functional_role,
    d.scanned_at,
    d.ip_addr,
    d.ip_version,
    d.duration_ms,
    d.reachability_status,
    d.has_tls,
    d.sslv2,
    d.sslv3,
    d.tls10,
    d.tls11,
    d.tls12,
    d.tls13,
    d.quic_h3,
    d.pqc_kex_status,
    d.pqc_auth_status,
    d.pqc_ready,
    d.pp_26_4956,
    d.cnsa2,
    d.pqc_middlebox_intolerant,
    d.preferred_version,
    d.preferred_cipher,
    d.preferred_group,
    d.server_cipher_order,
    d.chrome_trusted,
    d.chrome_verdict,
    d.firefox_trusted,
    d.firefox_verdict,
    d.trust_divergence,
    d.sc081_compliant,
    d.ocsp_stapled,
    d.sct_valid_count,
    d.sct_operator_count,
    d.hsts_status,
    d.hsts_max_age,
    d.hsts_preload_eligible,
    d.redirects_https,
    d.caa_present,
    d.ech_advertised,
    d.ech_accepted,
    d.server_header,
    d.mozilla_level,
    d.grade,
    d.cert_sha256,
    d.chain_sha256,
    COALESCE(c.issuer_org, '') AS cert_issuer_org,
    COALESCE(c.issuer_cn, '') AS cert_issuer_cn,
    COALESCE(c.subject_cn, '') AS cert_subject_cn,
    COALESCE(c.key_alg, '') AS cert_key_alg,
    COALESCE(c.key_bits, 0) AS cert_key_bits,
    COALESCE(c.curve_or_param, '') AS cert_curve,
    COALESCE(c.sig_alg, '') AS cert_sig_alg,
    COALESCE(c.not_before, '') AS cert_not_before,
    COALESCE(c.not_after, '') AS cert_not_after,
    COALESCE(c.validity_days, 0) AS cert_validity_days,
    COALESCE(c.is_pqc_key OR c.is_pqc_sig, false) AS cert_is_pqc,
    COALESCE(c.zlint_errors_count, 0) AS cert_zlint_errors
  FROM canonical_scans d
  LEFT JOIN certs_meta c ON c.internal_cert_id = d.primary_cert_id
  ORDER BY d.domain_id ASC
) TO '{out_q}/domains.parquet' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 100000);

-- 2/7: Export certificates.parquet
SELECT 'Exporting certificates.parquet...' AS step;
COPY (
  SELECT
    cert_sha256, spki_sha256, serial_hex, version, is_ca, is_self_signed,
    subject_cn, subject_org, subject_dn, issuer_cn, issuer_org, issuer_dn,
    not_before, not_after, validity_days, key_alg, key_bits, curve_or_param,
    is_pqc_key, sig_alg, is_pqc_sig, validation_type, must_staple,
    sct_embedded_count, zlint_errors_count, zlint_warnings_count, first_seen, last_seen
  FROM certs_meta
  ORDER BY is_ca DESC, issuer_org ASC, cert_sha256 ASC
) TO '{out_q}/certificates.parquet' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 100000);

-- 3/7: Export cert_sans.parquet (keyed by cert_sha256)
SELECT 'Exporting cert_sans.parquet...' AS step;
COPY (
  SELECT
    c.cert_sha256,
    s.san_type,
    s.san_value,
    s.reversed_dns
  FROM pki_db.cert_sans s
  JOIN certs_meta c ON c.internal_cert_id = s.cert_id
  ORDER BY s.reversed_dns ASC
) TO '{out_q}/cert_sans.parquet' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 150000);

-- 4/7: Export cert_scts.parquet (keyed by cert_sha256, pre-joined with Static CT tiled flag)
SELECT 'Exporting cert_scts.parquet...' AS step;
COPY (
  SELECT
    c.cert_sha256,
    s.source,
    s.log_id_hex,
    COALESCE(NULLIF(l.description, ''), s.log_description) AS log_description,
    COALESCE(NULLIF(l.operator, ''), s.log_operator) AS log_operator,
    COALESCE(NULLIF(l.state, ''), s.log_status) AS log_state,
    (COALESCE(l.is_tiled, 0) = 1) AS is_static_ct_tiled,
    s.sct_timestamp,
    (s.sig_valid = 1) AS sig_valid
  FROM pki_db.cert_scts s
  JOIN certs_meta c ON c.internal_cert_id = s.cert_id
  LEFT JOIN pki_db.ct_logs l ON l.log_id_hex = s.log_id_hex
) TO '{out_q}/cert_scts.parquet' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 150000);

-- Create compact scan_id -> domain_id map for fast streaming joins of scan child tables
CREATE TEMP TABLE scan_id_map AS
SELECT internal_scan_id, domain_id, domain
FROM canonical_scans
WHERE has_tls = true;

-- 5/7: Export scan_groups.parquet
SELECT 'Exporting scan_groups.parquet...' AS step;
COPY (
  SELECT
    m.domain_id,
    m.domain,
    g.priority::SMALLINT AS priority,
    g.group_id::INTEGER AS group_id,
    g.group_name,
    g.category,
    (g.is_pqc = 1) AS is_pqc,
    (g.is_hybrid = 1) AS is_hybrid,
    (g.hrr_required = 1) AS hrr_required
  FROM scans_db.scan_groups g
  JOIN scan_id_map m ON m.internal_scan_id = g.scan_id
  ORDER BY m.domain_id ASC, g.priority ASC
) TO '{out_q}/scan_groups.parquet' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 150000);

-- 6/7: Export scan_ciphers.parquet
SELECT 'Exporting scan_ciphers.parquet...' AS step;
COPY (
  SELECT
    m.domain_id,
    c.priority::SMALLINT AS priority,
    c.protocol_mask,
    c.iana_id::INTEGER AS iana_id,
    c.cipher_name,
    c.kex_type,
    c.enc_alg,
    c.enc_bits::SMALLINT AS enc_bits,
    (c.pfs = 1) AS pfs,
    c.group_or_dh
  FROM scans_db.scan_ciphers c
  JOIN scan_id_map m ON m.internal_scan_id = c.scan_id
  ORDER BY m.domain_id ASC, c.priority ASC
) TO '{out_q}/scan_ciphers.parquet' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 250000);

-- 7/7: Export scan_findings.parquet
SELECT 'Exporting scan_findings.parquet...' AS step;
COPY (
  SELECT
    m.domain_id,
    f.analyzer,
    f.severity,
    f.code,
    f.summary
  FROM scans_db.scan_findings f
  JOIN scan_id_map m ON m.internal_scan_id = f.scan_id
  ORDER BY m.domain_id ASC
) TO '{out_q}/scan_findings.parquet' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 150000);

-- Summary verification counts
SELECT 'domains' AS table_name, COUNT(*) AS rows FROM read_parquet('{out_q}/domains.parquet')
UNION ALL SELECT 'certificates', COUNT(*) FROM read_parquet('{out_q}/certificates.parquet')
UNION ALL SELECT 'cert_sans', COUNT(*) FROM read_parquet('{out_q}/cert_sans.parquet')
UNION ALL SELECT 'cert_scts', COUNT(*) FROM read_parquet('{out_q}/cert_scts.parquet')
UNION ALL SELECT 'scan_groups', COUNT(*) FROM read_parquet('{out_q}/scan_groups.parquet')
UNION ALL SELECT 'scan_ciphers', COUNT(*) FROM read_parquet('{out_q}/scan_ciphers.parquet')
UNION ALL SELECT 'scan_findings', COUNT(*) FROM read_parquet('{out_q}/scan_findings.parquet');
"""


def write_dataset_card(out_dir: str, hf_repo: str, file_sizes: dict) -> None:
    total_mb = sum(file_sizes.values()) / (1024 * 1024)
    rows_md = "\n".join(
        f"| `data/{fname}` | `{sz / (1024*1024):.1f} MB` | {desc} |"
        for fname, sz, desc in [
            ("domains.parquet", file_sizes.get("domains.parquet", 0), "Pre-joined primary dataset (`1` row per unique scanned hostname + primary leaf certificate fields)"),
            ("certificates.parquet", file_sizes.get("certificates.parquet", 0), "Unique X.509 subscriber & CA certificates keyed by `cert_sha256`"),
            ("cert_sans.parquet", file_sizes.get("cert_sans.parquet", 0), "Normalized DNS & IP `SubjectAltName` entries (`reversed_dns` indexed)"),
            ("cert_scts.parquet", file_sizes.get("cert_scts.parquet", 0), "Cryptographically verified SCTs with `is_static_ct_tiled` (`RFC 9162`) flag"),
            ("scan_groups.parquet", file_sizes.get("scan_groups.parquet", 0), "Enumerated ECDHE, FFDHE, and NIST FIPS 203 `ML-KEM` groups per `domain_id`"),
            ("scan_ciphers.parquet", file_sizes.get("scan_ciphers.parquet", 0), "Enumerated `SSLv2`–`TLS 1.3` cipher suites per `domain_id`"),
            ("scan_findings.parquet", file_sizes.get("scan_findings.parquet", 0), "Security & WebPKI analyzer findings (`PP-26-4956`, `SC-081`, browser trust, vulnerabilities)"),
        ]
    )

    card = f"""---
license: cc-by-4.0
pretty_name: "NetSec Observatory: TLS, Post-Quantum Cryptography & WebPKI Across 2.02M Internet Domains (December 2026)"
size_categories:
  - 1M<n<10M
tags:
  - cybersecurity
  - tls
  - post-quantum-cryptography
  - ml-kem
  - webpki
  - x509
  - certificate-transparency
configs:
  - config_name: domains
    default: true
    data_files:
      - split: train
        path: data/domains.parquet
  - config_name: certificates
    data_files:
      - split: train
        path: data/certificates.parquet
  - config_name: cert_sans
    data_files:
      - split: train
        path: data/cert_sans.parquet
  - config_name: cert_scts
    data_files:
      - split: train
        path: data/cert_scts.parquet
  - config_name: scan_groups
    data_files:
      - split: train
        path: data/scan_groups.parquet
  - config_name: scan_ciphers
    data_files:
      - split: train
        path: data/scan_ciphers.parquet
  - config_name: scan_findings
    data_files:
      - split: train
        path: data/scan_findings.parquet
---

# NetSec Observatory — December 2026 Internet TLS, Post-Quantum & WebPKI Dataset (`2.02M` Domains)

Empirical Internet-wide TLS, Post-Quantum Cryptography ([NIST FIPS 203 ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) / [NSA CSA PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)), and WebPKI dataset collected December 4–7, 2026 using **[netsec-observatory](https://github.com/jvehent/netsec-observatory)** (`netsecobs`).

The dataset spans **2,022,330 unique domains and hostnames** (**1,581,492 active SSL/TLS endpoints**) across two complementary cohorts:
- **`tranco_top_1m` (`1,000,000` ranked domains):** The complete December 2026 [Tranco](https://tranco-list.eu/) Top 1M consensus list (`749,474` active TLS hosts).
- **`cert_discovered_san` (`1,022,330` net-new certificate-discovered hostnames):** Operational subdomains (`api.*`, `vpn.*`, `mail.*`, `auth.*`, `portal.*`, regional enterprise endpoints) extracted from the X.509 `SubjectAltName` and `Subject CN` extensions of certificates collected in the ranked pass (`832,018` active TLS hosts).

## Parquet Tables (`{total_mb:.1f} MB` Total Zstd-Compressed)

| File | Size | Description |
| --- | --- | --- |
{rows_md}

## Zero-Download Query Quickstart (DuckDB / Google Colab)

Because Parquet files support HTTP Range requests and column projection, you can query all 2.02 million domains directly over HTTPS in seconds without downloading the full dataset:

- **Interactive Notebook:** [explore_dec2026_2m_dataset.ipynb](https://github.com/jvehent/netsec-observatory/blob/main/notebooks/explore_dec2026_2m_dataset.ipynb) ([Open in Google Colab](https://colab.research.google.com/github/jvehent/netsec-observatory/blob/main/notebooks/explore_dec2026_2m_dataset.ipynb))

```sql
-- Run directly in DuckDB CLI (`duckdb`) or Python `duckdb.sql(...)`:
INSTALL httpfs; LOAD httpfs;

SELECT
  cohort,
  COUNT(*) FILTER (WHERE has_tls) AS tls_hosts,
  ROUND(100.0 * AVG(pqc_ready::INT) FILTER (WHERE has_tls), 2) AS mlkem_pqc_pct,
  ROUND(100.0 * AVG((cert_key_alg = 'ECDSA')::INT) FILTER (WHERE has_tls), 2) AS ecdsa_cert_pct,
  ROUND(100.0 * AVG(ech_advertised::INT) FILTER (WHERE has_tls), 2) AS ech_pct,
  SUM(pqc_middlebox_intolerant::INT) FILTER (WHERE has_tls) AS pqc_intolerant_firewalls
FROM 'https://huggingface.co/datasets/{hf_repo}/resolve/main/data/domains.parquet'
GROUP BY cohort;
```

## Source Code & Citation

- **Scanner & Analytics Engine:** [https://github.com/jvehent/netsec-observatory](https://github.com/jvehent/netsec-observatory)
- **Author:** Julien Vehent ([https://jvehent.org](https://jvehent.org))
- **License:** CC-BY-4.0
"""
    with open(os.path.join(out_dir, "README.md"), "w", encoding="utf-8") as fh:
        fh.write(card)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default="./data", help="NetSec Observatory data directory")
    ap.add_argument("--shard", default="", help="Specific scans_YYYY_MM.db shard path (defaults to latest)")
    ap.add_argument("--campaigns", default="2,3", help="Comma-separated campaign IDs to include (default: '2,3' for disjoint 2.02M corpus; '' for all)")
    ap.add_argument("--out-dir", default="./hf-dataset", help="Output Hugging Face dataset folder")
    ap.add_argument("--hf-repo", default="jvehent/netsec-observatory-dec2026", help="Target Hugging Face dataset repo ID for README Dataset Card")
    ap.add_argument("--duckdb-bin", default="duckdb", help="Path to duckdb CLI binary")
    ap.add_argument("--memory-limit", default="6GB", help="DuckDB memory limit before spilling to disk")
    ap.add_argument("--threads", type=int, default=4, help="DuckDB worker threads")
    args = ap.parse_args()

    t0 = time.time()
    shard_db = os.path.abspath(args.shard or find_latest_shard(args.data_dir))
    pki_db = os.path.abspath(os.path.join(args.data_dir, "pki.db"))
    state_db = os.path.abspath(os.path.join(args.data_dir, "state.db"))

    out_dir = os.path.abspath(args.out_dir)
    data_out = os.path.join(out_dir, "data")
    os.makedirs(data_out, exist_ok=True)

    tmp_dir = tempfile.mkdtemp(prefix="duckdb_export_", dir=out_dir)
    try:
        sql = build_export_sql(
            shard_db=shard_db,
            pki_db=pki_db,
            state_db=state_db,
            data_out=data_out,
            tmp_dir=tmp_dir,
            camp_filter=args.campaigns.strip(),
            mem_limit=args.memory_limit,
            threads=args.threads,
        )
        print(f"Running DuckDB Parquet export into {data_out} ...", flush=True)
        try:
            import duckdb  # type: ignore

            con = duckdb.connect()
            for stmt in [s.strip() for s in sql.split(";\n") if s.strip()]:
                res = con.sql(stmt)
                if res is not None:
                    res.show()
            con.close()
        except ImportError:
            proc = subprocess.run([args.duckdb_bin], input=sql, text=True)
            if proc.returncode != 0:
                return proc.returncode
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    file_sizes = {
        f: os.path.getsize(os.path.join(data_out, f))
        for f in sorted(os.listdir(data_out))
        if f.endswith(".parquet")
    }
    write_dataset_card(out_dir, args.hf_repo, file_sizes)

    total_mb = sum(file_sizes.values()) / (1024 * 1024)
    print(f"\nCompleted Parquet export in {time.time()-t0:.1f}s ({total_mb:.1f} MB across {len(file_sizes)} Parquet files):")
    for fname, sz in file_sizes.items():
        print(f"  {fname:26s} {sz / (1024*1024):8.2f} MB")
    print(f"  Dataset Card written to    {os.path.join(out_dir, 'README.md')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
