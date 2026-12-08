#!/usr/bin/env python3
"""Scalar-only (zero-BLOB) multi-campaign SQLite analytics engine for NetSec Observatory.

Aggregates deduplicated domain observations across monthly scan shards (`scans_YYYY_MM.db`),
`pki.db`, and `state.db` without loading compressed observation BLOBs into memory, enabling
multi-million-domain WebPKI, TLS, and Post-Quantum (`PP-26-4956`) analysis in bounded RAM.
"""

import argparse
import glob
import json
import os
import sqlite3
import time


def find_latest_shard(data_dir: str) -> str:
    shards = sorted(glob.glob(os.path.join(data_dir, "scans_*.db")))
    if not shards:
        raise FileNotFoundError(f"no scans_YYYY_MM.db shard found in {data_dir}")
    return shards[-1]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default="./data", help="NetSec Observatory data directory")
    ap.add_argument("--shard", default="", help="Specific scans_YYYY_MM.db shard path (defaults to latest in --data-dir)")
    ap.add_argument("--campaigns", default="", help="Optional comma-separated campaign IDs to include (default: all campaigns)")
    ap.add_argument("--out", default="./reports/corpus_deep_metrics.json", help="Output JSON metrics path")
    args = ap.parse_args()

    t0 = time.time()
    shard_path = args.shard or find_latest_shard(args.data_dir)
    pki_path = os.path.join(args.data_dir, "pki.db")
    state_path = os.path.join(args.data_dir, "state.db")

    camp_ids = [int(x.strip()) for x in args.campaigns.split(",") if x.strip()] if args.campaigns else []
    where_camp = f"WHERE campaign_id IN ({','.join(str(i) for i in camp_ids)})" if camp_ids else ""
    and_camp = f"AND campaign_id IN ({','.join(str(i) for i in camp_ids)})" if camp_ids else ""

    conn = sqlite3.connect(f"file:{shard_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(f"ATTACH DATABASE 'file:{pki_path}?mode=ro' AS pki")
    cur.execute(f"ATTACH DATABASE 'file:{state_path}?mode=ro' AS state")
    cur.execute("PRAGMA temp_store = MEMORY")
    cur.execute("PRAGMA cache_size = -300000")

    def qall(sql, params=()):
        cur.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]

    def qone(sql, params=()):
        cur.execute(sql, params)
        r = cur.fetchone()
        return dict(r) if r else {}

    out = {}
    print(f"[{time.time()-t0:.1f}s] [1/8] Campaigns & job reachability...", flush=True)
    out["campaigns"] = qall("SELECT * FROM state.campaigns ORDER BY id")
    out["jobs_dedup"] = qone(f"""
        SELECT
          COUNT(*) AS unique_targets,
          SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_targets,
          SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_targets,
          SUM(CASE WHEN tranco_rank > 0 THEN 1 ELSE 0 END) AS ranked_targets,
          SUM(CASE WHEN tranco_rank = 0 THEN 1 ELSE 0 END) AS cert_discovered_targets
        FROM (
          SELECT target_domain, status, tranco_rank,
                 ROW_NUMBER() OVER (PARTITION BY lower(target_domain) ORDER BY campaign_id DESC, id DESC) AS rn
          FROM state.scan_jobs
          {where_camp}
        )
        WHERE rn = 1
    """)

    print(f"[{time.time()-t0:.1f}s] [2/8] Building deduplicated scalar domain table (zero BLOBs)...", flush=True)
    cur.execute(f"""
        CREATE TEMP TABLE u_domains AS
        SELECT
          id, campaign_id, target_domain, ip_addr, ip_version, tranco_rank, duration_ms,
          has_tls, sslv2, sslv3, tls10, tls11, tls12, tls13, quic_h3,
          pqc_kex_status, pqc_auth_status, pqc_ready, pp_26_4956, cnsa2, pqc_middlebox_intolerant,
          preferred_version, preferred_cipher, preferred_group, server_cipher_order,
          primary_chain_id, primary_cert_id,
          chrome_trusted, chrome_verdict, firefox_trusted, firefox_verdict, trust_divergence,
          sc081_compliant, ocsp_stapled, sct_valid_count, sct_operator_count,
          hsts_status, hsts_max_age, hsts_preload_eligible, redirects_https,
          caa_present, ech_advertised, ech_accepted, server_header, mozilla_level, grade
        FROM (
          SELECT
            id, campaign_id, target_domain, ip_addr, ip_version, tranco_rank, duration_ms,
            has_tls, sslv2, sslv3, tls10, tls11, tls12, tls13, quic_h3,
            pqc_kex_status, pqc_auth_status, pqc_ready, pp_26_4956, cnsa2, pqc_middlebox_intolerant,
            preferred_version, preferred_cipher, preferred_group, server_cipher_order,
            primary_chain_id, primary_cert_id,
            chrome_trusted, chrome_verdict, firefox_trusted, firefox_verdict, trust_divergence,
            sc081_compliant, ocsp_stapled, sct_valid_count, sct_operator_count,
            hsts_status, hsts_max_age, hsts_preload_eligible, redirects_https,
            caa_present, ech_advertised, ech_accepted, server_header, mozilla_level, grade,
            ROW_NUMBER() OVER (
              PARTITION BY target_domain
              ORDER BY has_tls DESC, ip_version ASC, id DESC
            ) AS rn
          FROM scans
          {where_camp}
        )
        WHERE rn = 1
    """)
    cur.execute("CREATE INDEX idx_u_id ON u_domains(id)")
    cur.execute("CREATE INDEX idx_u_tls ON u_domains(has_tls)")
    cur.execute("CREATE INDEX idx_u_cert ON u_domains(primary_cert_id)")

    out["corpus_overview"] = qone("""
        SELECT
          COUNT(*) AS total_unique_domains,
          SUM(CASE WHEN has_tls = 1 THEN 1 ELSE 0 END) AS total_tls_domains,
          ROUND(AVG(CASE WHEN has_tls = 1 THEN duration_ms END), 1) AS avg_tls_duration_ms
        FROM u_domains
    """)

    out["pki_totals"] = {
        "certs": qone("""
            SELECT
              COUNT(*) AS total_certs,
              SUM(CASE WHEN is_ca = 0 THEN 1 ELSE 0 END) AS leaf_certs,
              SUM(CASE WHEN is_ca = 1 THEN 1 ELSE 0 END) AS ca_certs,
              SUM(is_pqc_key) AS pqc_keys,
              SUM(is_pqc_sig) AS pqc_sigs,
              SUM(must_staple) AS must_staple,
              SUM(CASE WHEN zlint_errors_count > 0 AND is_ca = 0 THEN 1 ELSE 0 END) AS zlint_error_leaves
            FROM pki.certificates
        """),
        "chains": qone("SELECT COUNT(*) AS total_chains FROM pki.certificate_chains"),
        "edges": qone("SELECT COUNT(*) AS total_edges FROM pki.cert_edges"),
        "sans": qone("SELECT COUNT(*) AS total_sans FROM pki.cert_sans"),
        "scts": qone("SELECT COUNT(*) AS total_scts, SUM(sig_valid) AS valid_scts FROM pki.cert_scts"),
    }

    print(f"[{time.time()-t0:.1f}s] [3/8] Tier stratification & functional endpoint roles...", flush=True)
    out["tier_stratification"] = qall("""
        SELECT
          CASE
            WHEN tranco_rank BETWEEN 1 AND 100 THEN '1. Tranco 1-100'
            WHEN tranco_rank BETWEEN 101 AND 1000 THEN '2. Tranco 101-1,000'
            WHEN tranco_rank BETWEEN 1001 AND 10000 THEN '3. Tranco 1,001-10,000'
            WHEN tranco_rank BETWEEN 10001 AND 50000 THEN '4. Tranco 10,001-50,000'
            WHEN tranco_rank BETWEEN 50001 AND 100000 THEN '5. Tranco 50,001-100,000'
            WHEN tranco_rank BETWEEN 100001 AND 250000 THEN '6. Tranco 100,001-250,000'
            WHEN tranco_rank BETWEEN 250001 AND 500000 THEN '7. Tranco 250,001-500,000'
            WHEN tranco_rank > 500000 THEN '8. Tranco 500,001-1,000,000'
            ELSE '9. Cert-Discovered SANs'
          END AS tier,
          COUNT(*) AS tls_hosts,
          ROUND(100.0 * AVG(tls13), 2) AS tls13_pct,
          ROUND(100.0 * AVG(tls10 OR tls11), 2) AS legacy_tls10_11_pct,
          ROUND(100.0 * AVG(pqc_ready), 2) AS pqc_pct,
          ROUND(100.0 * AVG(CASE WHEN pqc_kex_status = 'PQC_PURE' THEN 1.0 ELSE 0.0 END), 2) AS pqc_pure_pct,
          ROUND(100.0 * AVG(CASE WHEN pqc_auth_status = 'CLASSICAL_ECDSA_EDDSA' THEN 1.0 ELSE 0.0 END), 2) AS ecdsa_leaf_pct,
          ROUND(100.0 * AVG(quic_h3), 2) AS quic_pct,
          ROUND(100.0 * AVG(ech_advertised), 2) AS ech_pct,
          ROUND(100.0 * AVG(CASE WHEN hsts_max_age > 0 THEN 1.0 ELSE 0.0 END), 2) AS hsts_pct,
          ROUND(100.0 * AVG(hsts_preload_eligible), 2) AS hsts_preload_pct,
          ROUND(100.0 * AVG(caa_present), 2) AS caa_pct,
          ROUND(100.0 * AVG(CASE WHEN chrome_trusted = 1 AND firefox_trusted = 1 THEN 1.0 ELSE 0.0 END), 2) AS both_trusted_pct
        FROM u_domains
        WHERE has_tls = 1
        GROUP BY tier
        ORDER BY tier
    """)

    out["functional_roles"] = qall("""
        SELECT
          role,
          COUNT(*) AS tls_hosts,
          ROUND(100.0 * AVG(pqc_ready), 2) AS pqc_pct,
          ROUND(100.0 * AVG(tls13), 2) AS tls13_pct,
          ROUND(100.0 * AVG(tls10 OR tls11), 2) AS legacy_tls10_11_pct,
          ROUND(100.0 * AVG(CASE WHEN pqc_auth_status = 'CLASSICAL_ECDSA_EDDSA' THEN 1.0 ELSE 0.0 END), 2) AS ecdsa_pct,
          ROUND(100.0 * AVG(quic_h3), 2) AS quic_pct,
          ROUND(100.0 * AVG(ech_advertised), 2) AS ech_pct,
          ROUND(100.0 * AVG(CASE WHEN hsts_max_age > 0 THEN 1.0 ELSE 0.0 END), 2) AS hsts_pct,
          ROUND(100.0 * AVG(CASE WHEN chrome_trusted = 1 AND firefox_trusted = 1 THEN 1.0 ELSE 0.0 END), 2) AS trusted_pct
        FROM (
          SELECT
            *,
            CASE
              WHEN target_domain LIKE 'www.%' OR target_domain LIKE 'www2.%' OR target_domain LIKE 'm.%' THEN 'Web Frontends (www / m)'
              WHEN target_domain LIKE 'api.%' OR target_domain LIKE 'api-%' OR target_domain LIKE 'graphql.%' OR target_domain LIKE 'rest.%' OR target_domain LIKE 'ws.%' OR target_domain LIKE 'wss.%' OR target_domain LIKE 'rpc.%' OR target_domain LIKE 'gateway.%' OR target_domain LIKE 'webhook%' THEN 'API & Microservices (api / ws / gateway)'
              WHEN target_domain LIKE 'cdn.%' OR target_domain LIKE 'cdn-%' OR target_domain LIKE 'static.%' OR target_domain LIKE 'assets.%' OR target_domain LIKE 'media.%' OR target_domain LIKE 'img.%' OR target_domain LIKE 'images.%' OR target_domain LIKE 'files.%' THEN 'CDN & Static Assets (cdn / static / media)'
              WHEN target_domain LIKE 'auth.%' OR target_domain LIKE 'sso.%' OR target_domain LIKE 'login.%' OR target_domain LIKE 'id.%' OR target_domain LIKE 'idp.%' OR target_domain LIKE 'oauth.%' OR target_domain LIKE 'account.%' OR target_domain LIKE 'accounts.%' OR target_domain LIKE 'iam.%' THEN 'Identity & SSO (auth / sso / login / idp)'
              WHEN target_domain LIKE 'admin.%' OR target_domain LIKE 'portal.%' OR target_domain LIKE 'panel.%' OR target_domain LIKE 'cpanel.%' OR target_domain LIKE 'webdisk.%' OR target_domain LIKE 'cpcontacts.%' OR target_domain LIKE 'cpcalendars.%' OR target_domain LIKE 'whm.%' OR target_domain LIKE 'plesk.%' OR target_domain LIKE 'console.%' OR target_domain LIKE 'dashboard.%' OR target_domain LIKE 'manage.%' THEN 'Admin, Portals & Hosting Panels (portal / admin / cpanel)'
              WHEN target_domain LIKE 'dev.%' OR target_domain LIKE 'dev-%' OR target_domain LIKE 'staging.%' OR target_domain LIKE 'stage.%' OR target_domain LIKE 'test.%' OR target_domain LIKE 'uat.%' OR target_domain LIKE 'qa.%' OR target_domain LIKE 'sandbox.%' OR target_domain LIKE 'beta.%' OR target_domain LIKE 'preview.%' THEN 'Dev, Staging & Pre-Prod (dev / staging / uat / beta)'
              WHEN target_domain LIKE 'mail.%' OR target_domain LIKE 'webmail.%' OR target_domain LIKE 'smtp.%' OR target_domain LIKE 'imap.%' OR target_domain LIKE 'pop.%' OR target_domain LIKE 'mx.%' OR target_domain LIKE 'autodiscover.%' OR target_domain LIKE 'owa.%' OR target_domain LIKE 'exchange.%' THEN 'Mail & Groupware (mail / webmail / autodiscover)'
              WHEN target_domain LIKE 'vpn.%' OR target_domain LIKE 'remote.%' OR target_domain LIKE 'citrix.%' OR target_domain LIKE 'ras.%' OR target_domain LIKE 'sslvpn.%' OR target_domain LIKE 'anyconnect.%' OR target_domain LIKE 'fw.%' OR target_domain LIKE 'ztna.%' THEN 'VPN & Remote Access Gateways (vpn / remote / citrix)'
              WHEN (length(target_domain) - length(replace(target_domain, '.', ''))) = 1
                   OR ((length(target_domain) - length(replace(target_domain, '.', ''))) = 2
                       AND (target_domain LIKE '%.co.__' OR target_domain LIKE '%.com.__' OR target_domain LIKE '%.org.__' OR target_domain LIKE '%.net.__' OR target_domain LIKE '%.gov.__' OR target_domain LIKE '%.edu.__' OR target_domain LIKE '%.ac.__')) THEN 'Bare Registered Apex Domains'
              ELSE 'Other Multi-Label Enterprise Subdomains'
            END AS role
          FROM u_domains
          WHERE has_tls = 1
        )
        GROUP BY role
        ORDER BY tls_hosts DESC
    """)

    print(f"[{time.time()-t0:.1f}s] [4/8] Post-Quantum matrix, groups & server platforms...", flush=True)
    out["pqc_matrix"] = qall("""
        SELECT pqc_kex_status, pqc_auth_status, COUNT(*) AS total_hosts
        FROM u_domains WHERE has_tls = 1
        GROUP BY pqc_kex_status, pqc_auth_status
        ORDER BY total_hosts DESC
    """)
    out["groups"] = qall("""
        SELECT group_name, group_id, category, is_pqc, is_hybrid, COUNT(*) AS total_hosts
        FROM (
          SELECT DISTINCT d.id AS scan_id, g.group_name, g.group_id, g.category, g.is_pqc, g.is_hybrid
          FROM u_domains d JOIN scan_groups g ON g.scan_id = d.id WHERE d.has_tls = 1
        )
        GROUP BY group_name, group_id, category, is_pqc, is_hybrid
        ORDER BY total_hosts DESC
    """)
    out["server_platforms"] = qall("""
        SELECT
          CASE
            WHEN server_header = '' THEN '(empty / hidden)'
            WHEN lower(server_header) LIKE 'cloudflare%' THEN 'cloudflare'
            WHEN lower(server_header) LIKE 'nginx%' THEN 'nginx'
            WHEN lower(server_header) LIKE 'apache%' THEN 'apache'
            WHEN lower(server_header) LIKE 'litespeed%' THEN 'litespeed'
            WHEN lower(server_header) LIKE 'openresty%' THEN 'openresty'
            WHEN lower(server_header) LIKE 'microsoft-iis%' THEN 'microsoft-iis'
            WHEN lower(server_header) LIKE 'cloudfront%' THEN 'cloudfront'
            WHEN lower(server_header) LIKE 'amazons3%' THEN 'amazons3'
            WHEN lower(server_header) LIKE 'awselb%' THEN 'awselb'
            WHEN lower(server_header) LIKE 'akamaighost%' OR lower(server_header) LIKE 'akamai%' THEN 'akamai'
            WHEN lower(server_header) LIKE 'vercel%' THEN 'vercel'
            WHEN lower(server_header) LIKE 'varnish%' THEN 'varnish'
            WHEN lower(server_header) LIKE 'caddy%' THEN 'caddy'
            WHEN lower(server_header) LIKE 'bigip%' OR lower(server_header) LIKE 'f5%' THEN 'f5-bigip'
            WHEN lower(server_header) LIKE 'envoy%' OR lower(server_header) LIKE 'istio%' THEN 'envoy/istio'
            WHEN lower(server_header) LIKE 'netlify%' THEN 'netlify'
            WHEN lower(server_header) LIKE 'gws%' OR lower(server_header) LIKE 'esf%' OR lower(server_header) LIKE 'sffe%' OR lower(server_header) LIKE 'golfe2%' OR lower(server_header) LIKE 'ghs%' OR lower(server_header) LIKE 'google frontend%' THEN 'google-edge'
            WHEN lower(server_header) LIKE 'ddos-guard%' THEN 'ddos-guard'
            WHEN lower(server_header) LIKE 'microsoft-azure-application-gateway%' THEN 'azure-app-gateway'
            WHEN lower(server_header) LIKE 'hcdn%' THEN 'hcdn'
            WHEN lower(server_header) LIKE 'cpanel%' THEN 'cpanel'
            WHEN lower(server_header) LIKE 'sucuri%' THEN 'sucuri'
            ELSE lower(substr(server_header, 1, 32))
          END AS platform,
          COUNT(*) AS hosts,
          SUM(pqc_ready) AS pqc_hosts,
          ROUND(100.0 * AVG(pqc_ready), 2) AS pqc_pct,
          SUM(quic_h3) AS quic_hosts,
          SUM(ech_advertised) AS ech_hosts
        FROM u_domains WHERE has_tls = 1
        GROUP BY platform ORDER BY hosts DESC LIMIT 25
    """)

    print(f"[{time.time()-t0:.1f}s] [5/8] Protocols, grades & findings...", flush=True)
    out["grades"] = qall("SELECT grade, COUNT(*) AS total_hosts FROM u_domains WHERE has_tls = 1 GROUP BY grade ORDER BY total_hosts DESC")
    out["top_findings"] = qall("""
        SELECT code, severity, analyzer, COUNT(*) AS total_hosts
        FROM (SELECT DISTINCT d.id AS scan_id, f.code, f.severity, f.analyzer FROM u_domains d JOIN scan_findings f ON f.scan_id = d.id WHERE d.has_tls = 1)
        GROUP BY code, severity, analyzer ORDER BY total_hosts DESC LIMIT 45
    """)

    print(f"[{time.time()-t0:.1f}s] [6/8] WebPKI CAs & SC-081 validity buckets...", flush=True)
    out["issuing_cas"] = qall("""
        SELECT
          CASE
            WHEN c.issuer_org IN ('DigiCert Inc', 'DigiCert, Inc.', 'DigiCert Ireland Limited') THEN 'DigiCert'
            WHEN c.issuer_org IN ('GoDaddy.com', 'GoDaddy.com, Inc.', 'Starfield Technologies', 'Starfield Technologies, Inc.') THEN 'GoDaddy / Starfield'
            WHEN c.issuer_org != '' THEN c.issuer_org
            WHEN c.issuer_cn != '' THEN c.issuer_cn
            ELSE '(self-signed / empty issuer)'
          END AS ca_org,
          SUM(CASE WHEN c.key_alg = 'RSA' THEN 1 ELSE 0 END) AS rsa_hosts,
          SUM(CASE WHEN c.key_alg = 'ECDSA' THEN 1 ELSE 0 END) AS ecdsa_hosts,
          COUNT(*) AS total_hosts
        FROM u_domains d JOIN pki.certificates c ON c.id = d.primary_cert_id
        WHERE d.has_tls = 1 AND d.primary_cert_id > 0
        GROUP BY ca_org ORDER BY total_hosts DESC LIMIT 25
    """)
    out["sc081_buckets"] = qall("""
        SELECT
          CASE
            WHEN c.validity_days <= 47 THEN '1. <= 47 days (2029 SC-081 cap)'
            WHEN c.validity_days BETWEEN 48 AND 90 THEN '2. 48-90 days (ACME standard)'
            WHEN c.validity_days BETWEEN 91 AND 100 THEN '3. 91-100 days (2027 SC-081 cap)'
            WHEN c.validity_days BETWEEN 101 AND 200 THEN '4. 101-200 days (2026 SC-081 cap)'
            WHEN c.validity_days BETWEEN 201 AND 398 THEN '5. 201-398 days (Pre-Mar 2026 / Non-compliant)'
            ELSE '6. > 398 days (Private / Legacy / Appliance)'
          END AS bucket,
          SUM(CASE WHEN d.sc081_compliant = 1 THEN 1 ELSE 0 END) AS compliant_hosts,
          SUM(CASE WHEN d.sc081_compliant = 0 THEN 1 ELSE 0 END) AS non_compliant_hosts,
          SUM(CASE WHEN d.tranco_rank > 0 THEN 1 ELSE 0 END) AS tranco_hosts,
          SUM(CASE WHEN d.tranco_rank = 0 THEN 1 ELSE 0 END) AS cert_san_hosts,
          COUNT(*) AS total_hosts
        FROM u_domains d JOIN pki.certificates c ON c.id = d.primary_cert_id
        WHERE d.has_tls = 1 AND d.primary_cert_id > 0
        GROUP BY bucket ORDER BY bucket
    """)

    print(f"[{time.time()-t0:.1f}s] [7/8] Static CT vs RFC 6962 & Browser Trust verdicts...", flush=True)
    out["ct_logs_top"] = qall("""
        SELECT
          COALESCE(l.description, s.log_description, s.log_id_hex) AS description,
          COALESCE(l.operator, s.log_operator, 'unknown') AS operator,
          COALESCE(l.state, s.log_status, 'unknown') AS state,
          COALESCE(l.is_tiled, 0) AS is_tiled,
          COUNT(*) AS valid_scts
        FROM pki.cert_scts s LEFT JOIN pki.ct_logs l ON l.log_id_hex = s.log_id_hex
        WHERE s.sig_valid = 1
        GROUP BY description, operator, state, is_tiled
        ORDER BY valid_scts DESC LIMIT 25
    """)
    out["ct_tiled_vs_rfc6962"] = qall("""
        SELECT COALESCE(l.is_tiled, 0) AS is_tiled, COUNT(*) AS valid_scts
        FROM pki.cert_scts s LEFT JOIN pki.ct_logs l ON l.log_id_hex = s.log_id_hex
        WHERE s.sig_valid = 1 GROUP BY is_tiled
    """)
    out["browser_verdicts"] = qall("""
        SELECT chrome_verdict, firefox_verdict, COUNT(*) AS total_hosts
        FROM u_domains WHERE has_tls = 1
        GROUP BY chrome_verdict, firefox_verdict ORDER BY total_hosts DESC
    """)

    print(f"[{time.time()-t0:.1f}s] [8/8] Writing JSON output -> {args.out}", flush=True)
    out["elapsed_sec"] = round(time.time() - t0, 2)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
