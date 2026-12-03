-- 08_duckdb_longitudinal_cookbook.sql
-- Longitudinal multi-shard analytics in DuckDB across monthly SQLite shards + pki.db:
-- Run via: duckdb < queries/08_duckdb_longitudinal_cookbook.sql

INSTALL sqlite;
LOAD sqlite;

ATTACH 'data/pki.db' AS pki (TYPE SQLITE, READ_ONLY);
ATTACH 'data/scans_2026_12.db' AS dec2026 (TYPE SQLITE, READ_ONLY);

SELECT
    strftime(CAST(s.scanned_at AS TIMESTAMP), '%Y-%m') AS scan_month,
    COUNT(*) AS tls_endpoints,
    ROUND(100.0 * SUM(s.tls13) / COUNT(*), 2) AS tls13_pct,
    ROUND(100.0 * SUM(s.pqc_ready) / COUNT(*), 2) AS pqc_mlkem_pct,
    ROUND(100.0 * SUM(s.quic_h3) / COUNT(*), 2) AS quic_h3_pct,
    ROUND(100.0 * SUM(CASE WHEN c.key_alg LIKE '%ECDSA%' THEN 1 ELSE 0 END) / COUNT(*), 2) AS ecdsa_cert_pct
FROM dec2026.scans s
LEFT JOIN pki.certificates c ON c.id = s.primary_cert_id
WHERE s.has_tls = 1
GROUP BY scan_month
ORDER BY scan_month;
