-- 05_ca_market_share_and_ct.sql
-- Issuing Certificate Authority market share, subscriber key types, and embedded SCT counts.
-- Run via: netsecobs query --file queries/05_ca_market_share_and_ct.sql

SELECT
    COALESCE(NULLIF(c.issuer_org, ''), c.issuer_cn, 'Unknown') AS issuer_ca,
    c.key_alg,
    COUNT(*) AS endpoints,
    ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans WHERE primary_cert_id > 0), 1), 2) AS share_pct,
    ROUND(AVG(s.sct_valid_count), 2) AS avg_valid_scts,
    ROUND(AVG(s.sct_operator_count), 2) AS avg_ct_operators
FROM scans s
JOIN pki.certificates c ON c.id = s.primary_cert_id
WHERE s.primary_cert_id > 0
GROUP BY issuer_ca, c.key_alg
ORDER BY endpoints DESC
LIMIT 30;
