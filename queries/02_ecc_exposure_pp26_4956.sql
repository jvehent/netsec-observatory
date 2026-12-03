-- 02_ecc_exposure_pp26_4956.sql
-- Classical Elliptic Curve Cryptography (ECDHE-only KEX + ECDSA/EdDSA subscriber certs) exposure
-- per NSA CSA PP-26-4956 (Dec 2026 Immediate Actions Push Toward PQC).
-- Run via: netsecobs query --file queries/02_ecc_exposure_pp26_4956.sql

SELECT
    s.pqc_kex_status,
    s.pqc_auth_status,
    c.key_alg AS leaf_key_alg,
    c.key_bits AS leaf_key_bits,
    COUNT(*) AS endpoints,
    ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans WHERE has_tls = 1), 1), 2) AS pct_of_tls
FROM scans s
LEFT JOIN pki.certificates c ON c.id = s.primary_cert_id
WHERE s.has_tls = 1
GROUP BY s.pqc_kex_status, s.pqc_auth_status, c.key_alg, c.key_bits
ORDER BY endpoints DESC;
