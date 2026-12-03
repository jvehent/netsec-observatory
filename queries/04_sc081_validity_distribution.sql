-- 04_sc081_validity_distribution.sql
-- Subscriber certificate validity duration buckets & CA/B Forum SC-081 (<=200d from 2026-03-15) compliance.
-- Run via: netsecobs query --file queries/04_sc081_validity_distribution.sql

SELECT
    CASE
        WHEN c.validity_days <= 47 THEN '1. <= 47d (2029 SC-081)'
        WHEN c.validity_days <= 90 THEN '2. 48..90d (ACME)'
        WHEN c.validity_days <= 100 THEN '3. 91..100d (2027 SC-081)'
        WHEN c.validity_days <= 200 THEN '4. 101..200d (2026 SC-081)'
        WHEN c.validity_days <= 398 THEN '5. 201..398d (Pre-SC-081 / Violating)'
        ELSE '6. > 398d (Excessive / Private)'
    END AS validity_bucket,
    s.sc081_compliant,
    COUNT(*) AS endpoints,
    ROUND(AVG(c.validity_days), 1) AS avg_days
FROM scans s
JOIN pki.certificates c ON c.id = s.primary_cert_id
WHERE s.has_tls = 1
GROUP BY validity_bucket, s.sc081_compliant
ORDER BY validity_bucket ASC;
