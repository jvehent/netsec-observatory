-- 01_pqc_adoption_by_rank.sql
-- Post-Quantum Cryptography (ML-KEM / Hybrid / Draft Kyber) adoption across Tranco rank buckets.
-- Run via: netsecobs query --file queries/01_pqc_adoption_by_rank.sql

SELECT
    CASE
        WHEN s.tranco_rank BETWEEN 1 AND 1000 THEN '1. Top 1k'
        WHEN s.tranco_rank BETWEEN 1001 AND 10000 THEN '2. Top 1k-10k'
        WHEN s.tranco_rank BETWEEN 10001 AND 100000 THEN '3. Top 10k-100k'
        WHEN s.tranco_rank > 100000 THEN '4. Top 100k-1M'
        ELSE '5. Unranked'
    END AS rank_tier,
    COUNT(*) AS tls_endpoints,
    SUM(CASE WHEN s.pqc_kex_status = 'PQC_PURE' THEN 1 ELSE 0 END) AS pqc_pure_mlkem,
    SUM(CASE WHEN s.pqc_kex_status = 'PQC_HYBRID_STANDARD' THEN 1 ELSE 0 END) AS pqc_hybrid_fips203,
    SUM(CASE WHEN s.pqc_kex_status = 'PQC_HYBRID_DRAFT' THEN 1 ELSE 0 END) AS pqc_draft_kyber,
    SUM(CASE WHEN s.pqc_kex_status = 'CLASSICAL_ECDHE_ONLY' THEN 1 ELSE 0 END) AS classical_ecdhe_only,
    SUM(CASE WHEN s.pqc_kex_status = 'WEAK_OR_STATIC' THEN 1 ELSE 0 END) AS weak_or_static_kex,
    ROUND(100.0 * SUM(s.pqc_ready) / MAX(COUNT(*), 1), 2) AS pqc_ready_pct,
    SUM(s.pqc_middlebox_intolerant) AS pqc_middlebox_intolerant
FROM scans s
WHERE s.has_tls = 1
GROUP BY rank_tier
ORDER BY rank_tier ASC;
