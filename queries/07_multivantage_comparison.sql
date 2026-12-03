-- 07_multivantage_comparison.sql
-- Multi-vantage comparison across geographic Raspberry Pi scanners (`all-vantages` campaigns):
-- surfaces domains serving different certificates, TLS versions, or PQC readiness by vantage point.
-- Run via: netsecobs query --file queries/07_multivantage_comparison.sql

SELECT
    target_domain,
    COUNT(DISTINCT vantage_id) AS vantages_observed,
    COUNT(DISTINCT primary_chain_sha256) AS distinct_chains,
    COUNT(DISTINCT pqc_kex_status) AS distinct_pqc_states,
    GROUP_CONCAT(vantage_id || ':' || pqc_kex_status || '(' || preferred_version || ')', ' | ') AS vantage_breakdown
FROM scans
WHERE has_tls = 1
GROUP BY target_domain
HAVING COUNT(DISTINCT vantage_id) > 1
   AND (COUNT(DISTINCT primary_chain_sha256) > 1 OR COUNT(DISTINCT pqc_kex_status) > 1 OR COUNT(DISTINCT preferred_version) > 1)
ORDER BY distinct_pqc_states DESC, distinct_chains DESC
LIMIT 100;
