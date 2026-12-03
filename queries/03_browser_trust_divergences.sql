-- 03_browser_trust_divergences.sql
-- Chrome Root Store vs. Mozilla Firefox (NSS) trust verdict comparison & divergence causes
-- (e.g. AIA-rescued incomplete chains, Must-Staple, distrusted CAs, CT policy failures).
-- Run via: netsecobs query --file queries/03_browser_trust_divergences.sql

SELECT
    s.chrome_verdict,
    s.chrome_trusted,
    s.firefox_verdict,
    s.firefox_trusted,
    s.trust_divergence,
    COUNT(*) AS endpoints,
    ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans WHERE has_tls = 1), 1), 2) AS pct_of_tls
FROM scans s
WHERE s.has_tls = 1
GROUP BY s.chrome_verdict, s.chrome_trusted, s.firefox_verdict, s.firefox_trusted, s.trust_divergence
ORDER BY endpoints DESC;
