-- 06_protocols_ciphers_quic_ech_hsts.sql
-- Macro adoption of SSLv2..TLSv1.3, QUIC/HTTP/3, Encrypted ClientHello (ECH), CAA, and HSTS Preload readiness.
-- Run via: netsecobs query --file queries/06_protocols_ciphers_quic_ech_hsts.sql

SELECT
    COUNT(*) AS tls_endpoints,
    SUM(sslv2) AS sslv2_drown,
    SUM(sslv3) AS sslv3_poodle,
    SUM(tls10) AS tls10_deprecated,
    SUM(tls11) AS tls11_deprecated,
    SUM(tls12) AS tls12_supported,
    SUM(tls13) AS tls13_supported,
    SUM(quic_h3) AS quic_http3_supported,
    SUM(ech_advertised) AS ech_dns_advertised,
    SUM(ech_accepted) AS ech_handshake_accepted,
    SUM(caa_present) AS dns_caa_present,
    SUM(CASE WHEN hsts_status != 'missing' AND hsts_status != '' THEN 1 ELSE 0 END) AS hsts_present,
    SUM(hsts_preload_eligible) AS hsts_preload_ready
FROM scans
WHERE has_tls = 1;
