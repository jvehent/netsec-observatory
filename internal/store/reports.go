package store

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/netguard"
)

// ReportSection holds a titled statistical query result inside a research report.
type ReportSection struct {
	Title   string     `json:"title"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
}

// ReportDocument bundles one or more structured sections for Markdown, CSV, or JSON export.
type ReportDocument struct {
	ReportType string          `json:"report_type"`
	ShardKey   string          `json:"shard_key"`
	CampaignID int64           `json:"campaign_id,omitempty"`
	Sections   []ReportSection `json:"sections"`
}

// FormatReport renders a ReportDocument as "markdown" (default), "csv", or "json".
func FormatReport(doc *ReportDocument, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		b, err := json.MarshalIndent(doc, "", "  ")
		return string(b) + "\n", err
	case "csv":
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		for idx, sec := range doc.Sections {
			if idx > 0 {
				_ = cw.Write([]string{})
			}
			_ = cw.Write([]string{"# " + sec.Title})
			_ = cw.Write(sec.Columns)
			for _, r := range sec.Rows {
				clean := make([]string, len(r))
				for i, cell := range r {
					clean[i] = sanitizeCSVCell(cell)
				}
				_ = cw.Write(clean)
			}
		}
		cw.Flush()
		return buf.String(), cw.Error()
	default:
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# NetSec Observatory Report — `%s`\n\n", doc.ReportType))
		for _, sec := range doc.Sections {
			sb.WriteString(fmt.Sprintf("## %s\n\n", sec.Title))
			sb.WriteString(renderMarkdownTable(sec.Columns, sec.Rows))
			sb.WriteString("\n")
		}
		return sb.String(), nil
	}
}

func renderMarkdownTable(cols []string, rows [][]string) string {
	if len(cols) == 0 {
		return "_(no columns)_\n"
	}
	var sb strings.Builder
	sb.WriteString("| " + strings.Join(cols, " | ") + " |\n")
	seps := make([]string, len(cols))
	for i := range cols {
		seps[i] = "---"
	}
	sb.WriteString("| " + strings.Join(seps, " | ") + " |\n")
	if len(rows) == 0 {
		empty := make([]string, len(cols))
		for i := range empty {
			empty[i] = "-"
		}
		sb.WriteString("| " + strings.Join(empty, " | ") + " |\n")
		return sb.String()
	}
	for _, r := range rows {
		escaped := make([]string, len(cols))
		for i := range cols {
			if i < len(r) {
				cell := netguard.SanitizeTerminal(r[i])
				escaped[i] = strings.ReplaceAll(strings.ReplaceAll(cell, "|", "\\|"), "\n", " ")
			}
		}
		sb.WriteString("| " + strings.Join(escaped, " | ") + " |\n")
	}
	return sb.String()
}

// sanitizeCSVCell strips terminal control characters and prefixes spreadsheet-formula triggers
// ('=', '+', '@', '\t', '\r') on non-numeric untrusted strings to prevent CSV formula injection.
func sanitizeCSVCell(s string) string {
	clean := netguard.SanitizeTerminal(s)
	if len(clean) > 0 {
		switch clean[0] {
		case '=', '+', '@':
			return "'" + clean
		}
	}
	return clean
}

// GenerateReport runs canned statistical queries across `scans_<shardKey>.db` + `pki.db`.
// Supported kinds: `summary`, `pqc`, `protocols`, `ciphers`, `cas`, `trust-divergences`, `sc081`, `hsts`.
func (m *Manager) GenerateReport(ctx context.Context, shardKey string, campaignID int64, kind string) (*ReportDocument, error) {
	norm := strings.ToLower(strings.TrimSpace(kind))
	if norm == "" {
		norm = "summary"
	}

	keys := m.ListShardKeys()
	if shardKey == "" && len(keys) > 0 {
		shardKey = keys[len(keys)-1]
	}

	whereCamp := "1=1"
	var baseArgs []any
	if campaignID > 0 {
		whereCamp = "s.campaign_id = ?"
		baseArgs = append(baseArgs, campaignID)
	}

	doc := &ReportDocument{
		ReportType: norm,
		ShardKey:   shardKey,
		CampaignID: campaignID,
	}

	addSec := func(title, sqlTpl string) error {
		q := strings.ReplaceAll(sqlTpl, "{{WHERE_CAMP}}", whereCamp)
		// Count how many times {{WHERE_CAMP}} was substituted so positional args match!
		cnt := strings.Count(sqlTpl, "{{WHERE_CAMP}}")
		var args []any
		for i := 0; i < cnt; i++ {
			args = append(args, baseArgs...)
		}
		tbl, err := m.ExecuteQuery(ctx, shardKey, q, args...)
		if err != nil {
			return fmt.Errorf("%s: %w", title, err)
		}
		doc.Sections = append(doc.Sections, ReportSection{
			Title:   title,
			Columns: tbl.Columns,
			Rows:    tbl.Rows,
		})
		return nil
	}

	runOverview := func() error {
		return addSec("Executive Scan Overview", `
			SELECT
				COUNT(*) AS total_attempted,
				SUM(CASE WHEN s.has_tls = 1 THEN 1 ELSE 0 END) AS tls_enabled,
				ROUND(100.0 * SUM(CASE WHEN s.has_tls = 1 THEN 1 ELSE 0 END) / MAX(COUNT(*), 1), 2) AS tls_pct,
				SUM(CASE WHEN s.tls13 = 1 THEN 1 ELSE 0 END) AS tls13_hosts,
				SUM(CASE WHEN s.pqc_ready = 1 THEN 1 ELSE 0 END) AS pqc_ready_hosts,
				SUM(CASE WHEN s.quic_h3 = 1 THEN 1 ELSE 0 END) AS quic_h3_hosts,
				SUM(CASE WHEN s.ech_advertised = 1 THEN 1 ELSE 0 END) AS ech_dns_hosts,
				SUM(CASE WHEN s.chrome_trusted = 1 AND s.firefox_trusted = 1 THEN 1 ELSE 0 END) AS trusted_both_browsers
			FROM scans s
			WHERE {{WHERE_CAMP}}
		`)
	}

	runPQC := func() error {
		if err := addSec("Post-Quantum Key Establishment Status (PP-26-4956)", `
			SELECT
				COALESCE(NULLIF(s.pqc_kex_status, ''), 'NO_TLS') AS pqc_kex_status,
				COUNT(*) AS endpoints,
				ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans s WHERE {{WHERE_CAMP}} AND s.has_tls = 1), 1), 2) AS pct_of_tls_hosts
			FROM scans s
			WHERE {{WHERE_CAMP}} AND s.has_tls = 1
			GROUP BY pqc_kex_status
			ORDER BY endpoints DESC
		`); err != nil {
			return err
		}
		if err := addSec("Post-Quantum Adoption by Tranco Rank Tier", `
			SELECT
				CASE
					WHEN s.tranco_rank BETWEEN 1 AND 1000 THEN '1. Top 1k'
					WHEN s.tranco_rank BETWEEN 1001 AND 10000 THEN '2. Top 1k-10k'
					WHEN s.tranco_rank BETWEEN 10001 AND 100000 THEN '3. Top 10k-100k'
					WHEN s.tranco_rank > 100000 THEN '4. Top 100k-1M'
					ELSE '5. Unranked'
				END AS rank_bucket,
				COUNT(*) AS tls_hosts,
				SUM(s.pqc_ready) AS pqc_mlkem_ready,
				ROUND(100.0 * SUM(s.pqc_ready) / MAX(COUNT(*), 1), 2) AS pqc_ready_pct,
				SUM(s.pqc_middlebox_intolerant) AS middlebox_intolerant,
				SUM(CASE WHEN s.pqc_auth_status = 'CLASSICAL_ECDSA_EDDSA' THEN 1 ELSE 0 END) AS ecdsa_leaf_certs
			FROM scans s
			WHERE {{WHERE_CAMP}} AND s.has_tls = 1
			GROUP BY rank_bucket
			ORDER BY rank_bucket ASC
		`); err != nil {
			return err
		}
		return addSec("Negotiated & Supported PQC / Classical Key Exchange Groups", `
			SELECT
				g.group_name,
				g.category,
				g.is_pqc,
				COUNT(DISTINCT g.scan_id) AS supporting_hosts
			FROM scan_groups g
			JOIN scans s ON s.id = g.scan_id
			WHERE {{WHERE_CAMP}}
			GROUP BY g.group_name, g.category, g.is_pqc
			ORDER BY supporting_hosts DESC
			LIMIT 20
		`)
	}

	runProtocols := func() error {
		if err := addSec("SSL/TLS Protocol, QUIC/HTTP/3 & ECH Adoption", `
			SELECT
				SUM(s.sslv2) AS sslv2,
				SUM(s.sslv3) AS sslv3,
				SUM(s.tls10) AS tls10,
				SUM(s.tls11) AS tls11,
				SUM(s.tls12) AS tls12,
				SUM(s.tls13) AS tls13,
				SUM(s.quic_h3) AS quic_h3,
				SUM(s.ech_advertised) AS ech_advertised,
				SUM(s.ech_accepted) AS ech_accepted
			FROM scans s
			WHERE {{WHERE_CAMP}} AND s.has_tls = 1
		`); err != nil {
			return err
		}
		return addSec("Mozilla Server Side TLS v5.7 Compliance & Overall Grades", `
			SELECT
				s.mozilla_level,
				s.grade,
				COUNT(*) AS hosts,
				ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans s WHERE {{WHERE_CAMP}} AND s.has_tls = 1), 1), 2) AS pct_of_tls
			FROM scans s
			WHERE {{WHERE_CAMP}} AND s.has_tls = 1
			GROUP BY s.mozilla_level, s.grade
			ORDER BY hosts DESC
		`)
	}

	runCiphers := func() error {
		if err := addSec("Top 25 Preferred Cipher Suites", `
			SELECT
				s.preferred_cipher,
				s.preferred_version,
				COUNT(*) AS hosts,
				ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans s WHERE {{WHERE_CAMP}} AND s.has_tls = 1), 1), 2) AS pct_of_tls
			FROM scans s
			WHERE {{WHERE_CAMP}} AND s.has_tls = 1 AND s.preferred_cipher != ''
			GROUP BY s.preferred_cipher, s.preferred_version
			ORDER BY hosts DESC
			LIMIT 25
		`); err != nil {
			return err
		}
		return addSec("Cipher Suite Symmetric & Key-Exchange Prevalence", `
			SELECT
				sc.kex_type,
				sc.enc_alg,
				sc.pfs,
				COUNT(DISTINCT sc.scan_id) AS supporting_hosts
			FROM scan_ciphers sc
			JOIN scans s ON s.id = sc.scan_id
			WHERE {{WHERE_CAMP}}
			GROUP BY sc.kex_type, sc.enc_alg, sc.pfs
			ORDER BY supporting_hosts DESC
			LIMIT 25
		`)
	}

	runCAs := func() error {
		if err := addSec("Certificate Authority Market Share (Leaf Issuers)", `
			SELECT
				COALESCE(NULLIF(c.issuer_org, ''), c.issuer_cn, 'Unknown') AS ca_organization,
				c.key_alg AS leaf_key_alg,
				COUNT(*) AS tls_endpoints,
				ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans s WHERE {{WHERE_CAMP}} AND s.primary_cert_id > 0), 1), 2) AS market_share_pct
			FROM scans s
			JOIN pki.certificates c ON c.id = s.primary_cert_id
			WHERE {{WHERE_CAMP}} AND s.primary_cert_id > 0
			GROUP BY ca_organization, leaf_key_alg
			ORDER BY tls_endpoints DESC
			LIMIT 25
		`); err != nil {
			return err
		}
		return addSec("Certificate Transparency Log Operator Share", `
			SELECT
				COALESCE(NULLIF(cs.log_operator, ''), 'Unknown Log') AS ct_operator,
				cs.log_status,
				COUNT(*) AS verified_scts
			FROM pki.cert_scts cs
			WHERE cs.sig_valid = 1
			GROUP BY ct_operator, cs.log_status
			ORDER BY verified_scts DESC
			LIMIT 20
		`)
	}

	runTrust := func() error {
		return addSec("Chrome vs. Mozilla Firefox Trust Verdicts & Divergences", `
			SELECT
				s.chrome_verdict,
				s.firefox_verdict,
				s.trust_divergence,
				COUNT(*) AS hosts,
				ROUND(100.0 * COUNT(*) / MAX((SELECT COUNT(*) FROM scans s WHERE {{WHERE_CAMP}} AND s.has_tls = 1), 1), 2) AS pct_of_tls
			FROM scans s
			WHERE {{WHERE_CAMP}} AND s.has_tls = 1
			GROUP BY s.chrome_verdict, s.firefox_verdict, s.trust_divergence
			ORDER BY hosts DESC
		`)
	}

	runSC081 := func() error {
		return addSec("Subscriber Certificate Validity Distribution & CA/B Forum SC-081 Compliance", `
			SELECT
				CASE
					WHEN c.validity_days <= 47 THEN '1. <= 47 days (2029 SC-081 ready)'
					WHEN c.validity_days <= 90 THEN '2. 48..90 days (ACME standard)'
					WHEN c.validity_days <= 100 THEN '3. 91..100 days (2027 SC-081 cap)'
					WHEN c.validity_days <= 200 THEN '4. 101..200 days (2026 SC-081 cap)'
					WHEN c.validity_days <= 398 THEN '5. 201..398 days (exceeds Mar 2026 SC-081)'
					ELSE '6. > 398 days (legacy/private/excessive)'
				END AS validity_bucket,
				s.sc081_compliant,
				COUNT(*) AS endpoints
			FROM scans s
			JOIN pki.certificates c ON c.id = s.primary_cert_id
			WHERE {{WHERE_CAMP}} AND s.primary_cert_id > 0
			GROUP BY validity_bucket, s.sc081_compliant
			ORDER BY validity_bucket ASC
		`)
	}

	runHSTS := func() error {
		return addSec("HSTS, Preload Eligibility, Redirect Hygiene & CAA Policy", `
			SELECT
				COALESCE(NULLIF(s.hsts_status, ''), 'missing') AS hsts_status,
				s.hsts_preload_eligible,
				s.redirects_https,
				s.caa_present,
				COUNT(*) AS endpoints
			FROM scans s
			WHERE {{WHERE_CAMP}} AND s.has_tls = 1
			GROUP BY hsts_status, s.hsts_preload_eligible, s.redirects_https, s.caa_present
			ORDER BY endpoints DESC
		`)
	}

	switch norm {
	case "summary":
		for _, fn := range []func() error{runOverview, runPQC, runProtocols, runCiphers, runCAs, runTrust, runSC081, runHSTS} {
			if err := fn(); err != nil {
				return nil, err
			}
		}
	case "pqc":
		if err := runPQC(); err != nil {
			return nil, err
		}
	case "protocols":
		if err := runProtocols(); err != nil {
			return nil, err
		}
	case "ciphers":
		if err := runCiphers(); err != nil {
			return nil, err
		}
	case "cas":
		if err := runCAs(); err != nil {
			return nil, err
		}
	case "trust-divergences", "trust":
		if err := runTrust(); err != nil {
			return nil, err
		}
	case "sc081":
		if err := runSC081(); err != nil {
			return nil, err
		}
	case "hsts":
		if err := runHSTS(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown report kind %q (supported: summary, pqc, protocols, ciphers, cas, trust-divergences, sc081, hsts)", kind)
	}

	return doc, nil
}
