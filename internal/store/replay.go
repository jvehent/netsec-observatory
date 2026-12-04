package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/analyzer"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/trustsim"
)

// ReplayOptions configures offline chain re-parsing and analyzer re-evaluation (`netsecobs replay`).
type ReplayOptions struct {
	ReparseChains bool
	RunZLint      bool
	Since         time.Time
	ShardKey      string // Optional specific shard `YYYY_MM`
}

// ReplayResult summarizes offline replay throughput and updated counts.
type ReplayResult struct {
	ReparsedChains int     `json:"reparsed_chains"`
	ReplayedScans  int     `json:"replayed_scans"`
	DurationMs     int64   `json:"duration_ms"`
	ScansPerSec    float64 `json:"scans_per_sec"`
}

// Replay re-parses stored verbatim raw certificate chains (`raw_chain_pem` / `raw_wire_cert_msg`) in `pki.db`
// and re-evaluates browser trust + Milestone 4 security analyzers across stored scans without network traffic.
func (m *Manager) Replay(ctx context.Context, opts ReplayOptions) (*ReplayResult, error) {
	start := time.Now()
	res := &ReplayResult{}

	offlineSim, err := trustsim.NewSimulator(trustsim.Options{
		Refs:            m.refs,
		RunZLint:        opts.RunZLint,
		EnableChromeAIA: false, // Purely offline deterministic replay!
	})
	if err != nil {
		return nil, err
	}

	// Pre-parsed chain cache by ChainSHA256 so shared chains across thousands of scans parse once!
	type parsedChainEntry struct {
		rawChain model.RawCertChain
		baseCA   model.ChainAnalysis
	}
	parsedChains := make(map[string]parsedChainEntry)

	// Step 1: Load (and optionally re-parse & update in pki.db) all verbatim raw chains
	cRows, err := m.pkiDB.reader.QueryContext(ctx, `
		SELECT id, chain_sha256, raw_chain_pem, raw_wire_cert_msg
		FROM certificate_chains
	`)
	if err != nil {
		return nil, err
	}
	type rawChainRow struct {
		id      int64
		sha     string
		pemStr  string
		wireMsg []byte
	}
	var chainRows []rawChainRow
	for cRows.Next() {
		var r rawChainRow
		if err := cRows.Scan(&r.id, &r.sha, &r.pemStr, &r.wireMsg); err != nil {
			cRows.Close()
			return nil, err
		}
		chainRows = append(chainRows, r)
	}
	cRows.Close()

	if opts.ReparseChains && len(chainRows) > 0 {
		m.pkiWriteMu.Lock()
		tx, err := m.pkiDB.writer.Begin()
		if err != nil {
			m.pkiWriteMu.Unlock()
			return nil, err
		}
		certUpd, err := tx.Prepare(`
			UPDATE certificates
			SET subject_cn = ?, subject_org = ?, subject_dn = ?,
			    issuer_cn = ?, issuer_org = ?, issuer_dn = ?,
			    validity_days = ?, key_alg = ?, key_bits = ?, curve_or_param = ?,
			    is_pqc_key = ?, sig_alg = ?, is_pqc_sig = ?,
			    validation_type = ?, must_staple = ?, sct_embedded_count = ?,
			    zlint_errors_count = ?, zlint_warnings_count = ?, parsed_json = ?
			WHERE sha256 = ?
		`)
		if err != nil {
			_ = tx.Rollback()
			m.pkiWriteMu.Unlock()
			return nil, err
		}
		chainUpd, err := tx.Prepare(`UPDATE certificate_chains SET wire_anomalies_json = ? WHERE id = ?`)
		if err != nil {
			certUpd.Close()
			_ = tx.Rollback()
			m.pkiWriteMu.Unlock()
			return nil, err
		}

		for _, r := range chainRows {
			ders := decodePEMCerts([]byte(r.pemStr))
			rawCh := model.RawCertChain{
				ChainSHA256:    r.sha,
				CertsDER:       ders,
				RawChainPEM:    r.pemStr,
				RawWireCertMsg: r.wireMsg,
			}
			ca := offlineSim.EvaluateChain(ctx, rawCh, "")
			parsedChains[r.sha] = parsedChainEntry{rawChain: rawCh, baseCA: ca}

			anomJSON, _ := json.Marshal(ca.WireOrderAnomalies)
			_, _ = chainUpd.Exec(string(anomJSON), r.id)

			for _, pc := range ca.Certificates {
				pJSON, _ := json.Marshal(pc)
				zErrs, zWarns := 0, 0
				if pc.ZLint != nil {
					zErrs = pc.ZLint.ErrorsCount + pc.ZLint.FatalsCount
					zWarns = pc.ZLint.WarningsCount
				}
				_, _ = certUpd.Exec(
					pc.SubjectCN, strings.Join(pc.SubjectOrg, ", "), pc.SubjectDN,
					pc.IssuerCN, strings.Join(pc.IssuerOrg, ", "), pc.IssuerDN,
					pc.ValidityDays, pc.KeyAlgorithm, pc.KeyBits, pc.CurveOrParam,
					boolInt(pc.IsPQCKey), pc.SignatureAlgorithm, boolInt(pc.IsPQCSignature),
					pc.ValidationType, boolInt(pc.MustStaple), len(pc.EmbeddedSCTs),
					zErrs, zWarns, string(pJSON),
					pc.SHA256Fingerprint,
				)
			}
			res.ReparsedChains++
		}
		chainUpd.Close()
		certUpd.Close()
		if err := tx.Commit(); err != nil {
			m.pkiWriteMu.Unlock()
			return nil, err
		}
		m.pkiWriteMu.Unlock()
	} else {
		for _, r := range chainRows {
			ders := decodePEMCerts([]byte(r.pemStr))
			rawCh := model.RawCertChain{
				ChainSHA256:    r.sha,
				CertsDER:       ders,
				RawChainPEM:    r.pemStr,
				RawWireCertMsg: r.wireMsg,
			}
			parsedChains[r.sha] = parsedChainEntry{
				rawChain: rawCh,
				baseCA:   offlineSim.EvaluateChain(ctx, rawCh, ""),
			}
		}
	}

	// Step 2: Replay scans across monthly shards
	shardKeys := m.ListShardKeys()
	if opts.ShardKey != "" {
		shardKeys = []string{opts.ShardKey}
	}
	sinceStr := ""
	if !opts.Since.IsZero() {
		sinceStr = opts.Since.UTC().Format(time.RFC3339)
	}

	for _, key := range shardKeys {
		_, sp, err := m.GetOrCreateShardByKey(key)
		if err != nil {
			return nil, err
		}
		query := `SELECT id, target_domain, raw_observation_zstd FROM scans WHERE raw_observation_zstd IS NOT NULL`
		var args []any
		if sinceStr != "" {
			query += ` AND scanned_at >= ?`
			args = append(args, sinceStr)
		}

		sRows, err := sp.reader.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}

		type pendingUpdate struct {
			scanID   int64
			row      scanRowSummary
			findings []model.AnalysisFinding
		}

		const flushChunk = 1000
		var batch []pendingUpdate

		flushUpdates := func(updates []pendingUpdate) error {
			if len(updates) == 0 {
				return nil
			}
			m.shardWriteMu.Lock()
			defer m.shardWriteMu.Unlock()

			tx, err := sp.writer.Begin()
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()

			updScan, err := tx.Prepare(`
				UPDATE scans
				SET pqc_kex_status = ?, pqc_auth_status = ?, pqc_ready = ?, pp_26_4956 = ?, cnsa2 = ?, pqc_middlebox_intolerant = ?,
				    chrome_trusted = ?, chrome_verdict = ?, firefox_trusted = ?, firefox_verdict = ?, trust_divergence = ?, sc081_compliant = ?,
				    sct_valid_count = ?, sct_operator_count = ?,
				    hsts_status = ?, hsts_max_age = ?, hsts_preload_eligible = ?,
				    mozilla_level = ?, grade = ?, analyzer_versions_json = ?
				WHERE id = ?
			`)
			if err != nil {
				return err
			}
			defer updScan.Close()

			delFind, err := tx.Prepare(`DELETE FROM scan_findings WHERE scan_id = ?`)
			if err != nil {
				return err
			}
			defer delFind.Close()

			insFind, err := tx.Prepare(`INSERT INTO scan_findings(scan_id, analyzer, severity, code, summary) VALUES (?, ?, ?, ?, ?)`)
			if err != nil {
				return err
			}
			defer insFind.Close()

			for _, u := range updates {
				r := u.row
				if _, err := updScan.Exec(
					r.pqcKex, r.pqcAuth, r.pqcReady, r.pp264956, r.cnsa2, r.pqcIntol,
					r.chromeTrusted, r.chromeVerdict, r.firefoxTrusted, r.firefoxVerdict, r.trustDiv, r.sc081OK,
					r.sctValid, r.sctOps,
					r.hstsStatus, r.hstsMaxAge, r.hstsPreloadOK,
					r.mozillaLevel, r.grade, r.versionsJSON,
					u.scanID,
				); err != nil {
					return err
				}
				if _, err := delFind.Exec(u.scanID); err != nil {
					return err
				}
				for _, f := range u.findings {
					if _, err := insFind.Exec(u.scanID, f.Analyzer, string(f.Severity), f.Code, f.Summary); err != nil {
						return err
					}
				}
			}
			return tx.Commit()
		}

		for sRows.Next() {
			var scanID int64
			var domain string
			var zstdBytes []byte
			if err := sRows.Scan(&scanID, &domain, &zstdBytes); err != nil {
				sRows.Close()
				return nil, err
			}
			if len(zstdBytes) == 0 {
				continue
			}
			rawJSON, err := m.DecompressZstd(zstdBytes)
			if err != nil {
				continue
			}
			var obs model.RawScanObservation
			if err := json.Unmarshal(rawJSON, &obs); err != nil {
				continue
			}

			// Reconstruct ChainAnalyses quickly using cached parsed chains + fast SAN hostname check!
			obs.ChainAnalyses = obs.ChainAnalyses[:0]
			for _, rch := range obs.ObservedRawChains {
				if cached, ok := parsedChains[rch.ChainSHA256]; ok && len(rch.RawSCTExtension) == 0 && len(rch.RawOCSPStaple) == 0 {
					caCopy := cached.baseCA
					caCopy.Persona = rch.Persona
					caCopy.HostnameEvaluated = domain
					if domain != "" && len(caCopy.Certificates) > 0 {
						leafSANOK := checkHostnameAgainstParsedLeaf(caCopy.Certificates[0], domain)
						if !leafSANOK {
							caCopy.Chrome.Trusted = false
							caCopy.Chrome.Status = model.TrustStatusNameMismatch
							caCopy.Firefox.Trusted = false
							caCopy.Firefox.Status = model.TrustStatusNameMismatch
						}
					}
					obs.ChainAnalyses = append(obs.ChainAnalyses, caCopy)
				} else {
					obs.ChainAnalyses = append(obs.ChainAnalyses, offlineSim.EvaluateChain(ctx, rch, domain))
				}
			}

			obs.Analysis = analyzer.Evaluate(&obs, m.refs)
			dummyItem := SubmittedItem{Domain: domain, Observation: &obs}
			summary := extractScanRowSummary(&dummyItem, &obs, m, obs.ScannedAt.UTC().Format(time.RFC3339))
			batch = append(batch, pendingUpdate{
				scanID:   scanID,
				row:      summary,
				findings: obs.Analysis.Findings,
			})
			res.ReplayedScans++

			if len(batch) >= flushChunk {
				if err := flushUpdates(batch); err != nil {
					sRows.Close()
					return nil, err
				}
				batch = batch[:0]
			}
		}
		sRows.Close()
		if err := flushUpdates(batch); err != nil {
			return nil, err
		}
	}

	res.DurationMs = time.Since(start).Milliseconds()
	if res.DurationMs > 0 {
		res.ScansPerSec = float64(res.ReplayedScans) / (float64(res.DurationMs) / 1000.0)
	}
	return res, nil
}

func checkHostnameAgainstParsedLeaf(leaf model.ParsedCertificate, host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if len(leaf.SANDNSNames) == 0 && len(leaf.SANIPAddresses) == 0 {
		return false
	}
	for _, ipStr := range leaf.SANIPAddresses {
		if ipStr == h {
			return true
		}
	}
	for _, pat := range leaf.SANDNSNames {
		p := strings.ToLower(strings.TrimSuffix(pat, "."))
		if p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) {
				left := strings.TrimSuffix(h, suffix)
				if left != "" && !strings.Contains(left, ".") {
					return true
				}
			}
		}
	}
	return false
}
