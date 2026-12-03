package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/model"
)

type indexedShardItem struct {
	reqIdx int
	item   *SubmittedItem
	scanID int64
}

func (m *Manager) persistScansShardBatch(sp *sqlitePair, items []*indexedShardItem, nowStr string) error {
	m.shardWriteMu.Lock()
	defer m.shardWriteMu.Unlock()

	tx, err := sp.writer.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	scanStmt, err := tx.Prepare(`
		INSERT INTO scans (
			scanned_at, campaign_id, job_id, vantage_id, target_domain, target_port,
			ip_addr, ip_version, target_asn, tranco_rank, duration_ms, scan_error,
			has_tls, sslv2, sslv3, tls10, tls11, tls12, tls13, quic_h3,
			pqc_kex_status, pqc_auth_status, pqc_ready, pp_26_4956, cnsa2, pqc_middlebox_intolerant,
			preferred_version, preferred_cipher, preferred_group, server_cipher_order,
			primary_chain_id, primary_chain_sha256, primary_cert_id, primary_cert_sha256,
			chrome_trusted, chrome_verdict, firefox_trusted, firefox_verdict, trust_divergence, sc081_compliant,
			ocsp_stapled, sct_valid_count, sct_operator_count,
			hsts_status, hsts_max_age, hsts_preload_eligible, redirects_https,
			caa_present, ech_advertised, ech_accepted, server_header,
			mozilla_level, grade, analyzer_versions_json, raw_observation_zstd
		) VALUES (
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?, ?, ?, ?,
			?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?, ?
		)
	`)
	if err != nil {
		return err
	}
	defer scanStmt.Close()

	cipherStmt, err := tx.Prepare(`
		INSERT INTO scan_ciphers(scan_id, priority, protocol_mask, iana_id, cipher_name, kex_type, enc_alg, enc_bits, pfs, group_or_dh)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer cipherStmt.Close()

	groupStmt, err := tx.Prepare(`
		INSERT INTO scan_groups(scan_id, priority, group_id, group_name, category, is_pqc, is_hybrid, hrr_required)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer groupStmt.Close()

	chainLinkStmt, err := tx.Prepare(`
		INSERT INTO scan_chains(scan_id, transport, persona, chain_id, chain_sha256, leaf_cert_id, raw_ocsp_staple, raw_sct_tls_ext, chrome_verdict, firefox_verdict, validation_details_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer chainLinkStmt.Close()

	findingStmt, err := tx.Prepare(`
		INSERT INTO scan_findings(scan_id, analyzer, severity, code, summary)
		VALUES (?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer findingStmt.Close()

	for _, ii := range items {
		it := ii.item
		obs := it.Observation
		row := extractScanRowSummary(it, obs, m, nowStr)

		var rawZstd []byte
		if obs != nil {
			// Compress a clean copy without redundant derived ChainAnalyses/Analysis bloat?
			// Keeping full RawScanObservation JSON compressed is ~1.5-3 KB with Zstd!
			if rawJSON, mErr := json.Marshal(obs); mErr == nil {
				rawZstd = m.CompressZstd(rawJSON)
			}
		}

		res, err := scanStmt.Exec(
			row.scannedAt, it.CampaignID, it.JobID, it.VantageID, row.domain, row.port,
			row.ipAddr, row.ipVer, 0, it.TrancoRank, row.durationMs, row.scanErr,
			row.hasTLS, row.sslv2, row.sslv3, row.tls10, row.tls11, row.tls12, row.tls13, row.quicH3,
			row.pqcKex, row.pqcAuth, row.pqcReady, row.pp264956, row.cnsa2, row.pqcIntol,
			row.prefVer, row.prefCipher, row.prefGroup, row.cipherOrder,
			row.primaryChainID, row.primaryChainSHA, row.primaryCertID, row.primaryCertSHA,
			row.chromeTrusted, row.chromeVerdict, row.firefoxTrusted, row.firefoxVerdict, row.trustDiv, row.sc081OK,
			row.ocspStapled, row.sctValid, row.sctOps,
			row.hstsStatus, row.hstsMaxAge, row.hstsPreloadOK, row.redirectsHTTPS,
			row.caaPresent, row.echAdv, row.echAcc, row.serverHeader,
			row.mozillaLevel, row.grade, row.versionsJSON, rawZstd,
		)
		if err != nil {
			return err
		}
		scanID, err := res.LastInsertId()
		if err != nil {
			return err
		}
		ii.scanID = scanID

		if obs == nil {
			continue
		}

		// Primary endpoint ciphers & groups
		if len(obs.Endpoints) > 0 && obs.Endpoints[0].WireProbe != nil {
			wp := obs.Endpoints[0].WireProbe
			for _, c := range wp.Ciphers {
				var pStrs []string
				for _, p := range c.Protocols {
					pStrs = append(pStrs, p.String())
				}
				name := c.OpenSSLName
				if name == "" || (len(c.Protocols) > 0 && c.Protocols[len(c.Protocols)-1] == model.VersionTLS13) {
					name = c.IANAName
				}
				grp := c.NegotiatedGroup
				if grp == "" && c.DHE != nil {
					grp = fmt.Sprintf("dh-%d", c.DHE.PrimeBits)
				}
				if _, err := cipherStmt.Exec(
					scanID, c.Priority, strings.Join(pStrs, ","), c.ID, name,
					c.Kex, c.Enc, c.EncBits, boolInt(c.PFS), grp,
				); err != nil {
					return err
				}
			}
			for _, g := range wp.SupportedGroups {
				if _, err := groupStmt.Exec(
					scanID, g.Priority, g.GroupID, g.Name, g.Category,
					boolInt(g.IsPQC), boolInt(g.IsHybrid), boolInt(g.HelloRetryNeeded),
				); err != nil {
					return err
				}
			}
		}

		// Scan -> Chain links
		caBySHA := make(map[string]*model.ChainAnalysis, len(obs.ChainAnalyses))
		for k := range obs.ChainAnalyses {
			ca := &obs.ChainAnalyses[k]
			caBySHA[ca.ChainSHA256] = ca
		}
		m.cacheMu.RLock()
		for _, rch := range obs.ObservedRawChains {
			meta := m.chainMetaBySHA[rch.ChainSHA256]
			ca := caBySHA[rch.ChainSHA256]
			cVerd, fVerd, valJSON := "", "", ""
			if ca != nil {
				cVerd = string(ca.Chrome.Status)
				fVerd = string(ca.Firefox.Status)
				b, _ := json.Marshal(struct {
					Chrome  model.BrowserTrustVerdict `json:"chrome"`
					Firefox model.BrowserTrustVerdict `json:"firefox"`
				}{Chrome: ca.Chrome, Firefox: ca.Firefox})
				valJSON = string(b)
			}
			transport := "tcp"
			if rch.Persona == "quic" {
				transport = "quic"
			}
			persona := rch.Persona
			if persona == "" {
				persona = rch.SourceProtocol.String()
			}
			if _, err := chainLinkStmt.Exec(
				scanID, transport, persona, meta.id, rch.ChainSHA256, meta.leafCertID,
				rch.RawOCSPStaple, rch.RawSCTExtension, cVerd, fVerd, valJSON,
			); err != nil {
				m.cacheMu.RUnlock()
				return err
			}
		}
		m.cacheMu.RUnlock()

		// Findings
		if obs.Analysis != nil {
			for _, f := range obs.Analysis.Findings {
				if _, err := findingStmt.Exec(scanID, f.Analyzer, string(f.Severity), f.Code, f.Summary); err != nil {
					return err
				}
			}
		}
	}

	return tx.Commit()
}

type scanRowSummary struct {
	scannedAt       string
	domain          string
	port            int
	ipAddr          string
	ipVer           int
	durationMs      int64
	scanErr         string
	hasTLS          int
	sslv2           int
	sslv3           int
	tls10           int
	tls11           int
	tls12           int
	tls13           int
	quicH3          int
	pqcKex          string
	pqcAuth         string
	pqcReady        int
	pp264956        int
	cnsa2           int
	pqcIntol        int
	prefVer         string
	prefCipher      string
	prefGroup       string
	cipherOrder     string
	primaryChainID  int64
	primaryChainSHA string
	primaryCertID   int64
	primaryCertSHA  string
	chromeTrusted   int
	chromeVerdict   string
	firefoxTrusted  int
	firefoxVerdict  string
	trustDiv        int
	sc081OK         int
	ocspStapled     int
	sctValid        int
	sctOps          int
	hstsStatus      string
	hstsMaxAge      int64
	hstsPreloadOK   int
	redirectsHTTPS  int
	caaPresent      int
	echAdv          int
	echAcc          int
	serverHeader    string
	mozillaLevel    string
	grade           string
	versionsJSON    string
}

func extractScanRowSummary(it *SubmittedItem, obs *model.RawScanObservation, m *Manager, fallbackNow string) scanRowSummary {
	r := scanRowSummary{
		scannedAt: fallbackNow,
		domain:    it.Domain,
		port:      it.Port,
		scanErr:   it.ScanError,
		sc081OK:   1,
	}
	if r.port <= 0 {
		r.port = 443
	}
	if obs == nil {
		r.grade = "F"
		return r
	}
	if !obs.ScannedAt.IsZero() {
		r.scannedAt = obs.ScannedAt.UTC().Format(time.RFC3339)
	}
	if obs.Hostname != "" {
		r.domain = obs.Hostname
	}
	if obs.Port > 0 {
		r.port = obs.Port
	}
	r.durationMs = obs.DurationMs

	if len(obs.Endpoints) > 0 {
		ep := obs.Endpoints[0]
		r.ipAddr = ep.IP
		r.ipVer = ep.IPVersion
		if ep.WireProbe != nil {
			wp := ep.WireProbe
			r.hasTLS = boolInt(wp.HasTLS)
			r.sslv2 = hasProto(wp.SupportedVersions, model.VersionSSL20)
			r.sslv3 = hasProto(wp.SupportedVersions, model.VersionSSL30)
			r.tls10 = hasProto(wp.SupportedVersions, model.VersionTLS10)
			r.tls11 = hasProto(wp.SupportedVersions, model.VersionTLS11)
			r.tls12 = hasProto(wp.SupportedVersions, model.VersionTLS12)
			r.tls13 = hasProto(wp.SupportedVersions, model.VersionTLS13)
			r.cipherOrder = string(wp.CipherOrdering)
			r.ocspStapled = boolInt(wp.OCSPStapling)
			if len(wp.SupportedVersions) > 0 {
				r.prefVer = wp.SupportedVersions[len(wp.SupportedVersions)-1].String()
			}
			if len(wp.Ciphers) > 0 {
				c0 := wp.Ciphers[0]
				r.prefCipher = c0.OpenSSLName
				if r.prefCipher == "" || (len(c0.Protocols) > 0 && c0.Protocols[len(c0.Protocols)-1] == model.VersionTLS13) {
					r.prefCipher = c0.IANAName
				}
			}
			if len(wp.SupportedGroups) > 0 {
				r.prefGroup = wp.SupportedGroups[0].Name
			}
		}
		for _, ph := range ep.PersonaHandshakes {
			if ph.Succeeded {
				r.hasTLS = 1
				if r.prefVer == "" {
					r.prefVer = ph.Version.String()
				}
				if r.prefCipher == "" {
					r.prefCipher = ph.CipherSuiteName
				}
				if r.prefGroup == "" {
					r.prefGroup = ph.NegotiatedGroupName
				}
				if ph.OCSPStapled {
					r.ocspStapled = 1
				}
				break
			}
		}
		if ep.QUIC != nil && ep.QUIC.Supported {
			r.quicH3 = 1
		}
		if ep.HTTP != nil {
			r.serverHeader = ep.HTTP.ServerHeader
		}
	}

	if len(obs.ObservedRawChains) > 0 {
		primarySHA := obs.ObservedRawChains[0].ChainSHA256
		r.primaryChainSHA = primarySHA
		m.cacheMu.RLock()
		if meta, ok := m.chainMetaBySHA[primarySHA]; ok {
			r.primaryChainID = meta.id
			r.primaryCertID = meta.leafCertID
			r.primaryCertSHA = meta.leafSHA256
		}
		m.cacheMu.RUnlock()
	}

	if a := obs.Analysis; a != nil {
		r.pqcKex = string(a.PQC.KexStatus)
		r.pqcAuth = string(a.PQC.AuthStatus)
		r.pqcReady = boolInt(a.PQC.PQCReady)
		r.pp264956 = boolInt(a.PQC.PP264956Compliant)
		r.cnsa2 = boolInt(a.PQC.CNSA2Compliant)
		r.pqcIntol = boolInt(a.PQC.PQCMiddleboxIntolerant)
		if r.prefGroup == "" {
			r.prefGroup = a.PQC.PreferredGroup
		}

		r.chromeTrusted = boolInt(a.BrowserTrust.PrimaryChromeTrusted)
		r.chromeVerdict = string(a.BrowserTrust.PrimaryChromeStatus)
		r.firefoxTrusted = boolInt(a.BrowserTrust.PrimaryFirefoxTrusted)
		r.firefoxVerdict = string(a.BrowserTrust.PrimaryFirefoxStatus)
		r.trustDiv = boolInt(a.BrowserTrust.TrustDivergence)
		r.sc081OK = boolInt(a.BrowserTrust.SC081ViolationsCount == 0)

		r.sctValid = a.CT.ValidSCTCount
		r.sctOps = len(a.CT.DistinctOperators)

		r.hstsStatus = a.HTTPDNS.HSTSStatus
		r.hstsMaxAge = a.HTTPDNS.HSTSMaxAge
		r.hstsPreloadOK = boolInt(a.HTTPDNS.HSTSPreloadEligible)
		r.redirectsHTTPS = boolInt(a.HTTPDNS.RedirectsHTTPToHTTPS)
		r.caaPresent = boolInt(a.HTTPDNS.CAAPresent)
		r.echAdv = boolInt(a.HTTPDNS.ECHAdvertised)
		r.echAcc = boolInt(a.HTTPDNS.ECHAccepted)

		r.mozillaLevel = string(a.Mozilla.AchievedLevel)
		r.grade = a.OverallGrade
		vb, _ := json.Marshal(a.AnalyzerVersions)
		r.versionsJSON = string(vb)
	}

	return r
}

func (m *Manager) completeJobsBatch(items []*SubmittedItem, nowStr string) error {
	hasJobs := false
	for _, it := range items {
		if it.JobID > 0 {
			hasJobs = true
			break
		}
	}
	if !hasJobs {
		return nil
	}

	m.stateWriteMu.Lock()
	defer m.stateWriteMu.Unlock()

	tx, err := m.stateDB.writer.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	jobDoneStmt, err := tx.Prepare(`
		UPDATE scan_jobs
		SET status = ?, last_error = ?, completed_at = ?
		WHERE id = ? AND status != 'completed'
	`)
	if err != nil {
		return err
	}
	defer jobDoneStmt.Close()

	type campDelta struct {
		completed int
		failed    int
	}
	campDeltas := make(map[int64]*campDelta)
	agentDeltas := make(map[string]*campDelta)

	for _, it := range items {
		if it.JobID <= 0 {
			continue
		}
		st := "completed"
		failed := it.Observation == nil && it.ScanError != ""
		if failed {
			st = "failed"
		}
		res, err := jobDoneStmt.Exec(st, it.ScanError, nowStr, it.JobID)
		if err != nil {
			return err
		}
		affected, _ := res.RowsAffected()
		if affected > 0 {
			if it.CampaignID > 0 {
				cd := campDeltas[it.CampaignID]
				if cd == nil {
					cd = &campDelta{}
					campDeltas[it.CampaignID] = cd
				}
				if failed {
					cd.failed++
				} else {
					cd.completed++
				}
			}
			if it.VantageID != "" {
				ad := agentDeltas[it.VantageID]
				if ad == nil {
					ad = &campDelta{}
					agentDeltas[it.VantageID] = ad
				}
				if failed {
					ad.failed++
				} else {
					ad.completed++
				}
			}
		}
	}

	for campID, d := range campDeltas {
		if _, err := tx.Exec(`
			UPDATE campaigns
			SET completed_count = completed_count + ?,
			    failed_count = failed_count + ?,
			    status = CASE WHEN (completed_count + ? + failed_count + ?) >= total_targets THEN 'completed' ELSE status END,
			    updated_at = ?
			WHERE id = ?
		`, d.completed, d.failed, d.completed, d.failed, nowStr, campID); err != nil {
			return err
		}
	}

	for agentID, d := range agentDeltas {
		_, _ = tx.Exec(`
			UPDATE agents
			SET completed_jobs = completed_jobs + ?,
			    failed_jobs = failed_jobs + ?,
			    last_heartbeat = ?
			WHERE agent_id = ?
		`, d.completed, d.failed, nowStr, agentID)
	}

	return tx.Commit()
}
