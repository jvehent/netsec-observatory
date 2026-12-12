package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/netguard"
)

// CampaignRecord summarizes an orchestrator scan campaign in `state.db`.
type CampaignRecord struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Mode           string `json:"mode"`         // "any-vantage" | "all-vantages"
	ScanProfile    string `json:"scan_profile"` // "standard" | "fast" | "exhaustive"
	Status         string `json:"status"`       // "running" | "paused" | "completed"
	TotalTargets   int    `json:"total_targets"`
	CompletedCount int    `json:"completed_count"`
	FailedCount    int    `json:"failed_count"`
	PendingCount   int    `json:"pending_count"`
	LeasedCount    int    `json:"leased_count"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
	Notes          string `json:"notes,omitempty"`
}

// LeasedJob is a single domain scan assignment leased to a scanner agent.
type LeasedJob struct {
	JobID       int64  `json:"job_id"`
	CampaignID  int64  `json:"campaign_id"`
	ScanProfile string `json:"scan_profile"`
	Domain      string `json:"domain"`
	Port        int    `json:"port"`
	TrancoRank  int    `json:"tranco_rank,omitempty"`
	LeaseExpiry int64  `json:"lease_expiry_unix"`
}

// AgentHeartbeat records a remote or local scanner agent's status in `state.db`.
type AgentHeartbeat struct {
	AgentID       string `json:"agent_id"`
	Hostname      string `json:"hostname"`
	TailscaleIP   string `json:"tailscale_ip"`
	VantageLabel  string `json:"vantage_label"`
	GeoCountry    string `json:"geo_country,omitempty"`
	ASN           int    `json:"asn,omitempty"`
	Version       string `json:"version,omitempty"`
	Workers       int    `json:"workers"`
	CompletedJobs int64  `json:"completed_jobs,omitempty"`
	FailedJobs    int64  `json:"failed_jobs,omitempty"`
	LastHeartbeat string `json:"last_heartbeat,omitempty"`
	RegisteredAt  string `json:"registered_at,omitempty"`
}

// CreateCampaignRequest defines parameters for loading a new scan campaign.
type CreateCampaignRequest struct {
	Name        string         `json:"name"`
	Mode        string         `json:"mode"`         // "any-vantage" (default) or "all-vantages"
	Vantages    []string       `json:"vantages"`     // Used when Mode == "all-vantages"
	ScanProfile string         `json:"scan_profile"` // "standard" (default), "fast", "exhaustive"
	Seed        uint64         `json:"seed"`
	Notes       string         `json:"notes,omitempty"`
	Targets     []DomainTarget `json:"targets"`
}

// AddDoNotScan validates and adds a domain or CIDR exclusion entry to `state.db`,
// immediately cancelling any queued `pending` scan_jobs matching an excluded domain.
func (m *Manager) AddDoNotScan(pattern, kind, reason string) error {
	norm := strings.ToLower(strings.TrimSpace(pattern))
	if norm == "" {
		return fmt.Errorf("do_not_scan pattern is required")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		if _, err := netip.ParsePrefix(norm); err == nil {
			kind = "cidr"
		} else if _, err := netip.ParseAddr(norm); err == nil {
			kind = "cidr"
		} else {
			kind = "domain"
		}
	}

	switch kind {
	case "cidr":
		if pfx, err := netip.ParsePrefix(norm); err == nil {
			norm = pfx.Masked().String()
		} else if addr, aErr := netip.ParseAddr(norm); aErr == nil {
			addr = addr.Unmap()
			norm = netip.PrefixFrom(addr, addr.BitLen()).String()
		} else {
			return fmt.Errorf("invalid CIDR or IP pattern %q", pattern)
		}
	case "domain":
		norm = strings.TrimPrefix(norm, "*.")
		norm = strings.Trim(norm, ".")
		if err := netguard.ValidateHostname(norm); err != nil {
			return fmt.Errorf("invalid domain pattern %q: %w", pattern, err)
		}
	default:
		return fmt.Errorf("invalid do_not_scan kind %q (must be 'domain' or 'cidr')", kind)
	}

	reason = netguard.ClampString(strings.TrimSpace(reason), 512)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	m.stateWriteMu.Lock()
	defer m.stateWriteMu.Unlock()

	tx, err := m.stateDB.writer.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(
		`INSERT OR REPLACE INTO do_not_scan(pattern, kind, reason, added_at) VALUES (?, ?, ?, ?)`,
		norm, kind, reason, nowStr,
	); err != nil {
		return err
	}

	// Cancel any pending scan_jobs matching the newly excluded domain or its subdomains!
	if kind == "domain" {
		subLike := "%." + escapeSQLiteLike(norm)
		rows, qErr := tx.Query(`
			SELECT campaign_id, COUNT(*)
			FROM scan_jobs
			WHERE status = 'pending' AND (target_domain = ? OR target_domain LIKE ? ESCAPE '\')
			GROUP BY campaign_id
		`, norm, subLike)
		type campCancel struct {
			id  int64
			cnt int
		}
		var cancels []campCancel
		if qErr == nil {
			for rows.Next() {
				var cc campCancel
				if rows.Scan(&cc.id, &cc.cnt) == nil && cc.cnt > 0 {
					cancels = append(cancels, cc)
				}
			}
			rows.Close()
		}
		if len(cancels) > 0 {
			_, _ = tx.Exec(`
				UPDATE scan_jobs
				SET status = 'failed', last_error = 'excluded by do_not_scan policy', completed_at = ?
				WHERE status = 'pending' AND (target_domain = ? OR target_domain LIKE ? ESCAPE '\')
			`, nowStr, norm, subLike)
			for _, cc := range cancels {
				_, _ = tx.Exec(`
					UPDATE campaigns
					SET failed_count = failed_count + ?,
					    status = CASE WHEN (completed_count + failed_count + ?) >= total_targets THEN 'completed' ELSE status END,
					    updated_at = ?
					WHERE id = ?
				`, cc.cnt, cc.cnt, nowStr, cc.id)
			}
		}
	}

	return tx.Commit()
}

// ListDoNotScanRules returns all active domain and CIDR opt-out patterns from `state.db`.
func (m *Manager) ListDoNotScanRules() (domains []string, cidrs []string, err error) {
	rows, err := m.stateDB.reader.Query(`SELECT pattern, kind FROM do_not_scan ORDER BY pattern ASC`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p, k string
		if rows.Scan(&p, &k) == nil {
			switch k {
			case "cidr":
				cidrs = append(cidrs, p)
			case "domain":
				domains = append(domains, p)
			}
		}
	}
	return domains, cidrs, rows.Err()
}

func (m *Manager) loadExcludedCIDRs() []netip.Prefix {
	var out []netip.Prefix
	rows, err := m.stateDB.reader.Query(`SELECT pattern FROM do_not_scan WHERE kind = 'cidr'`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if rows.Scan(&p) == nil {
			if pfx, pErr := netip.ParsePrefix(p); pErr == nil {
				out = append(out, pfx)
			}
		}
	}
	return out
}

func (m *Manager) loadExcludedDomains() map[string]bool {
	excluded := make(map[string]bool)
	rows, err := m.stateDB.reader.Query(`SELECT pattern FROM do_not_scan WHERE kind = 'domain'`)
	if err != nil {
		return excluded
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if rows.Scan(&p) == nil {
			excluded[strings.ToLower(p)] = true
		}
	}
	return excluded
}

func isDomainExcluded(domain string, excluded map[string]bool) bool {
	if len(excluded) == 0 {
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for {
		if excluded[d] {
			return true
		}
		dot := strings.IndexByte(d, '.')
		if dot < 0 {
			return false
		}
		d = d[dot+1:]
	}
}

// CreateCampaign inserts a new campaign and deterministically Feistel-shuffles up to 1M+ domain jobs
// into `state.db` in fast 10,000-row transactions.
func (m *Manager) CreateCampaign(ctx context.Context, req CreateCampaignRequest) (*CampaignRecord, error) {
	if len(req.Targets) == 0 {
		return nil, fmt.Errorf("campaign requires at least 1 target domain")
	}
	mode := req.Mode
	if mode == "" {
		mode = "any-vantage"
	}
	if mode != "any-vantage" && mode != "all-vantages" {
		return nil, fmt.Errorf("invalid campaign mode %q", mode)
	}
	if mode == "all-vantages" && len(req.Vantages) == 0 {
		return nil, fmt.Errorf("all-vantages mode requires at least 1 vantage label")
	}
	profile := req.ScanProfile
	if profile == "" {
		profile = "standard"
	}
	name := req.Name
	if name == "" {
		name = fmt.Sprintf("campaign-%s", time.Now().UTC().Format("20060102-150405"))
	}
	seed := req.Seed
	if seed == 0 {
		seed = uint64(time.Now().UnixNano())
	}

	excluded := m.loadExcludedDomains()
	excludedCIDRs := m.loadExcludedCIDRs()
	filtered := make([]DomainTarget, 0, len(req.Targets))
	for _, t := range req.Targets {
		dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.Domain), "."))
		if dom == "" || isDomainExcluded(dom, excluded) {
			continue
		}
		if addr, err := netip.ParseAddr(dom); err == nil {
			u := addr.Unmap()
			skipIP := false
			for _, pfx := range excludedCIDRs {
				if pfx.Contains(u) {
					skipIP = true
					break
				}
			}
			if skipIP {
				continue
			}
		}
		t.Domain = dom
		if t.Port <= 0 {
			t.Port = 443
		}
		filtered = append(filtered, t)
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("all target domains were excluded by do_not_scan rules")
	}

	vantageList := []string{""}
	if mode == "all-vantages" {
		vantageList = req.Vantages
	}
	totalJobs := len(filtered) * len(vantageList)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	m.stateWriteMu.Lock()
	defer m.stateWriteMu.Unlock()

	res, err := m.stateDB.writer.Exec(`
		INSERT INTO campaigns(name, mode, scan_profile, status, total_targets, created_at, updated_at, notes)
		VALUES (?, ?, ?, 'running', ?, ?, ?, ?)
	`, name, mode, profile, totalJobs, nowStr, nowStr, req.Notes)
	if err != nil {
		return nil, err
	}
	campID, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}

	// Insert Feistel-shuffled jobs in 10,000-row batches for high throughput (1M rows in ~2.5s!)
	const chunkSize = 10000
	n := len(filtered)
	inserted := 0
	for start := 0; start < n; start += chunkSize {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := start + chunkSize
		if end > n {
			end = n
		}
		tx, err := m.stateDB.writer.Begin()
		if err != nil {
			return nil, err
		}
		stmt, err := tx.Prepare(`
			INSERT INTO scan_jobs(campaign_id, target_domain, target_port, tranco_rank, vantage_filter, status)
			VALUES (?, ?, ?, ?, ?, 'pending')
		`)
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		for i := start; i < end; i++ {
			permIdx := PermuteIndex(i, n, seed)
			tgt := filtered[permIdx]
			for _, vf := range vantageList {
				if _, err := stmt.Exec(campID, tgt.Domain, tgt.Port, tgt.TrancoRank, vf); err != nil {
					stmt.Close()
					_ = tx.Rollback()
					return nil, err
				}
				inserted++
			}
		}
		stmt.Close()
		if err := tx.Commit(); err != nil {
			return nil, err
		}
	}

	return &CampaignRecord{
		ID:           campID,
		Name:         name,
		Mode:         mode,
		ScanProfile:  profile,
		Status:       "running",
		TotalTargets: inserted,
		PendingCount: inserted,
		CreatedAt:    nowStr,
		UpdatedAt:    nowStr,
		Notes:        req.Notes,
	}, nil
}

// RegisterOrHeartbeatAgent upserts an agent record in `state.db`.
func (m *Manager) RegisterOrHeartbeatAgent(hb AgentHeartbeat) error {
	if hb.AgentID == "" {
		return fmt.Errorf("agent_id is required")
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	vantage := hb.VantageLabel
	if vantage == "" {
		vantage = hb.AgentID
	}
	m.stateWriteMu.Lock()
	defer m.stateWriteMu.Unlock()

	_, err := m.stateDB.writer.Exec(`
		INSERT INTO agents(agent_id, hostname, tailscale_ip, vantage_label, geo_country, asn, version, workers, last_heartbeat, registered_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET
			hostname = excluded.hostname,
			tailscale_ip = excluded.tailscale_ip,
			vantage_label = excluded.vantage_label,
			geo_country = CASE WHEN excluded.geo_country != '' THEN excluded.geo_country ELSE agents.geo_country END,
			asn = CASE WHEN excluded.asn > 0 THEN excluded.asn ELSE agents.asn END,
			version = excluded.version,
			workers = excluded.workers,
			last_heartbeat = excluded.last_heartbeat
	`, hb.AgentID, hb.Hostname, hb.TailscaleIP, vantage, hb.GeoCountry, hb.ASN, hb.Version, hb.Workers, nowStr, nowStr)
	return err
}

// LeaseJobs atomically recovers expired leases and assigns up to `limit` pending jobs to `agentID`.
func (m *Manager) LeaseJobs(ctx context.Context, agentID, vantageLabel string, limit int, leaseDuration time.Duration) ([]LeasedJob, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if leaseDuration <= 0 {
		leaseDuration = 3 * time.Minute
	}
	if vantageLabel == "" {
		vantageLabel = agentID
	}

	now := time.Now().UTC()
	nowUnix := now.Unix()
	expUnix := now.Add(leaseDuration).Unix()
	nowStr := now.Format(time.RFC3339)

	m.stateWriteMu.Lock()
	defer m.stateWriteMu.Unlock()

	tx, err := m.stateDB.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Recover expired leases (< 3 attempts return to 'pending'; >= 3 attempts fail cleanly)
	if _, err := tx.Exec(`
		UPDATE scan_jobs
		SET status = CASE WHEN attempts >= 3 THEN 'failed' ELSE 'pending' END,
		    leased_by = '',
		    last_error = CASE WHEN attempts >= 3 THEN 'lease expired max attempts' ELSE last_error END
		WHERE status = 'leased' AND lease_expires_unix > 0 AND lease_expires_unix < ?
	`, nowUnix); err != nil {
		return nil, err
	}

	// 2. Select candidate pending jobs from running campaigns
	rows, err := tx.Query(`
		SELECT j.id, j.campaign_id, c.scan_profile, j.target_domain, j.target_port, j.tranco_rank
		FROM scan_jobs j
		JOIN campaigns c ON c.id = j.campaign_id
		WHERE j.status = 'pending'
		  AND c.status = 'running'
		  AND (j.vantage_filter = '' OR j.vantage_filter = ?)
		ORDER BY j.id ASC
		LIMIT ?
	`, vantageLabel, limit)
	if err != nil {
		return nil, err
	}
	var jobs []LeasedJob
	for rows.Next() {
		var lj LeasedJob
		if err := rows.Scan(&lj.JobID, &lj.CampaignID, &lj.ScanProfile, &lj.Domain, &lj.Port, &lj.TrancoRank); err != nil {
			rows.Close()
			return nil, err
		}
		lj.LeaseExpiry = expUnix
		jobs = append(jobs, lj)
	}
	rows.Close()

	if len(jobs) > 0 {
		updStmt, err := tx.Prepare(`
			UPDATE scan_jobs
			SET status = 'leased', leased_by = ?, lease_expires_unix = ?, attempts = attempts + 1
			WHERE id = ?
		`)
		if err != nil {
			return nil, err
		}
		for _, j := range jobs {
			if _, err := updStmt.Exec(agentID, expUnix, j.JobID); err != nil {
				updStmt.Close()
				return nil, err
			}
		}
		updStmt.Close()
	}

	_, _ = tx.Exec(`UPDATE agents SET last_heartbeat = ? WHERE agent_id = ?`, nowStr, agentID)

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return jobs, nil
}

// ListCampaigns returns all campaigns with live pending/leased job counts.
func (m *Manager) ListCampaigns() ([]CampaignRecord, error) {
	rows, err := m.stateDB.reader.Query(`
		SELECT c.id, c.name, c.mode, c.scan_profile, c.status, c.total_targets,
		       c.completed_count, c.failed_count, c.created_at, c.updated_at, c.notes,
		       COALESCE(SUM(CASE WHEN j.status = 'pending' THEN 1 ELSE 0 END), 0) AS pending_cnt,
		       COALESCE(SUM(CASE WHEN j.status = 'leased' THEN 1 ELSE 0 END), 0) AS leased_cnt
		FROM campaigns c
		LEFT JOIN scan_jobs j ON j.campaign_id = c.id
		GROUP BY c.id
		ORDER BY c.id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CampaignRecord
	for rows.Next() {
		var cr CampaignRecord
		if err := rows.Scan(
			&cr.ID, &cr.Name, &cr.Mode, &cr.ScanProfile, &cr.Status, &cr.TotalTargets,
			&cr.CompletedCount, &cr.FailedCount, &cr.CreatedAt, &cr.UpdatedAt, &cr.Notes,
			&cr.PendingCount, &cr.LeasedCount,
		); err != nil {
			return nil, err
		}
		out = append(out, cr)
	}
	return out, nil
}

// GetCampaign returns a single campaign status record by ID.
func (m *Manager) GetCampaign(id int64) (*CampaignRecord, error) {
	var cr CampaignRecord
	err := m.stateDB.reader.QueryRow(`
		SELECT c.id, c.name, c.mode, c.scan_profile, c.status, c.total_targets,
		       c.completed_count, c.failed_count, c.created_at, c.updated_at, c.notes,
		       COALESCE(SUM(CASE WHEN j.status = 'pending' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN j.status = 'leased' THEN 1 ELSE 0 END), 0)
		FROM campaigns c
		LEFT JOIN scan_jobs j ON j.campaign_id = c.id
		WHERE c.id = ?
		GROUP BY c.id
	`, id).Scan(
		&cr.ID, &cr.Name, &cr.Mode, &cr.ScanProfile, &cr.Status, &cr.TotalTargets,
		&cr.CompletedCount, &cr.FailedCount, &cr.CreatedAt, &cr.UpdatedAt, &cr.Notes,
		&cr.PendingCount, &cr.LeasedCount,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("campaign %d not found", id)
	}
	if err != nil {
		return nil, err
	}
	return &cr, nil
}

// SetCampaignStatus updates a campaign's status ("paused" or "running").
func (m *Manager) SetCampaignStatus(id int64, status string) error {
	if status != "paused" && status != "running" && status != "completed" {
		return fmt.Errorf("invalid campaign status %q", status)
	}
	m.stateWriteMu.Lock()
	defer m.stateWriteMu.Unlock()
	res, err := m.stateDB.writer.Exec(
		`UPDATE campaigns SET status = ?, updated_at = ? WHERE id = ?`,
		status, time.Now().UTC().Format(time.RFC3339), id,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("campaign %d not found", id)
	}
	return nil
}

// ListAgents returns all registered scanner agents ordered by most recent heartbeat.
func (m *Manager) ListAgents() ([]AgentHeartbeat, error) {
	rows, err := m.stateDB.reader.Query(`
		SELECT agent_id, hostname, tailscale_ip, vantage_label, geo_country, asn,
		       version, workers, completed_jobs, failed_jobs, last_heartbeat, registered_at
		FROM agents
		ORDER BY last_heartbeat DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentHeartbeat
	for rows.Next() {
		var a AgentHeartbeat
		if err := rows.Scan(
			&a.AgentID, &a.Hostname, &a.TailscaleIP, &a.VantageLabel, &a.GeoCountry, &a.ASN,
			&a.Version, &a.Workers, &a.CompletedJobs, &a.FailedJobs, &a.LastHeartbeat, &a.RegisteredAt,
		); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}
