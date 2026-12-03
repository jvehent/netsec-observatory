package webui

import (
	"embed"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/fleet"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/store"
)

//go:embed assets/index.html
var uiAssets embed.FS

// Handler serves the embedded NetSec Observatory Dashboard, Domain Inspector, and Certsplainer 2.0.
type Handler struct {
	mgr *store.Manager
	mux *http.ServeMux
}

// NewHandler creates an embedded Web UI HTTP handler backed by `store.Manager`.
func NewHandler(mgr *store.Manager) *Handler {
	h := &Handler{
		mgr: mgr,
		mux: http.NewServeMux(),
	}
	h.mux.HandleFunc("GET /ui/api/overview", h.handleOverview)
	h.mux.HandleFunc("GET /ui/api/scans", h.handleSearchScans)
	h.mux.HandleFunc("GET /ui/api/scan/{id}", h.handleScanDetail)
	h.mux.HandleFunc("GET /ui/api/cert/{sha256}", h.handleCertsplainer)
	h.mux.HandleFunc("GET /ui/api/chain/{sha256}", h.handleDownloadRawChain)
	h.mux.HandleFunc("/", h.handleIndex)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	b, err := uiAssets.ReadFile("assets/index.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (h *Handler) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	shard := r.URL.Query().Get("shard")

	agents, _ := h.mgr.ListAgents()
	campaigns, _ := h.mgr.ListCampaigns()

	var certCount, chainCount int64
	_ = h.mgr.PKIReader().QueryRowContext(ctx, `SELECT COUNT(*) FROM certificates`).Scan(&certCount)
	_ = h.mgr.PKIReader().QueryRowContext(ctx, `SELECT COUNT(*) FROM certificate_chains`).Scan(&chainCount)

	statsTbl, _ := h.mgr.ExecuteQuery(ctx, shard, `
		SELECT
			COUNT(*) AS total_scans,
			COALESCE(SUM(has_tls), 0) AS tls_hosts,
			COALESCE(SUM(tls13), 0) AS tls13_hosts,
			COALESCE(SUM(pqc_ready), 0) AS pqc_ready_hosts,
			COALESCE(SUM(quic_h3), 0) AS quic_h3_hosts,
			COALESCE(SUM(trust_divergence), 0) AS trust_divergences
		FROM scans
	`)

	pqcTbl, _ := h.mgr.ExecuteQuery(ctx, shard, `
		SELECT COALESCE(NULLIF(pqc_kex_status, ''), 'NO_TLS') AS status, COUNT(*) AS cnt
		FROM scans
		WHERE has_tls = 1
		GROUP BY status
		ORDER BY cnt DESC
	`)

	gradesTbl, _ := h.mgr.ExecuteQuery(ctx, shard, `
		SELECT COALESCE(NULLIF(grade, ''), '-') AS grade, COUNT(*) AS cnt
		FROM scans
		WHERE has_tls = 1
		GROUP BY grade
		ORDER BY grade ASC
	`)

	fleet.WriteJSONResponse(w, r, http.StatusOK, map[string]any{
		"shards":        h.mgr.ListShardKeys(),
		"agents":        agents,
		"campaigns":     campaigns,
		"unique_certs":  certCount,
		"unique_chains": chainCount,
		"totals":        statsTbl,
		"pqc_breakdown": pqcTbl,
		"grades":        gradesTbl,
	})
}

func (h *Handler) handleSearchScans(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	shard := r.URL.Query().Get("shard")
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	var tbl *store.QueryTable
	var err error
	if q != "" {
		tbl, err = h.mgr.ExecuteQuery(ctx, shard, `
			SELECT id, scanned_at, vantage_id, target_domain, ip_addr, tranco_rank,
			       grade, preferred_version, preferred_cipher, preferred_group,
			       pqc_kex_status, quic_h3, chrome_verdict, firefox_verdict, primary_cert_sha256, primary_chain_sha256
			FROM scans
			WHERE target_domain LIKE ?
			ORDER BY id DESC
			LIMIT ?
		`, "%"+q+"%", limit)
	} else {
		tbl, err = h.mgr.ExecuteQuery(ctx, shard, `
			SELECT id, scanned_at, vantage_id, target_domain, ip_addr, tranco_rank,
			       grade, preferred_version, preferred_cipher, preferred_group,
			       pqc_kex_status, quic_h3, chrome_verdict, firefox_verdict, primary_cert_sha256, primary_chain_sha256
			FROM scans
			ORDER BY id DESC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fleet.WriteJSONResponse(w, r, http.StatusOK, tbl)
}

func (h *Handler) handleScanDetail(w http.ResponseWriter, r *http.Request) {
	shard := r.URL.Query().Get("shard")
	scanID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid scan id", http.StatusBadRequest)
		return
	}

	db, err := h.mgr.OpenAttachedReader(shard)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer func() { _ = db.Close() }()

	var domain, vantage, scanErr string
	var zstdBytes []byte
	err = db.QueryRowContext(r.Context(), `
		SELECT target_domain, vantage_id, scan_error, raw_observation_zstd
		FROM scans
		WHERE id = ?
	`, scanID).Scan(&domain, &vantage, &scanErr, &zstdBytes)
	if err != nil {
		http.Error(w, "scan not found", http.StatusNotFound)
		return
	}

	var obs *model.RawScanObservation
	if len(zstdBytes) > 0 {
		if rawJSON, dErr := h.mgr.DecompressZstd(zstdBytes); dErr == nil {
			var decoded model.RawScanObservation
			if json.Unmarshal(rawJSON, &decoded) == nil {
				obs = &decoded
			}
		}
	}

	// Also fetch any sibling multi-vantage scans for the same domain
	vantagesTbl, _ := h.mgr.ExecuteQuery(r.Context(), shard, `
		SELECT id, vantage_id, scanned_at, ip_addr, grade, preferred_version, preferred_group, pqc_kex_status, primary_chain_sha256
		FROM scans
		WHERE target_domain = ?
		ORDER BY id DESC
		LIMIT 10
	`, domain)

	fleet.WriteJSONResponse(w, r, http.StatusOK, map[string]any{
		"id":           scanID,
		"domain":       domain,
		"vantage_id":   vantage,
		"scan_error":   scanErr,
		"observation":  obs,
		"all_vantages": vantagesTbl,
	})
}

func (h *Handler) handleCertsplainer(w http.ResponseWriter, r *http.Request) {
	shaPrefix := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
	if shaPrefix == "" {
		http.Error(w, "missing sha256", http.StatusBadRequest)
		return
	}

	var sha, parsedJSON string
	var rawDER []byte
	var firstSeen, lastSeen string
	err := h.mgr.PKIReader().QueryRowContext(r.Context(), `
		SELECT sha256, parsed_json, raw_der, first_seen, last_seen
		FROM certificates
		WHERE sha256 LIKE ?
		LIMIT 1
	`, shaPrefix+"%").Scan(&sha, &parsedJSON, &rawDER, &firstSeen, &lastSeen)
	if err != nil {
		http.Error(w, "certificate not found in pki.db", http.StatusNotFound)
		return
	}

	var parsed model.ParsedCertificate
	_ = json.Unmarshal([]byte(parsedJSON), &parsed)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rawDER})
	paths, _ := h.mgr.TraceCertPaths(r.Context(), sha)
	eeCounts, _ := h.mgr.ComputeIssuerEECounts(r.Context(), sha, 5)

	fleet.WriteJSONResponse(w, r, http.StatusOK, map[string]any{
		"sha256":      sha,
		"first_seen":  firstSeen,
		"last_seen":   lastSeen,
		"certificate": parsed,
		"trust_paths": paths,
		"ee_counts":   eeCounts,
		"pem":         string(pemBytes),
	})
}

func (h *Handler) handleDownloadRawChain(w http.ResponseWriter, r *http.Request) {
	rawParam := strings.TrimSuffix(r.PathValue("sha256"), ".pem")
	rec, err := h.mgr.GetRawChain(r.Context(), rawParam, r.URL.Query().Get("shard"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", rec.ChainSHA256+".pem"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(rec.RawChainPEM))
}
