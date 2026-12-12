package fleet

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/netguard"
	"github.com/jvehent/netsec-observatory/internal/store"
)

// ServerOptions configures the Orchestrator HTTP+Zstd API server.
type ServerOptions struct {
	Store           *store.Manager
	AuthToken       string
	AllowAnyAgentIP bool
	ExtraAgentCIDRs []netip.Prefix
	LeaseDuration   time.Duration
	UIHandler       http.Handler
}

// Server exposes the Tailscale/localhost agent lease/submit API and operator management endpoints.
type Server struct {
	opts ServerOptions
	mux  *http.ServeMux
}

// NewServer constructs an Orchestrator HTTP server over a `store.Manager`.
func NewServer(opts ServerOptions) *Server {
	if opts.LeaseDuration <= 0 {
		opts.LeaseDuration = 3 * time.Minute
	}
	s := &Server{
		opts: opts,
		mux:  http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// SetUIHandler attaches or replaces the embedded Web UI handler for non-API routes.
func (s *Server) SetUIHandler(h http.Handler) {
	s.opts.UIHandler = h
}

// ServeHTTP applies global security headers, Tailscale/localhost IP ACLs, DNS-rebinding & CSRF protection,
// and optional Bearer/Basic authentication before dispatching HTTP requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if !s.opts.AllowAnyAgentIP && !IsAllowedAgentAddr(r.RemoteAddr, s.opts.ExtraAgentCIDRs) {
		http.Error(w, "forbidden: caller IP must be on Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48) or localhost", http.StatusForbidden)
		return
	}
	if status, msg := s.checkBrowserOriginAndCSRF(r); status != 0 {
		http.Error(w, msg, status)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/agent/lease", s.agentGuard(s.handleAgentLease))
	s.mux.HandleFunc("POST /api/v1/agent/submit", s.agentGuard(s.handleAgentSubmit))
	s.mux.HandleFunc("POST /api/v1/agent/heartbeat", s.agentGuard(s.handleAgentHeartbeat))

	s.mux.HandleFunc("GET /api/v1/agents", s.authOnlyGuard(s.handleListAgents))
	s.mux.HandleFunc("GET /api/v1/campaigns", s.authOnlyGuard(s.handleListCampaigns))
	s.mux.HandleFunc("POST /api/v1/campaigns", s.authOnlyGuard(s.handleCreateCampaign))
	s.mux.HandleFunc("GET /api/v1/campaigns/{id}", s.authOnlyGuard(s.handleGetCampaign))
	s.mux.HandleFunc("POST /api/v1/campaigns/{id}/status", s.authOnlyGuard(s.handleSetCampaignStatus))
	s.mux.HandleFunc("POST /api/v1/do-not-scan", s.authOnlyGuard(s.handleDoNotScan))

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAuth(r, true) {
			w.Header().Set("WWW-Authenticate", `Basic realm="NetSec Observatory"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if s.opts.UIHandler != nil {
			s.opts.UIHandler.ServeHTTP(w, r)
			return
		}
		WriteJSONResponse(w, r, http.StatusOK, map[string]any{
			"service": "netsec-orchestrator",
			"status":  "ok",
			"shards":  s.opts.Store.ListShardKeys(),
		})
	})
}

func (s *Server) checkAuth(r *http.Request, allowBasic bool) bool {
	if s.opts.AuthToken == "" {
		return true
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if strings.HasPrefix(hdr, prefix) {
		got := strings.TrimSpace(hdr[len(prefix):])
		return subtle.ConstantTimeCompare([]byte(got), []byte(s.opts.AuthToken)) == 1
	}
	if allowBasic {
		if _, pass, ok := r.BasicAuth(); ok {
			return subtle.ConstantTimeCompare([]byte(pass), []byte(s.opts.AuthToken)) == 1
		}
	}
	return false
}

// checkBrowserOriginAndCSRF defends localhost/Tailscale listeners against browser DNS-rebinding
// and cross-site request forgery (CSRF) from untrusted web pages.
func (s *Server) checkBrowserOriginAndCSRF(r *http.Request) (int, string) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	secFetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	secFetchMode := strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))
	referer := strings.TrimSpace(r.Header.Get("Referer"))
	isBrowserReq := origin != "" || secFetchSite != "" || secFetchMode != "" || referer != ""

	if isBrowserReq && !s.opts.AllowAnyAgentIP {
		if !s.isAllowedHostHeader(r.Host) {
			return http.StatusForbidden, "forbidden: untrusted Host header (DNS rebinding protection)"
		}
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return 0, ""
	}

	// State-mutating requests (POST/PUT/PATCH/DELETE):
	if secFetchSite == "cross-site" || secFetchSite == "same-site" {
		return http.StatusForbidden, "forbidden: cross-site browser request blocked"
	}
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return http.StatusForbidden, "forbidden: cross-origin request blocked"
		}
	}
	// Block browser simple-CORS form Content-Types that bypass CORS preflight!
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if semi := strings.IndexByte(ct, ';'); semi != -1 {
		ct = strings.TrimSpace(ct[:semi])
	}
	switch ct {
	case "text/plain", "application/x-www-form-urlencoded", "multipart/form-data":
		return http.StatusUnsupportedMediaType, "unsupported media type: JSON required"
	}
	return 0, ""
}

func (s *Server) isAllowedHostHeader(hostHdr string) bool {
	h := strings.TrimSpace(hostHdr)
	if h == "" {
		return false
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".ts.net") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return IsAllowedAgentAddr(net.JoinHostPort(addr.String(), "0"), s.opts.ExtraAgentCIDRs)
	}
	return false
}

func (s *Server) agentGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAuth(r, false) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) authOnlyGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAuth(r, true) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(r, true) {
		WriteJSONResponse(w, r, http.StatusOK, map[string]any{
			"ok":   true,
			"time": time.Now().UTC(),
		})
		return
	}
	WriteJSONResponse(w, r, http.StatusOK, map[string]any{
		"ok":     true,
		"shards": s.opts.Store.ListShardKeys(),
		"time":   time.Now().UTC(),
	})
}

func (s *Server) handleAgentLease(w http.ResponseWriter, r *http.Request) {
	var req LeaseRequest
	if err := DecodeJSONBody(r.Header, r.Body, 4*1024*1024, &req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	req.AgentID = netguard.ClampString(netguard.SanitizeTerminal(req.AgentID), 128)
	req.Hostname = netguard.ClampString(netguard.SanitizeTerminal(req.Hostname), 128)
	req.VantageLabel = netguard.ClampString(netguard.SanitizeTerminal(req.VantageLabel), 128)
	req.GeoCountry = netguard.ClampString(netguard.SanitizeTerminal(req.GeoCountry), 16)
	req.Version = netguard.ClampString(netguard.SanitizeTerminal(req.Version), 64)
	if req.AgentID == "" {
		http.Error(w, "agent_id is required", http.StatusBadRequest)
		return
	}
	remoteHost := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = h
	}
	_ = s.opts.Store.RegisterOrHeartbeatAgent(store.AgentHeartbeat{
		AgentID:      req.AgentID,
		Hostname:     req.Hostname,
		TailscaleIP:  remoteHost,
		VantageLabel: req.VantageLabel,
		GeoCountry:   req.GeoCountry,
		ASN:          req.ASN,
		Version:      req.Version,
		Workers:      req.Workers,
	})

	jobs, err := s.opts.Store.LeaseJobs(r.Context(), req.AgentID, req.VantageLabel, req.Limit, s.opts.LeaseDuration)
	if err != nil {
		http.Error(w, "lease error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	exDomains, exCIDRs, _ := s.opts.Store.ListDoNotScanRules()
	WriteJSONResponse(w, r, http.StatusOK, LeaseResponse{
		Jobs:            jobs,
		ExcludedDomains: exDomains,
		ExcludedCIDRs:   exCIDRs,
		ServerTime:      time.Now().UTC(),
	})
}

func (s *Server) handleAgentSubmit(w http.ResponseWriter, r *http.Request) {
	var req SubmitRequest
	if err := DecodeJSONBody(r.Header, r.Body, 128*1024*1024, &req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	vantage := req.VantageLabel
	if vantage == "" {
		vantage = req.AgentID
	}
	for i := range req.Items {
		if req.Items[i].VantageID == "" {
			req.Items[i].VantageID = vantage
		}
	}
	ids, err := s.opts.Store.SubmitObservations(r.Context(), req.Items)
	if err != nil {
		http.Error(w, "submit error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	WriteJSONResponse(w, r, http.StatusOK, SubmitResponse{
		Accepted: len(req.Items),
		ScanIDs:  ids,
	})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	var hb store.AgentHeartbeat
	if err := DecodeJSONBody(r.Header, r.Body, 1*1024*1024, &hb); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	hb.AgentID = netguard.ClampString(netguard.SanitizeTerminal(hb.AgentID), 128)
	hb.Hostname = netguard.ClampString(netguard.SanitizeTerminal(hb.Hostname), 128)
	hb.VantageLabel = netguard.ClampString(netguard.SanitizeTerminal(hb.VantageLabel), 128)
	hb.GeoCountry = netguard.ClampString(netguard.SanitizeTerminal(hb.GeoCountry), 16)
	hb.Version = netguard.ClampString(netguard.SanitizeTerminal(hb.Version), 64)
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		hb.TailscaleIP = h
	}
	if err := s.opts.Store.RegisterOrHeartbeatAgent(hb); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	WriteJSONResponse(w, r, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := s.opts.Store.ListAgents()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	WriteJSONResponse(w, r, http.StatusOK, agents)
}

func (s *Server) handleListCampaigns(w http.ResponseWriter, r *http.Request) {
	camps, err := s.opts.Store.ListCampaigns()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	WriteJSONResponse(w, r, http.StatusOK, camps)
}

func (s *Server) handleCreateCampaign(w http.ResponseWriter, r *http.Request) {
	var req store.CreateCampaignRequest
	if err := DecodeJSONBody(r.Header, r.Body, 128*1024*1024, &req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	cr, err := s.opts.Store.CreateCampaign(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	WriteJSONResponse(w, r, http.StatusCreated, cr)
}

func (s *Server) handleGetCampaign(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid campaign id", http.StatusBadRequest)
		return
	}
	cr, err := s.opts.Store.GetCampaign(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	WriteJSONResponse(w, r, http.StatusOK, cr)
}

func (s *Server) handleSetCampaignStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid campaign id", http.StatusBadRequest)
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := DecodeJSONBody(r.Header, r.Body, 64*1024, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.opts.Store.SetCampaignStatus(id, body.Status); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cr, _ := s.opts.Store.GetCampaign(id)
	WriteJSONResponse(w, r, http.StatusOK, cr)
}

func (s *Server) handleDoNotScan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Pattern string `json:"pattern"`
		Kind    string `json:"kind"`
		Reason  string `json:"reason"`
	}
	if err := DecodeJSONBody(r.Header, r.Body, 64*1024, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.opts.Store.AddDoNotScan(body.Pattern, body.Kind, body.Reason); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	WriteJSONResponse(w, r, http.StatusOK, map[string]bool{"ok": true})
}
