package fleet

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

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

// ServeHTTP dispatches HTTP requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) checkBearer(r *http.Request) bool {
	if s.opts.AuthToken == "" {
		return true
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(hdr, prefix) {
		return false
	}
	got := strings.TrimSpace(hdr[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.opts.AuthToken)) == 1
}

func (s *Server) agentGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.opts.AllowAnyAgentIP && !IsAllowedAgentAddr(r.RemoteAddr, s.opts.ExtraAgentCIDRs) {
			http.Error(w, "forbidden: agent IP must be on Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48) or localhost", http.StatusForbidden)
			return
		}
		if !s.checkBearer(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) authOnlyGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.opts.AllowAnyAgentIP && !IsAllowedAgentAddr(r.RemoteAddr, s.opts.ExtraAgentCIDRs) {
			http.Error(w, "forbidden: operator IP must be on Tailscale or localhost", http.StatusForbidden)
			return
		}
		if !s.checkBearer(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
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
	WriteJSONResponse(w, r, http.StatusOK, LeaseResponse{
		Jobs:       jobs,
		ServerTime: time.Now().UTC(),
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
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && hb.TailscaleIP == "" {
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
