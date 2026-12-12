package fleet

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jvehent/netsec-observatory/internal/store"
	"github.com/jvehent/netsec-observatory/internal/tlshandshake"
)

// AgentConfig configures a stateless `netsec-agent` scanner daemon.
// By design, Agent performs zero filesystem writes to preserve Raspberry Pi microSD longevity.
type AgentConfig struct {
	OrchestratorURL string
	AuthToken       string
	AgentID         string
	VantageLabel    string
	GeoCountry      string
	ASN             int
	Version         string
	Workers         int
	LeaseBatchSize  int
	SubmitBatchSize int
	IdlePollDelay   time.Duration
	ExitWhenIdle    bool

	ConnectTimeout   time.Duration
	HandshakeTimeout time.Duration
	QUICTimeout      time.Duration
	DNSResolvers     []string
	AllowPrivateIPs  bool
	DisableQUIC      bool
	DisableHTTP      bool
	HTTPPort         int
	UserAgent        string

	MaxTargetsPerSec   float64
	MaxMbps            float64
	PerIPMinGap        time.Duration
	PerIPMaxConcurrent int // Max concurrent scans to a single destination IP (defaults to 2 on public Internet scans)

	HTTPClient *http.Client
	Quiet      bool
}

// DefaultAgentConfig returns Raspberry Pi 4/5 safe defaults (35 workers, zero disk writes).
func DefaultAgentConfig() AgentConfig {
	host, _ := os.Hostname()
	if host == "" {
		host = "netsec-agent"
	}
	return AgentConfig{
		OrchestratorURL:  "http://127.0.0.1:8080",
		AgentID:          host,
		VantageLabel:     host,
		Version:          "0.6.0",
		Workers:          35,
		LeaseBatchSize:   200,
		SubmitBatchSize:  50,
		IdlePollDelay:    2 * time.Second,
		ConnectTimeout:   4 * time.Second,
		HandshakeTimeout: 4 * time.Second,
		HTTPPort:         80,
	}
}

// Agent runs the outbound pull-only Tailscale HTTP+Zstd scanner loop.
type Agent struct {
	cfg        AgentConfig
	hostname   string
	httpClient *http.Client
	targetTB   *TokenBucket
	bytesTB    *TokenBucket
	ipCoord    *HostRateCoordinator

	optOutMu        sync.RWMutex
	excludedDomains []string
	excludedCIDRs   []netip.Prefix

	completedCount atomic.Int64
	failedCount    atomic.Int64
}

// NewAgent constructs a stateless scanner Agent.
func NewAgent(cfg AgentConfig) *Agent {
	if cfg.Workers <= 0 {
		cfg.Workers = 35
	}
	if cfg.LeaseBatchSize <= 0 {
		cfg.LeaseBatchSize = 200
	}
	if cfg.SubmitBatchSize <= 0 {
		cfg.SubmitBatchSize = 50
	}
	if cfg.IdlePollDelay <= 0 {
		cfg.IdlePollDelay = 2 * time.Second
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 4 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 4 * time.Second
	}
	if cfg.HTTPPort == 0 {
		cfg.HTTPPort = 80
	}
	host, _ := os.Hostname()
	if cfg.AgentID == "" {
		cfg.AgentID = host
	}
	if cfg.VantageLabel == "" {
		cfg.VantageLabel = cfg.AgentID
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}

	var targetTB, bytesTB *TokenBucket
	if cfg.MaxTargetsPerSec > 0 {
		targetTB = NewTokenBucket(cfg.MaxTargetsPerSec, cfg.MaxTargetsPerSec*2)
	}
	if cfg.MaxMbps > 0 {
		bytesPerSec := (cfg.MaxMbps * 1_000_000) / 8.0
		bytesTB = NewTokenBucket(bytesPerSec, bytesPerSec*2)
	}

	perIPGap := cfg.PerIPMinGap
	perIPMaxConc := cfg.PerIPMaxConcurrent
	if !cfg.AllowPrivateIPs {
		// By default on public Internet scans, protect co-hosted origin servers from connection storms
		// even when hundreds of SAN subdomains in a campaign resolve to the same small origin IP!
		if perIPGap == 0 {
			perIPGap = 150 * time.Millisecond
		}
		if perIPMaxConc == 0 {
			perIPMaxConc = 2
		}
	}

	return &Agent{
		cfg:        cfg,
		hostname:   host,
		httpClient: hc,
		targetTB:   targetTB,
		bytesTB:    bytesTB,
		ipCoord:    NewHostRateCoordinatorWithConcurrency(perIPGap, perIPMaxConc),
	}
}

// Completed returns the total number of scan observations submitted by this agent instance.
func (a *Agent) Completed() int64 { return a.completedCount.Load() }

// Failed returns the total number of failed scan jobs submitted by this agent instance.
func (a *Agent) Failed() int64 { return a.failedCount.Load() }

// Run executes the lease -> worker pool -> streaming submit + heartbeat loop until ctx is cancelled
// (or until no jobs remain when cfg.ExitWhenIdle is true).
func (a *Agent) Run(ctx context.Context) error {
	jobCh := make(chan store.LeasedJob, a.cfg.LeaseBatchSize*2)
	resCh := make(chan store.SubmittedItem, a.cfg.SubmitBatchSize*4)

	// Start periodic heartbeat goroutine
	hbCtx, cancelHB := context.WithCancel(ctx)
	defer cancelHB()
	go a.heartbeatLoop(hbCtx)

	// Start streaming batch submitter goroutine
	var submitWG sync.WaitGroup
	submitErrCh := make(chan error, 1)
	submitWG.Add(1)
	go func() {
		defer submitWG.Done()
		if err := a.submitLoop(ctx, resCh); err != nil && ctx.Err() == nil {
			select {
			case submitErrCh <- err:
			default:
			}
		}
	}()

	// Start bounded worker pool
	var workerWG sync.WaitGroup
	for i := 0; i < a.cfg.Workers; i++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			a.workerLoop(ctx, jobCh, resCh)
		}()
	}

	// Coordinator lease loop
	var loopErr error
	for {
		if err := ctx.Err(); err != nil {
			break
		}
		select {
		case sErr := <-submitErrCh:
			loopErr = sErr
			goto shutdown
		default:
		}

		jobs, err := a.leaseBatch(ctx)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if !a.cfg.Quiet {
				log.Printf("[agent:%s] lease retry after error: %v", a.cfg.AgentID, err)
			}
			if !sleepCtx(ctx, a.cfg.IdlePollDelay) {
				break
			}
			continue
		}

		if len(jobs) == 0 {
			if a.cfg.ExitWhenIdle {
				break
			}
			if !sleepCtx(ctx, a.cfg.IdlePollDelay) {
				break
			}
			continue
		}

		for _, j := range jobs {
			select {
			case <-ctx.Done():
				goto shutdown
			case jobCh <- j:
			}
		}
	}

shutdown:
	close(jobCh)
	workerWG.Wait()
	close(resCh)
	submitWG.Wait()
	return loopErr
}

func (a *Agent) workerLoop(ctx context.Context, jobCh <-chan store.LeasedJob, resCh chan<- store.SubmittedItem) {
	for job := range jobCh {
		if ctx.Err() != nil {
			return
		}
		if a.targetTB != nil {
			if err := a.targetTB.Wait(ctx, 1); err != nil {
				return
			}
		}
		// Estimate ~32 KB wire exchange per domain for optional Mbps cap
		if a.bytesTB != nil {
			if err := a.bytesTB.Wait(ctx, 32*1024); err != nil {
				return
			}
		}

		a.optOutMu.RLock()
		exDoms := a.excludedDomains
		exCIDRs := a.excludedCIDRs
		a.optOutMu.RUnlock()

		scanOpts := tlshandshake.DefaultScanOptions()
		scanOpts.ScanProfile = job.ScanProfile
		if scanOpts.ScanProfile == "" {
			scanOpts.ScanProfile = "standard"
		}
		scanOpts.ConnectTimeout = a.cfg.ConnectTimeout
		scanOpts.HandshakeTimeout = a.cfg.HandshakeTimeout
		scanOpts.QUICTimeout = a.cfg.QUICTimeout
		scanOpts.DNSResolvers = a.cfg.DNSResolvers
		scanOpts.AllowPrivateIPs = a.cfg.AllowPrivateIPs
		scanOpts.ExcludedDomains = exDoms
		scanOpts.ExcludedCIDRs = exCIDRs
		if a.ipCoord != nil {
			scanOpts.AcquireTargetIP = a.ipCoord.AcquireIP
		}
		scanOpts.DisableQUIC = a.cfg.DisableQUIC
		scanOpts.DisableHTTP = a.cfg.DisableHTTP
		scanOpts.HTTPPort = a.cfg.HTTPPort
		scanOpts.UserAgent = a.cfg.UserAgent
		// Critical Raspberry Pi memory/CPU optimization: ship raw PEM & wire chains to Orchestrator for WebPKI/zlint!
		scanOpts.DisableChainAnalysis = true

		target := job.Domain
		if job.Port > 0 && job.Port != 443 {
			target = fmt.Sprintf("%s:%d", job.Domain, job.Port)
		}

		// Bound per-target total wall-clock time so a single tarpit never stalls a worker indefinitely
		perJobTimeout := 45 * time.Second
		if strings.EqualFold(scanOpts.ScanProfile, "fast") {
			perJobTimeout = 18 * time.Second
		}
		jobCtx, cancel := context.WithTimeout(ctx, perJobTimeout)
		engine := tlshandshake.NewEngine(scanOpts)
		obs, err := engine.Scan(jobCtx, target)
		cancel()

		item := store.SubmittedItem{
			JobID:      job.JobID,
			CampaignID: job.CampaignID,
			VantageID:  a.cfg.VantageLabel,
			Domain:     job.Domain,
			Port:       job.Port,
			TrancoRank: job.TrancoRank,
		}
		if err != nil {
			item.ScanError = err.Error()
			a.failedCount.Add(1)
		} else {
			// Strip redundant CertsDER slice before Zstd wire transmission because RawChainPEM already holds
			// the exact DER certificates in PEM form (and RawWireCertMsg holds the exact handshake record),
			// cutting RAM + wire size in half!
			for i := range obs.ObservedRawChains {
				obs.ObservedRawChains[i].CertsDER = nil
			}
			item.Observation = obs
			a.completedCount.Add(1)
		}

		select {
		case <-ctx.Done():
			return
		case resCh <- item:
		}
	}
}

func (a *Agent) submitLoop(ctx context.Context, resCh <-chan store.SubmittedItem) error {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]store.SubmittedItem, 0, a.cfg.SubmitBatchSize)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		// Use a short detach context if main ctx just cancelled only when ExitWhenIdle drained cleanly;
		// if ctx was forcibly killed (simulated agent crash!), abort immediately without flushing!
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := a.postSubmitBatch(ctx, batch)
		if err == nil {
			batch = batch[:0]
		}
		return err
	}

	for {
		select {
		case item, ok := <-resCh:
			if !ok {
				return flush()
			}
			batch = append(batch, item)
			if len(batch) >= a.cfg.SubmitBatchSize {
				if err := flush(); err != nil && !a.cfg.Quiet {
					log.Printf("[agent:%s] submit batch retry error: %v", a.cfg.AgentID, err)
				}
			}
		case <-ticker.C:
			if len(batch) > 0 {
				if err := flush(); err != nil && !a.cfg.Quiet {
					log.Printf("[agent:%s] periodic submit error: %v", a.cfg.AgentID, err)
				}
			}
		}
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = a.sendHeartbeat(ctx)
		}
	}
}

func (a *Agent) leaseBatch(ctx context.Context) ([]store.LeasedJob, error) {
	payload, err := EncodeZstdJSON(LeaseRequest{
		AgentID:      a.cfg.AgentID,
		Hostname:     a.hostname,
		VantageLabel: a.cfg.VantageLabel,
		GeoCountry:   a.cfg.GeoCountry,
		ASN:          a.cfg.ASN,
		Version:      a.cfg.Version,
		Workers:      a.cfg.Workers,
		Limit:        a.cfg.LeaseBatchSize,
	})
	if err != nil {
		return nil, err
	}
	url := strings.TrimRight(a.cfg.OrchestratorURL, "/") + "/api/v1/agent/lease"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "zstd")
	req.Header.Set("Accept-Encoding", "zstd")
	if a.cfg.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.AuthToken)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("lease HTTP %d", resp.StatusCode)
	}
	var lr LeaseResponse
	if err := DecodeJSONBody(resp.Header, resp.Body, 32*1024*1024, &lr); err != nil {
		return nil, err
	}
	var parsedCIDRs []netip.Prefix
	for _, raw := range lr.ExcludedCIDRs {
		if pfx, pErr := netip.ParsePrefix(raw); pErr == nil {
			parsedCIDRs = append(parsedCIDRs, pfx)
		}
	}
	a.optOutMu.Lock()
	a.excludedDomains = append([]string(nil), lr.ExcludedDomains...)
	a.excludedCIDRs = parsedCIDRs
	a.optOutMu.Unlock()
	return lr.Jobs, nil
}

func (a *Agent) postSubmitBatch(ctx context.Context, items []store.SubmittedItem) error {
	payload, err := EncodeZstdJSON(SubmitRequest{
		AgentID:      a.cfg.AgentID,
		VantageLabel: a.cfg.VantageLabel,
		Items:        items,
	})
	if err != nil {
		return err
	}
	url := strings.TrimRight(a.cfg.OrchestratorURL, "/") + "/api/v1/agent/submit"

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "zstd")
		req.Header.Set("Accept-Encoding", "zstd")
		if a.cfg.AuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+a.cfg.AuthToken)
		}
		resp, err := a.httpClient.Do(req)
		if err != nil {
			lastErr = err
			sleepCtx(ctx, 500*time.Millisecond)
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		lastErr = fmt.Errorf("submit HTTP %d", resp.StatusCode)
		sleepCtx(ctx, 500*time.Millisecond)
	}
	return lastErr
}

func (a *Agent) sendHeartbeat(ctx context.Context) error {
	payload, err := EncodeZstdJSON(store.AgentHeartbeat{
		AgentID:      a.cfg.AgentID,
		Hostname:     a.hostname,
		VantageLabel: a.cfg.VantageLabel,
		GeoCountry:   a.cfg.GeoCountry,
		ASN:          a.cfg.ASN,
		Version:      a.cfg.Version,
		Workers:      a.cfg.Workers,
	})
	if err != nil {
		return err
	}
	url := strings.TrimRight(a.cfg.OrchestratorURL, "/") + "/api/v1/agent/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "zstd")
	if a.cfg.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.AuthToken)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
