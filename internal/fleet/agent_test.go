package fleet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jvehent/netsec-observatory/internal/store"
)

func startMockDNSForCampaign(t *testing.T, ipStr string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	parsedIP := net.ParseIP(ipStr).To4()
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			for _, q := range r.Question {
				if q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   parsedIP,
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func startMockTLSWebsite(t *testing.T) int {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9001),
		Subject:      pkix.Name{CommonName: "*.bench.test"},
		DNSNames:     []string{"*.bench.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &http.Server{
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	return ln.Addr().(*net.TCPAddr).Port
}

func TestThreeAgents500DomainCampaignFailoverMemoryAndZeroDiskWrites(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 3-agent 500-domain end-to-end failover test in -short mode")
	}

	dnsAddr := startMockDNSForCampaign(t, "127.0.0.1")
	tlsPort := startMockTLSWebsite(t)

	orchestratorDataDir := t.TempDir()
	agentWorkDir := t.TempDir() // Empty workdir to verify zero disk writes by all 3 agents!

	mgr, err := store.Open(store.Options{
		DataDir:         orchestratorDataDir,
		EnableChromeAIA: false,
		RunZLint:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	// Create a 500-domain campaign
	const domainCount = 500
	targets := make([]store.DomainTarget, domainCount)
	for i := 0; i < domainCount; i++ {
		targets[i] = store.DomainTarget{
			Domain:     fmt.Sprintf("site-%d.bench.test", i),
			Port:       tlsPort,
			TrancoRank: i + 1,
		}
	}
	camp, err := mgr.CreateCampaign(context.Background(), store.CreateCampaignRequest{
		Name:        "3-pi-500-smoke",
		Mode:        "any-vantage",
		ScanProfile: "fast",
		Seed:        99,
		Targets:     targets,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Short 2-second lease duration so killing Agent #2 mid-batch recovers quickly!
	apiSrv := NewServer(ServerOptions{
		Store:         mgr,
		AuthToken:     "pi-tailnet-token",
		LeaseDuration: 2 * time.Second,
	})
	ts := httptest.NewServer(apiSrv)
	defer ts.Close()

	origWD, _ := os.Getwd()
	if err := os.Chdir(agentWorkDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	makeAgent := func(id string, leaseSize int, idleExit bool) *Agent {
		cfg := DefaultAgentConfig()
		cfg.OrchestratorURL = ts.URL
		cfg.AuthToken = "pi-tailnet-token"
		cfg.AgentID = id
		cfg.VantageLabel = id
		cfg.Workers = 35
		cfg.LeaseBatchSize = leaseSize
		cfg.SubmitBatchSize = 25
		cfg.IdlePollDelay = 300 * time.Millisecond
		cfg.ExitWhenIdle = idleExit
		cfg.ConnectTimeout = 2 * time.Second
		cfg.HandshakeTimeout = 2 * time.Second
		cfg.DNSResolvers = []string{dnsAddr}
		cfg.AllowPrivateIPs = true
		cfg.DisableQUIC = true
		cfg.HTTPPort = -1
		cfg.Quiet = true
		return NewAgent(cfg)
	}

	ctx, cancelAll := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancelAll()

	// Agent #2 will lease a batch and be killed mid-batch to test lease failover!
	ctxAgent2, killAgent2 := context.WithCancel(ctx)
	a1 := makeAgent("pi-us-east", 60, false)
	a2 := makeAgent("pi-eu-west", 80, false)
	a3 := makeAgent("pi-ap-south", 60, false)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = a1.Run(ctx) }()
	go func() { defer wg.Done(); _ = a2.Run(ctxAgent2) }()
	go func() { defer wg.Done(); _ = a3.Run(ctx) }()

	// Kill Agent #2 after 150ms (right after it leases its first 80 jobs!)
	time.AfterFunc(150*time.Millisecond, func() {
		killAgent2()
	})

	// Monitor campaign until all 500 jobs complete (including failover recovery of Agent #2's unsubmitted leases!)
	var peakHeapAlloc uint64
	for {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > peakHeapAlloc {
			peakHeapAlloc = ms.HeapAlloc
		}

		st, err := mgr.GetCampaign(camp.ID)
		if err != nil {
			t.Fatal(err)
		}
		if st.CompletedCount+st.FailedCount >= domainCount {
			if st.CompletedCount != domainCount {
				t.Fatalf("expected all %d domains completed without error, got completed=%d failed=%d",
					domainCount, st.CompletedCount, st.FailedCount)
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timed out waiting for 500-domain campaign failover completion: %+v", st)
		}
		time.Sleep(200 * time.Millisecond)
	}

	cancelAll()
	wg.Wait()

	// Verify zero files written into agentWorkDir by all 3 agents!
	entries, err := os.ReadDir(agentWorkDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero disk writes in agent working directory, found %d entries: %v", len(entries), entries)
	}

	heapMB := float64(peakHeapAlloc) / (1024 * 1024)
	t.Logf("3-agent 500-domain campaign (with Agent #2 killed mid-batch) completed 500/500 scans cleanly! Peak Go HeapAlloc=%.2f MB (a1=%d a2=%d a3=%d)",
		heapMB, a1.Completed(), a2.Completed(), a3.Completed())

	// Verify registered agents in state.db
	agents, err := mgr.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != 3 {
		t.Fatalf("expected 3 registered agents in state.db, got %d", len(agents))
	}
}
