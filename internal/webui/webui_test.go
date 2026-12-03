package webui

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jvehent/netsec-observatory/internal/fleet"
	"github.com/jvehent/netsec-observatory/internal/store"
)

func TestMilestone7Smoke1000CampaignReportsSQLCookbookAndWebUI(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 1,000-domain end-to-end Milestone 7 smoke campaign in -short mode")
	}

	// 1. Spin up local authoritative DNS + TLS 1.3 + Intermediate CA chain server
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	loopIP := net.ParseIP("127.0.0.1").To4()
	dnsSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			for _, q := range r.Question {
				if q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   loopIP,
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	defer func() { _ = dnsSrv.Shutdown() }()

	rootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Smoke Root CA", Organization: []string{"Test PKI"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootPriv.PublicKey, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	interPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Smoke Interm E1", Organization: []string{"Let's Encrypt"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(180 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interPriv.PublicKey, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	interCert, _ := x509.ParseCertificate(interDER)

	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "*.smoke.example"},
		DNSNames:     []string{"*.smoke.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafPriv.PublicKey, interPriv)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, interDER, rootDER},
			PrivateKey:  leafPriv,
		}},
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tlsPort := ln.Addr().(*net.TCPAddr).Port

	httpsSrv := &http.Server{
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = httpsSrv.Serve(ln) }()
	defer func() { _ = httpsSrv.Close() }()

	// 2. Open store + orchestrator + embedded Web UI
	dataDir := t.TempDir()
	mgr, err := store.Open(store.Options{
		DataDir:         dataDir,
		EnableChromeAIA: false,
		RunZLint:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	uiHandler := NewHandler(mgr)
	orchSrv := fleet.NewServer(fleet.ServerOptions{
		Store:     mgr,
		UIHandler: uiHandler,
	})
	ts := httptest.NewServer(orchSrv)
	defer ts.Close()

	// 3. Create & run 1,000-domain smoke campaign
	const nDomains = 1000
	targets := make([]store.DomainTarget, nDomains)
	for i := 0; i < nDomains; i++ {
		targets[i] = store.DomainTarget{
			Domain:     fmt.Sprintf("host-%d.smoke.example", i),
			Port:       tlsPort,
			TrancoRank: i + 1,
		}
	}
	ctx := context.Background()
	camp, err := mgr.CreateCampaign(ctx, store.CreateCampaignRequest{
		Name:        "m7-smoke-1000",
		Mode:        "any-vantage",
		ScanProfile: "fast",
		Seed:        7,
		Targets:     targets,
	})
	if err != nil {
		t.Fatal(err)
	}

	acfg := fleet.DefaultAgentConfig()
	acfg.OrchestratorURL = ts.URL
	acfg.AgentID = "local-smoke-agent"
	acfg.VantageLabel = "local"
	acfg.Workers = 50
	acfg.LeaseBatchSize = 250
	acfg.SubmitBatchSize = 100
	acfg.ExitWhenIdle = true
	acfg.ConnectTimeout = 2 * time.Second
	acfg.HandshakeTimeout = 2 * time.Second
	acfg.DNSResolvers = []string{pc.LocalAddr().String()}
	acfg.AllowPrivateIPs = true
	acfg.DisableQUIC = true
	acfg.HTTPPort = -1
	acfg.Quiet = true

	if err := fleet.NewAgent(acfg).Run(ctx); err != nil {
		t.Fatalf("1,000-domain smoke agent failed: %v", err)
	}

	st, err := mgr.GetCampaign(camp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.CompletedCount != nDomains {
		t.Fatalf("expected %d completed domains, got %+v", nDomains, st)
	}

	// 4. Generate all research reports (`summary`, `pqc`, `protocols`, `ciphers`, `cas`, `trust-divergences`, `sc081`, `hsts`)
	for _, kind := range []string{"summary", "pqc", "protocols", "ciphers", "cas", "trust-divergences", "sc081", "hsts"} {
		doc, err := mgr.GenerateReport(ctx, "", camp.ID, kind)
		if err != nil {
			t.Fatalf("GenerateReport(%q) error: %v", kind, err)
		}
		md, err := store.FormatReport(doc, "markdown")
		if err != nil || !strings.Contains(md, "|") {
			t.Fatalf("FormatReport(%q) failed: err=%v md=%q", kind, err, md)
		}
	}

	// 5. Execute all SQLite analytical scripts in `queries/01_*.sql` .. `queries/07_*.sql`
	sqlFiles, err := filepath.Glob(filepath.Join("..", "..", "queries", "0[1-7]_*.sql"))
	if err != nil || len(sqlFiles) != 7 {
		t.Fatalf("expected 7 SQLite query files in ../../queries, got %d (err=%v)", len(sqlFiles), err)
	}
	for _, qf := range sqlFiles {
		sqlBytes, rErr := os.ReadFile(qf)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if _, qErr := mgr.ExecuteQuery(ctx, "", string(sqlBytes)); qErr != nil {
			t.Fatalf("query file %s failed: %v", filepath.Base(qf), qErr)
		}
	}

	// 6. Verify PKI graph queries (`issuereecount`, `paths`) and `.tar.zst` raw chain export
	eeCounts, err := mgr.ComputeIssuerEECounts(ctx, "", 10)
	if err != nil || len(eeCounts) == 0 {
		t.Fatalf("expected non-empty issuereecount, got %v (err=%v)", eeCounts, err)
	}
	archivePath := filepath.Join(t.TempDir(), "chains.tar.zst")
	exported, err := mgr.ExportRawChains(ctx, archivePath, 0)
	if err != nil || exported == 0 {
		t.Fatalf("expected exported raw chains in .tar.zst, got count=%d err=%v", exported, err)
	}

	// 7. Verify Embedded Web UI & Certsplainer 2.0 HTTP endpoints
	idxResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	idxBody, _ := io.ReadAll(idxResp.Body)
	_ = idxResp.Body.Close()
	if idxResp.StatusCode != 200 || !strings.Contains(string(idxBody), "Certsplainer 2.0") {
		t.Fatalf("unexpected Web UI index response: status=%d", idxResp.StatusCode)
	}

	ovResp, err := http.Get(ts.URL + "/ui/api/overview")
	if err != nil {
		t.Fatal(err)
	}
	_ = ovResp.Body.Close()
	if ovResp.StatusCode != 200 {
		t.Fatalf("overview status=%d", ovResp.StatusCode)
	}

	scResp, err := http.Get(ts.URL + "/ui/api/scan/1")
	if err != nil {
		t.Fatal(err)
	}
	var scData map[string]any
	_ = json.NewDecoder(scResp.Body).Decode(&scData)
	_ = scResp.Body.Close()
	if scResp.StatusCode != 200 || scData["domain"] == "" {
		t.Fatalf("unexpected /ui/api/scan/1 response: %d %+v", scResp.StatusCode, scData)
	}

	certResp, err := http.Get(ts.URL + "/ui/api/cert/" + eeCounts[0].CertSHA256[:16])
	if err != nil {
		t.Fatal(err)
	}
	_ = certResp.Body.Close()
	if certResp.StatusCode != 200 {
		t.Fatalf("Certsplainer /ui/api/cert status=%d", certResp.StatusCode)
	}
}
