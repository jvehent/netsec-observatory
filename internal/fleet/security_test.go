package fleet_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/jvehent/netsec-observatory/internal/fleet"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/store"
	"github.com/jvehent/netsec-observatory/internal/webui"
)

func TestSecurityWebUIACLAuthCSRFAndShardTraversal(t *testing.T) {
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

	srv := fleet.NewServer(fleet.ServerOptions{
		Store:     mgr,
		AuthToken: "top-secret-token",
		UIHandler: webui.NewHandler(mgr),
	})

	// 1. Non-Tailscale / non-localhost public IP MUST be blocked on Web UI (`/`, `/ui/api/overview`) and `/api/v1/health`!
	for _, path := range []string{"/", "/ui/api/overview", "/ui/api/scans", "/api/v1/health"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.42:44321"
		req.Header.Set("Authorization", "Bearer top-secret-token")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for public IP on %s, got %d", path, rec.Code)
		}
	}

	// 2. Localhost without AuthToken MUST get 401 Unauthorized on Web UI `/` and `/ui/api/overview` when AuthToken is set!
	unauthUI := httptest.NewRequest(http.MethodGet, "/ui/api/overview", nil)
	unauthUI.RemoteAddr = "127.0.0.1:50000"
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, unauthUI)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on /ui/api/overview without token, got %d", unauthRec.Code)
	}

	// 3. Browser HTTP Basic auth with password == AuthToken succeeds on Web UI!
	basicUI := httptest.NewRequest(http.MethodGet, "/ui/api/overview", nil)
	basicUI.RemoteAddr = "127.0.0.1:50001"
	basicUI.SetBasicAuth("operator", "top-secret-token")
	basicRec := httptest.NewRecorder()
	srv.ServeHTTP(basicRec, basicUI)
	if basicRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on /ui/api/overview with Basic auth token, got %d", basicRec.Code)
	}
	if basicRec.Header().Get("X-Frame-Options") != "DENY" || basicRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing defensive HTTP security headers: %+v", basicRec.Header())
	}

	// 4. Shard path traversal (`?shard=../../../../tmp/pwn`) MUST return 400 Bad Request and create zero files!
	escapeTarget := filepath.Join(t.TempDir(), "escaped_shard")
	travReq := httptest.NewRequest(http.MethodGet, "/ui/api/overview?shard=../../../../"+escapeTarget, nil)
	travReq.RemoteAddr = "127.0.0.1:50002"
	travReq.Header.Set("Authorization", "Bearer top-secret-token")
	travRec := httptest.NewRecorder()
	srv.ServeHTTP(travRec, travReq)
	if travRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on shard path traversal, got %d", travRec.Code)
	}
	if _, statErr := os.Stat(escapeTarget + ".db"); statErr == nil {
		t.Fatalf("path traversal created arbitrary SQLite file outside dataDir!")
	}

	// 5. CSRF & Browser DNS-Rebinding checks even when AuthToken is empty (default local mode)!
	noTokenSrv := fleet.NewServer(fleet.ServerOptions{
		Store:     mgr,
		UIHandler: webui.NewHandler(mgr),
	})

	// 5a. Cross-site POST (`Sec-Fetch-Site: cross-site`) from 127.0.0.1 browser -> 403 Forbidden
	csrfReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/campaigns",
		strings.NewReader(`{"name":"csrf","targets":[{"domain":"example.com","port":443}]}`))
	csrfReq.RemoteAddr = "127.0.0.1:50003"
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfRec := httptest.NewRecorder()
	noTokenSrv.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-site CSRF POST, got %d", csrfRec.Code)
	}

	// 5b. Simple-CORS `Content-Type: text/plain` POST -> 415 Unsupported Media Type
	txtReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/campaigns",
		strings.NewReader(`{"name":"csrf","targets":[{"domain":"example.com","port":443}]}`))
	txtReq.RemoteAddr = "127.0.0.1:50004"
	txtReq.Header.Set("Content-Type", "text/plain")
	txtRec := httptest.NewRecorder()
	noTokenSrv.ServeHTTP(txtRec, txtReq)
	if txtRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 Unsupported Media Type on text/plain POST, got %d", txtRec.Code)
	}

	// 5c. DNS-Rebinding browser GET with `Host: rebind.attacker.example:8080` -> 403 Forbidden
	rebindReq := httptest.NewRequest(http.MethodGet, "http://rebind.attacker.example:8080/ui/api/overview", nil)
	rebindReq.RemoteAddr = "127.0.0.1:50005"
	rebindReq.Header.Set("Sec-Fetch-Mode", "cors")
	rebindRec := httptest.NewRecorder()
	noTokenSrv.ServeHTTP(rebindRec, rebindReq)
	if rebindRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on DNS-rebinding Host header, got %d", rebindRec.Code)
	}
}

func TestZstdDecompressionBombRejected(t *testing.T) {
	// Compress 25 MB of zeros into a tiny ~2 KB zstd bomb
	zeros := make([]byte, 25*1024*1024)
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	bomb := enc.EncodeAll(zeros, nil)
	_ = enc.Close()

	hdr := http.Header{}
	hdr.Set("Content-Encoding", "zstd")
	var dst map[string]any
	// With maxBytes = 1 MB (decompressed ceiling = 16 MB), the 25 MB zstd bomb must fail cleanly!
	err = fleet.DecodeJSONBody(hdr, bytes.NewReader(bomb), 1*1024*1024, &dst)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected zstd decompression bomb error, got %v", err)
	}
}

func TestChainSHA256CanonicalizationBlocksMirrorPathTraversalAndReadOnlyQueries(t *testing.T) {
	baseDir := t.TempDir()
	dataDir := filepath.Join(baseDir, "data")
	mirrorDir := filepath.Join(baseDir, "mirror")
	outsideFile := filepath.Join(baseDir, "pwned.pem")

	mgr, err := store.Open(store.Options{
		DataDir:         dataDir,
		MirrorChainsDir: mirrorDir,
		EnableChromeAIA: false,
		RunZLint:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.org"},
		DNSNames:     []string{"example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	// Submit observation with malicious forged ChainSHA256 attempting path traversal out of mirrorDir!
	_, err = mgr.SubmitObservations(context.Background(), []store.SubmittedItem{
		{
			Domain: "example.org",
			Port:   443,
			Observation: &model.RawScanObservation{
				Target:    "example.org",
				Hostname:  "example.org",
				Port:      443,
				ScannedAt: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC), // Out-of-range year must also be clamped!
				ObservedRawChains: []model.RawCertChain{
					{
						ChainSHA256: "abcd/../../../../pwned",
						RawChainPEM: pemStr,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, statErr := os.Stat(outsideFile); statErr == nil {
		t.Fatalf("path traversal wrote file outside MirrorChainsDir: %s", outsideFile)
	}

	// Verify forged year 9999 was clamped to current UTC month shard instead of creating scans_9999_12.db
	for _, sk := range mgr.ListShardKeys() {
		if strings.HasPrefix(sk, "9999_") {
			t.Fatalf("expected out-of-range ScannedAt year 9999 to be clamped, found shard %s", sk)
		}
	}

	// Verify ExecuteQuery enforces PRAGMA query_only = ON (read-only mode)
	if _, mutErr := mgr.ExecuteQuery(context.Background(), "", "DELETE FROM scans"); mutErr == nil {
		t.Fatalf("expected ExecuteQuery to block write/DELETE queries under query_only=ON!")
	}
}

func TestPerIPConcurrencyCoordinatorAndDoNotScanCancellation(t *testing.T) {
	coord := fleet.NewHostRateCoordinatorWithConcurrency(20*time.Millisecond, 2)
	var active atomic.Int32
	var peak atomic.Int32
	var wg sync.WaitGroup

	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := coord.AcquireIP(context.Background(), "199.47.252.56")
			if err != nil {
				t.Errorf("AcquireIP error: %v", err)
				return
			}
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)
			rel()
		}()
	}
	wg.Wait()
	if peak.Load() > 2 {
		t.Fatalf("expected max 2 concurrent scans to single IP, observed peak=%d", peak.Load())
	}

	// Verify AddDoNotScan cancels pending jobs for opted-out domain + subdomains and records CIDR opt-outs
	mgr, err := store.Open(store.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	camp, err := mgr.CreateCampaign(context.Background(), store.CreateCampaignRequest{
		Name: "optout-test",
		Targets: []store.DomainTarget{
			{Domain: "keep.example.com", Port: 443},
			{Domain: "optout.org", Port: 443},
			{Domain: "sub.optout.org", Port: 443},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddDoNotScan("optout.org", "domain", "owner requested opt-out"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddDoNotScan("198.51.100.0/24", "cidr", "netblock opt-out"); err != nil {
		t.Fatal(err)
	}

	jobs, err := mgr.LeaseJobs(context.Background(), "agent-1", "v1", 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].Domain != "keep.example.com" {
		t.Fatalf("expected only keep.example.com to remain pending after opt-out, leased=%+v", jobs)
	}
	st, _ := mgr.GetCampaign(camp.ID)
	if st.FailedCount != 2 {
		t.Fatalf("expected 2 cancelled jobs reflected in campaign failed_count, got %+v", st)
	}
	doms, cidrs, err := mgr.ListDoNotScanRules()
	if err != nil || len(doms) != 1 || len(cidrs) != 1 || cidrs[0] != "198.51.100.0/24" {
		t.Fatalf("unexpected ListDoNotScanRules: doms=%v cidrs=%v err=%v", doms, cidrs, err)
	}
}
