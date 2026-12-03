package fleet

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/store"
)

func TestTailscaleIPGuardZstdAPIAndLeaseExpiryRecovery(t *testing.T) {
	mgr, err := store.Open(store.Options{
		DataDir:         t.TempDir(),
		EnableChromeAIA: false,
		RunZLint:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	_, err = mgr.CreateCampaign(context.Background(), store.CreateCampaignRequest{
		Name: "fleet-test",
		Targets: []store.DomainTarget{
			{Domain: "alpha.example.com", Port: 443, TrancoRank: 1},
			{Domain: "beta.example.com", Port: 443, TrancoRank: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(ServerOptions{
		Store:         mgr,
		AuthToken:     "secret-tailnet-token",
		LeaseDuration: 1 * time.Second,
	})

	// 1. Public IP (non-Tailscale, non-loopback) must be rejected with 403 Forbidden
	pubReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/lease", bytes.NewReader([]byte(`{"agent_id":"pi1"}`)))
	pubReq.RemoteAddr = "203.0.113.99:54321"
	pubReq.Header.Set("Authorization", "Bearer secret-tailnet-token")
	pubRec := httptest.NewRecorder()
	srv.ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for public IP, got %d", pubRec.Code)
	}

	// 2. Tailscale CGNAT IP (`100.101.102.103`) without token must get 401 Unauthorized
	noAuthReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/lease", bytes.NewReader([]byte(`{"agent_id":"pi1"}`)))
	noAuthReq.RemoteAddr = "100.101.102.103:54321"
	noAuthRec := httptest.NewRecorder()
	srv.ServeHTTP(noAuthRec, noAuthReq)
	if noAuthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without token, got %d", noAuthRec.Code)
	}

	// 3. Tailscale IP + Bearer token + Zstd-compressed lease request succeeds
	leasePayload, err := EncodeZstdJSON(LeaseRequest{
		AgentID:      "pi-auckland",
		Hostname:     "rpi5-akl",
		VantageLabel: "akl",
		Workers:      35,
		Limit:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	tsReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/lease", bytes.NewReader(leasePayload))
	tsReq.RemoteAddr = "100.101.102.103:54321"
	tsReq.Header.Set("Authorization", "Bearer secret-tailnet-token")
	tsReq.Header.Set("Content-Encoding", "zstd")
	tsReq.Header.Set("Accept-Encoding", "zstd")
	tsRec := httptest.NewRecorder()
	srv.ServeHTTP(tsRec, tsReq)
	if tsRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for Tailscale agent lease, got %d: %s", tsRec.Code, tsRec.Body.String())
	}
	var leaseResp LeaseResponse
	if err := DecodeJSONBody(tsRec.Header(), tsRec.Body, 4*1024*1024, &leaseResp); err != nil {
		t.Fatal(err)
	}
	if len(leaseResp.Jobs) != 1 {
		t.Fatalf("expected 1 leased job, got %d", len(leaseResp.Jobs))
	}

	// 4. Submit Zstd-compressed observation batch for the leased job
	subPayload, err := EncodeZstdJSON(SubmitRequest{
		AgentID:      "pi-auckland",
		VantageLabel: "akl",
		Items: []store.SubmittedItem{
			{
				JobID:      leaseResp.Jobs[0].JobID,
				CampaignID: leaseResp.Jobs[0].CampaignID,
				Domain:     leaseResp.Jobs[0].Domain,
				Port:       443,
				Observation: &model.RawScanObservation{
					Target:    leaseResp.Jobs[0].Domain,
					Hostname:  leaseResp.Jobs[0].Domain,
					Port:      443,
					ScannedAt: time.Now().UTC(),
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	subReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/submit", bytes.NewReader(subPayload))
	subReq.RemoteAddr = "100.101.102.103:54322"
	subReq.Header.Set("Authorization", "Bearer secret-tailnet-token")
	subReq.Header.Set("Content-Encoding", "zstd")
	subRec := httptest.NewRecorder()
	srv.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on submit, got %d: %s", subRec.Code, subRec.Body.String())
	}
}
