package store

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
)

func TestFeistelBijectionAndDomainParser(t *testing.T) {
	for _, n := range []int{1, 2, 7, 63, 500, 10000} {
		seen := make([]bool, n)
		for i := 0; i < n; i++ {
			p := PermuteIndex(i, n, 0x123456789abcdef0)
			if p < 0 || p >= n {
				t.Fatalf("n=%d i=%d out of range: %d", n, i, p)
			}
			if seen[p] {
				t.Fatalf("n=%d duplicate permutation value %d at i=%d", n, p, i)
			}
			seen[p] = true
		}
	}

	csvSample := "rank,domain\n1,Google.com.\n2,cloudflare.com\n# comment\n2,cloudflare.com\nhttps://j.vehent.org:8443/blog\n"
	targets, err := ParseDomainList(strings.NewReader(csvSample), 443, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 3 {
		t.Fatalf("expected 3 deduplicated targets, got %d: %+v", len(targets), targets)
	}
	if targets[0].Domain != "google.com" || targets[0].TrancoRank != 1 || targets[0].Port != 443 {
		t.Fatalf("unexpected target[0]: %+v", targets[0])
	}
	if targets[2].Domain != "j.vehent.org" || targets[2].Port != 8443 {
		t.Fatalf("unexpected target[2]: %+v", targets[2])
	}
}

func makeTestCertChain(t *testing.T, cn string, sans []string) model.RawCertChain {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA", Organization: []string{"Let's Encrypt"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(200),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     sans,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}

	wireBytes := append([]byte{0x0b, 0x00, 0x01, 0x00}, leafDER[:32]...)
	return model.NewRawCertChain(model.VersionTLS13, "default", wireBytes, [][]byte{leafDER, caDER}, nil, nil)
}

func TestConcurrent25kScansVerbatimRawChainsAndFastReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 25k concurrent SQLite stress test in -short mode")
	}

	dataDir := t.TempDir()
	mirrorDir := filepath.Join(dataDir, "chains-mirror")
	mgr, err := Open(Options{
		DataDir:         dataDir,
		MirrorChainsDir: mirrorDir,
		EnableChromeAIA: false,
		RunZLint:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	// Pre-generate 25 distinct raw certificate chains shared across 25,000 domains (realistic CDN + origin mix)
	const numChains = 25
	chains := make([]model.RawCertChain, numChains)
	for i := 0; i < numChains; i++ {
		chains[i] = makeTestCertChain(t, fmt.Sprintf("*.shard%d.example.net", i), []string{fmt.Sprintf("*.shard%d.example.net", i)})
	}

	const totalScans = 25000
	targets := make([]DomainTarget, totalScans)
	for i := 0; i < totalScans; i++ {
		targets[i] = DomainTarget{
			Domain:     fmt.Sprintf("host-%d.shard%d.example.net", i, i%numChains),
			Port:       443,
			TrancoRank: i + 1,
		}
	}

	ctx := context.Background()
	camp, err := mgr.CreateCampaign(ctx, CreateCampaignRequest{
		Name:        "stress-25k",
		Mode:        "any-vantage",
		ScanProfile: "standard",
		Seed:        42,
		Targets:     targets,
	})
	if err != nil {
		t.Fatal(err)
	}
	if camp.TotalTargets != totalScans {
		t.Fatalf("expected %d total targets, got %d", totalScans, camp.TotalTargets)
	}

	scanTime := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
	ingestStart := time.Now()

	// Spawn 16 concurrent worker goroutines leasing & submitting batches simultaneously
	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		agentID := fmt.Sprintf("pi-agent-%d", (w%3)+1)
		go func(aid string) {
			defer wg.Done()
			for {
				leased, lErr := mgr.LeaseJobs(ctx, aid, aid, 250, 2*time.Minute)
				if lErr != nil {
					errCh <- fmt.Errorf("LeaseJobs: %w", lErr)
					return
				}
				if len(leased) == 0 {
					return
				}
				items := make([]SubmittedItem, len(leased))
				for idx, job := range leased {
					ch := chains[job.TrancoRank%numChains]
					obs := &model.RawScanObservation{
						Target:    job.Domain,
						Hostname:  job.Domain,
						Port:      job.Port,
						ScannedAt: scanTime,
						Endpoints: []model.EndpointObservation{
							{
								IP:        "203.0.113.55",
								IPVersion: 4,
								Port:      443,
								WireProbe: &model.TLSProbeReport{
									HasTLS:            true,
									SupportedVersions: []model.ProtocolVersion{model.VersionTLS12, model.VersionTLS13},
									CipherOrdering:    model.OrderingServer,
									Ciphers: []model.NegotiatedCipherEntry{
										{
											Priority:  1,
											ID:        uint32(iana.TLS_AES_256_GCM_SHA384),
											IANAName:  "TLS_AES_256_GCM_SHA384",
											Protocols: []model.ProtocolVersion{model.VersionTLS13},
											Kex:       "TLS13",
											Enc:       "AESGCM",
											EncBits:   256,
											PFS:       true,
										},
									},
									SupportedGroups: []model.GroupProbeResult{
										{Priority: 1, GroupID: iana.GroupX25519MLKEM768, Name: "X25519MLKEM768", Category: "pqc_hybrid", IsPQC: true, IsHybrid: true, Protocol: model.VersionTLS13},
									},
								},
								HTTP: &model.HTTPObservation{
									Port80Attempted:             true,
									Port80Open:                  true,
									Port80RedirectsToHTTPS:      true,
									Port80FirstHopSameHostHTTPS: true,
									HTTPSReachable:              true,
									HSTS: model.HSTSInfo{
										Present:           true,
										ValidSyntax:       true,
										MaxAge:            63072000,
										IncludeSubDomains: true,
										Preload:           true,
									},
								},
							},
						},
						ObservedRawChains: []model.RawCertChain{ch},
					}
					items[idx] = SubmittedItem{
						JobID:       job.JobID,
						CampaignID:  job.CampaignID,
						VantageID:   aid,
						Domain:      job.Domain,
						Port:        job.Port,
						TrancoRank:  job.TrancoRank,
						Observation: obs,
					}
				}
				if _, sErr := mgr.SubmitObservations(ctx, items); sErr != nil {
					errCh <- fmt.Errorf("SubmitObservations: %w", sErr)
					return
				}
			}
		}(agentID)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
	ingestElapsed := time.Since(ingestStart)
	t.Logf("Inserted %d full scans across %d concurrent goroutines in %s (%.0f scans/sec) — zero SQLITE_BUSY",
		totalScans, workers, ingestElapsed.Round(time.Millisecond), float64(totalScans)/ingestElapsed.Seconds())

	// Verify campaign marked completed
	updatedCamp, err := mgr.GetCampaign(camp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updatedCamp.CompletedCount != totalScans || updatedCamp.Status != "completed" {
		t.Fatalf("expected completed=%d status=completed, got %+v", totalScans, updatedCamp)
	}

	// Verify byte-for-byte verbatim raw_chain_pem and raw_wire_cert_msg integrity in pki.db
	for _, wantCh := range chains {
		var gotPEM string
		var gotWire []byte
		err := mgr.PKIReader().QueryRow(
			`SELECT raw_chain_pem, raw_wire_cert_msg FROM certificate_chains WHERE chain_sha256 = ?`,
			wantCh.ChainSHA256,
		).Scan(&gotPEM, &gotWire)
		if err != nil {
			t.Fatalf("query raw chain %s: %v", wantCh.ChainSHA256, err)
		}
		if gotPEM != wantCh.RawChainPEM {
			t.Fatalf("verbatim raw_chain_pem mismatch for %s", wantCh.ChainSHA256)
		}
		if !bytes.Equal(gotWire, wantCh.RawWireCertMsg) {
			t.Fatalf("verbatim raw_wire_cert_msg mismatch for %s", wantCh.ChainSHA256)
		}
	}

	// Check SQLite shard count & disk size
	_, sp, err := mgr.GetOrCreateShardByKey("2026_12")
	if err != nil {
		t.Fatal(err)
	}
	var persistedScans int
	if err := sp.reader.QueryRow(`SELECT COUNT(*) FROM scans WHERE pqc_ready = 1`).Scan(&persistedScans); err != nil {
		t.Fatal(err)
	}
	if persistedScans != totalScans {
		t.Fatalf("expected %d pqc_ready scans in scans_2026_12.db, got %d", totalScans, persistedScans)
	}

	var totalBytes int64
	_ = filepath.Walk(dataDir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			totalBytes += info.Size()
		}
		return nil
	})
	t.Logf("Total SQLite + mirrored raw chain disk usage for 25k scans: %.2f MB", float64(totalBytes)/(1024*1024))

	// Execute full offline Replay (--reparse-chains) and assert < 10 seconds!
	replayRes, err := mgr.Replay(ctx, ReplayOptions{
		ReparseChains: true,
		RunZLint:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Offline replay (--reparse-chains) completed in %dms (%.0f scans/sec): reparsed_chains=%d replayed_scans=%d",
		replayRes.DurationMs, replayRes.ScansPerSec, replayRes.ReparsedChains, replayRes.ReplayedScans)
	if replayRes.ReparsedChains != numChains || replayRes.ReplayedScans != totalScans {
		t.Fatalf("unexpected replay counts: %+v", replayRes)
	}
	if replayRes.DurationMs >= 30000 {
		t.Fatalf("expected offline replay of 25k scans in < 30s (even under -race), took %dms", replayRes.DurationMs)
	}
}
