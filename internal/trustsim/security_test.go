package trustsim_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
	"github.com/jvehent/netsec-observatory/internal/trustsim"
)

func TestChromeAIABlocksSSRFToInternalAndMetadataEndpoints(t *testing.T) {
	// Spin up a local HTTP listener simulating an internal service / metadata endpoint
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var hits atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	// Create an untrusted certificate whose AIA caIssuers points to localhost, Tailscale, cloud metadata, and .internal
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Unknown Intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	issuerDER, _ := x509.CreateCertificate(rand.Reader, issuerTmpl, issuerTmpl, &issuerKey.PublicKey, issuerKey)
	issuerCert, _ := x509.ParseCertificate(issuerDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "attacker.example.com"},
		DNSNames:     []string{"attacker.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{
			fmt.Sprintf("http://127.0.0.1:%d/ca.crt", port),
			"http://127.0.0.1/ca.crt",
			"http://169.254.169.254/latest/meta-data/",
			"http://100.105.157.53:8080/api/v1/campaigns",
			"http://ca.corp.internal/issuer.cer",
		},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, issuerCert, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}

	// Enable live Chrome AIA (with default real HTTP fetcher, NOT mocked!)
	sim, err := trustsim.NewSimulator(trustsim.Options{
		Refs:            refsync.NewEmptyBundle(),
		EnableChromeAIA: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	chain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER}, nil, nil)
	res := sim.EvaluateChain(context.Background(), chain, "attacker.example.com")
	if res.Chrome.Trusted {
		t.Fatalf("expected untrusted verdict, got %+v", res.Chrome)
	}
	if hits.Load() != 0 {
		t.Fatalf("SSRF vulnerability: local HTTP listener received %d AIA requests!", hits.Load())
	}
}
