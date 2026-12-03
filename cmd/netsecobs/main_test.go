package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jvehent/netsec-observatory/internal/tlshandshake"
)

func TestCLIScanAndSaveVerbatimRawChains(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "cli-test.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	wantPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	srv := &http.Server{
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	chainsDir := t.TempDir()
	code := run([]string{
		"scan",
		"--allow-private",
		"--no-quic",
		"--http-port", "-1",
		"--no-color",
		"--save-chains", chainsDir,
		fmt.Sprintf("127.0.0.1:%d", port),
	})
	if code != 0 {
		t.Fatalf("netsecobs scan exited with code %d, want 0", code)
	}

	entries, err := os.ReadDir(chainsDir)
	if err != nil {
		t.Fatal(err)
	}
	foundPEM := false
	foundWire := false
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pem") {
			foundPEM = true
			b, rErr := os.ReadFile(filepath.Join(chainsDir, e.Name()))
			if rErr != nil {
				t.Fatal(rErr)
			}
			if strings.TrimSpace(string(b)) != wantPEM {
				t.Fatalf("saved .pem mismatch:\ngot:\n%s\nwant:\n%s", string(b), wantPEM)
			}
		}
		if strings.HasSuffix(e.Name(), ".wire.bin") {
			foundWire = true
		}
	}
	if !foundPEM || !foundWire {
		t.Fatalf("expected both .pem and .wire.bin raw chain artifacts saved, got entries=%v", entries)
	}

	// Also verify `netsecobs cert <saved.pem>` subcommand works offline on the saved verbatim PEM chain!
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pem") {
			certCode := run([]string{"cert", "--no-color", filepath.Join(chainsDir, e.Name())})
			if certCode != 0 {
				t.Fatalf("netsecobs cert exited with %d, want 0", certCode)
			}
		}
	}

	// Verify `--assert trusted` returns exit code 2 against a self-signed (untrusted) local test listener
	assertFailCode := run([]string{
		"scan",
		"--allow-private",
		"--no-quic",
		"--http-port", "-1",
		"--no-color",
		"--assert", "trusted",
		fmt.Sprintf("127.0.0.1:%d", port),
	})
	if assertFailCode != 2 {
		t.Fatalf("expected --assert trusted against self-signed cert to exit 2, got %d", assertFailCode)
	}
}

func TestLiveScanJVehentOrg(t *testing.T) {
	if os.Getenv("NETSECOBS_LIVE_TESTS") != "1" {
		t.Skip("skipping live internet scan of j.vehent.org (set NETSECOBS_LIVE_TESTS=1 to run)")
	}
	chainsDir := t.TempDir()
	code := run([]string{
		"scan",
		"--no-color",
		"--assert", "trusted",
		"--save-chains", chainsDir,
		"j.vehent.org",
	})
	if code != 0 {
		t.Fatalf("live scan of j.vehent.org failed with exit code %d", code)
	}
	entries, err := os.ReadDir(chainsDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected raw certificate chain artifacts saved for j.vehent.org, got err=%v count=%d", err, len(entries))
	}

	// Verify structured ChainAnalyses trust verdicts on the saved raw PEM chain via offline simulator too!
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pem") {
			certCode := run([]string{"cert", "--no-color", "--host", "j.vehent.org", filepath.Join(chainsDir, e.Name())})
			if certCode != 0 {
				t.Fatalf("offline cert analysis of j.vehent.org saved chain failed with exit code %d", certCode)
			}
		}
	}
	_ = tlshandshake.DefaultScanOptions
}
