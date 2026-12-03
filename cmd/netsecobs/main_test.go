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
}
