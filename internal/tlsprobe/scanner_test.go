package tlsprobe_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/tlsprobe"
)

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.internal"},
		DNSNames:     []string{"test.example.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestScannerAgainstGoTLS12AndTLS13WithPQC(t *testing.T) {
	cert := generateSelfSignedCert(t)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	opts := tlsprobe.DefaultOptions()
	opts.SNI = "test.example.internal"
	scanner := tlsprobe.NewScanner(opts)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, err := scanner.Probe(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("Probe failed: %v", err)
	}
	if !report.HasTLS {
		t.Fatalf("expected HasTLS=true")
	}
	if !slices.Equal(report.SupportedVersions, []model.ProtocolVersion{model.VersionTLS12, model.VersionTLS13}) {
		t.Fatalf("SupportedVersions = %v, want [TLSv1.2 TLSv1.3]", report.SupportedVersions)
	}
	if report.ALPNSelected != "h2" {
		t.Errorf("ALPNSelected = %q, want h2", report.ALPNSelected)
	}
	if len(report.ObservedRawChains) == 0 || len(report.ObservedRawChains[0].CertsDER) != 1 {
		t.Fatalf("expected raw certificate chain captured from TLS 1.2 handshake, got %d chains", len(report.ObservedRawChains))
	}

	// Verify X25519MLKEM768 and SecP256r1MLKEM768 were both detected in SupportedGroups!
	var groupIDs []uint16
	for _, g := range report.SupportedGroups {
		if g.Protocol == model.VersionTLS13 {
			groupIDs = append(groupIDs, g.GroupID)
		}
	}
	if !slices.Contains(groupIDs, iana.GroupX25519MLKEM768) || !slices.Contains(groupIDs, iana.GroupSecP256r1MLKEM768) {
		t.Fatalf("expected PQC hybrid groups in TLS 1.3 SupportedGroups, got %v", groupIDs)
	}
	if report.Intolerance.PQKeyShareIntolerant {
		t.Errorf("expected PQKeyShareIntolerant=false")
	}
}

func TestScannerDetectsPQKeyShareMiddleboxIntolerance(t *testing.T) {
	// Simulate a broken middlebox in front of a TLS 1.3 server that RSTs/drops any TCP connection
	// whose initial TLS record exceeds 600 bytes (dropping ~1.3KB ML-KEM ClientHellos while allowing X25519!).
	cert := generateSelfSignedCert(t)
	backendLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	go func() {
		for {
			clientConn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(cc net.Conn) {
				defer cc.Close()
				var hdr [5]byte
				if _, err := io.ReadFull(cc, hdr[:]); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if recLen > 700 {
					// Simulate PQC middlebox blackhole/drop on oversized key_share!
					return
				}
				body := make([]byte, recLen)
				if _, err := io.ReadFull(cc, body); err != nil {
					return
				}
				bc, err := net.Dial("tcp", backendLn.Addr().String())
				if err != nil {
					return
				}
				defer bc.Close()
				_, _ = bc.Write(hdr[:])
				_, _ = bc.Write(body)
				go io.Copy(bc, cc)
				_, _ = io.Copy(cc, bc)
			}(clientConn)
		}
	}()

	opts := tlsprobe.DefaultOptions()
	opts.HandshakeTimeout = 500 * time.Millisecond
	scanner := tlsprobe.NewScanner(opts)

	report, err := scanner.Probe(context.Background(), proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("Probe failed: %v", err)
	}
	if !report.HasTLS || !slices.Contains(report.SupportedVersions, model.VersionTLS13) {
		t.Fatalf("expected classical TLS 1.3 fallback to succeed behind PQC-intolerant middlebox, got versions=%v", report.SupportedVersions)
	}
	if !report.Intolerance.PQKeyShareIntolerant {
		t.Fatalf("expected PQKeyShareIntolerant=true for oversized ClientHello middlebox drop")
	}
}
