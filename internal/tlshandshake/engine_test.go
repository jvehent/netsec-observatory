package tlshandshake_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/tlshandshake"
)

func TestHSTSAndHPKPAndAltSvcParsing(t *testing.T) {
	hsts := tlshandshake.ParseHSTSHeaders([]string{`max-age="63072000"; includeSubDomains; preload`})
	if !hsts.Present || !hsts.ValidSyntax || hsts.MaxAge != 63072000 || !hsts.IncludeSubDomains || !hsts.Preload {
		t.Fatalf("unexpected HSTS parse: %+v", hsts)
	}

	bad := tlshandshake.ParseHSTSHeaders([]string{"includeSubDomains; preload"})
	if bad.ValidSyntax || bad.ParseError == "" {
		t.Fatalf("expected missing max-age to fail HSTS syntax validation: %+v", bad)
	}

	dup := tlshandshake.ParseHSTSHeaders([]string{"max-age=100; max-age=200"})
	if dup.ValidSyntax {
		t.Fatalf("expected duplicate max-age directive to fail syntax validation")
	}

	hpkp := tlshandshake.ParseHPKPHeaders(nil, []string{`max-age=1296000; includeSubDomains; pin-sha256="AAA="; pin-sha256="BBB="`})
	if !hpkp.Present || !hpkp.ReportOnly || len(hpkp.PinsSHA256) != 2 {
		t.Fatalf("unexpected HPKP parse: %+v", hpkp)
	}

	adv, port := tlshandshake.ParseAltSvcHTTP3(`h2=":443", h3=":8443"; ma=86400`)
	if !adv || port != 8443 {
		t.Fatalf("ParseAltSvcHTTP3 = (%v, %d), want (true, 8443)", adv, port)
	}
}

func makeECDSACert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func makeRSACert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(202),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func makeECHKeyAndConfigList(t *testing.T, publicName string) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := priv.PublicKey().Bytes()

	var contents bytes.Buffer
	contents.WriteByte(0x42) // config_id
	var u2 [2]byte
	binary.BigEndian.PutUint16(u2[:], 0x0020) // DHKEM(X25519, HKDF-SHA256)
	contents.Write(u2[:])
	binary.BigEndian.PutUint16(u2[:], uint16(len(pubBytes)))
	contents.Write(u2[:])
	contents.Write(pubBytes)
	// cipher_suites: HKDF-SHA256 (0x0001) + AES-128-GCM (0x0001)
	binary.BigEndian.PutUint16(u2[:], 4)
	contents.Write(u2[:])
	contents.Write([]byte{0x00, 0x01, 0x00, 0x01})
	contents.WriteByte(64) // maximum_name_length
	contents.WriteByte(byte(len(publicName)))
	contents.WriteString(publicName)
	contents.Write([]byte{0x00, 0x00}) // extensions

	var singleConfig bytes.Buffer
	binary.BigEndian.PutUint16(u2[:], 0xFE0D)
	singleConfig.Write(u2[:])
	binary.BigEndian.PutUint16(u2[:], uint16(contents.Len()))
	singleConfig.Write(u2[:])
	singleConfig.Write(contents.Bytes())

	var configList bytes.Buffer
	binary.BigEndian.PutUint16(u2[:], uint16(singleConfig.Len()))
	configList.Write(u2[:])
	configList.Write(singleConfig.Bytes())

	echKey := tls.EncryptedClientHelloKey{
		Config:     singleConfig.Bytes(),
		PrivateKey: priv.Bytes(),
	}
	return echKey, configList.Bytes()
}

func TestFullEngineMultiPersonaECHQUICAndHTTP(t *testing.T) {
	ecdsaCert := makeECDSACert(t, "dual.example.test")
	rsaCert := makeRSACert(t, "dual.example.test")
	defaultCatchAllCert := makeECDSACert(t, "catchall-origin.example.internal")
	echKey, echConfigList := makeECHKeyAndConfigList(t, "public-ech.example.test")

	// 1. Start HTTPS (HTTP/2 + TLS 1.2/1.3 + Dual ECDSA/RSA + No-SNI vhost + ECH) server on TCP
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	httpsPort := tcpLn.Addr().(*net.TCPAddr).Port

	// 2. Start QUIC / HTTP/3 server on UDP
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	quicPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=86400`, quicPort))
		w.Header().Set("Server", "netsecobs-test/1.0")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	tlsServerCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{echKey},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if chi.ServerName == "" {
				return &defaultCatchAllCert, nil
			}
			// Select ECDSA if client supports ECDSA, otherwise fall back to RSA!
			if err := chi.SupportsCertificate(&ecdsaCert); err == nil {
				return &ecdsaCert, nil
			}
			return &rsaCert, nil
		},
	}

	httpsSrv := &http.Server{
		Handler:   handler,
		TLSConfig: tlsServerCfg,
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	go func() {
		_ = httpsSrv.Serve(tls.NewListener(tcpLn, tlsServerCfg))
	}()
	defer func() { _ = httpsSrv.Close() }()

	h3Srv := &http3.Server{
		Handler: handler,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates:     []tls.Certificate{ecdsaCert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		}),
	}
	go func() {
		_ = h3Srv.Serve(udpConn)
	}()
	defer func() { _ = h3Srv.Close() }()

	// 3. Start Port-80-equivalent cleartext HTTP redirect server
	http80Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer http80Ln.Close()
	http80Port := http80Ln.Addr().(*net.TCPAddr).Port
	http80Srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, fmt.Sprintf("https://dual.example.test:%d/", httpsPort), http.StatusMovedPermanently)
		}),
	}
	go func() { _ = http80Srv.Serve(http80Ln) }()
	defer func() { _ = http80Srv.Close() }()

	// 4. Start Authoritative Mock DNS server serving A, CAA, and HTTPS RR (with ECH + h3!)
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	dnsMux := dns.NewServeMux()
	dnsMux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 {
			q := r.Question[0]
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("127.0.0.1"),
				})
			case dns.TypeCAA:
				if q.Name == "example.test." {
					m.Answer = append(m.Answer, &dns.CAA{
						Hdr:   dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60},
						Tag:   "issue",
						Value: "letsencrypt.org",
					})
				}
			case dns.TypeHTTPS:
				m.Answer = append(m.Answer, &dns.HTTPS{
					SVCB: dns.SVCB{
						Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
						Priority: 1,
						Target:   ".",
						Value: []dns.SVCBKeyValue{
							&dns.SVCBAlpn{Alpn: []string{"h3", "h2"}},
							&dns.SVCBPort{Port: uint16(quicPort)},
							&dns.SVCBECHConfig{ECH: echConfigList},
						},
					},
				})
			}
		}
		_ = w.WriteMsg(m)
	})
	dnsSrv := &dns.Server{PacketConn: dnsConn, Handler: dnsMux}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	defer func() { _ = dnsSrv.Shutdown() }()

	// 5. Run the Full Milestone 2 Engine!
	opts := tlshandshake.DefaultScanOptions()
	opts.AllowPrivateIPs = true
	opts.DNSResolvers = []string{dnsConn.LocalAddr().String()}
	opts.HTTPPort = http80Port
	engine := tlshandshake.NewEngine(opts)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	obs, err := engine.Scan(ctx, fmt.Sprintf("dual.example.test:%d", httpsPort))
	if err != nil {
		t.Fatalf("Engine.Scan failed: %v", err)
	}

	// Verify DNS
	if obs.DNS == nil || !obs.DNS.ECHAdvertised || obs.DNS.CAAMatchedDomain != "example.test" {
		t.Fatalf("unexpected DNS observation: %+v", obs.DNS)
	}
	if len(obs.Endpoints) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(obs.Endpoints))
	}
	ep := obs.Endpoints[0]

	// Verify ALL THREE distinct certificates (ECDSA leaf, RSA leaf, and catch-all no-SNI leaf) were harvested!
	if len(obs.ObservedRawChains) != 3 {
		t.Fatalf("expected 3 unique raw certificate chains (ECDSA, RSA, no-SNI), got %d", len(obs.ObservedRawChains))
	}

	personaByName := make(map[string]string)
	echAccepted := false
	for _, ph := range ep.PersonaHandshakes {
		if ph.Succeeded && ph.LeafSummary != nil {
			personaByName[ph.Persona] = ph.LeafSummary.KeyAlgorithm + ":" + ph.LeafSummary.SubjectCN
		}
		if ph.Persona == "ech" && ph.Succeeded {
			echAccepted = ph.ECHAccepted
		}
	}
	if personaByName["default"] != "ECDSA:dual.example.test" {
		t.Errorf("default persona got %q, want ECDSA:dual.example.test", personaByName["default"])
	}
	if personaByName["rsa-only"] != "RSA:dual.example.test" {
		t.Errorf("rsa-only persona got %q, want RSA:dual.example.test", personaByName["rsa-only"])
	}
	if personaByName["no-sni"] != "ECDSA:catchall-origin.example.internal" {
		t.Errorf("no-sni persona got %q, want ECDSA:catchall-origin.example.internal", personaByName["no-sni"])
	}
	if !echAccepted {
		t.Errorf("expected ECH handshake to be accepted by server!")
	}

	// Verify HTTP/2 + HSTS + Port 80 Redirect
	if ep.HTTP == nil || !ep.HTTP.HTTPSReachable || ep.HTTP.HTTPSProtocol != "HTTP/2.0" {
		t.Fatalf("expected HTTP/2.0 over HTTPS, got %+v", ep.HTTP)
	}
	if !ep.HTTP.HSTS.ValidSyntax || ep.HTTP.HSTS.MaxAge != 31536000 || !ep.HTTP.HSTS.Preload {
		t.Fatalf("unexpected HSTS observation: %+v", ep.HTTP.HSTS)
	}
	if !ep.HTTP.Port80RedirectsToHTTPS || !ep.HTTP.Port80FirstHopSameHostHTTPS {
		t.Fatalf("expected Port 80 same-host HTTPS redirect upgrade, got %+v", ep.HTTP)
	}

	// Verify QUIC / HTTP/3 with Post-Quantum X25519MLKEM768!
	if ep.QUIC == nil || !ep.QUIC.Supported || ep.QUIC.HTTP3Status != 200 {
		t.Fatalf("expected QUIC/HTTP/3 200 OK, got %+v", ep.QUIC)
	}
	if ep.QUIC.NegotiatedGroupID != iana.GroupX25519MLKEM768 {
		t.Errorf("QUIC negotiated group = 0x%04x (%s), want X25519MLKEM768 (0x11ec)", ep.QUIC.NegotiatedGroupID, ep.QUIC.NegotiatedGroupName)
	}
	if ep.QUIC.HTTP3HSTS == nil || ep.QUIC.HTTP3HSTS.MaxAge != 31536000 {
		t.Errorf("expected HSTS over HTTP/3, got %+v", ep.QUIC.HTTP3HSTS)
	}
}

func TestRawTLS13FallbackDecryptsPostQuantumMLDSA65AndAESCCM(t *testing.T) {
	osslBin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("system openssl not found")
	}
	// Check if OpenSSL supports mldsa65 (OpenSSL 3.5+)
	if err := exec.Command(osslBin, "genpkey", "-algorithm", "mldsa65").Run(); err != nil {
		t.Skip("system openssl does not support mldsa65; skipping PQC ML-DSA-65 cert test")
	}

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "mldsa65.key")
	certPath := filepath.Join(tmpDir, "mldsa65.crt")

	cmdCert := exec.Command(osslBin, "req", "-x509", "-newkey", "mldsa65",
		"-keyout", keyPath, "-out", certPath, "-days", "30", "-nodes",
		"-subj", "/CN=pqc-mldsa65.example.test")
	if out, err := cmdCert.CombinedOutput(); err != nil {
		t.Fatalf("openssl req mldsa65 failed: %v\n%s", err, string(out))
	}
	diskCertPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	// Configure OpenSSL 3.5 s_server with BOTH:
	//   1) TLS_AES_128_CCM_SHA256 (0x1304 — unsupported by Go stdlib crypto/tls!)
	//   2) ML-DSA-65 Post-Quantum X.509 certificate (unsupported by Go stdlib crypto/x509!)
	//   3) X25519MLKEM768 Post-Quantum Key Exchange!
	srvCmd := exec.Command(osslBin, "s_server",
		"-cert", certPath, "-key", keyPath,
		"-tls1_3",
		"-ciphersuites", "TLS_AES_128_CCM_SHA256",
		"-groups", "X25519MLKEM768",
		"-accept", fmt.Sprintf("%d", port),
		"-www",
	)
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start openssl s_server: %v", err)
	}
	defer func() {
		_ = srvCmd.Process.Kill()
		_, _ = srvCmd.Process.Wait()
	}()

	// Wait for port to listen
	ready := false
	for range 40 {
		if c, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 50*time.Millisecond); dErr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("openssl mldsa65 s_server did not become ready on port %d", port)
	}

	opts := tlshandshake.DefaultScanOptions()
	opts.AllowPrivateIPs = true
	opts.DisableHTTP = true
	opts.DisableQUIC = true
	engine := tlshandshake.NewEngine(opts)

	obs, err := engine.Scan(context.Background(), fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("Scan against ML-DSA-65 + AES-CCM server failed: %v", err)
	}
	if len(obs.ObservedRawChains) != 1 {
		t.Fatalf("expected verbatim ML-DSA-65 raw chain captured, got %d chains", len(obs.ObservedRawChains))
	}

	// Verify byte-exact PEM fidelity between our decrypted TLS 1.3 raw chain and the server's ML-DSA-65 .crt file!
	gotPEM := strings.TrimSpace(obs.ObservedRawChains[0].RawChainPEM)
	wantPEM := strings.TrimSpace(string(diskCertPEM))
	if gotPEM != wantPEM {
		t.Fatalf("captured ML-DSA-65 PEM does not match server certificate byte-for-byte!\ngot:\n%s\nwant:\n%s", gotPEM, wantPEM)
	}
	if len(obs.ObservedRawChains[0].RawWireCertMsg) == 0 {
		t.Fatalf("expected verbatim TLS 1.3 Certificate wire message preserved")
	}

	ep := obs.Endpoints[0]
	var defFound bool
	for _, ph := range ep.PersonaHandshakes {
		if ph.Persona == "default" && ph.Succeeded {
			defFound = true
			if !ph.UsedRawTLS13Fallback {
				t.Errorf("expected UsedRawTLS13Fallback=true for CCM+ML-DSA-65")
			}
			if ph.CipherSuiteID != 0x1304 || ph.NegotiatedGroupID != iana.GroupX25519MLKEM768 {
				t.Errorf("unexpected cipher/group: 0x%04x / 0x%04x", ph.CipherSuiteID, ph.NegotiatedGroupID)
			}
			if ph.LeafSummary == nil || ph.LeafSummary.KeyAlgorithm != "ML-DSA-65" {
				t.Errorf("expected LeafSummary.KeyAlgorithm=ML-DSA-65, got %+v", ph.LeafSummary)
			}
			if !slices.Contains([]string{"mldsa65", "unknown_sigalg_0x0905"}, ph.ServerSigSchemeName) {
				t.Errorf("unexpected ServerSigSchemeName: %q", ph.ServerSigSchemeName)
			}
		}
	}
	if !defFound {
		t.Fatalf("default persona failed against ML-DSA-65 + AES-CCM server: %+v", ep.PersonaHandshakes)
	}
}
