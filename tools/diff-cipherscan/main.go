package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/tlsprobe"
)

type cipherscanJSON struct {
	Target      string `json:"target"`
	Serverside  string `json:"serverside"`
	Ciphersuite []struct {
		Cipher    string   `json:"cipher"`
		Protocols []string `json:"protocols"`
		PFS       string   `json:"pfs"`
		Curves    []string `json:"curves"`
	} `json:"ciphersuite"`
}

func main() {
	var (
		cipherscanDir = flag.String("cipherscan-dir", "/home/julien/Code/cipherscan", "Path to legacy cipherscan repository (optional; auto-skipped if absent)")
	)
	flag.Parse()

	fmt.Println("=== NetSec Observatory Milestone 1: Differential & Wire Verification Suite ===")

	tmpDir, err := os.MkdirTemp("", "netsecobs-diff-*")
	if err != nil {
		fatalf("mkdir temp: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	rsaCertPEM, rsaKeyPEM, rsaTLSCert := mustGenerateRSA2048Cert(tmpDir)
	dh512PEM := mustGenerateDHParamPEM(tmpDir, 512)

	// 1. Always run in-process Go TLS 1.2 + TLS 1.3 (with PQC X25519MLKEM768) verification (portable across CI & ARM64)
	runGoTLS13PQCScenario(rsaTLSCert)

	// 2. If system OpenSSL >= 3.x is present, verify pure & hybrid PQC KEMs + CCM ciphers against `openssl s_server`
	if sysOSSL, err := exec.LookPath("openssl"); err == nil {
		runSystemOpenSSLScenarios(sysOSSL, rsaCertPEM, rsaKeyPEM)
	}

	// 3. If legacy cipherscan + OpenSSL 1.0.2-chacha binary is available on linux/amd64, run full differential parity!
	legacyOSSL := filepath.Join(*cipherscanDir, "openssl")
	legacyScript := filepath.Join(*cipherscanDir, "cipherscan")
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && isExecutable(legacyOSSL) && isExecutable(legacyScript) {
		runLegacyCipherscanDifferential(legacyOSSL, legacyScript, rsaCertPEM, rsaKeyPEM, dh512PEM)
	} else {
		fmt.Printf("[SKIP] Legacy cipherscan binary (%s) not available on %s/%s; skipped 1.0.2-chacha oracle scenarios.\n",
			legacyOSSL, runtime.GOOS, runtime.GOARCH)
	}

	fmt.Println("=== ALL DIFFERENTIAL & WIRE VERIFICATION SCENARIOS PASSED ===")
}

func runGoTLS13PQCScenario(cert tls.Certificate) {
	fmt.Print("[RUN ] Scenario 1: Go 1.26 TLS 1.2 + TLS 1.3 + Hybrid PQC (X25519MLKEM768, SecP256r1MLKEM768)... ")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		},
	})
	if err != nil {
		fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	scanner := tlsprobe.NewScanner(tlsprobe.DefaultOptions())
	rep, err := scanner.Probe(context.Background(), ln.Addr().String())
	if err != nil {
		fatalf("probe error: %v", err)
	}
	expectVersions := []model.ProtocolVersion{model.VersionTLS12, model.VersionTLS13}
	if !slices.Equal(rep.SupportedVersions, expectVersions) {
		fatalf("versions = %v, want %v", rep.SupportedVersions, expectVersions)
	}
	var gotGroups []uint16
	for _, g := range rep.SupportedGroups {
		if g.Protocol == model.VersionTLS13 {
			gotGroups = append(gotGroups, g.GroupID)
		}
	}
	for _, req := range []uint16{iana.GroupX25519MLKEM768, iana.GroupSecP256r1MLKEM768, iana.GroupSecP384r1MLKEM1024} {
		if !slices.Contains(gotGroups, req) {
			fatalf("missing expected PQC group 0x%04x in %v", req, gotGroups)
		}
	}
	fmt.Println("PASS")
}

func runSystemOpenSSLScenarios(osslBin, certPEM, keyPEM string) {
	verOut, _ := exec.Command(osslBin, "version").CombinedOutput()
	verStr := strings.TrimSpace(string(verOut))

	// Check if OpenSSL supports MLKEM768 (OpenSSL 3.5+)
	grpOut, _ := exec.Command(osslBin, "list", "-tls-groups").CombinedOutput()
	hasMLKEM := strings.Contains(string(grpOut), "MLKEM768")

	if hasMLKEM {
		fmt.Printf("[RUN ] Scenario 2: %s s_server with Pure MLKEM768 + Hybrid X25519MLKEM768 + TLS_AES_128_CCM_SHA256... ", verStr)
		port, stop := startOpenSSLServer(osslBin, []string{
			"s_server", "-cert", certPEM, "-key", keyPEM,
			"-tls1_3",
			"-ciphersuites", "TLS_AES_256_GCM_SHA384:TLS_AES_128_CCM_SHA256:TLS_CHACHA20_POLY1305_SHA256",
			"-groups", "MLKEM768:X25519MLKEM768:MLKEM512:ffdhe2048:P-256",
			"-serverpref",
		})
		defer stop()

		scanner := tlsprobe.NewScanner(tlsprobe.DefaultOptions())
		rep, err := scanner.Probe(context.Background(), fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			fatalf("probe error: %v", err)
		}
		var cipherIDs []uint32
		for _, c := range rep.Ciphers {
			cipherIDs = append(cipherIDs, c.ID)
		}
		wantCiphers := []uint32{0x1302, 0x1304, 0x1303}
		if !slices.Equal(cipherIDs, wantCiphers) {
			fatalf("TLS 1.3 cipher order = %#x, want %#x", cipherIDs, wantCiphers)
		}
		if rep.CipherOrdering != model.OrderingServer {
			fatalf("cipher ordering = %s, want server", rep.CipherOrdering)
		}
		var gotGroupIDs []uint16
		for _, g := range rep.SupportedGroups {
			gotGroupIDs = append(gotGroupIDs, g.GroupID)
		}
		wantGroups := []uint16{iana.GroupMLKEM768, iana.GroupX25519MLKEM768, iana.GroupMLKEM512, iana.GroupFFDHE2048, iana.GroupSecp256r1}
		if !slices.Equal(gotGroupIDs, wantGroups) {
			fatalf("group order = %#x, want %#x", gotGroupIDs, wantGroups)
		}
		fmt.Println("PASS")
	} else {
		fmt.Printf("[RUN ] Scenario 2: %s s_server TLS 1.3 + AES-CCM... ", verStr)
		port, stop := startOpenSSLServer(osslBin, []string{
			"s_server", "-cert", certPEM, "-key", keyPEM,
			"-tls1_3",
			"-ciphersuites", "TLS_AES_256_GCM_SHA384:TLS_AES_128_CCM_SHA256",
			"-serverpref",
		})
		defer stop()
		scanner := tlsprobe.NewScanner(tlsprobe.DefaultOptions())
		rep, err := scanner.Probe(context.Background(), fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			fatalf("probe error: %v", err)
		}
		if len(rep.Ciphers) != 2 || rep.Ciphers[0].ID != 0x1302 || rep.Ciphers[1].ID != 0x1304 {
			fatalf("unexpected ciphers: %+v", rep.Ciphers)
		}
		fmt.Println("PASS")
	}
}

func runLegacyCipherscanDifferential(legacyOSSL, cipherscanScript, certPEM, keyPEM, dh512PEM string) {
	// Scenario 3A: Legacy multi-protocol server (SSLv3, TLSv1, TLSv1.1, TLSv1.2) with EXPORT, RC4, 3DES, DHE-512, ECDHE + Server Preference!
	fmt.Print("[RUN ] Scenario 3A: Differential parity vs legacy cipherscan (SSLv3..TLSv1.2, EXPORT, RC4, 3DES, DHE-512, Server Order)... ")
	cipherList := "ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-SHA:DES-CBC3-SHA:RC4-MD5:EXP-RC4-MD5"
	port, stop := startOpenSSLServer(legacyOSSL, []string{
		"s_server", "-cert", certPEM, "-key", keyPEM,
		"-dhparam", dh512PEM,
		"-named_curve", "prime256v1",
		"-cipher", cipherList,
		"-serverpref",
	})
	defer stop()

	target := fmt.Sprintf("127.0.0.1:%d", port)
	csOut := runLegacyCipherscanJSON(cipherscanScript, legacyOSSL, target)

	opts := tlsprobe.DefaultOptions()
	opts.ProbeIntolerance = true
	scanner := tlsprobe.NewScanner(opts)
	rep, err := scanner.Probe(context.Background(), target)
	if err != nil {
		fatalf("tlsprobe failed: %v", err)
	}

	// Compare exact cipher order and per-cipher protocol sets against cipherscan!
	// (Exclude SSLv2 entries here because OpenSSL 1.0.2 s_server without -ssl2 might or might not enable SSLv2 depending on cipher string; we test SSLv2 explicitly in 3B!)
	var csCiphers []string
	csProtoMap := make(map[string][]string)
	for _, entry := range csOut.Ciphersuite {
		var nonSSL2 []string
		for _, p := range entry.Protocols {
			if p != "SSLv2" {
				nonSSL2 = append(nonSSL2, p)
			}
		}
		if len(nonSSL2) == 0 {
			continue
		}
		slices.Sort(nonSSL2)
		csCiphers = append(csCiphers, entry.Cipher)
		csProtoMap[entry.Cipher] = nonSSL2
	}

	var ourCiphers []string
	ourProtoMap := make(map[string][]string)
	for _, c := range rep.Ciphers {
		if c.IsSSLv2 {
			continue
		}
		name := c.OpenSSLName
		ourCiphers = append(ourCiphers, name)
		var ps []string
		for _, p := range c.Protocols {
			ps = append(ps, p.String())
		}
		slices.Sort(ps)
		ourProtoMap[name] = ps

		if name == "DHE-RSA-AES128-SHA" {
			if c.DHE == nil || c.DHE.PrimeBits != 512 {
				fatalf("expected 512-bit DHE prime detected on DHE-RSA-AES128-SHA, got %+v", c.DHE)
			}
		}
	}

	if !slices.Equal(ourCiphers, csCiphers) {
		fatalf("cipher order mismatch!\n  tlsprobe  : %v\n  cipherscan: %v", ourCiphers, csCiphers)
	}
	for _, name := range csCiphers {
		if !slices.Equal(ourProtoMap[name], csProtoMap[name]) {
			fatalf("protocol set mismatch for %s: tlsprobe=%v vs cipherscan=%v", name, ourProtoMap[name], csProtoMap[name])
		}
	}
	if rep.CipherOrdering != model.OrderingServer || csOut.Serverside != "True" {
		fatalf("ordering mismatch: tlsprobe=%s cipherscan=%s", rep.CipherOrdering, csOut.Serverside)
	}
	if len(rep.ObservedRawChains) == 0 {
		fatalf("expected raw certificate chain to be captured")
	}
	fmt.Println("PASS")

	// Scenario 3B: Explicit SSLv2-only server using legacy OpenSSL 1.0.2-chacha `s_server -ssl2`!
	fmt.Print("[RUN ] Scenario 3B: Explicit SSLv2-only server (RC4-MD5, EXP-RC4-MD5, DES-CBC3-MD5)... ")
	portV2, stopV2 := startOpenSSLServer(legacyOSSL, []string{
		"s_server", "-cert", certPEM, "-key", keyPEM,
		"-ssl2",
		"-cipher", "RC4-MD5:EXP-RC4-MD5:DES-CBC3-MD5",
	})
	defer stopV2()

	repV2, err := scanner.Probe(context.Background(), fmt.Sprintf("127.0.0.1:%d", portV2))
	if err != nil {
		fatalf("sslv2 probe failed: %v", err)
	}
	if !slices.Equal(repV2.SupportedVersions, []model.ProtocolVersion{model.VersionSSL20}) {
		fatalf("expected [SSLv2], got %v", repV2.SupportedVersions)
	}
	var gotV2Names []string
	for _, c := range repV2.Ciphers {
		gotV2Names = append(gotV2Names, c.OpenSSLName)
	}
	for _, want := range []string{"RC4-MD5", "EXP-RC4-MD5", "DES-CBC3-MD5"} {
		if !slices.Contains(gotV2Names, want) {
			fatalf("missing SSLv2 cipher %s in %v", want, gotV2Names)
		}
	}
	if len(repV2.ObservedRawChains) == 0 {
		fatalf("expected raw X.509 certificate extracted from SSLv2 SERVER-HELLO")
	}
	fmt.Println("PASS")

	// Scenario 3C: Client-side cipher ordering check (s_server WITHOUT -serverpref)
	fmt.Print("[RUN ] Scenario 3C: Differential parity on Client-Side Cipher Ordering... ")
	portCli, stopCli := startOpenSSLServer(legacyOSSL, []string{
		"s_server", "-cert", certPEM, "-key", keyPEM,
		"-tls1_2",
		"-cipher", "AES256-SHA:AES128-SHA:DES-CBC3-SHA",
	})
	defer stopCli()
	targetCli := fmt.Sprintf("127.0.0.1:%d", portCli)
	csCli := runLegacyCipherscanJSON(cipherscanScript, legacyOSSL, targetCli)
	repCli, err := scanner.Probe(context.Background(), targetCli)
	if err != nil {
		fatalf("client-order probe failed: %v", err)
	}
	if repCli.CipherOrdering != model.OrderingClient || csCli.Serverside != "False" {
		fatalf("expected client ordering: tlsprobe=%s cipherscan.serverside=%s", repCli.CipherOrdering, csCli.Serverside)
	}
	fmt.Println("PASS")
}

func runLegacyCipherscanJSON(scriptPath, opensslBin, target string) cipherscanJSON {
	cmd := exec.Command("bash", scriptPath, "--no-tolerance", "-j", "-o", opensslBin, target)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		fatalf("legacy cipherscan failed: %v\nstderr: %s\nstdout: %s", err, stderr.String(), stdout.String())
	}
	var parsed cipherscanJSON
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		fatalf("unmarshal cipherscan JSON: %v\nraw: %s", err, stdout.String())
	}
	return parsed
}

func startOpenSSLServer(osslBin string, baseArgs []string) (int, func()) {
	// Allocate a free ephemeral localhost port, close listener immediately, and bind s_server to it
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatalf("alloc port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	// Note: OpenSSL 1.0.2 `s_server -accept` uses atoi() and expects a bare port number (not host:port).
	args := append(append([]string(nil), baseArgs...), "-accept", fmt.Sprintf("%d", port), "-www")
	cmd := exec.Command(osslBin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		fatalf("start %s %v: %v", osslBin, args, err)
	}

	// Wait up to 3 seconds for port to accept TCP connections
	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		fatalf("openssl s_server failed to listen on port %d:\n%s", port, out.String())
	}

	stop := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}
	return port, stop
}

func mustGenerateRSA2048Cert(dir string) (string, string, tls.Certificate) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatalf("rsa keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		fatalf("create cert: %v", err)
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		fatalf("write key: %v", err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		fatalf("x509 keypair: %v", err)
	}
	// Ensure ecdsa/elliptic imports aren't unused if extended later
	_ = ecdsa.PublicKey{}
	_ = elliptic.P256
	return certPath, keyPath, tlsCert
}

func mustGenerateDHParamPEM(dir string, bits int) string {
	// Pre-computed safe 512-bit DH prime (Logjam test vector) so tests finish in 0ms without slow prime generation!
	// ASN.1 DHParameter ::= SEQUENCE { prime INTEGER, base INTEGER }
	pHex := "9FDB8B8A004544F0045F1737D0BA2E0B274CDF1A9F588218FB435316A16E374171FD19D8D8F37C39BF863FD60E3E300680A3030C6E4C3757D08F70E6AA871033"
	p, _ := new(big.Int).SetString(pHex, 16)
	_ = bits
	pBytes := append([]byte{0x00}, p.Bytes()...) // positive ASN.1 INTEGER
	// INTEGER p (0x02 0x41 pBytes) + INTEGER g=2 (0x02 0x01 0x02) -> total seq payload = 67 + 3 = 70 (0x46)
	var der bytes.Buffer
	der.WriteByte(0x30)
	der.WriteByte(byte(2 + len(pBytes) + 3))
	der.WriteByte(0x02)
	der.WriteByte(byte(len(pBytes)))
	der.Write(pBytes)
	der.Write([]byte{0x02, 0x01, 0x02})

	dhPath := filepath.Join(dir, "dh512.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: der.Bytes()})
	if err := os.WriteFile(dhPath, pemBytes, 0600); err != nil {
		fatalf("write dhparam: %v", err)
	}
	return dhPath
}

func isExecutable(path string) bool {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return false
	}
	return (st.Mode() & 0111) != 0
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "\nFAIL: "+format+"\n", args...)
	os.Exit(1)
}
