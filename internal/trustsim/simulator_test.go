package trustsim_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
	"github.com/jvehent/netsec-observatory/internal/trustsim"
)

type testPKIFixture struct {
	bundle    *refsync.Bundle
	rootCert  *x509.Certificate
	rootKey   *ecdsa.PrivateKey
	interCert *x509.Certificate
	interKey  *ecdsa.PrivateKey
	log1ID    [32]byte
	log1Key   *ecdsa.PrivateKey
	log2ID    [32]byte
	log2Key   *ecdsa.PrivateKey
	now       time.Time
}

func newTestPKIFixture(t *testing.T) *testPKIFixture {
	t.Helper()
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	b := refsync.NewEmptyBundle()

	// Root CA
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA", Organization: []string{"Test Trust"}},
		NotBefore:             now.AddDate(-5, 0, 0),
		NotAfter:              now.AddDate(15, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 1, 1, 1},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)
	rootSHA := sha256.Sum256(rootDER)
	rootSHAHex := hex.EncodeToString(rootSHA[:])

	b.ChromeRoots[rootSHAHex] = refsync.ChromeRootAnchor{
		SHA256Hex: rootSHAHex,
		SubjectDN: rootCert.Subject.String(),
		CertDER:   rootDER,
		Cert:      rootCert,
	}
	b.FirefoxRoots[rootSHAHex] = refsync.FirefoxRootAnchor{
		SHA256Hex:       rootSHAHex,
		Label:           "Test Root CA",
		SubjectDN:       rootCert.Subject.String(),
		CertDER:         rootDER,
		Cert:            rootCert,
		ServerAuthTrust: "CKT_NSS_TRUSTED_DELEGATOR",
	}

	// Intermediate CA
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Issuing CA E1", Organization: []string{"Test Trust"}},
		NotBefore:             now.AddDate(-2, 0, 0),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageOCSPSigning},
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{2, 2, 2, 2},
		AuthorityKeyId:        rootCert.SubjectKeyId,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	interCert, _ := x509.ParseCertificate(interDER)

	// Two CT logs from two distinct operators ("Google" and "Let's Encrypt")
	addLog := func(name, operator string) ([32]byte, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		id := sha256.Sum256(spki)
		idHex := hex.EncodeToString(id[:])
		b.CTLogsByHex[idHex] = refsync.CTLogInfo{
			LogIDRaw:     id,
			LogIDHex:     idHex,
			LogIDBase64:  base64.StdEncoding.EncodeToString(id[:]),
			Name:         name,
			Description:  name,
			Operator:     operator,
			PublicKeyDER: spki,
			PublicKey:    &k.PublicKey,
			State:        "usable",
		}
		return id, k
	}
	l1ID, l1Key := addLog("Xenon2026", "Google")
	l2ID, l2Key := addLog("Oak2026", "Let's Encrypt")

	return &testPKIFixture{
		bundle:    b,
		rootCert:  rootCert,
		rootKey:   rootKey,
		interCert: interCert,
		interKey:  interKey,
		log1ID:    l1ID,
		log1Key:   l1Key,
		log2ID:    l2ID,
		log2Key:   l2Key,
		now:       now,
	}
}

func (f *testPKIFixture) signPrecertSCT(t *testing.T, logID [32]byte, logKey *ecdsa.PrivateKey, precertTBS []byte, ts time.Time) []byte {
	t.Helper()
	issuerHash := sha256.Sum256(f.interCert.RawSubjectPublicKeyInfo)
	var signed bytes.Buffer
	signed.WriteByte(0) // v1
	signed.WriteByte(0) // certificate_timestamp
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(ts.UnixMilli()))
	signed.Write(tsBuf[:])
	signed.Write([]byte{0x00, 0x01}) // precert_entry (1)
	signed.Write(issuerHash[:])
	tLen := len(precertTBS)
	signed.Write([]byte{byte(tLen >> 16), byte(tLen >> 8), byte(tLen)})
	signed.Write(precertTBS)
	signed.Write([]byte{0x00, 0x00}) // empty extensions

	digest := sha256.Sum256(signed.Bytes())
	sig, err := ecdsa.SignASN1(rand.Reader, logKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	var sct bytes.Buffer
	sct.WriteByte(0)
	sct.Write(logID[:])
	sct.Write(tsBuf[:])
	sct.Write([]byte{0x00, 0x00}) // extensions
	sct.WriteByte(4)              // SHA256
	sct.WriteByte(3)              // ECDSA
	sct.Write([]byte{byte(len(sig) >> 8), byte(len(sig))})
	sct.Write(sig)
	return sct.Bytes()
}

func (f *testPKIFixture) issueLeafWithEmbeddedSCTs(t *testing.T, tmpl *x509.Certificate, logs []struct {
	id  [32]byte
	key *ecdsa.PrivateKey
}) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// Step 1: Create initial certificate without SCT extension so we capture exact Go-marshaled RawTBSCertificate!
	preDER, err := x509.CreateCertificate(rand.Reader, tmpl, f.interCert, &leafKey.PublicKey, f.interKey)
	if err != nil {
		t.Fatal(err)
	}
	preParsed, err := x509.ParseCertificate(preDER)
	if err != nil {
		t.Fatal(err)
	}

	if len(logs) > 0 {
		var items bytes.Buffer
		for _, l := range logs {
			sctBytes := f.signPrecertSCT(t, l.id, l.key, preParsed.RawTBSCertificate, tmpl.NotBefore.Add(time.Minute))
			items.Write([]byte{byte(len(sctBytes) >> 8), byte(len(sctBytes))})
			items.Write(sctBytes)
		}
		var sctList bytes.Buffer
		sctList.Write([]byte{byte(items.Len() >> 8), byte(items.Len())})
		sctList.Write(items.Bytes())
		octetWrapped, _ := asn1.Marshal(sctList.Bytes())

		tmplWithSCT := *tmpl
		tmplWithSCT.ExtraExtensions = append(append([]pkix.Extension(nil), tmpl.ExtraExtensions...), pkix.Extension{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
			Value: octetWrapped,
		})
		finalDER, err := x509.CreateCertificate(rand.Reader, &tmplWithSCT, f.interCert, &leafKey.PublicKey, f.interKey)
		if err != nil {
			t.Fatal(err)
		}
		return finalDER, leafKey
	}
	return preDER, leafKey
}

func TestBrowserTrustSimulatorGoldenCases(t *testing.T) {
	fx := newTestPKIFixture(t)
	twoDiverseLogs := []struct {
		id  [32]byte
		key *ecdsa.PrivateKey
	}{
		{fx.log1ID, fx.log1Key},
		{fx.log2ID, fx.log2Key},
	}

	baseTmpl := func(dnsName string, days int) *x509.Certificate {
		var dns []string
		if dnsName != "" {
			dns = []string{dnsName}
		}
		return &x509.Certificate{
			SerialNumber:          big.NewInt(9001),
			Subject:               pkix.Name{CommonName: "secure.example.com"},
			DNSNames:              dns,
			NotBefore:             fx.now.Add(-24 * time.Hour),
			NotAfter:              fx.now.Add(time.Duration(days-1) * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			AuthorityKeyId:        fx.interCert.SubjectKeyId,
			IssuingCertificateURL: []string{"http://aia.test.internal/e1.cer"},
			PolicyIdentifiers:     []asn1.ObjectIdentifier{{2, 23, 140, 1, 2, 1}},
		}
	}

	// Case 1: Valid 90-day certificate with 2 valid SCTs across 2 operators
	t.Run("ValidModern90DayCertPassesBothBrowsers", func(t *testing.T) {
		leafDER, _ := fx.issueLeafWithEmbeddedSCTs(t, baseTmpl("secure.example.com", 90), twoDiverseLogs)
		sim, _ := trustsim.NewSimulator(trustsim.Options{EvalTime: fx.now, Refs: fx.bundle, RunZLint: true})
		chain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER, fx.interCert.Raw}, nil, nil)
		res := sim.EvaluateChain(context.Background(), chain, "secure.example.com")

		if !res.Chrome.Trusted || res.Chrome.Status != model.TrustStatusTrusted {
			t.Fatalf("Chrome expected TRUSTED, got %+v", res.Chrome)
		}
		if !res.Firefox.Trusted || res.Firefox.Status != model.TrustStatusTrusted {
			t.Fatalf("Firefox expected TRUSTED, got %+v", res.Firefox)
		}
		if res.Chrome.ValidSCTCount != 2 || len(res.Chrome.DistinctCTOperators) != 2 {
			t.Fatalf("expected 2 valid SCTs across 2 operators, got %+v", res.Chrome)
		}
		if res.Certificates[0].ValidationType != "DV" || res.Certificates[0].ZLint == nil {
			t.Fatalf("expected DV validation type and zlint execution: %+v", res.Certificates[0])
		}
	})

	// Case 2: SC-081 >200-day violation (e.g., 250-day cert issued after March 15, 2026)
	t.Run("SC081Over200DaysRejected", func(t *testing.T) {
		leafDER, _ := fx.issueLeafWithEmbeddedSCTs(t, baseTmpl("secure.example.com", 250), twoDiverseLogs)
		sim, _ := trustsim.NewSimulator(trustsim.Options{EvalTime: fx.now, Refs: fx.bundle})
		chain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER, fx.interCert.Raw}, nil, nil)
		res := sim.EvaluateChain(context.Background(), chain, "secure.example.com")

		if res.Chrome.Trusted || res.Chrome.Status != model.TrustStatusValidityTooLongSC081 || res.Chrome.BrowserErrorCode != "NET::ERR_CERT_VALIDITY_TOO_LONG" {
			t.Fatalf("Chrome expected SC-081 rejection, got %+v", res.Chrome)
		}
		if res.Firefox.Trusted || res.Firefox.Status != model.TrustStatusValidityTooLongSC081 || res.Firefox.BrowserErrorCode != "MOZILLA_PKIX_ERROR_TOO_LONG_VALIDITY" {
			t.Fatalf("Firefox expected SC-081 rejection, got %+v", res.Firefox)
		}
	})

	// Case 3: Incomplete Wire Chain Divergence — Chrome rescues via AIA, Firefox fails unless in CCADB Preload!
	t.Run("MissingIntermediateChromeAIAVsFirefoxCCADB", func(t *testing.T) {
		leafDER, _ := fx.issueLeafWithEmbeddedSCTs(t, baseTmpl("secure.example.com", 90), twoDiverseLogs)
		sim, _ := trustsim.NewSimulator(trustsim.Options{
			EvalTime:        fx.now,
			Refs:            fx.bundle,
			EnableChromeAIA: true,
			AIAFetch: func(_ context.Context, url string) ([][]byte, error) {
				if url == "http://aia.test.internal/e1.cer" {
					return [][]byte{fx.interCert.Raw}, nil
				}
				return nil, nil
			},
		})
		// Omit fx.interCert.Raw from wire chain!
		incompleteChain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER}, nil, nil)
		res := sim.EvaluateChain(context.Background(), incompleteChain, "secure.example.com")

		if !res.Chrome.Trusted || res.Chrome.Status != model.TrustStatusTrustedViaAIA || !res.Chrome.UsedAIA {
			t.Fatalf("expected Chrome to rescue incomplete chain via AIA, got %+v", res.Chrome)
		}
		if res.Firefox.Trusted || res.Firefox.Status != model.TrustStatusUntrustedIncompleteChain || res.Firefox.BrowserErrorCode != "SEC_ERROR_UNKNOWN_ISSUER" {
			t.Fatalf("expected Firefox to reject incomplete chain when intermediate not in CCADB preload, got %+v", res.Firefox)
		}

		// Now preload the intermediate into CCADB and verify Firefox rescues via CCADB preload!
		if err := fx.bundle.RegisterCCADBIntermediate(fx.interCert.Raw); err != nil {
			t.Fatal(err)
		}
		res2 := sim.EvaluateChain(context.Background(), incompleteChain, "secure.example.com")
		if !res2.Firefox.Trusted || res2.Firefox.Status != model.TrustStatusTrustedViaPreloadedInterm || !res2.Firefox.UsedCCADBPreload {
			t.Fatalf("expected Firefox to trust incomplete chain once intermediate is in CCADB preload, got %+v", res2.Firefox)
		}
	})

	// Case 4: OCSP Must-Staple Divergence (Chrome ignores missing staple, Firefox rejects; both pass with valid staple!)
	t.Run("OCSPMustStapleDivergenceAndValidStaple", func(t *testing.T) {
		tmpl := baseTmpl("secure.example.com", 90)
		mustStapleVal, _ := asn1.Marshal([]int{5}) // status_request(5)
		tmpl.ExtraExtensions = []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24},
			Value: mustStapleVal,
		}}
		leafDER, _ := fx.issueLeafWithEmbeddedSCTs(t, tmpl, twoDiverseLogs)
		sim, _ := trustsim.NewSimulator(trustsim.Options{EvalTime: fx.now, Refs: fx.bundle})

		noStapleChain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER, fx.interCert.Raw}, nil, nil)
		res := sim.EvaluateChain(context.Background(), noStapleChain, "secure.example.com")

		if !res.Chrome.Trusted {
			t.Fatalf("expected Chrome to allow Must-Staple cert without staple, got %+v", res.Chrome)
		}
		if res.Firefox.Trusted || res.Firefox.Status != model.TrustStatusMustStapleMissing {
			t.Fatalf("expected Firefox to fail Must-Staple without OCSP staple, got %+v", res.Firefox)
		}

		// Attach a valid signed OCSP Good response -> Firefox now trusts!
		leafCert, _ := x509.ParseCertificate(leafDER)
		ocspDER, err := ocsp.CreateResponse(fx.interCert, fx.interCert, ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: leafCert.SerialNumber,
			ThisUpdate:   fx.now.Add(-time.Hour),
			NextUpdate:   fx.now.Add(24 * time.Hour),
		}, fx.interKey)
		if err != nil {
			t.Fatal(err)
		}
		stapledChain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER, fx.interCert.Raw}, ocspDER, nil)
		resGood := sim.EvaluateChain(context.Background(), stapledChain, "secure.example.com")
		if !resGood.Firefox.Trusted {
			t.Fatalf("expected Firefox to trust Must-Staple cert with valid OCSP staple, got %+v", resGood.Firefox)
		}
	})

	// Case 5: Insufficient CT Operator Diversity (only 1 operator -> CT_POLICY_FAILED)
	t.Run("CTSingleOperatorRejected", func(t *testing.T) {
		singleOpLogs := []struct {
			id  [32]byte
			key *ecdsa.PrivateKey
		}{
			{fx.log1ID, fx.log1Key},
		}
		leafDER, _ := fx.issueLeafWithEmbeddedSCTs(t, baseTmpl("secure.example.com", 90), singleOpLogs)
		sim, _ := trustsim.NewSimulator(trustsim.Options{EvalTime: fx.now, Refs: fx.bundle})
		chain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER, fx.interCert.Raw}, nil, nil)
		res := sim.EvaluateChain(context.Background(), chain, "secure.example.com")

		if res.Chrome.Trusted || res.Chrome.Status != model.TrustStatusCTPolicyFailed {
			t.Fatalf("expected Chrome CT_POLICY_FAILED, got %+v", res.Chrome)
		}
		if res.Firefox.Trusted || res.Firefox.Status != model.TrustStatusCTPolicyFailed {
			t.Fatalf("expected Firefox CT_POLICY_FAILED, got %+v", res.Firefox)
		}
	})

	// Case 6: Root CA Distrust After Cutoff (Chrome sct_not_after_sec & Firefox CKA_NSS_SERVER_DISTRUST_AFTER)
	t.Run("DistrustedRootCutoffEnforced", func(t *testing.T) {
		bCopy := *fx.bundle
		bCopy.ChromeRoots = make(map[string]refsync.ChromeRootAnchor)
		bCopy.FirefoxRoots = make(map[string]refsync.FirefoxRootAnchor)

		cutoff := fx.now.Add(-30 * 24 * time.Hour) // Distrusted 30 days ago
		rootHash := hex.EncodeToString(func() []byte { s := sha256.Sum256(fx.rootCert.Raw); return s[:] }())

		ca := fx.bundle.ChromeRoots[rootHash]
		ca.Constraints = []refsync.ChromeConstraint{{SCTNotAfter: &cutoff}}
		bCopy.ChromeRoots[rootHash] = ca

		fa := fx.bundle.FirefoxRoots[rootHash]
		fa.ServerDistrustAfter = &cutoff
		bCopy.FirefoxRoots[rootHash] = fa

		leafDER, _ := fx.issueLeafWithEmbeddedSCTs(t, baseTmpl("secure.example.com", 90), twoDiverseLogs)
		sim, _ := trustsim.NewSimulator(trustsim.Options{EvalTime: fx.now, Refs: &bCopy})
		chain := model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{leafDER, fx.interCert.Raw}, nil, nil)
		res := sim.EvaluateChain(context.Background(), chain, "secure.example.com")

		if res.Chrome.Trusted || res.Chrome.Status != model.TrustStatusDistrustedCA {
			t.Fatalf("expected Chrome DISTRUSTED_CA, got %+v", res.Chrome)
		}
		if res.Firefox.Trusted || res.Firefox.Status != model.TrustStatusDistrustedCA {
			t.Fatalf("expected Firefox DISTRUSTED_CA, got %+v", res.Firefox)
		}
	})

	// Case 7: CN-Only, Public-Suffix Wildcard (*.co.uk), and Weak RSA-1024 Rejection
	t.Run("CNOnlyAndPublicSuffixWildcardAndWeakRSARejected", func(t *testing.T) {
		sim, _ := trustsim.NewSimulator(trustsim.Options{EvalTime: fx.now, Refs: fx.bundle})

		cnOnlyDER, _ := fx.issueLeafWithEmbeddedSCTs(t, baseTmpl("", 90), twoDiverseLogs)
		resCN := sim.EvaluateChain(context.Background(), model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{cnOnlyDER, fx.interCert.Raw}, nil, nil), "secure.example.com")
		if resCN.Chrome.Status != model.TrustStatusCNOnlyRejected || resCN.Firefox.Status != model.TrustStatusCNOnlyRejected {
			t.Fatalf("expected CN_ONLY_REJECTED, got chrome=%s firefox=%s", resCN.Chrome.Status, resCN.Firefox.Status)
		}

		pslDER, _ := fx.issueLeafWithEmbeddedSCTs(t, baseTmpl("*.co.uk", 90), twoDiverseLogs)
		resPSL := sim.EvaluateChain(context.Background(), model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{pslDER, fx.interCert.Raw}, nil, nil), "foo.co.uk")
		if resPSL.Chrome.Status != model.TrustStatusNameMismatch || resPSL.Firefox.Status != model.TrustStatusNameMismatch {
			t.Fatalf("expected NAME_MISMATCH on *.co.uk PSL wildcard, got chrome=%s firefox=%s", resPSL.Chrome.Status, resPSL.Firefox.Status)
		}

		weakKey, _ := rsa.GenerateKey(rand.Reader, 1024)
		weakDER, _ := x509.CreateCertificate(rand.Reader, baseTmpl("secure.example.com", 90), fx.interCert, &weakKey.PublicKey, fx.interKey)
		resWeak := sim.EvaluateChain(context.Background(), model.NewRawCertChain(model.VersionTLS13, "default", nil, [][]byte{weakDER, fx.interCert.Raw}, nil, nil), "secure.example.com")
		if resWeak.Chrome.Status != model.TrustStatusWeakCrypto || resWeak.Firefox.Status != model.TrustStatusWeakCrypto {
			t.Fatalf("expected WEAK_CRYPTO on RSA-1024, got chrome=%s firefox=%s", resWeak.Chrome.Status, resWeak.Firefox.Status)
		}
	})
}
