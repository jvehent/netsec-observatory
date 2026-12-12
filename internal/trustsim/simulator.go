package trustsim

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/netguard"
	"github.com/jvehent/netsec-observatory/internal/refsync"
	"github.com/jvehent/netsec-observatory/internal/webpki"
)

// AIAFetcher fetches raw certificate bytes from an Authority Information Access caIssuers HTTP URL.
type AIAFetcher func(ctx context.Context, url string) ([][]byte, error)

// Options configures the WebPKI + Chrome/Firefox trust simulation engine.
type Options struct {
	EvalTime        time.Time
	Refs            *refsync.Bundle
	RunZLint        bool
	EnableChromeAIA bool
	AIAFetch        AIAFetcher
}

// Simulator evaluates raw certificate chains against WebPKI standards, CT logs, and Chrome & Firefox policies.
type Simulator struct {
	opts     Options
	aiaMu    sync.Mutex
	aiaCache map[string][][]byte
}

// NewSimulator constructs a Browser Trust Simulator backed by refs (defaulting to refsync.DefaultBundle()).
func NewSimulator(opts Options) (*Simulator, error) {
	if opts.Refs == nil {
		b, err := refsync.DefaultBundle()
		if err != nil {
			return nil, err
		}
		opts.Refs = b
	}
	return &Simulator{
		opts:     opts,
		aiaCache: make(map[string][][]byte),
	}, nil
}

// EvaluateChain runs permissive parsing, zlint, OCSP staple verification, 3-channel SCT verification,
// wire-order anomaly checks, and full Chrome + Firefox trust simulation on rawChain.
func (s *Simulator) EvaluateChain(ctx context.Context, rawChain model.RawCertChain, hostname string) model.ChainAnalysis {
	evalTime := s.opts.EvalTime
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}
	cleanHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")

	analysis := model.ChainAnalysis{
		ChainSHA256:       rawChain.ChainSHA256,
		HostnameEvaluated: cleanHost,
		SourceProtocol:    rawChain.SourceProtocol,
		Persona:           rawChain.Persona,
	}

	certsDER := rawChain.CertsDER
	if len(certsDER) == 0 && rawChain.RawChainPEM != "" {
		rest := []byte(rawChain.RawChainPEM)
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				certsDER = append(certsDER, blk.Bytes)
			}
		}
	}

	if len(certsDER) == 0 {
		analysis.Chrome = model.BrowserTrustVerdict{Browser: "chrome", Status: model.TrustStatusUntrustedIncompleteChain, Reasons: []string{"empty certificate chain"}}
		analysis.Firefox = model.BrowserTrustVerdict{Browser: "firefox", Status: model.TrustStatusUntrustedIncompleteChain, Reasons: []string{"empty certificate chain"}}
		return analysis
	}
	const maxChainCerts = 32
	if len(certsDER) > maxChainCerts {
		certsDER = certsDER[:maxChainCerts]
	}

	// 1. Parse all certificates in wire order (+ zlint)
	parsedCerts := make([]model.ParsedCertificate, len(certsDER))
	for i, der := range certsDER {
		parsedCerts[i] = webpki.ParseCertificatePermissive(der, i, s.opts.RunZLint)
	}

	// 2. Stapled OCSP assessment
	ocspAss, ocspSCTBytes := webpki.AssessOCSPStaple(rawChain.RawOCSPStaple, certsDER, evalTime)
	analysis.OCSPStaple = ocspAss

	// 3. 3-Channel SCT extraction & signature verification
	embeddedSCTs, allSCTs := webpki.ExtractAndVerifyChainSCTs(
		certsDER,
		rawChain.RawSCTExtension,
		ocspSCTBytes,
		s.opts.Refs,
		evalTime,
	)
	parsedCerts[0].EmbeddedSCTs = embeddedSCTs
	analysis.AllSCTs = allSCTs
	analysis.Certificates = parsedCerts
	analysis.WireOrderAnomalies = webpki.InspectWireChainAnomalies(parsedCerts, certsDER, s.opts.Refs)

	// 4. Simulate Google Chrome & Mozilla Firefox
	analysis.Chrome = s.simulateBrowser(ctx, "chrome", certsDER, parsedCerts, allSCTs, ocspAss, cleanHost, evalTime)
	analysis.Firefox = s.simulateBrowser(ctx, "firefox", certsDER, parsedCerts, allSCTs, ocspAss, cleanHost, evalTime)

	return analysis
}

// SC081MaxValidityDays returns the CA/Browser Forum Ballot SC-081v3 maximum allowed certificate validity
// in days based on the leaf certificate's NotBefore issuance timestamp.
func SC081MaxValidityDays(notBefore time.Time) int {
	nb := notBefore.UTC()
	switch {
	case nb.Before(time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC)):
		return 825
	case nb.Before(time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)):
		return 398
	case nb.Before(time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)):
		return 200
	case nb.Before(time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC)):
		return 100
	default:
		return 47
	}
}

func (s *Simulator) simulateBrowser(
	ctx context.Context,
	browser string,
	wireDERs [][]byte,
	parsedCerts []model.ParsedCertificate,
	allSCTs []model.VerifiedSCT,
	ocspAss *model.OCSPStapleAssessment,
	hostname string,
	evalTime time.Time,
) model.BrowserTrustVerdict {
	v := model.BrowserTrustVerdict{
		Browser: browser,
	}

	leafMeta := parsedCerts[0]
	if leafMeta.CertType == "mtc" || leafMeta.IsPQCKey || leafMeta.IsPQCSignature {
		v.Status = model.TrustStatusUntrustedUnknownRoot
		v.BrowserErrorCode = browserErrCode(browser, model.TrustStatusUntrustedUnknownRoot)
		v.Reasons = append(v.Reasons, fmt.Sprintf("post-quantum / MTC leaf (%s / %s) is not trusted in classical X.509 root store (requires Quantum-Resistant / MTC store)",
			leafMeta.KeyAlgorithm, leafMeta.SignatureAlgorithm))
		return v
	}

	leaf, err := x509.ParseCertificate(wireDERs[0])
	if err != nil {
		v.Status = model.TrustStatusWeakCrypto
		v.BrowserErrorCode = browserErrCode(browser, model.TrustStatusWeakCrypto)
		v.Reasons = append(v.Reasons, "certificate ASN.1 rejected by strict X.509 verifier: "+err.Error())
		return v
	}

	// Pre-compute SC-081 metrics
	maxDays := SC081MaxValidityDays(leaf.NotBefore)
	v.SC081MaxAllowedDays = maxDays
	// Allow up to 1 hour slack for inclusive second rounding per CA/B Forum BR 6.3.2
	actualDuration := leaf.NotAfter.Sub(leaf.NotBefore)
	v.SC081Compliant = actualDuration <= (time.Duration(maxDays)*24*time.Hour + time.Hour)

	// Pre-compute CT metrics
	ctOK, validSCTs, reqSCTs, operators := s.evaluateCTPolicy(leaf, allSCTs)
	v.CTCompliant = ctOK
	v.ValidSCTCount = validSCTs
	v.RequiredSCTCount = reqSCTs
	v.DistinctCTOperators = operators

	// 1. Temporal validity check
	if evalTime.Before(leaf.NotBefore) {
		return failVerdict(v, browser, model.TrustStatusNotYetValid,
			fmt.Sprintf("certificate is not valid until %s", leaf.NotBefore.UTC().Format(time.RFC3339)))
	}
	if evalTime.After(leaf.NotAfter) {
		return failVerdict(v, browser, model.TrustStatusExpired,
			fmt.Sprintf("certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339)))
	}

	// 2. Leaf cryptographic hygiene (RSA >= 2048, no SHA-1/MD5, supported ECDSA curves)
	if weakReason := checkCertCryptoStrength(leaf, false); weakReason != "" {
		return failVerdict(v, browser, model.TrustStatusWeakCrypto, weakReason)
	}

	// 3. Identity: SAN mandatory (CN-only rejected in both Chrome & Firefox), PSL wildcard check, hostname match
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return failVerdict(v, browser, model.TrustStatusCNOnlyRejected,
			"certificate lacks SubjectAlternativeName extension (CN-only certificates are rejected by modern browsers)")
	}
	for _, dnsSAN := range leaf.DNSNames {
		if isPublicSuffixWildcard(dnsSAN) {
			return failVerdict(v, browser, model.TrustStatusNameMismatch,
				fmt.Sprintf("wildcard SAN %q covers a public suffix registry domain", dnsSAN))
		}
	}
	if hostname != "" {
		if err := leaf.VerifyHostname(hostname); err != nil {
			return failVerdict(v, browser, model.TrustStatusNameMismatch,
				fmt.Sprintf("certificate SANs do not match hostname %q: %v", hostname, err))
		}
	}

	// 4. Chain building & Root Store verification (with Chrome AIA vs Firefox CCADB Intermediate Preloading!)
	builtChain, usedAIA, usedCCADB, chainErr := s.buildVerifiedChain(ctx, browser, leaf, wireDERs[1:], evalTime)
	if chainErr != nil {
		var unkErr x509.UnknownAuthorityError
		if errors.As(chainErr, &unkErr) {
			// Distinguish self-signed / root-not-in-store vs missing intermediate!
			isIncomplete := !bytes.Equal(leaf.RawSubject, leaf.RawIssuer) && len(wireDERs) == 1
			if isIncomplete {
				return failVerdict(v, browser, model.TrustStatusUntrustedIncompleteChain,
					"server sent leaf certificate without intermediate CA, and intermediate could not be resolved by "+browser)
			}
			return failVerdict(v, browser, model.TrustStatusUntrustedUnknownRoot,
				"certificate chain does not terminate in a trusted "+browser+" root CA: "+chainErr.Error())
		}
		return failVerdict(v, browser, model.TrustStatusUntrustedUnknownRoot, chainErr.Error())
	}

	v.UsedAIA = usedAIA
	v.UsedCCADBPreload = usedCCADB
	if usedAIA {
		v.Warnings = append(v.Warnings, "server omitted intermediate certificate(s); rescued in Chrome via HTTP AIA caIssuers chasing")
	}
	if usedCCADB {
		v.Warnings = append(v.Warnings, "server omitted intermediate certificate(s); rescued in Firefox via CCADB preloaded intermediates")
	}

	// If missing intermediate(s) were recovered via AIA or CCADB preload, re-verify Precertificate SCTs
	// now that builtChain[1].RawSubjectPublicKeyInfo (needed for RFC 6962 issuer_key_hash) is available!
	if (usedAIA || usedCCADB) && len(builtChain) >= 2 && !v.CTCompliant {
		chainDERs := make([][]byte, len(builtChain))
		for i, cert := range builtChain {
			chainDERs[i] = cert.Raw
		}
		_, reSCTs := webpki.ExtractAndVerifyChainSCTs(chainDERs, nil, nil, s.opts.Refs, evalTime)
		allSCTs = append(reSCTs, allSCTs...)
		ctOK, validSCTs, reqSCTs, operators := s.evaluateCTPolicy(leaf, allSCTs)
		v.CTCompliant = ctOK
		v.ValidSCTCount = validSCTs
		v.RequiredSCTCount = reqSCTs
		v.DistinctCTOperators = operators
	}

	rootCert := builtChain[len(builtChain)-1]
	rootSHA := sha256Hex(rootCert.Raw)
	v.RootSHA256 = rootSHA
	v.RootSubject = rootCert.Subject.CommonName
	if v.RootSubject == "" {
		v.RootSubject = rootCert.Subject.String()
	}
	for _, c := range builtChain {
		v.ChainSHA256Path = append(v.ChainSHA256Path, sha256Hex(c.Raw))
		lbl := c.Subject.CommonName
		if lbl == "" {
			lbl = c.Subject.String()
		}
		v.ChainSubjects = append(v.ChainSubjects, lbl)
	}

	// Check intermediate CA crypto strength (non-root intermediates must also be SHA-2+ and RSA >= 2048!)
	for i := 1; i < len(builtChain)-1; i++ {
		if weakReason := checkCertCryptoStrength(builtChain[i], false); weakReason != "" {
			return failVerdict(v, browser, model.TrustStatusWeakCrypto,
				fmt.Sprintf("intermediate CA %q has weak cryptography: %s", builtChain[i].Subject.CommonName, weakReason))
		}
	}

	// 5. Root-level Distrust / Sunset / DNS Constraints!
	if browser == "chrome" {
		if anchor, ok := s.opts.Refs.ChromeRoots[rootSHA]; ok {
			if reason := checkChromeAnchorConstraints(anchor, leaf, allSCTs); reason != "" {
				return failVerdict(v, browser, model.TrustStatusDistrustedCA, reason)
			}
		}
	} else if browser == "firefox" {
		if anchor, ok := s.opts.Refs.FirefoxRoots[rootSHA]; ok {
			if anchor.ServerDistrustAfter != nil && leaf.NotBefore.After(*anchor.ServerDistrustAfter) {
				return failVerdict(v, browser, model.TrustStatusDistrustedCA,
					fmt.Sprintf("root CA %q is distrusted in Firefox for certificates issued after %s (leaf NotBefore=%s)",
						anchor.Label, anchor.ServerDistrustAfter.Format(time.RFC3339), leaf.NotBefore.UTC().Format(time.RFC3339)))
			}
		}
	}

	// 6. Revocation: Stapled OCSP, OneCRL, and Firefox OCSP Must-Staple
	if ocspAss != nil && ocspAss.Present && ocspAss.Status == "revoked" {
		v.Revoked = true
		v.RevocationSource = "ocsp_staple"
		return failVerdict(v, browser, model.TrustStatusRevoked, "certificate is marked REVOKED in stapled OCSP response")
	}
	if browser == "firefox" {
		for i := 0; i < len(builtChain)-1; i++ {
			if revoked, src := s.isCertInOneCRL(builtChain[i]); revoked {
				v.Revoked = true
				v.RevocationSource = src
				return failVerdict(v, browser, model.TrustStatusRevoked,
					fmt.Sprintf("certificate %q is revoked in %s", builtChain[i].Subject.CommonName, src))
			}
		}
	}
	if leafMeta.MustStaple {
		validStaple := ocspAss != nil && ocspAss.Present && ocspAss.Status == "good" && ocspAss.SignatureValid && !ocspAss.Expired
		if !validStaple {
			if browser == "firefox" {
				return failVerdict(v, browser, model.TrustStatusMustStapleMissing,
					"certificate asserts RFC 7633 OCSP Must-Staple, but server did not provide a valid fresh OCSP staple")
			}
			v.Warnings = append(v.Warnings, "certificate asserts OCSP Must-Staple without valid OCSP staple (ignored by Chrome, fails Firefox)")
		}
	}

	// 7. CA/B Forum Ballot SC-081 Maximum Validity Limit (200 days as of March 15, 2026)
	if !v.SC081Compliant {
		daysActual := int(math.Ceil(actualDuration.Hours() / 24.0))
		return failVerdict(v, browser, model.TrustStatusValidityTooLongSC081,
			fmt.Sprintf("certificate validity (%d days) exceeds CA/B Forum SC-081 maximum of %d days for NotBefore=%s",
				daysActual, maxDays, leaf.NotBefore.UTC().Format("2006-01-02")))
	}

	// 8. Certificate Transparency (CT) Policy Enforcement
	if !v.CTCompliant {
		return failVerdict(v, browser, model.TrustStatusCTPolicyFailed,
			fmt.Sprintf("Certificate Transparency policy not satisfied: got %d valid SCT(s) across %d operator(s), need >=%d valid SCTs across >=2 distinct operators",
				v.ValidSCTCount, len(v.DistinctCTOperators), v.RequiredSCTCount))
	}

	// 9. Static Key Pinning (if domain matches a static pinset)
	if hostname != "" {
		if pinFail := s.checkStaticPins(browser, hostname, builtChain, &v); pinFail != "" {
			return failVerdict(v, browser, model.TrustStatusPinMismatch, pinFail)
		}
	}

	// All checks passed!
	v.Trusted = true
	switch {
	case usedAIA:
		v.Status = model.TrustStatusTrustedViaAIA
	case usedCCADB:
		v.Status = model.TrustStatusTrustedViaPreloadedInterm
	default:
		v.Status = model.TrustStatusTrusted
	}
	return v
}

func (s *Simulator) buildVerifiedChain(
	ctx context.Context,
	browser string,
	leaf *x509.Certificate,
	wireIntermDERs [][]byte,
	evalTime time.Time,
) ([]*x509.Certificate, bool, bool, error) {
	roots := x509.NewCertPool()
	if browser == "chrome" {
		for _, r := range s.opts.Refs.ChromeRoots {
			if r.Cert != nil {
				roots.AddCert(r.Cert)
			}
		}
	} else {
		for _, r := range s.opts.Refs.FirefoxRoots {
			if r.Cert != nil && r.IsTrustedForTLS() {
				roots.AddCert(r.Cert)
			}
		}
	}

	interms := x509.NewCertPool()
	var parsedWireInterms []*x509.Certificate
	for _, der := range wireIntermDERs {
		if c, err := x509.ParseCertificate(der); err == nil {
			interms.AddCert(c)
			parsedWireInterms = append(parsedWireInterms, c)
		}
	}

	verifyOpts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: interms,
		CurrentTime:   evalTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	chains, err := leaf.Verify(verifyOpts)
	if err == nil && len(chains) > 0 {
		return chains[0], false, false, nil
	}

	// Browser-specific missing intermediate recovery!
	var unkErr x509.UnknownAuthorityError
	if !errors.As(err, &unkErr) {
		return nil, false, false, err
	}

	if browser == "chrome" && s.opts.EnableChromeAIA {
		// Walk AIA caIssuers up to 3 hops starting from deepest cert we have,
		// strictly capping total fetches per chain to prevent amplification DoS.
		const maxAIAFetchesPerChain = 4
		const maxAIAURLsPerCert = 2
		curCerts := append([]*x509.Certificate{leaf}, parsedWireInterms...)
		fetchedAny := false
		fetchesUsed := 0
		for hop := 0; hop < 3 && fetchesUsed < maxAIAFetchesPerChain; hop++ {
			var nextCerts []*x509.Certificate
			for _, c := range curCerts {
				perCert := 0
				for _, u := range c.IssuingCertificateURL {
					if fetchesUsed >= maxAIAFetchesPerChain || perCert >= maxAIAURLsPerCert {
						break
					}
					if len(u) > 2048 || (!strings.HasPrefix(strings.ToLower(u), "http://") && !strings.HasPrefix(strings.ToLower(u), "https://")) {
						continue
					}
					fetchesUsed++
					perCert++
					ders, fErr := s.fetchAIA(ctx, u)
					if fErr != nil {
						continue
					}
					for _, d := range ders {
						if ic, pErr := x509.ParseCertificate(d); pErr == nil {
							interms.AddCert(ic)
							nextCerts = append(nextCerts, ic)
							fetchedAny = true
						}
					}
				}
			}
			if len(nextCerts) == 0 {
				break
			}
			curCerts = nextCerts
		}
		if fetchedAny {
			verifyOpts.Intermediates = interms
			if chains2, err2 := leaf.Verify(verifyOpts); err2 == nil && len(chains2) > 0 {
				return chains2[0], true, false, nil
			}
		}
	}

	if browser == "firefox" && len(s.opts.Refs.CCADBIntermediatesBySubject) > 0 {
		// Resolve missing intermediates strictly from CCADB preloaded set (up to depth 4)
		frontier := append([]*x509.Certificate{leaf}, parsedWireInterms...)
		addedAny := false
		seen := make(map[string]bool)
		for depth := 0; depth < 4 && len(frontier) > 0; depth++ {
			var next []*x509.Certificate
			for _, c := range frontier {
				issHex := hex.EncodeToString(c.RawIssuer)
				for _, candDER := range s.opts.Refs.CCADBIntermediatesBySubject[issHex] {
					h := sha256Hex(candDER)
					if seen[h] {
						continue
					}
					seen[h] = true
					if ic, pErr := x509.ParseCertificate(candDER); pErr == nil {
						interms.AddCert(ic)
						next = append(next, ic)
						addedAny = true
					}
				}
			}
			frontier = next
		}
		if addedAny {
			verifyOpts.Intermediates = interms
			if chains2, err2 := leaf.Verify(verifyOpts); err2 == nil && len(chains2) > 0 {
				return chains2[0], false, true, nil
			}
		}
	}

	return nil, false, false, err
}

func (s *Simulator) fetchAIA(ctx context.Context, rawURL string) ([][]byte, error) {
	if len(rawURL) > 2048 {
		return nil, errors.New("AIA URL too long")
	}
	s.aiaMu.Lock()
	if cached, ok := s.aiaCache[rawURL]; ok {
		s.aiaMu.Unlock()
		return cached, nil
	}
	s.aiaMu.Unlock()

	var ders [][]byte
	var err error
	if s.opts.AIAFetch != nil {
		ders, err = s.opts.AIAFetch(ctx, rawURL)
	} else {
		ders, err = defaultHTTPFetchAIA(ctx, rawURL)
	}
	if err == nil && len(ders) > 0 {
		s.aiaMu.Lock()
		// Bound in-memory cache so millions of untrusted AIA URLs cannot exhaust RAM.
		if len(s.aiaCache) >= 4096 {
			clear(s.aiaCache)
		}
		s.aiaCache[rawURL] = ders
		s.aiaMu.Unlock()
	}
	return ders, err
}

func validatePublicAIAURL(u *url.URL) error {
	if u == nil {
		return errors.New("AIA: nil URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("AIA: unsupported scheme %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("AIA: userinfo forbidden in URL")
	}
	port := u.Port()
	if port != "" && port != "80" && port != "443" {
		return fmt.Errorf("AIA: non-standard port %q blocked", port)
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if err := netguard.ValidateHostname(host); err != nil {
		return fmt.Errorf("AIA: invalid host: %w", err)
	}
	if net.ParseIP(host) != nil {
		return netguard.ValidateEndpointIP(host, false, nil)
	}
	if netguard.IsNonPublicSpecialDomain(host) {
		return fmt.Errorf("AIA: non-public domain %q blocked", host)
	}
	return nil
}

func defaultHTTPFetchAIA(ctx context.Context, rawURL string) ([][]byte, error) {
	parsedURL, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, err
	}
	if err := validatePublicAIAURL(parsedURL); err != nil {
		return nil, err
	}

	safeDialer := netguard.NewDialer(3*time.Second, false, nil)
	tr := &http.Transport{
		DisableKeepAlives:      true,
		DialContext:            safeDialer.DialContext,
		MaxResponseHeaderBytes: 32 * 1024,
		ResponseHeaderTimeout:  3 * time.Second,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   4 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("AIA: too many redirects")
			}
			return validatePublicAIAURL(req.URL)
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NetSecObservatory-AIA/1.0 (+https://github.com/jvehent/netsec-observatory)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("AIA HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	return decodeAIACertBytes(body), nil
}

func decodeAIACertBytes(body []byte) [][]byte {
	const maxAIACerts = 4
	var out [][]byte
	// 1. Try PEM
	if bytes.Contains(body, []byte("-----BEGIN")) {
		rest := body
		for len(out) < maxAIACerts {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				out = append(out, blk.Bytes)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	// 2. Single raw DER X.509 certificate
	if _, err := x509.ParseCertificate(body); err == nil {
		return [][]byte{body}
	}
	return nil
}

func (s *Simulator) evaluateCTPolicy(leaf *x509.Certificate, scts []model.VerifiedSCT) (compliant bool, validCount int, requiredCount int, distinctOperators []string) {
	validityDays := leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24.0
	if validityDays <= 180.0 {
		requiredCount = 2
	} else {
		requiredCount = 3
	}

	hasCurrentlyQualifiedOrUsable := false
	opSet := make(map[string]bool)
	seenLogs := make(map[string]bool)

	for _, sct := range scts {
		if !sct.SignatureValid || sct.FutureTimestamp || seenLogs[sct.LogIDHex] {
			continue
		}
		logInfo, ok := s.opts.Refs.CTLogsByHex[sct.LogIDHex]
		if !ok {
			continue
		}
		acceptable := false
		switch logInfo.State {
		case "usable", "qualified", "readonly":
			acceptable = true
			hasCurrentlyQualifiedOrUsable = true
		case "retired":
			// Retired CT logs count only if the SCT was issued BEFORE the log's retirement timestamp!
			if !logInfo.StateTimestamp.IsZero() && sct.Timestamp.Before(logInfo.StateTimestamp) {
				acceptable = true
			}
		}
		if !acceptable {
			continue
		}
		seenLogs[sct.LogIDHex] = true
		validCount++
		if logInfo.Operator != "" {
			opSet[logInfo.Operator] = true
		}
	}

	for op := range opSet {
		distinctOperators = append(distinctOperators, op)
	}
	slices.Sort(distinctOperators)

	compliant = validCount >= requiredCount && len(distinctOperators) >= 2 && hasCurrentlyQualifiedOrUsable
	return
}

func checkChromeAnchorConstraints(anchor refsync.ChromeRootAnchor, leaf *x509.Certificate, scts []model.VerifiedSCT) string {
	for _, c := range anchor.Constraints {
		// Skip constraints gated strictly to older Chrome versions (max_version_exclusive set)
		if c.MaxVersionExclusive != "" {
			continue
		}
		if c.SCTNotAfter != nil {
			if leaf.NotBefore.After(*c.SCTNotAfter) {
				return fmt.Sprintf("Chrome Root Store distrusts certificates chaining to root %s issued after %s",
					anchor.SubjectDN, c.SCTNotAfter.Format(time.RFC3339))
			}
			// If SCTs exist, Chrome requires at least one valid SCT dated <= sct_not_after_sec
			if len(scts) > 0 {
				anyBefore := false
				for _, sct := range scts {
					if sct.SignatureValid && !sct.Timestamp.After(*c.SCTNotAfter) {
						anyBefore = true
						break
					}
				}
				if !anyBefore {
					return fmt.Sprintf("all SCTs for certificate chaining to root %s post-date Chrome's sct_not_after cutoff (%s)",
						anchor.SubjectDN, c.SCTNotAfter.Format(time.RFC3339))
				}
			}
		}
		if len(c.PermittedDNSNames) > 0 {
			for _, san := range leaf.DNSNames {
				allowed := false
				sanLower := strings.ToLower(san)
				for _, perm := range c.PermittedDNSNames {
					permLower := strings.ToLower(strings.TrimPrefix(perm, "."))
					if sanLower == permLower || strings.HasSuffix(sanLower, "."+permLower) {
						allowed = true
						break
					}
				}
				if !allowed {
					return fmt.Sprintf("SAN %q violates Chrome Root Store permitted_dns_names constraint (%v)", san, c.PermittedDNSNames)
				}
			}
		}
	}
	return ""
}

func (s *Simulator) isCertInOneCRL(c *x509.Certificate) (bool, string) {
	if s.opts.Refs == nil {
		return false, ""
	}
	spkiHash := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	b64SPKI := base64.StdEncoding.EncodeToString(spkiHash[:])
	if s.opts.Refs.OneCRLByPubKeyHash[b64SPKI] {
		return true, "Mozilla OneCRL (SPKI)"
	}
	if c.SerialNumber != nil {
		serHex := strings.TrimLeft(hex.EncodeToString(c.SerialNumber.Bytes()), "0")
		key := hex.EncodeToString(c.RawIssuer) + ":" + serHex
		if s.opts.Refs.OneCRLByIssuerSer[key] {
			return true, "Mozilla OneCRL (Issuer+Serial)"
		}
	}
	return false, ""
}

func (s *Simulator) checkStaticPins(browser, hostname string, chain []*x509.Certificate, v *model.BrowserTrustVerdict) string {
	var pinTable map[string]refsync.StaticPinSet
	if browser == "chrome" {
		pinTable = s.opts.Refs.ChromeStaticPins
	} else {
		pinTable = s.opts.Refs.FirefoxStaticPins
	}
	if len(pinTable) == 0 {
		return ""
	}
	labels := strings.Split(hostname, ".")
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		ps, ok := pinTable[cand]
		if !ok {
			continue
		}
		if i > 0 && !ps.IncludeSubdomains {
			continue
		}
		v.PinChecked = true
		for _, cert := range chain {
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			pin := base64.StdEncoding.EncodeToString(sum[:])
			if slices.Contains(ps.GoodPinsB64, pin) {
				v.PinMatched = true
				return ""
			}
		}
		return fmt.Sprintf("certificate chain does not match %s static key pinset %q for %s", browser, ps.Name, cand)
	}
	return ""
}

func checkCertCryptoStrength(c *x509.Certificate, isRoot bool) string {
	if !isRoot {
		switch c.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			return fmt.Sprintf("weak signature algorithm %s is forbidden on non-root certificates", c.SignatureAlgorithm.String())
		}
	}
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return fmt.Sprintf("weak RSA key size (%d bits < 2048 bits)", pub.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if pub.Curve != nil && pub.Curve.Params() != nil {
			bits := pub.Curve.Params().BitSize
			if bits < 256 {
				return fmt.Sprintf("weak ECDSA curve %s (%d bits < 256 bits)", pub.Curve.Params().Name, bits)
			}
		}
	}
	return ""
}

func isPublicSuffixWildcard(san string) bool {
	if !strings.HasPrefix(san, "*.") {
		return false
	}
	rest := strings.TrimPrefix(san, "*.")
	if rest == "" || net.ParseIP(rest) != nil {
		return true
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(rest)
	if err != nil {
		// If EffectiveTLDPlusOne errors (because `rest` IS itself a public suffix like "co.uk" or "com"!),
		// then `*.co.uk` or `*.com` is an illegal public-suffix wildcard!
		return true
	}
	_ = etld1
	// Keep asn1 referenced if extended later
	_ = asn1.NullRawValue
	return false
}

func failVerdict(v model.BrowserTrustVerdict, browser string, status model.BrowserTrustStatus, reason string) model.BrowserTrustVerdict {
	v.Trusted = false
	v.Status = status
	v.BrowserErrorCode = browserErrCode(browser, status)
	v.Reasons = append(v.Reasons, reason)
	return v
}

func browserErrCode(browser string, status model.BrowserTrustStatus) string {
	if browser == "chrome" {
		switch status {
		case model.TrustStatusUntrustedIncompleteChain, model.TrustStatusUntrustedUnknownRoot, model.TrustStatusDistrustedCA:
			return "NET::ERR_CERT_AUTHORITY_INVALID"
		case model.TrustStatusExpired, model.TrustStatusNotYetValid:
			return "NET::ERR_CERT_DATE_INVALID"
		case model.TrustStatusValidityTooLongSC081:
			return "NET::ERR_CERT_VALIDITY_TOO_LONG"
		case model.TrustStatusNameMismatch, model.TrustStatusCNOnlyRejected:
			return "NET::ERR_CERT_COMMON_NAME_INVALID"
		case model.TrustStatusCTPolicyFailed:
			return "NET::ERR_CERTIFICATE_TRANSPARENCY_REQUIRED"
		case model.TrustStatusRevoked:
			return "NET::ERR_CERT_REVOKED"
		case model.TrustStatusPinMismatch:
			return "NET::ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN"
		case model.TrustStatusWeakCrypto:
			return "NET::ERR_CERT_WEAK_SIGNATURE_ALGORITHM"
		}
	} else {
		switch status {
		case model.TrustStatusUntrustedIncompleteChain, model.TrustStatusUntrustedUnknownRoot:
			return "SEC_ERROR_UNKNOWN_ISSUER"
		case model.TrustStatusDistrustedCA:
			return "MOZILLA_PKIX_ERROR_ISSUER_NO_LONGER_TRUSTED"
		case model.TrustStatusExpired, model.TrustStatusNotYetValid:
			return "SEC_ERROR_EXPIRED_CERTIFICATE"
		case model.TrustStatusValidityTooLongSC081:
			return "MOZILLA_PKIX_ERROR_TOO_LONG_VALIDITY"
		case model.TrustStatusNameMismatch, model.TrustStatusCNOnlyRejected:
			return "SSL_ERROR_BAD_CERT_DOMAIN"
		case model.TrustStatusCTPolicyFailed:
			return "MOZILLA_PKIX_ERROR_INSUFFICIENT_CERTIFICATE_TRANSPARENCY"
		case model.TrustStatusRevoked:
			return "SEC_ERROR_REVOKED_CERTIFICATE"
		case model.TrustStatusMustStapleMissing:
			return "MOZILLA_PKIX_ERROR_REQUIRED_TLS_FEATURE_MISSING"
		case model.TrustStatusPinMismatch:
			return "MOZILLA_PKIX_ERROR_KEY_PINNING_FAILURE"
		case model.TrustStatusWeakCrypto:
			return "SSL_ERROR_WEAK_SERVER_CERT_KEY"
		}
	}
	return "CERT_VERIFICATION_FAILED"
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
