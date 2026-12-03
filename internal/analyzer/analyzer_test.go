package analyzer

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
)

func fixedScanTime() time.Time {
	return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
}

func makeTrustedModernPQCObservation() *model.RawScanObservation {
	t0 := fixedScanTime()
	return &model.RawScanObservation{
		Target:    "pqc.example.com",
		Hostname:  "pqc.example.com",
		Port:      443,
		ScannedAt: t0,
		DNS: &model.DNSObservation{
			Hostname:         "pqc.example.com",
			IPv4:             []string{"203.0.113.10"},
			CAAMatchedDomain: "example.com",
			CAA: []model.CAARecord{
				{MatchedDomain: "example.com", Flag: 0, Tag: "issue", Value: "letsencrypt.org"},
			},
			ECHAdvertised:   true,
			H3AdvertisedDNS: true,
		},
		Endpoints: []model.EndpointObservation{
			{
				IP:        "203.0.113.10",
				IPVersion: 4,
				Port:      443,
				WireProbe: &model.TLSProbeReport{
					HasTLS:            true,
					SupportedVersions: []model.ProtocolVersion{model.VersionTLS13},
					CipherOrdering:    model.OrderingClient,
					Ciphers: []model.NegotiatedCipherEntry{
						{
							Priority:  1,
							ID:        uint32(iana.TLS_AES_256_GCM_SHA384),
							IANAName:  "TLS_AES_256_GCM_SHA384",
							Protocols: []model.ProtocolVersion{model.VersionTLS13},
							Kex:       "TLS13",
							Auth:      "TLS13",
							Enc:       "AESGCM",
							EncBits:   256,
							MAC:       "AEAD",
							PFS:       true,
						},
						{
							Priority:  2,
							ID:        uint32(iana.TLS_AES_128_GCM_SHA256),
							IANAName:  "TLS_AES_128_GCM_SHA256",
							Protocols: []model.ProtocolVersion{model.VersionTLS13},
							Kex:       "TLS13",
							Auth:      "TLS13",
							Enc:       "AESGCM",
							EncBits:   128,
							MAC:       "AEAD",
							PFS:       true,
						},
					},
					SupportedGroups: []model.GroupProbeResult{
						{Priority: 1, GroupID: iana.GroupX25519MLKEM768, Name: "X25519MLKEM768", Category: "pqc_hybrid", IsPQC: true, IsHybrid: true, Protocol: model.VersionTLS13},
						{Priority: 2, GroupID: iana.GroupSecP384r1MLKEM1024, Name: "SecP384r1MLKEM1024", Category: "pqc_hybrid", IsPQC: true, IsHybrid: true, Protocol: model.VersionTLS13},
						{Priority: 3, GroupID: iana.GroupX25519, Name: "X25519", Category: "ecdhe", Protocol: model.VersionTLS13},
					},
				},
				PersonaHandshakes: []model.PersonaHandshake{
					{
						Persona:             "default",
						Transport:           "tcp",
						Succeeded:           true,
						Version:             model.VersionTLS13,
						CipherSuiteID:       iana.TLS_AES_256_GCM_SHA384,
						NegotiatedGroupID:   iana.GroupX25519MLKEM768,
						NegotiatedGroupName: "X25519MLKEM768",
					},
					{
						Persona:     "ech",
						Transport:   "tcp",
						Succeeded:   true,
						ECHAccepted: true,
						Version:     model.VersionTLS13,
					},
				},
				QUIC: &model.QUICObservation{
					Attempted:         true,
					Port:              443,
					Supported:         true,
					QUICVersion:       "v1",
					TLSVersion:        model.VersionTLS13,
					CipherSuiteID:     iana.TLS_AES_256_GCM_SHA384,
					NegotiatedGroupID: iana.GroupX25519MLKEM768,
					ALPN:              "h3",
				},
				HTTP: &model.HTTPObservation{
					Port80Attempted:             true,
					Port80Open:                  true,
					Port80RedirectsToHTTPS:      true,
					Port80FirstHopSameHostHTTPS: true,
					HTTPSAttempted:              true,
					HTTPSReachable:              true,
					H3AdvertisedAltSvc:          true,
					HSTS: model.HSTSInfo{
						Present:           true,
						HeaderCount:       1,
						ValidSyntax:       true,
						MaxAge:            63072000,
						IncludeSubDomains: true,
						Preload:           true,
					},
				},
			},
		},
		ChainAnalyses: []model.ChainAnalysis{
			{
				ChainSHA256:       "deadbeef01",
				HostnameEvaluated: "pqc.example.com",
				Persona:           "default",
				Certificates: []model.ParsedCertificate{
					{
						PositionInChain:    0,
						CertType:           "x509",
						SubjectCN:          "pqc.example.com",
						IssuerCN:           "WE1",
						IssuerOrg:          []string{"Let's Encrypt"},
						SANDNSNames:        []string{"pqc.example.com"},
						ValidityDays:       90,
						KeyAlgorithm:       "ML-DSA-65",
						SignatureAlgorithm: "ML-DSA-65",
						IsPQCKey:           true,
						IsPQCSignature:     true,
					},
				},
				AllSCTs: []model.VerifiedSCT{
					{Source: "embedded_x509", LogOperator: "Google", LogStatus: "usable", SignatureValid: true, Timestamp: t0.Add(-24 * time.Hour)},
					{Source: "embedded_x509", LogOperator: "Cloudflare", LogStatus: "usable", SignatureValid: true, Timestamp: t0.Add(-24 * time.Hour)},
				},
				Chrome: model.BrowserTrustVerdict{
					Browser:             "chrome",
					Trusted:             true,
					Status:              model.TrustStatusTrusted,
					SC081Compliant:      true,
					SC081MaxAllowedDays: 200,
					CTCompliant:         true,
					ValidSCTCount:       2,
					RequiredSCTCount:    2,
					DistinctCTOperators: []string{"Cloudflare", "Google"},
				},
				Firefox: model.BrowserTrustVerdict{
					Browser:             "firefox",
					Trusted:             true,
					Status:              model.TrustStatusTrusted,
					SC081Compliant:      true,
					SC081MaxAllowedDays: 200,
					CTCompliant:         true,
					ValidSCTCount:       2,
					RequiredSCTCount:    2,
				},
			},
		},
	}
}

func TestModernCNSA2AndDeterministicGoldenReplay(t *testing.T) {
	obs := makeTrustedModernPQCObservation()
	refs := refsync.NewEmptyBundle()

	b1 := Evaluate(obs, refs)
	obs.Analysis = b1

	if b1.OverallGrade != "A+" {
		t.Fatalf("expected OverallGrade A+, got %q", b1.OverallGrade)
	}
	if !b1.PQC.PQCReady || !b1.PQC.PP264956Compliant || !b1.PQC.CNSA2Compliant {
		t.Fatalf("expected full PQC + PP-26-4956 + CNSA2 compliance, got %+v", b1.PQC)
	}
	if b1.Mozilla.AchievedLevel != model.MozillaLevelModern {
		t.Fatalf("expected Mozilla Modern, got %s (violations=%v)", b1.Mozilla.AchievedLevel, b1.Mozilla.Modern.Violations)
	}
	if b1.HTTPDNS.HSTSStatus != "preload_ready" || !b1.HTTPDNS.HSTSPreloadEligible {
		t.Fatalf("expected HSTS preload_ready, got %+v", b1.HTTPDNS)
	}
	if b1.HTTPDNS.CAAAuthorizesIssuer == nil || !*b1.HTTPDNS.CAAAuthorizesIssuer {
		t.Fatalf("expected CAA to authorize letsencrypt.org, got %+v", b1.HTTPDNS)
	}

	// Check all assertion profiles pass on this CNSA 2.0 + Mozilla Modern observation
	for _, prof := range SupportedAssertionProfiles() {
		ar, err := EvaluateAssertion(obs, prof)
		if err != nil {
			t.Fatalf("EvaluateAssertion(%q) error: %v", prof, err)
		}
		if !ar.Passed {
			t.Fatalf("expected profile %q to PASS, got FAIL: %v", prof, ar.Reasons)
		}
	}

	// Deterministic offline replay check: re-evaluating produces byte-for-byte identical JSON!
	j1, err := json.MarshalIndent(b1, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b2 := Evaluate(makeTrustedModernPQCObservation(), refs)
	j2, err := json.MarshalIndent(b2, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(j1, j2) {
		t.Fatalf("offline replay produced non-deterministic JSON:\n--- run 1 ---\n%s\n--- run 2 ---\n%s", j1, j2)
	}
}

func TestLegacyVulnerableAndDivergentObservation(t *testing.T) {
	t0 := fixedScanTime()
	obs := &model.RawScanObservation{
		Target:    "legacy.example.org",
		Hostname:  "legacy.example.org",
		Port:      443,
		ScannedAt: t0,
		DNS: &model.DNSObservation{
			Hostname:         "legacy.example.org",
			CAAMatchedDomain: "example.org",
			CAA: []model.CAARecord{
				{MatchedDomain: "example.org", Tag: "issue", Value: "digicert.com"},
			},
			ECHAdvertised: true,
		},
		Endpoints: []model.EndpointObservation{
			{
				IP:        "198.51.100.42",
				IPVersion: 4,
				Port:      443,
				WireProbe: &model.TLSProbeReport{
					HasTLS: true,
					SupportedVersions: []model.ProtocolVersion{
						model.VersionSSL20,
						model.VersionSSL30,
						model.VersionTLS10,
						model.VersionTLS12,
					},
					CipherOrdering: model.OrderingClient,
					Intolerance: model.IntoleranceReport{
						PQKeyShareIntolerant:  true,
						CompressionSupported:  true,
						InsecureRenegotiation: true,
					},
					Ciphers: []model.NegotiatedCipherEntry{
						{
							Priority:    1,
							ID:          0x0004,
							OpenSSLName: "RC4-MD5",
							IANAName:    "TLS_RSA_WITH_RC4_128_MD5",
							Protocols:   []model.ProtocolVersion{model.VersionSSL30, model.VersionTLS10},
							Kex:         "RSA",
							Auth:        "RSA",
							Enc:         "RC4",
							EncBits:     128,
							MAC:         "MD5",
						},
						{
							Priority:    2,
							ID:          0x0016,
							OpenSSLName: "EDH-RSA-DES-CBC3-SHA",
							IANAName:    "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
							Protocols:   []model.ProtocolVersion{model.VersionTLS10, model.VersionTLS12},
							Kex:         "DHE",
							Auth:        "RSA",
							Enc:         "3DES",
							EncBits:     168,
							MAC:         "SHA1",
							PFS:         true,
							DHE:         &model.DHEParams{PrimeBits: 512},
						},
						{
							Priority:    3,
							ID:          0x0003,
							OpenSSLName: "EXP-RC4-MD5",
							IANAName:    "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
							Protocols:   []model.ProtocolVersion{model.VersionSSL30},
							Kex:         "RSA_EXPORT",
							Auth:        "RSA",
							Enc:         "RC4",
							EncBits:     40,
							MAC:         "MD5",
						},
					},
				},
				HTTP: &model.HTTPObservation{
					Port80Attempted:        true,
					Port80Open:             true,
					Port80RedirectsToHTTPS: false,
					HTTPSAttempted:         true,
					HTTPSReachable:         true,
					H3AdvertisedAltSvc:     true,
					HPKP:                   model.HPKPInfo{Present: true},
				},
				QUIC: &model.QUICObservation{
					Attempted: true,
					Port:      443,
					Supported: false,
				},
			},
		},
		ChainAnalyses: []model.ChainAnalysis{
			{
				ChainSHA256: "badc0ffee",
				Persona:     "default",
				Certificates: []model.ParsedCertificate{
					{
						PositionInChain:    0,
						CertType:           "x509",
						SubjectCN:          "legacy.example.org",
						IssuerCN:           "E5",
						IssuerOrg:          []string{"Let's Encrypt"},
						SANDNSNames:        []string{"legacy.example.org"},
						ValidityDays:       250,
						KeyAlgorithm:       "ECDSA",
						SignatureAlgorithm: "SHA1WithRSA",
					},
				},
				AllSCTs: []model.VerifiedSCT{
					{Source: "embedded_x509", LogOperator: "Google", LogStatus: "retired", SignatureValid: true},
				},
				Chrome: model.BrowserTrustVerdict{
					Browser:        "chrome",
					Trusted:        true,
					Status:         model.TrustStatusTrustedViaAIA,
					UsedAIA:        true,
					SC081Compliant: false,
					CTCompliant:    false,
				},
				Firefox: model.BrowserTrustVerdict{
					Browser:        "firefox",
					Trusted:        false,
					Status:         model.TrustStatusUntrustedIncompleteChain,
					SC081Compliant: false,
					CTCompliant:    false,
				},
			},
		},
	}

	b := Evaluate(obs, refsync.NewEmptyBundle())
	obs.Analysis = b

	if b.OverallGrade != "F" {
		t.Fatalf("expected OverallGrade F, got %q", b.OverallGrade)
	}
	if !b.Vulns.DROWNSSLv2 || !b.Vulns.POODLESSLv3 || !b.Vulns.DeprecatedTLS10Or11 ||
		!b.Vulns.RC4Supported || !b.Vulns.Sweet32Block64 || !b.Vulns.ExportCiphers ||
		!b.Vulns.WeakFFDHE || !b.Vulns.CRIMECompression || !b.Vulns.InsecureRenegotiation ||
		!b.Vulns.StaticRSACiphers || !b.Vulns.WeakCertSignature {
		t.Fatalf("expected all legacy vulnerability flags set, got %+v", b.Vulns)
	}
	if b.Mozilla.AchievedLevel != model.MozillaLevelNonCompliant || len(b.Mozilla.OperatorDiff) == 0 {
		t.Fatalf("expected Mozilla non_compliant with operator remediation diff, got %+v", b.Mozilla)
	}
	if !b.PQC.PQCMiddleboxIntolerant || b.PQC.PQCReady {
		t.Fatalf("expected PQC middlebox intolerance and PQCReady=false, got %+v", b.PQC)
	}
	if !b.BrowserTrust.TrustDivergence || !b.BrowserTrust.IncompleteWireChain || b.BrowserTrust.SC081ViolationsCount != 1 {
		t.Fatalf("expected Chrome/Firefox trust divergence + incomplete wire chain + SC-081 violation, got %+v", b.BrowserTrust)
	}
	if b.CT.CTCompliantAllChains || !b.CT.SingleOperatorRisk || !b.CT.ReliesOnRetiredOrReadonly {
		t.Fatalf("expected CT audit flags triggered, got %+v", b.CT)
	}
	if b.HTTPDNS.CAAAuthorizesIssuer == nil || *b.HTTPDNS.CAAAuthorizesIssuer {
		t.Fatalf("expected CAA mismatch (digicert.com vs letsencrypt.org), got %+v", b.HTTPDNS)
	}
	if !b.HTTPDNS.DeprecatedHPKPPresent || b.HTTPDNS.HTTP3Aligned {
		t.Fatalf("expected HPKP deprecated + HTTP/3 misalignment, got %+v", b.HTTPDNS)
	}

	// Assert CLI profiles fail with clear reasons
	for _, prof := range []string{"modern", "intermediate", "old", "pqc-hybrid", "cnsa2", "trusted"} {
		ar, err := EvaluateAssertion(obs, prof)
		if err != nil {
			t.Fatalf("EvaluateAssertion(%q) unexpected err: %v", prof, err)
		}
		if ar.Passed || len(ar.Reasons) == 0 {
			t.Fatalf("expected profile %q to FAIL on vulnerable observation, got %+v", prof, ar)
		}
	}
}
