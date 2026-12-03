package analyzer

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
)

// AnalyzerVersions returns the deterministic version map of all registered Milestone 4 analyzers.
func AnalyzerVersions() map[string]int {
	return map[string]int{
		"pqc_readiness":   pqcReadinessVersion,
		"mozilla_tls":     mozillaTLSVersion,
		"browser_trust":   browserTrustVersion,
		"ct_auditor":      ctAuditorVersion,
		"http_dns_policy": httpDNSPolicyVersion,
		"vuln_heuristics": vulnHeuristicsVersion,
	}
}

// Evaluate executes all 6 deterministic Milestone 4 analyzers over a RawScanObservation and reference bundle.
// If obs.ScannedAt is non-zero, EvaluatedAt uses obs.ScannedAt.UTC() so offline replays are 100% deterministic.
func Evaluate(obs *model.RawScanObservation, refs *refsync.Bundle) *model.AnalysisBundle {
	evalTime := time.Now().UTC()
	if obs != nil && !obs.ScannedAt.IsZero() {
		evalTime = obs.ScannedAt.UTC()
	}
	return EvaluateAt(obs, refs, evalTime)
}

// EvaluateAt executes all 6 deterministic analyzers using the given evaluation timestamp.
func EvaluateAt(obs *model.RawScanObservation, refs *refsync.Bundle, evalTime time.Time) *model.AnalysisBundle {
	bundle := &model.AnalysisBundle{
		AnalyzerVersions: AnalyzerVersions(),
		EvaluatedAt:      evalTime.UTC(),
	}
	if obs == nil {
		bundle.OverallGrade = "F"
		return bundle
	}

	var allFindings []model.AnalysisFinding

	pqcRep, pqcF := runPQCReadiness(obs)
	bundle.PQC = pqcRep
	allFindings = append(allFindings, pqcF...)

	mozRep, mozF := runMozillaTLS(obs)
	bundle.Mozilla = mozRep
	allFindings = append(allFindings, mozF...)

	btRep, btF := runBrowserTrust(obs)
	bundle.BrowserTrust = btRep
	allFindings = append(allFindings, btF...)

	ctRep, ctF := runCTAuditor(obs)
	bundle.CT = ctRep
	allFindings = append(allFindings, ctF...)

	hdRep, hdF := runHTTPDNSPolicy(obs, refs)
	bundle.HTTPDNS = hdRep
	allFindings = append(allFindings, hdF...)

	vRep, vF := runVulnHeuristics(obs)
	bundle.Vulns = vRep
	allFindings = append(allFindings, vF...)

	slices.SortFunc(allFindings, func(a, b model.AnalysisFinding) int {
		if r := severityRank(a.Severity) - severityRank(b.Severity); r != 0 {
			return r
		}
		if r := strings.Compare(a.Analyzer, b.Analyzer); r != 0 {
			return r
		}
		return strings.Compare(a.Code, b.Code)
	})
	bundle.Findings = allFindings
	bundle.OverallGrade = computeOverallGrade(obs, bundle)

	return bundle
}

// SupportedAssertionProfiles lists valid profile names for `netsecobs scan --assert <profile>`.
func SupportedAssertionProfiles() []string {
	return []string{"modern", "intermediate", "old", "pqc-hybrid", "cnsa2", "trusted"}
}

// EvaluateAssertion evaluates a CI/CD policy profile (`modern`, `intermediate`, `old`, `pqc-hybrid`, `cnsa2`, `trusted`)
// against an analyzed observation.
func EvaluateAssertion(obs *model.RawScanObservation, profile string) (model.AssertionResult, error) {
	norm := strings.ToLower(strings.TrimSpace(profile))
	res := model.AssertionResult{Profile: norm}
	if obs == nil || !hasAnyTLS(obs) {
		res.Passed = false
		res.Reasons = []string{"target did not complete any TLS handshake"}
		return res, nil
	}

	b := obs.Analysis
	if b == nil {
		refs, _ := refsync.DefaultBundle()
		b = Evaluate(obs, refs)
	}

	checkTrusted := func() {
		if b.BrowserTrust.EvaluatedChainsCount == 0 {
			res.Reasons = append(res.Reasons, "no TLS certificate chain observed")
			return
		}
		if !b.BrowserTrust.PrimaryChromeTrusted {
			res.Reasons = append(res.Reasons, fmt.Sprintf("certificate untrusted in Chrome (%s)", b.BrowserTrust.PrimaryChromeStatus))
		}
		if !b.BrowserTrust.PrimaryFirefoxTrusted {
			res.Reasons = append(res.Reasons, fmt.Sprintf("certificate untrusted in Firefox (%s)", b.BrowserTrust.PrimaryFirefoxStatus))
		}
	}

	switch norm {
	case "trusted":
		checkTrusted()
	case "modern":
		checkTrusted()
		if !b.Mozilla.Modern.Compliant {
			res.Reasons = append(res.Reasons, b.Mozilla.Modern.Violations...)
		}
	case "intermediate":
		checkTrusted()
		if !(b.Mozilla.Modern.Compliant || b.Mozilla.Intermediate.Compliant) {
			res.Reasons = append(res.Reasons, b.Mozilla.Intermediate.Violations...)
		}
	case "old":
		checkTrusted()
		if b.Mozilla.AchievedLevel == model.MozillaLevelNonCompliant {
			res.Reasons = append(res.Reasons, b.Mozilla.Old.Violations...)
		}
	case "pqc-hybrid":
		checkTrusted()
		if !b.PQC.PP264956Compliant {
			res.Reasons = append(res.Reasons, fmt.Sprintf("endpoint is not PP-26-4956 PQC-ready (kex_status=%s, middlebox_intolerant=%v)", b.PQC.KexStatus, b.PQC.PQCMiddleboxIntolerant))
			res.Reasons = append(res.Reasons, b.PQC.Remediation...)
		}
	case "cnsa2":
		checkTrusted()
		if !b.PQC.CNSA2Compliant {
			res.Reasons = append(res.Reasons, fmt.Sprintf("endpoint does not meet full CNSA 2.0 TLS profile (TLS 1.3 only + AES-256-GCM + ML-KEM-1024 + PQC/MTC leaf auth; got kex=%s auth=%s)", b.PQC.KexStatus, b.PQC.AuthStatus))
			res.Reasons = append(res.Reasons, b.PQC.Remediation...)
		}
	default:
		return res, fmt.Errorf("unknown --assert profile %q (supported: %s)", profile, strings.Join(SupportedAssertionProfiles(), ", "))
	}

	res.Passed = len(res.Reasons) == 0
	return res, nil
}

func computeOverallGrade(obs *model.RawScanObservation, b *model.AnalysisBundle) string {
	if obs == nil || !hasAnyTLS(obs) {
		return "F"
	}

	v := b.Vulns
	if v.DROWNSSLv2 || v.POODLESSLv3 || v.NullCiphers || v.AnonCiphers || v.ExportCiphers || v.CRIMECompression || v.InsecureRenegotiation || v.WeakCertSignature {
		return "F"
	}

	if b.BrowserTrust.EvaluatedChainsCount > 0 {
		if b.BrowserTrust.PrimaryChromeStatus == model.TrustStatusNameMismatch || b.BrowserTrust.PrimaryFirefoxStatus == model.TrustStatusNameMismatch {
			return "M"
		}
		if !b.BrowserTrust.PrimaryChromeTrusted || !b.BrowserTrust.PrimaryFirefoxTrusted {
			return "T"
		}
	}

	if v.RC4Supported || v.WeakFFDHE {
		return "C"
	}

	if v.DeprecatedTLS10Or11 || v.Sweet32Block64 || b.PQC.KexStatus == model.PQCKexWeakOrStatic {
		return "B"
	}

	hasTLS13 := false
	for _, ep := range obs.Endpoints {
		if ep.WireProbe != nil && slices.Contains(ep.WireProbe.SupportedVersions, model.VersionTLS13) {
			hasTLS13 = true
		}
	}

	strongHSTS := b.HTTPDNS.HSTSStatus == "preloaded" || b.HTTPDNS.HSTSStatus == "preload_ready" || b.HTTPDNS.HSTSMaxAge >= 15552000

	if hasTLS13 && !v.StaticRSACiphers && (b.Mozilla.Modern.Compliant || b.Mozilla.Intermediate.Compliant) && strongHSTS && b.PQC.PQCReady {
		return "A+"
	}
	if (hasTLS13 || b.Mozilla.Intermediate.Compliant) && !v.StaticRSACiphers {
		if hasTLS13 && strongHSTS && b.Mozilla.Modern.Compliant {
			return "A+"
		}
		return "A"
	}
	return "B"
}

func severityRank(s model.FindingSeverity) int {
	switch s {
	case model.SeverityCritical:
		return 0
	case model.SeverityHigh:
		return 1
	case model.SeverityMedium:
		return 2
	case model.SeverityLow:
		return 3
	default:
		return 4
	}
}

func hasAnyTLS(obs *model.RawScanObservation) bool {
	if obs == nil {
		return false
	}
	for _, ep := range obs.Endpoints {
		if ep.WireProbe != nil && ep.WireProbe.HasTLS {
			return true
		}
		for _, ph := range ep.PersonaHandshakes {
			if ph.Succeeded {
				return true
			}
		}
		if ep.QUIC != nil && ep.QUIC.Supported {
			return true
		}
	}
	return false
}
