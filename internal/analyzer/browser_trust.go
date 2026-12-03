package analyzer

import (
	"fmt"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/model"
)

const browserTrustVersion = 1

func runBrowserTrust(obs *model.RawScanObservation) (model.BrowserTrustSummary, []model.AnalysisFinding) {
	var rep model.BrowserTrustSummary
	var findings []model.AnalysisFinding

	if obs == nil || len(obs.ChainAnalyses) == 0 {
		return rep, findings
	}

	rep.EvaluatedChainsCount = len(obs.ChainAnalyses)
	rep.AllPersonasTrustedChrome = true
	rep.AllPersonasTrustedFirefox = true

	var divReasons []string
	seenPrimary := false

	for _, ca := range obs.ChainAnalyses {
		// Skip strict hostname-mismatch failure on synthetic "no-sni" fallback cert if SNI personas exist,
		// while still recording it in Personas!
		isNoSNI := ca.Persona == "no-sni" && len(obs.ChainAnalyses) > 1

		var subjCN, keyAlg string
		var valDays int
		if len(ca.Certificates) > 0 {
			leaf := ca.Certificates[0]
			subjCN = leaf.SubjectCN
			keyAlg = leaf.KeyAlgorithm
			valDays = leaf.ValidityDays
			if leaf.ZLint != nil {
				rep.ZLintErrorsCount += leaf.ZLint.ErrorsCount + leaf.ZLint.FatalsCount
			}
		}

		rep.Personas = append(rep.Personas, model.PersonaTrustSummary{
			Persona:        ca.Persona,
			ChainSHA256:    ca.ChainSHA256,
			SubjectCN:      subjCN,
			KeyAlgorithm:   keyAlg,
			ValidityDays:   valDays,
			ChromeTrusted:  ca.Chrome.Trusted,
			ChromeStatus:   ca.Chrome.Status,
			FirefoxTrusted: ca.Firefox.Trusted,
			FirefoxStatus:  ca.Firefox.Status,
		})

		if !seenPrimary && !isNoSNI {
			seenPrimary = true
			rep.PrimaryChromeTrusted = ca.Chrome.Trusted
			rep.PrimaryFirefoxTrusted = ca.Firefox.Trusted
			rep.PrimaryChromeStatus = ca.Chrome.Status
			rep.PrimaryFirefoxStatus = ca.Firefox.Status
		}

		if !isNoSNI {
			if !ca.Chrome.Trusted {
				rep.AllPersonasTrustedChrome = false
			}
			if !ca.Firefox.Trusted {
				rep.AllPersonasTrustedFirefox = false
			}
		}

		if ca.Chrome.UsedAIA || ca.Chrome.Status == model.TrustStatusTrustedViaAIA ||
			ca.Chrome.Status == model.TrustStatusUntrustedIncompleteChain ||
			ca.Firefox.Status == model.TrustStatusUntrustedIncompleteChain {
			rep.IncompleteWireChain = true
		}

		rep.WireOrderAnomaliesCount += len(ca.WireOrderAnomalies)

		if !ca.Chrome.SC081Compliant || !ca.Firefox.SC081Compliant {
			rep.SC081ViolationsCount++
		}

		if !isNoSNI && (ca.Chrome.Trusted != ca.Firefox.Trusted || ca.Chrome.Status != ca.Firefox.Status) {
			rep.TrustDivergence = true
			divReasons = append(divReasons, fmt.Sprintf("persona %q: Chrome=%s (trusted=%v) vs Firefox=%s (trusted=%v)",
				ca.Persona, ca.Chrome.Status, ca.Chrome.Trusted, ca.Firefox.Status, ca.Firefox.Trusted))
		}
	}

	if !seenPrimary && len(obs.ChainAnalyses) > 0 {
		ca := obs.ChainAnalyses[0]
		rep.PrimaryChromeTrusted = ca.Chrome.Trusted
		rep.PrimaryFirefoxTrusted = ca.Firefox.Trusted
		rep.PrimaryChromeStatus = ca.Chrome.Status
		rep.PrimaryFirefoxStatus = ca.Firefox.Status
		rep.AllPersonasTrustedChrome = ca.Chrome.Trusted
		rep.AllPersonasTrustedFirefox = ca.Firefox.Trusted
	}

	rep.DivergenceReasons = dedupStrings(divReasons)

	if !rep.PrimaryChromeTrusted || !rep.PrimaryFirefoxTrusted {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "browser_trust",
			AnalyzerVersion: browserTrustVersion,
			Severity:        model.SeverityCritical,
			Code:            "BROWSER_UNTRUSTED_CERT",
			Title:           "Certificate untrusted in major browser(s)",
			Summary: fmt.Sprintf("Primary certificate verdict: Chrome=%s (trusted=%v), Firefox=%s (trusted=%v).",
				rep.PrimaryChromeStatus, rep.PrimaryChromeTrusted, rep.PrimaryFirefoxStatus, rep.PrimaryFirefoxTrusted),
			Remediation: "Replace or reconfigure the TLS certificate chain so both Chrome Root Store and Mozilla NSS validate without error.",
		})
	}

	if rep.TrustDivergence {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "browser_trust",
			AnalyzerVersion: browserTrustVersion,
			Severity:        model.SeverityHigh,
			Code:            "BROWSER_TRUST_DIVERGENCE",
			Title:           "Chrome and Firefox certificate trust behavior diverges",
			Summary:         strings.Join(rep.DivergenceReasons, "; "),
			Remediation:     "Serve the complete ordered intermediate CA bundle on the wire and satisfy both Chrome CT and Firefox Must-Staple/NSS root policies.",
		})
	}

	if rep.SC081ViolationsCount > 0 {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "browser_trust",
			AnalyzerVersion: browserTrustVersion,
			Severity:        model.SeverityHigh,
			Code:            "CABF_SC081_VALIDITY_EXCEEDED",
			Title:           "Certificate exceeds CA/B Forum SC-081 maximum validity schedule",
			Summary:         fmt.Sprintf("%d observed chain(s) violate SC-081 subscriber validity caps (<=200 days from 2026-03-15, <=100 days from 2027-03-15).", rep.SC081ViolationsCount),
			Remediation:     "Automate ACME certificate renewal with <=90-day (ideally 45-day) subscriber validity.",
		})
	}

	if rep.IncompleteWireChain {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "browser_trust",
			AnalyzerVersion: browserTrustVersion,
			Severity:        model.SeverityMedium,
			Code:            "INCOMPLETE_WIRE_CERT_CHAIN",
			Title:           "Server sends incomplete intermediate certificate chain on the wire",
			Summary:         "Validation required AIA caIssuers fetching or CCADB preloaded intermediates; non-AIA TLS clients and Firefox (for non-preloaded CAs) will fail.",
			Remediation:     "Configure fullchain.pem (leaf + issuing intermediate CA) on the TLS listener.",
		})
	}

	if rep.WireOrderAnomaliesCount > 0 {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "browser_trust",
			AnalyzerVersion: browserTrustVersion,
			Severity:        model.SeverityLow,
			Code:            "WIRE_CHAIN_ORDER_ANOMALY",
			Title:           "Certificate bundle contains out-of-order, self-signed root, or cross-branch extra certificates",
			Summary:         fmt.Sprintf("Detected %d wire-order or extra-certificate anomaly(ies) in server Certificate message.", rep.WireOrderAnomaliesCount),
			Remediation:     "Trim self-signed roots and unrelated cross-branch intermediates from the server certificate bundle to reduce TLS handshake size.",
		})
	}

	if rep.ZLintErrorsCount > 0 {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "browser_trust",
			AnalyzerVersion: browserTrustVersion,
			Severity:        model.SeverityMedium,
			Code:            "ZLINT_BR_ERRORS",
			Title:           "Leaf certificate triggered RFC 5280 / CA/B Forum Baseline Requirement lint errors",
			Summary:         fmt.Sprintf("zlint reported %d error/fatal lint finding(s) on subscriber certificate(s).", rep.ZLintErrorsCount),
			Remediation:     "Review issuing CA profile compliance against RFC 5280 and CA/B Forum Baseline Requirements.",
		})
	}

	return rep, findings
}
