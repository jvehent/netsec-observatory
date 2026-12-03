package analyzer

import (
	"fmt"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
)

const httpDNSPolicyVersion = 1

// caIssuerDomains maps substrings of X.509 Issuer O / CN to canonical CAA issue domain identifiers.
var caIssuerDomains = []struct {
	match  string
	domain string
}{
	{"LET'S ENCRYPT", "letsencrypt.org"},
	{"ISRG", "letsencrypt.org"},
	{"DIGICERT", "digicert.com"},
	{"GOOGLE TRUST SERVICES", "pki.goog"},
	{"SECTIGO", "sectigo.com"},
	{"COMODO", "comodoca.com"},
	{"USERTRUST", "sectigo.com"},
	{"AMAZON", "amazon.com"},
	{"CLOUDFLARE", "cloudflare.com"},
	{"ZEROSSL", "zerossl.com"},
	{"GLOBALSIGN", "globalsign.com"},
	{"GODADDY", "godaddy.com"},
	{"STARFIELD", "starfieldtech.com"},
	{"ENTRUST", "entrust.net"},
	{"SSL.COM", "ssl.com"},
	{"CERTUM", "certum.pl"},
	{"HARICA", "harica.gr"},
	{"BUYPASS", "buypass.com"},
	{"ACTALIS", "actalis.it"},
	{"IDENTRUST", "identrust.com"},
	{"MICROSOFT", "microsoft.com"},
	{"APPLE", "apple.com"},
	{"FASTLY", "globalsign.com"},
}

func runHTTPDNSPolicy(obs *model.RawScanObservation, refs *refsync.Bundle) (model.HTTPDNSPolicySummary, []model.AnalysisFinding) {
	rep := model.HTTPDNSPolicySummary{
		HSTSStatus: "missing",
	}
	var findings []model.AnalysisFinding

	if obs == nil {
		return rep, findings
	}

	// 1. Inspect HTTP / HSTS / HPKP / Redirects / QUIC / ECH across endpoints
	var primaryHTTP *model.HTTPObservation
	for _, ep := range obs.Endpoints {
		if ep.HTTP != nil && primaryHTTP == nil {
			primaryHTTP = ep.HTTP
		}
		if ep.HTTP != nil {
			if ep.HTTP.Port80RedirectsToHTTPS {
				rep.RedirectsHTTPToHTTPS = true
			}
			if ep.HTTP.Port80FirstHopSameHostHTTPS {
				rep.FirstHopSameHostHTTPS = true
			}
			if ep.HTTP.H3AdvertisedAltSvc {
				rep.HTTP3Advertised = true
			}
			if ep.HTTP.HPKP.Present {
				rep.DeprecatedHPKPPresent = true
			}
		}
		if ep.QUIC != nil && ep.QUIC.Supported {
			rep.HTTP3Supported = true
		}
		for _, ph := range ep.PersonaHandshakes {
			if ph.Persona == "ech" && ph.Succeeded && ph.ECHAccepted {
				rep.ECHAccepted = true
			}
		}
	}

	if obs.DNS != nil {
		if obs.DNS.ECHAdvertised {
			rep.ECHAdvertised = true
		}
		if obs.DNS.H3AdvertisedDNS {
			rep.HTTP3Advertised = true
		}
		if len(obs.DNS.CAA) > 0 {
			rep.CAAPresent = true
		}
	}

	// HTTP/3 alignment check
	rep.HTTP3Aligned = (!rep.HTTP3Advertised && !rep.HTTP3Supported) || (rep.HTTP3Advertised && rep.HTTP3Supported)

	// HSTS & HSTS Preload evaluation
	preloadedInList := false
	if refs != nil && obs.Hostname != "" {
		hostLower := strings.ToLower(strings.TrimSuffix(obs.Hostname, "."))
		if entry, ok := refs.HSTSPreload[hostLower]; ok && entry.ForceHTTPS {
			preloadedInList = true
		}
	}

	var blockers []string
	if primaryHTTP == nil || !primaryHTTP.HSTS.Present {
		if preloadedInList {
			rep.HSTSStatus = "preloaded"
		} else {
			rep.HSTSStatus = "missing"
		}
		blockers = append(blockers, "Strict-Transport-Security header is missing")
	} else {
		hsts := primaryHTTP.HSTS
		rep.HSTSMaxAge = hsts.MaxAge
		rep.HSTSIncludeSubDomains = hsts.IncludeSubDomains
		rep.HSTSPreloadDirective = hsts.Preload

		if !hsts.ValidSyntax {
			rep.HSTSStatus = "invalid_syntax"
			blockers = append(blockers, fmt.Sprintf("invalid HSTS syntax (%s)", hsts.ParseError))
		} else if hsts.MaxAge < 15552000 { // < 180 days
			rep.HSTSStatus = "weak_max_age"
			blockers = append(blockers, fmt.Sprintf("max-age=%d is below 31536000 (1 year required for HSTS Preload)", hsts.MaxAge))
		} else {
			rep.HSTSStatus = "enabled"
			if hsts.MaxAge < 31536000 {
				blockers = append(blockers, fmt.Sprintf("max-age=%d is below 31536000 (1 year required for HSTS Preload)", hsts.MaxAge))
			}
		}
		if !hsts.IncludeSubDomains {
			blockers = append(blockers, "missing includeSubDomains directive")
		}
		if !hsts.Preload {
			blockers = append(blockers, "missing preload directive")
		}
		if hsts.HeaderCount > 1 {
			blockers = append(blockers, "duplicate Strict-Transport-Security headers sent")
		}
	}

	if primaryHTTP != nil && primaryHTTP.Port80Attempted && primaryHTTP.Port80Open {
		if !primaryHTTP.Port80RedirectsToHTTPS {
			blockers = append(blockers, "port 80 HTTP does not redirect to HTTPS")
		} else if !primaryHTTP.Port80FirstHopSameHostHTTPS {
			blockers = append(blockers, "port 80 first redirect hop does not upgrade same host directly to HTTPS")
		}
	}

	// Cert must be trusted for HSTS preload
	if len(obs.ChainAnalyses) > 0 && (!obs.ChainAnalyses[0].Chrome.Trusted || !obs.ChainAnalyses[0].Firefox.Trusted) {
		blockers = append(blockers, "TLS certificate is not trusted in both Chrome and Firefox")
	}

	rep.HSTSPreloadBlockers = blockers
	rep.HSTSPreloadEligible = len(blockers) == 0
	if preloadedInList {
		rep.HSTSStatus = "preloaded"
	} else if rep.HSTSPreloadEligible {
		rep.HSTSStatus = "preload_ready"
	}

	// 2. CAA vs Observed Issuer Audit
	rep.ObservedIssuerDomain = inferObservedIssuerDomain(obs)
	if obs.DNS != nil && len(obs.DNS.CAA) > 0 && rep.ObservedIssuerDomain != "" {
		isWildcardLeaf := leafHasWildcardForHost(obs)
		auth := evaluateCAAAuthorization(obs.DNS.CAA, rep.ObservedIssuerDomain, isWildcardLeaf)
		if auth != nil {
			rep.CAAAuthorizesIssuer = auth
			if !*auth {
				findings = append(findings, model.AnalysisFinding{
					Analyzer:        "http_dns_policy",
					AnalyzerVersion: httpDNSPolicyVersion,
					Severity:        model.SeverityHigh,
					Code:            "CAA_ISSUER_MISMATCH",
					Title:           "DNS CAA policy does not list observed certificate issuer",
					Summary:         fmt.Sprintf("DNS CAA records on %s do not authorize observed issuer %s.", obs.DNS.CAAMatchedDomain, rep.ObservedIssuerDomain),
					Remediation:     fmt.Sprintf("Update DNS CAA issue/issuewild records to include %q or reissue certificate from an authorized CA.", rep.ObservedIssuerDomain),
				})
			}
		}
	}

	// Findings for HSTS, HTTP redirects, HPKP, ECH, and HTTP/3
	switch rep.HSTSStatus {
	case "missing":
		if hasAnyTLS(obs) {
			findings = append(findings, model.AnalysisFinding{
				Analyzer:        "http_dns_policy",
				AnalyzerVersion: httpDNSPolicyVersion,
				Severity:        model.SeverityMedium,
				Code:            "HSTS_MISSING",
				Title:           "Strict-Transport-Security (HSTS) header not set",
				Summary:         "HTTPS response lacks a Strict-Transport-Security header, leaving clients exposed to SSL-stripping on initial HTTP visits.",
				Remediation:     "Add header: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
			})
		}
	case "invalid_syntax", "weak_max_age":
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "http_dns_policy",
			AnalyzerVersion: httpDNSPolicyVersion,
			Severity:        model.SeverityLow,
			Code:            "HSTS_WEAK_OR_INVALID",
			Title:           "Weak or malformed Strict-Transport-Security policy",
			Summary:         fmt.Sprintf("HSTS status is %s (max-age=%d).", rep.HSTSStatus, rep.HSTSMaxAge),
			Remediation:     "Configure valid HSTS syntax with max-age >= 31536000 (ideally 63072000).",
		})
	}

	if primaryHTTP != nil && primaryHTTP.Port80Open && !primaryHTTP.Port80RedirectsToHTTPS {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "http_dns_policy",
			AnalyzerVersion: httpDNSPolicyVersion,
			Severity:        model.SeverityMedium,
			Code:            "HTTP_NO_HTTPS_REDIRECT",
			Title:           "Cleartext HTTP port 80 does not redirect to HTTPS",
			Summary:         "Port 80 serves content or non-HTTPS redirects over unencrypted HTTP.",
			Remediation:     "Return 301 Permanent Redirect from http://<host>/ directly to https://<host>/.",
		})
	}

	if rep.DeprecatedHPKPPresent {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "http_dns_policy",
			AnalyzerVersion: httpDNSPolicyVersion,
			Severity:        model.SeverityLow,
			Code:            "DEPRECATED_HPKP_HEADER",
			Title:           "Deprecated Public-Key-Pins (HPKP) header still served",
			Summary:         "RFC 7469 HPKP has been removed from Chrome and Firefox due to bricking risk.",
			Remediation:     "Remove Public-Key-Pins headers and rely on DNS CAA + Certificate Transparency monitoring.",
		})
	}

	if rep.ECHAdvertised && !rep.ECHAccepted {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "http_dns_policy",
			AnalyzerVersion: httpDNSPolicyVersion,
			Severity:        model.SeverityLow,
			Code:            "ECH_ADVERTISED_NOT_ACCEPTED",
			Title:           "DNS HTTPS record advertises ECHConfigList, but ECH handshake was not accepted",
			Summary:         "Clients using DNS-over-HTTPS will attempt Encrypted ClientHello and trigger ECH retry overhead if keys are stale.",
			Remediation:     "Synchronize DNS HTTPS ech SvcParam keys with the active TLS terminator ECH private key.",
		})
	}

	if rep.HTTP3Advertised && !rep.HTTP3Supported {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "http_dns_policy",
			AnalyzerVersion: httpDNSPolicyVersion,
			Severity:        model.SeverityLow,
			Code:            "H3_ADVERTISED_UDP_UNREACHABLE",
			Title:           "HTTP/3 advertised via Alt-Svc or DNS HTTPS record, but QUIC on UDP failed",
			Summary:         "Browsers will attempt QUIC connection racing that times out before falling back to TCP.",
			Remediation:     "Open UDP/443 on upstream firewalls or remove stale h3 Alt-Svc/HTTPS advertisements.",
		})
	}

	return rep, findings
}

func inferObservedIssuerDomain(obs *model.RawScanObservation) string {
	var candidates []string
	for _, ca := range obs.ChainAnalyses {
		if len(ca.Certificates) > 0 {
			leaf := ca.Certificates[0]
			candidates = append(candidates, strings.Join(leaf.IssuerOrg, " "), leaf.IssuerCN)
		}
	}
	for _, ep := range obs.Endpoints {
		for _, ph := range ep.PersonaHandshakes {
			if ph.LeafSummary != nil {
				candidates = append(candidates, ph.LeafSummary.IssuerOrg, ph.LeafSummary.IssuerCN)
			}
		}
	}
	combined := strings.ToUpper(strings.Join(candidates, " "))
	for _, m := range caIssuerDomains {
		if strings.Contains(combined, m.match) {
			return m.domain
		}
	}
	return ""
}

func leafHasWildcardForHost(obs *model.RawScanObservation) bool {
	if len(obs.ChainAnalyses) == 0 || len(obs.ChainAnalyses[0].Certificates) == 0 {
		return false
	}
	leaf := obs.ChainAnalyses[0].Certificates[0]
	host := strings.ToLower(obs.Hostname)
	for _, san := range leaf.SANDNSNames {
		if strings.EqualFold(san, host) {
			return false
		}
	}
	for _, san := range leaf.SANDNSNames {
		if strings.HasPrefix(san, "*.") {
			return true
		}
	}
	return false
}

func evaluateCAAAuthorization(records []model.CAARecord, observedDomain string, isWildcard bool) *bool {
	var issueTags []string
	var issueWildTags []string
	for _, r := range records {
		tag := strings.ToLower(strings.TrimSpace(r.Tag))
		// CAA value before optional "; accounturi=..." parameters
		val := strings.TrimSpace(strings.Split(r.Value, ";")[0])
		val = strings.ToLower(strings.Trim(val, `"`))
		switch tag {
		case "issue":
			issueTags = append(issueTags, val)
		case "issuewild":
			issueWildTags = append(issueWildTags, val)
		}
	}
	effective := issueTags
	if isWildcard && len(issueWildTags) > 0 {
		effective = issueWildTags
	}
	if len(effective) == 0 {
		return nil
	}
	allowed := false
	for _, allowedDomain := range effective {
		if allowedDomain == "" {
			continue
		}
		if allowedDomain == observedDomain ||
			(allowedDomain == "comodoca.com" && observedDomain == "sectigo.com") ||
			(allowedDomain == "sectigo.com" && observedDomain == "comodoca.com") ||
			(allowedDomain == "amazon.com" && observedDomain == "amazontrust.com") ||
			(allowedDomain == "amazontrust.com" && observedDomain == "amazon.com") {
			allowed = true
			break
		}
	}
	return &allowed
}
