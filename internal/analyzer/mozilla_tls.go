package analyzer

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
)

const mozillaTLSVersion = 1

var mozillaModernCiphers = map[uint16]bool{
	iana.TLS_AES_128_GCM_SHA256:       true,
	iana.TLS_AES_256_GCM_SHA384:       true,
	iana.TLS_CHACHA20_POLY1305_SHA256: true,
}

// Mozilla Server Side TLS v5.7 Intermediate TLS 1.2 cipher suites (IANA IDs).
var mozillaIntermediateTLS12Ciphers = map[uint16]bool{
	0xC02B: true, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	0xC02F: true, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	0xC02C: true, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
	0xC030: true, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	0xCCA9: true, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
	0xCCA8: true, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
	0x009E: true, // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
	0x009F: true, // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
	0xCCAA: true, // TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
}

func runMozillaTLS(obs *model.RawScanObservation) (model.MozillaTLSReport, []model.AnalysisFinding) {
	rep := model.MozillaTLSReport{
		AchievedLevel: model.MozillaLevelNonCompliant,
		Modern:        model.MozillaProfileCheck{Profile: model.MozillaLevelModern},
		Intermediate:  model.MozillaProfileCheck{Profile: model.MozillaLevelIntermediate},
		Old:           model.MozillaProfileCheck{Profile: model.MozillaLevelOld},
	}
	var findings []model.AnalysisFinding

	if obs == nil || !hasAnyTLS(obs) {
		rep.Modern.Violations = []string{"TLS is not enabled on target"}
		rep.Intermediate.Violations = []string{"TLS is not enabled on target"}
		rep.Old.Violations = []string{"TLS is not enabled on target"}
		return rep, findings
	}

	// Collect aggregated versions, ciphers, ordering, groups, DHE bit sizes, and leaf cert properties
	versionSet := make(map[model.ProtocolVersion]bool)
	var tls13Ciphers []model.NegotiatedCipherEntry
	var pre13Ciphers []model.NegotiatedCipherEntry
	hasSSLv2Ciphers := false
	minDHEBits := 0
	var tls12Ordering model.OrderingPreference
	var overallOrdering model.OrderingPreference

	for _, ep := range obs.Endpoints {
		if ep.WireProbe == nil || !ep.WireProbe.HasTLS {
			continue
		}
		wp := ep.WireProbe
		if overallOrdering == "" {
			overallOrdering = wp.CipherOrdering
		}
		for _, v := range wp.SupportedVersions {
			versionSet[v] = true
		}
		for _, po := range wp.PerVersionOrder {
			if po.Protocol == model.VersionTLS12 && tls12Ordering == "" {
				tls12Ordering = po.Ordering
			}
		}
		for _, c := range wp.Ciphers {
			if c.IsSSLv2 {
				hasSSLv2Ciphers = true
				continue
			}
			if slices.Contains(c.Protocols, model.VersionTLS13) {
				tls13Ciphers = append(tls13Ciphers, c)
			}
			for _, p := range c.Protocols {
				if p < model.VersionTLS13 {
					pre13Ciphers = append(pre13Ciphers, c)
					break
				}
			}
			if c.DHE != nil && c.DHE.PrimeBits > 0 {
				if minDHEBits == 0 || c.DHE.PrimeBits < minDHEBits {
					minDHEBits = c.DHE.PrimeBits
				}
			}
		}
	}

	// Check leaf certificate type for Modern vs Intermediate/Old
	hasRSALeaf := false
	hasWeakRSA := false
	hasWeakSig := false
	for _, ca := range obs.ChainAnalyses {
		if len(ca.Certificates) == 0 {
			continue
		}
		leaf := ca.Certificates[0]
		ku := strings.ToUpper(leaf.KeyAlgorithm)
		if strings.Contains(ku, "RSA") {
			hasRSALeaf = true
			if leaf.KeyBits > 0 && leaf.KeyBits < 2048 {
				hasWeakRSA = true
			}
		}
		su := strings.ToUpper(leaf.SignatureAlgorithm)
		if strings.Contains(su, "SHA1") || strings.Contains(su, "SHA-1") || strings.Contains(su, "MD5") {
			hasWeakSig = true
		}
	}

	// --- Evaluate Modern (Mozilla v5.7) ---
	var modViol []string
	var modRem []string
	if !versionSet[model.VersionTLS13] {
		modViol = append(modViol, "TLSv1.3 is not enabled")
		modRem = append(modRem, "enable TLSv1.3")
	}
	var legacyProtos []string
	for _, v := range []model.ProtocolVersion{model.VersionSSL20, model.VersionSSL30, model.VersionTLS10, model.VersionTLS11, model.VersionTLS12} {
		if versionSet[v] {
			legacyProtos = append(legacyProtos, v.String())
		}
	}
	if len(legacyProtos) > 0 {
		modViol = append(modViol, fmt.Sprintf("pre-TLSv1.3 protocols enabled (%s)", strings.Join(legacyProtos, ", ")))
		modRem = append(modRem, fmt.Sprintf("disable %s for strict Mozilla Modern profile", strings.Join(legacyProtos, ", ")))
	}
	var extra13 []string
	for _, c := range tls13Ciphers {
		if !mozillaModernCiphers[uint16(c.ID)] {
			extra13 = append(extra13, cipherLabel(c))
		}
	}
	if len(extra13) > 0 {
		modViol = append(modViol, fmt.Sprintf("non-Modern TLSv1.3 ciphers enabled (%s)", strings.Join(dedupStrings(extra13), ", ")))
		modRem = append(modRem, fmt.Sprintf("remove TLSv1.3 ciphers: %s", strings.Join(dedupStrings(extra13), ", ")))
	}
	if hasRSALeaf {
		modViol = append(modViol, "leaf certificate uses RSA key (Mozilla Modern requires ECDSA P-256/P-384, Ed25519, or PQC)")
		modRem = append(modRem, "deploy an ECDSA (P-256/P-384) or PQC leaf certificate")
	}
	if hasWeakSig {
		modViol = append(modViol, "leaf certificate uses weak signature hash (SHA-1/MD5)")
	}
	rep.Modern.Violations = modViol
	rep.Modern.Remediation = modRem
	rep.Modern.Compliant = len(modViol) == 0

	// --- Evaluate Intermediate (Mozilla v5.7) ---
	var intViol []string
	var intRem []string
	if !versionSet[model.VersionTLS13] && !versionSet[model.VersionTLS12] {
		intViol = append(intViol, "neither TLSv1.3 nor TLSv1.2 is enabled")
		intRem = append(intRem, "enable TLSv1.3 and TLSv1.2")
	} else if !versionSet[model.VersionTLS13] {
		intViol = append(intViol, "TLSv1.3 is not enabled (Mozilla Intermediate requires TLSv1.2 + TLSv1.3)")
		intRem = append(intRem, "enable TLSv1.3")
	}
	var obsOldProtos []string
	for _, v := range []model.ProtocolVersion{model.VersionSSL20, model.VersionSSL30, model.VersionTLS10, model.VersionTLS11} {
		if versionSet[v] {
			obsOldProtos = append(obsOldProtos, v.String())
		}
	}
	if len(obsOldProtos) > 0 {
		intViol = append(intViol, fmt.Sprintf("deprecated protocols enabled (%s)", strings.Join(obsOldProtos, ", ")))
		intRem = append(intRem, fmt.Sprintf("disable %s", strings.Join(obsOldProtos, ", ")))
	}
	var badIntCiphers []string
	for _, c := range pre13Ciphers {
		if !mozillaIntermediateTLS12Ciphers[uint16(c.ID)] {
			badIntCiphers = append(badIntCiphers, cipherLabel(c))
		}
	}
	if len(badIntCiphers) > 0 {
		dedupBad := dedupStrings(badIntCiphers)
		intViol = append(intViol, fmt.Sprintf("non-Intermediate TLSv1.2 ciphers enabled (%s)", strings.Join(dedupBad, ", ")))
		intRem = append(intRem, fmt.Sprintf("remove weak/CBC/static-RSA ciphers: %s", strings.Join(dedupBad, ", ")))
	}
	if minDHEBits > 0 && minDHEBits < 2048 {
		intViol = append(intViol, fmt.Sprintf("FFDHE group prime is %d bits (< 2048 bits)", minDHEBits))
		intRem = append(intRem, "upgrade DH parameters to >= 2048 bits (ffdhe2048/ffdhe3072) or disable DHE ciphers")
	}
	if hasWeakRSA {
		intViol = append(intViol, "RSA certificate key < 2048 bits")
		intRem = append(intRem, "reissue certificate with RSA >= 2048 bits or ECDSA P-256")
	}
	if hasWeakSig {
		intViol = append(intViol, "certificate signed with weak hash (SHA-1/MD5)")
		intRem = append(intRem, "reissue certificate signed with SHA-256 or stronger")
	}
	rep.Intermediate.Violations = intViol
	rep.Intermediate.Remediation = intRem
	rep.Intermediate.Compliant = len(intViol) == 0

	// --- Evaluate Old (Mozilla v5.7 Backward Compatibility) ---
	var oldViol []string
	var oldRem []string
	if versionSet[model.VersionSSL20] || hasSSLv2Ciphers {
		oldViol = append(oldViol, "SSLv2 is enabled")
		oldRem = append(oldRem, "disable SSLv2 immediately")
	}
	if versionSet[model.VersionSSL30] {
		oldViol = append(oldViol, "SSLv3 is enabled")
		oldRem = append(oldRem, "disable SSLv3 immediately")
	}
	var forbiddenOldCiphers []string
	for _, c := range pre13Ciphers {
		encUp := strings.ToUpper(c.Enc)
		kexUp := strings.ToUpper(c.Kex)
		macUp := strings.ToUpper(c.MAC)
		if strings.Contains(encUp, "NULL") || strings.Contains(encUp, "RC4") || strings.Contains(encUp, "RC2") ||
			(strings.Contains(encUp, "DES") && !strings.Contains(encUp, "3DES")) ||
			strings.Contains(kexUp, "ANON") || strings.Contains(kexUp, "EXPORT") ||
			c.EncBits < 112 || macUp == "MD5" {
			forbiddenOldCiphers = append(forbiddenOldCiphers, cipherLabel(c))
		}
	}
	if len(forbiddenOldCiphers) > 0 {
		dedupForb := dedupStrings(forbiddenOldCiphers)
		oldViol = append(oldViol, fmt.Sprintf("broken ciphers enabled (%s)", strings.Join(dedupForb, ", ")))
		oldRem = append(oldRem, fmt.Sprintf("remove broken ciphers: %s", strings.Join(dedupForb, ", ")))
	}
	if len(pre13Ciphers) > 1 && tls12Ordering == model.OrderingClient && overallOrdering == model.OrderingClient {
		oldViol = append(oldViol, "server cipher order is not enforced while legacy ciphers are present")
		oldRem = append(oldRem, "enable server cipher preference (ssl_prefer_server_ciphers on)")
	}
	if minDHEBits > 0 && minDHEBits < 1024 {
		oldViol = append(oldViol, fmt.Sprintf("export/weak DH prime (%d bits < 1024)", minDHEBits))
		oldRem = append(oldRem, "configure >= 2048-bit DH parameters")
	}
	if hasWeakRSA || hasWeakSig {
		oldViol = append(oldViol, "weak certificate key (<2048-bit RSA) or signature (MD5/SHA-1)")
		oldRem = append(oldRem, "replace certificate with >= 2048-bit RSA or ECDSA P-256 + SHA-256")
	}
	rep.Old.Violations = oldViol
	rep.Old.Remediation = oldRem
	rep.Old.Compliant = len(oldViol) == 0

	switch {
	case rep.Modern.Compliant:
		rep.AchievedLevel = model.MozillaLevelModern
	case rep.Intermediate.Compliant:
		rep.AchievedLevel = model.MozillaLevelIntermediate
		rep.OperatorDiff = rep.Modern.Remediation
	case rep.Old.Compliant:
		rep.AchievedLevel = model.MozillaLevelOld
		rep.OperatorDiff = rep.Intermediate.Remediation
	default:
		rep.AchievedLevel = model.MozillaLevelNonCompliant
		// Target Intermediate as the practical baseline remediation diff
		rep.OperatorDiff = dedupStrings(append(append([]string(nil), rep.Old.Remediation...), rep.Intermediate.Remediation...))
	}

	sev := model.SeverityInfo
	if rep.AchievedLevel == model.MozillaLevelOld {
		sev = model.SeverityLow
	} else if rep.AchievedLevel == model.MozillaLevelNonCompliant {
		sev = model.SeverityMedium
	}
	findings = append(findings, model.AnalysisFinding{
		Analyzer:        "mozilla_tls",
		AnalyzerVersion: mozillaTLSVersion,
		Severity:        sev,
		Code:            "MOZILLA_TLS_" + strings.ToUpper(string(rep.AchievedLevel)),
		Title:           fmt.Sprintf("Mozilla Server Side TLS classification: %s", rep.AchievedLevel),
		Summary:         summarizeMozilla(rep),
		Remediation:     strings.Join(rep.OperatorDiff, "; "),
	})

	return rep, findings
}

func cipherLabel(c model.NegotiatedCipherEntry) string {
	if c.OpenSSLName != "" {
		return c.OpenSSLName
	}
	return c.IANAName
}

func summarizeMozilla(rep model.MozillaTLSReport) string {
	switch rep.AchievedLevel {
	case model.MozillaLevelModern:
		return "Endpoint satisfies Mozilla Modern v5.7 profile (TLS 1.3 only, AEAD ciphers, modern key signature)."
	case model.MozillaLevelIntermediate:
		return "Endpoint satisfies Mozilla Intermediate v5.7 profile (TLS 1.2 + TLS 1.3 AEAD ECDHE/DHE suites)."
	case model.MozillaLevelOld:
		return fmt.Sprintf("Endpoint meets Mozilla Old compatibility tier; %d change(s) needed for Intermediate.", len(rep.Intermediate.Violations))
	default:
		return fmt.Sprintf("Endpoint does not satisfy Mozilla TLS profiles (%s).", strings.Join(rep.Intermediate.Violations, "; "))
	}
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
