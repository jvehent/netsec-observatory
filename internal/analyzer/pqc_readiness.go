package analyzer

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
)

const pqcReadinessVersion = 1

func runPQCReadiness(obs *model.RawScanObservation) (model.PQCReadinessReport, []model.AnalysisFinding) {
	var rep model.PQCReadinessReport
	var findings []model.AnalysisFinding

	if obs == nil || !hasAnyTLS(obs) {
		rep.KexStatus = model.PQCKexNoTLS
		rep.AuthStatus = model.PQCAuthUnknown
		return rep, findings
	}

	hasTLS13 := false
	hasPurePQC := false
	hasStandardHybridPQC := false
	hasDraftPQC := false
	hasStrongFFDHE := false
	hasClassicalECDHE := false
	hasWeakOrStaticKex := false
	hasAES256GCM13 := false
	hasMLKEM1024 := false
	pqcMiddleboxIntolerant := false

	seenPQCKEMs := make(map[string]bool)

	for _, ep := range obs.Endpoints {
		if ep.WireProbe != nil {
			wp := ep.WireProbe
			if slices.Contains(wp.SupportedVersions, model.VersionTLS13) {
				hasTLS13 = true
			}
			if wp.Intolerance.PQKeyShareIntolerant {
				pqcMiddleboxIntolerant = true
			}
			if len(wp.SupportedGroups) > 0 && rep.PreferredGroup == "" {
				rep.PreferredGroup = wp.SupportedGroups[0].Name
			}
			for _, g := range wp.SupportedGroups {
				classifyGroup(g.GroupID, g.Name, g.Category, &hasPurePQC, &hasStandardHybridPQC, &hasDraftPQC, &hasStrongFFDHE, &hasClassicalECDHE, &hasWeakOrStaticKex, &hasMLKEM1024)
				if g.IsPQC || strings.HasPrefix(g.Category, "pqc_") {
					if rep.PreferredPQCKEM == "" {
						rep.PreferredPQCKEM = g.Name
					}
					if !seenPQCKEMs[g.Name] {
						seenPQCKEMs[g.Name] = true
						rep.SupportedPQCKEMs = append(rep.SupportedPQCKEMs, g.Name)
					}
				}
			}
			for _, c := range wp.Ciphers {
				if c.ID == uint32(iana.TLS_AES_256_GCM_SHA384) && slices.Contains(c.Protocols, model.VersionTLS13) {
					hasAES256GCM13 = true
				}
				kexUpper := strings.ToUpper(c.Kex)
				if c.IsSSLv2 || kexUpper == "RSA" || kexUpper == "NULL" || strings.Contains(kexUpper, "ANON") || strings.Contains(kexUpper, "EXPORT") {
					hasWeakOrStaticKex = true
				}
				if strings.Contains(kexUpper, "ECDHE") {
					hasClassicalECDHE = true
				}
				if strings.Contains(kexUpper, "DHE") && !strings.Contains(kexUpper, "ECDHE") {
					if c.DHE != nil {
						if c.DHE.PrimeBits >= 3072 {
							hasStrongFFDHE = true
						} else if c.DHE.PrimeBits > 0 && c.DHE.PrimeBits < 2048 {
							hasWeakOrStaticKex = true
						}
					}
				}
			}
		}

		for _, ph := range ep.PersonaHandshakes {
			if !ph.Succeeded {
				continue
			}
			if ph.Version == model.VersionTLS13 {
				hasTLS13 = true
			}
			if ph.CipherSuiteID == iana.TLS_AES_256_GCM_SHA384 {
				hasAES256GCM13 = true
			}
			if ph.NegotiatedGroupID != 0 {
				gi, ok := iana.LookupGroup(ph.NegotiatedGroupID)
				name := ph.NegotiatedGroupName
				cat := ""
				if ok {
					cat = string(gi.Category)
					if name == "" {
						name = gi.DisplayName()
					}
				}
				classifyGroup(ph.NegotiatedGroupID, name, cat, &hasPurePQC, &hasStandardHybridPQC, &hasDraftPQC, &hasStrongFFDHE, &hasClassicalECDHE, &hasWeakOrStaticKex, &hasMLKEM1024)
				if ok && gi.IsPQC {
					if rep.PreferredGroup == "" {
						rep.PreferredGroup = name
					}
					if rep.PreferredPQCKEM == "" {
						rep.PreferredPQCKEM = name
					}
					if !seenPQCKEMs[name] {
						seenPQCKEMs[name] = true
						rep.SupportedPQCKEMs = append(rep.SupportedPQCKEMs, name)
					}
				}
			}
		}

		if ep.QUIC != nil && ep.QUIC.Supported && ep.QUIC.NegotiatedGroupID != 0 {
			if gi, ok := iana.LookupGroup(ep.QUIC.NegotiatedGroupID); ok && gi.IsPQC {
				rep.QUICNegotiatedPQC = true
				name := gi.DisplayName()
				if rep.PreferredPQCKEM == "" {
					rep.PreferredPQCKEM = name
				}
				if !seenPQCKEMs[name] {
					seenPQCKEMs[name] = true
					rep.SupportedPQCKEMs = append(rep.SupportedPQCKEMs, name)
				}
				classifyGroup(gi.ID, name, string(gi.Category), &hasPurePQC, &hasStandardHybridPQC, &hasDraftPQC, &hasStrongFFDHE, &hasClassicalECDHE, &hasWeakOrStaticKex, &hasMLKEM1024)
			}
		}
	}

	rep.PQCMiddleboxIntolerant = pqcMiddleboxIntolerant

	// Determine highest KEX tier achieved (and whether only weak/static KEX exists)
	switch {
	case hasPurePQC:
		rep.KexStatus = model.PQCKexPure
	case hasStandardHybridPQC:
		rep.KexStatus = model.PQCKexHybridStandard
	case hasDraftPQC:
		rep.KexStatus = model.PQCKexHybridDraft
	case hasStrongFFDHE && !hasClassicalECDHE:
		rep.KexStatus = model.PQCKexClassicalFFDHE
	case hasClassicalECDHE || hasStrongFFDHE || hasTLS13:
		rep.KexStatus = model.PQCKexClassicalECDHE
	default:
		rep.KexStatus = model.PQCKexWeakOrStatic
	}

	// Evaluate primary leaf certificate authentication algorithm
	rep.AuthStatus = classifyLeafAuth(obs)

	// PQC readiness & NSA PP-26-4956 / CNSA 2.0 flags
	rep.PQCReady = (rep.KexStatus == model.PQCKexPure || rep.KexStatus == model.PQCKexHybridStandard) && !pqcMiddleboxIntolerant
	rep.PP264956Compliant = rep.PQCReady && hasTLS13 && !hasWeakOrStaticKex
	onlyTLS13 := hasTLS13 && !supportsAnyPreTLS13(obs)
	pqcAuth := rep.AuthStatus == model.PQCAuthMTC || rep.AuthStatus == model.PQCAuthX509
	rep.CNSA2Compliant = onlyTLS13 && hasAES256GCM13 && hasMLKEM1024 && pqcAuth && !pqcMiddleboxIntolerant

	rep.ClassicalECCOnlyExposure = !rep.PQCReady && (rep.KexStatus == model.PQCKexClassicalECDHE || rep.AuthStatus == model.PQCAuthClassicalECC)

	// Score calculation (0..100)
	score := 0
	switch rep.KexStatus {
	case model.PQCKexPure:
		score += 65
	case model.PQCKexHybridStandard:
		score += 60
	case model.PQCKexHybridDraft:
		score += 35
	case model.PQCKexClassicalFFDHE:
		score += 25
	case model.PQCKexClassicalECDHE:
		score += 15
	case model.PQCKexWeakOrStatic:
		score += 0
	}
	switch rep.AuthStatus {
	case model.PQCAuthMTC, model.PQCAuthX509:
		score += 30
	case model.PQCAuthClassicalRSA3072:
		score += 20
	case model.PQCAuthClassicalRSA2048:
		score += 15
	case model.PQCAuthClassicalECC:
		score += 10
	case model.PQCAuthWeakSig:
		score -= 20
	}
	if rep.QUICNegotiatedPQC {
		score += 5
	}
	if pqcMiddleboxIntolerant {
		score -= 30
	}
	if hasWeakOrStaticKex {
		score -= 15
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	rep.Score = score

	// Build remediation & structured findings
	if pqcMiddleboxIntolerant {
		rem := "Inspect load balancers, firewalls, and IDS/WAF appliances dropping or resetting >1.2 KB TLS 1.3 ClientHello records containing ML-KEM key_share extensions."
		rep.Remediation = append(rep.Remediation, rem)
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "pqc_readiness",
			AnalyzerVersion: pqcReadinessVersion,
			Severity:        model.SeverityHigh,
			Code:            "PQC_MIDDLEBOX_KEYSHARE_INTOLERANT",
			Title:           "Middlebox drops or resets PQC ML-KEM ClientHello",
			Summary:         "Classical TLS 1.3 ClientHello succeeded, while offering an X25519MLKEM768 key_share triggered a timeout or connection reset.",
			Remediation:     rem,
		})
	}

	switch rep.KexStatus {
	case model.PQCKexPure, model.PQCKexHybridStandard:
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "pqc_readiness",
			AnalyzerVersion: pqcReadinessVersion,
			Severity:        model.SeverityInfo,
			Code:            "PQC_KEX_ENABLED",
			Title:           "Standard FIPS 203 ML-KEM key establishment enabled",
			Summary:         fmt.Sprintf("Endpoint supports %s key establishment (%s).", rep.KexStatus, strings.Join(rep.SupportedPQCKEMs, ", ")),
		})
		if !hasMLKEM1024 {
			rep.Remediation = append(rep.Remediation, "Add SecP384r1MLKEM1024 or MLKEM1024 alongside TLS_AES_256_GCM_SHA384 for full CNSA 2.0 Category-5 alignment.")
		}
	case model.PQCKexHybridDraft:
		rem := "Upgrade pre-standard Kyber draft key exchange (X25519Kyber768Draft00) to NIST FIPS 203 X25519MLKEM768 (0x11ec) and MLKEM768/MLKEM1024."
		rep.Remediation = append(rep.Remediation, rem)
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "pqc_readiness",
			AnalyzerVersion: pqcReadinessVersion,
			Severity:        model.SeverityMedium,
			Code:            "PQC_DRAFT_KYBER_ONLY",
			Title:           "Only pre-standard draft Kyber KEM supported",
			Summary:         "Endpoint supports legacy draft Kyber key exchange rather than finalized FIPS 203 ML-KEM codepoints.",
			Remediation:     rem,
		})
	case model.PQCKexClassicalECDHE, model.PQCKexClassicalFFDHE:
		rem := "Enable TLS 1.3 with NIST FIPS 203 hybrid/pure key establishment (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) per NSA CSA PP-26-4956."
		rep.Remediation = append(rep.Remediation, rem)
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "pqc_readiness",
			AnalyzerVersion: pqcReadinessVersion,
			Severity:        model.SeverityMedium,
			Code:            "PQC_CLASSICAL_KEX_ONLY",
			Title:           "Classical key exchange only (no ML-KEM PQC protection)",
			Summary:         fmt.Sprintf("Key establishment relies on %s without FIPS 203 ML-KEM hybrid or pure PQC protection against ECC/quantum Harvest-Now-Decrypt-Later risk.", rep.KexStatus),
			Remediation:     rem,
		})
	case model.PQCKexWeakOrStatic:
		rem := "Disable static RSA / weak DHE key exchange immediately and enable TLS 1.3 with X25519MLKEM768."
		rep.Remediation = append(rep.Remediation, rem)
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "pqc_readiness",
			AnalyzerVersion: pqcReadinessVersion,
			Severity:        model.SeverityCritical,
			Code:            "PQC_WEAK_OR_STATIC_KEX",
			Title:           "Weak or non-forward-secret key exchange",
			Summary:         "Endpoint lacks strong ephemeral key establishment, exposing traffic to retrospective decryption.",
			Remediation:     rem,
		})
	}

	if rep.AuthStatus == model.PQCAuthClassicalECC {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "pqc_readiness",
			AnalyzerVersion: pqcReadinessVersion,
			Severity:        model.SeverityLow,
			Code:            "PQC_ECC_LEAF_SIGNATURE",
			Title:           "Leaf certificate uses classical elliptic-curve signature (ECDSA/EdDSA)",
			Summary:         "Subscriber authentication relies on classical elliptic-curve cryptography; track CA readiness for ML-DSA / Merkle Tree Certificates (MTC) or dual RSA-3072+ fallback under PP-26-4956.",
		})
	}

	return rep, findings
}

func classifyGroup(
	id uint16,
	name, category string,
	hasPurePQC, hasStandardHybridPQC, hasDraftPQC, hasStrongFFDHE, hasClassicalECDHE, hasWeakOrStaticKex, hasMLKEM1024 *bool,
) {
	switch id {
	case iana.GroupMLKEM512, iana.GroupMLKEM768, iana.GroupMLKEM1024:
		*hasPurePQC = true
		if id == iana.GroupMLKEM1024 {
			*hasMLKEM1024 = true
		}
		return
	case iana.GroupX25519MLKEM768, iana.GroupSecP256r1MLKEM768, iana.GroupSecP384r1MLKEM1024:
		*hasStandardHybridPQC = true
		if id == iana.GroupSecP384r1MLKEM1024 {
			*hasMLKEM1024 = true
		}
		return
	case iana.GroupX25519Kyber768Draft00, iana.GroupSecP256r1Kyber768:
		*hasDraftPQC = true
		return
	}

	switch category {
	case string(iana.GroupCategoryPQCPure):
		*hasPurePQC = true
	case string(iana.GroupCategoryPQCHybrid):
		*hasStandardHybridPQC = true
	case string(iana.GroupCategoryPQCDraft):
		*hasDraftPQC = true
	case string(iana.GroupCategoryFFDHE):
		if id >= iana.GroupFFDHE3072 && id <= iana.GroupFFDHE8192 {
			*hasStrongFFDHE = true
		} else if id == iana.GroupFFDHE2048 {
			*hasClassicalECDHE = true
		}
	case string(iana.GroupCategoryECDHE):
		if gi, ok := iana.LookupGroup(id); ok && ((gi.Bits > 0 && gi.Bits <= 224) || strings.HasPrefix(gi.IANAName, "sect")) {
			*hasWeakOrStaticKex = true
		} else {
			*hasClassicalECDHE = true
		}
	default:
		if strings.Contains(strings.ToUpper(name), "MLKEM1024") {
			*hasMLKEM1024 = true
		}
	}
}

func classifyLeafAuth(obs *model.RawScanObservation) model.PQCAuthStatus {
	for _, ca := range obs.ChainAnalyses {
		if len(ca.Certificates) == 0 {
			continue
		}
		leaf := ca.Certificates[0]
		sigUpper := strings.ToUpper(leaf.SignatureAlgorithm)
		if strings.Contains(sigUpper, "MD5") || strings.Contains(sigUpper, "MD2") || strings.Contains(sigUpper, "SHA1") || strings.Contains(sigUpper, "SHA-1") {
			return model.PQCAuthWeakSig
		}
		if leaf.CertType == "mtc" || leaf.MerkleTreeCertDetected {
			return model.PQCAuthMTC
		}
		if leaf.IsPQCKey || leaf.IsPQCSignature {
			return model.PQCAuthX509
		}
		keyUpper := strings.ToUpper(leaf.KeyAlgorithm)
		switch {
		case strings.Contains(keyUpper, "RSA"):
			if leaf.KeyBits > 0 && leaf.KeyBits < 2048 {
				return model.PQCAuthWeakSig
			}
			if leaf.KeyBits >= 3072 {
				return model.PQCAuthClassicalRSA3072
			}
			return model.PQCAuthClassicalRSA2048
		case strings.Contains(keyUpper, "ECDSA"), strings.Contains(keyUpper, "ED25519"), strings.Contains(keyUpper, "ED448"):
			return model.PQCAuthClassicalECC
		}
	}

	// Fallback to LeafSummary if ChainAnalyses were skipped
	for _, ep := range obs.Endpoints {
		for _, ph := range ep.PersonaHandshakes {
			if ph.LeafSummary == nil {
				continue
			}
			ls := ph.LeafSummary
			keyUpper := strings.ToUpper(ls.KeyAlgorithm)
			if strings.Contains(keyUpper, "ML-DSA") || strings.Contains(keyUpper, "SLH-DSA") {
				return model.PQCAuthX509
			}
			if strings.Contains(keyUpper, "RSA") {
				if ls.KeyBits >= 3072 {
					return model.PQCAuthClassicalRSA3072
				}
				return model.PQCAuthClassicalRSA2048
			}
			if strings.Contains(keyUpper, "ECDSA") || strings.Contains(keyUpper, "ED25519") {
				return model.PQCAuthClassicalECC
			}
		}
	}
	return model.PQCAuthUnknown
}

func supportsAnyPreTLS13(obs *model.RawScanObservation) bool {
	for _, ep := range obs.Endpoints {
		if ep.WireProbe == nil {
			continue
		}
		for _, v := range ep.WireProbe.SupportedVersions {
			if v < model.VersionTLS13 {
				return true
			}
		}
	}
	return false
}
