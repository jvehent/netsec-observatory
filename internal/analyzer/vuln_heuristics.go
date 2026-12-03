package analyzer

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/model"
)

const vulnHeuristicsVersion = 1

func runVulnHeuristics(obs *model.RawScanObservation) (model.VulnSummary, []model.AnalysisFinding) {
	var rep model.VulnSummary
	var findings []model.AnalysisFinding

	if obs == nil || !hasAnyTLS(obs) {
		return rep, findings
	}

	minDHEBits := 0
	var knownCommonPrime string

	for _, ep := range obs.Endpoints {
		if ep.WireProbe == nil {
			continue
		}
		wp := ep.WireProbe
		if slices.Contains(wp.SupportedVersions, model.VersionSSL20) {
			rep.DROWNSSLv2 = true
		}
		if slices.Contains(wp.SupportedVersions, model.VersionSSL30) {
			rep.POODLESSLv3 = true
		}
		if slices.Contains(wp.SupportedVersions, model.VersionTLS10) || slices.Contains(wp.SupportedVersions, model.VersionTLS11) {
			rep.DeprecatedTLS10Or11 = true
		}
		if wp.Intolerance.CompressionSupported {
			rep.CRIMECompression = true
		}
		if wp.Intolerance.InsecureRenegotiation || (!wp.Intolerance.SecureRenegotiation && supportsAnyPreTLS13Endpoint(wp)) {
			// Only flag missing secure_renegotiation when pre-TLS 1.3 versions are enabled
			if wp.Intolerance.InsecureRenegotiation {
				rep.InsecureRenegotiation = true
			}
		}

		for _, c := range wp.Ciphers {
			if c.IsSSLv2 {
				rep.DROWNSSLv2 = true
			}
			encUp := strings.ToUpper(c.Enc)
			kexUp := strings.ToUpper(c.Kex)
			macUp := strings.ToUpper(c.MAC)

			if strings.Contains(encUp, "RC4") {
				rep.RC4Supported = true
			}
			if strings.Contains(encUp, "3DES") || encUp == "DES" || strings.Contains(encUp, "IDEA") || strings.Contains(encUp, "RC2") {
				rep.Sweet32Block64 = true
			}
			if strings.Contains(kexUp, "EXPORT") || (c.EncBits > 0 && c.EncBits <= 56 && !strings.Contains(encUp, "NULL")) {
				rep.ExportCiphers = true
			}
			if strings.Contains(encUp, "NULL") || encUp == "NONE" {
				rep.NullCiphers = true
			}
			if strings.Contains(kexUp, "ANON") || strings.ToUpper(c.Auth) == "ANON" || strings.ToUpper(c.Auth) == "NULL" {
				rep.AnonCiphers = true
			}
			if !c.IsSSLv2 && kexUp == "RSA" {
				rep.StaticRSACiphers = true
			}
			if macUp == "MD5" {
				rep.WeakCertSignature = true
			}
			if c.DHE != nil && c.DHE.PrimeBits > 0 {
				if minDHEBits == 0 || c.DHE.PrimeBits < minDHEBits {
					minDHEBits = c.DHE.PrimeBits
				}
				if c.DHE.PrimeBits < 2048 {
					rep.WeakFFDHE = true
				}
				if c.DHE.KnownGroup != "" && strings.Contains(strings.ToLower(c.DHE.KnownGroup), "oakley") {
					rep.CommonFFDHEPrime = true
					knownCommonPrime = c.DHE.KnownGroup
				}
			}
		}
	}

	for _, ca := range obs.ChainAnalyses {
		for _, cert := range ca.Certificates {
			if cert.IsSelfSigned {
				continue
			}
			sigUp := strings.ToUpper(cert.SignatureAlgorithm)
			if strings.Contains(sigUp, "MD5") || strings.Contains(sigUp, "MD2") || strings.Contains(sigUp, "SHA1") || strings.Contains(sigUp, "SHA-1") {
				rep.WeakCertSignature = true
			}
		}
	}

	add := func(sev model.FindingSeverity, code, title, summary, rem string) {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "vuln_heuristics",
			AnalyzerVersion: vulnHeuristicsVersion,
			Severity:        sev,
			Code:            code,
			Title:           title,
			Summary:         summary,
			Remediation:     rem,
		})
	}

	if rep.DROWNSSLv2 {
		add(model.SeverityCritical, "VULN_DROWN_SSLV2", "SSLv2 enabled (DROWN — CVE-2016-0800)",
			"Endpoint accepts SSLv2 handshakes, enabling Bleichenbacher cross-protocol RSA decryption.",
			"Disable SSLv2 immediately on all hosts sharing the RSA private key and rotate the keypair.")
	}
	if rep.NullCiphers || rep.AnonCiphers {
		add(model.SeverityCritical, "VULN_NULL_OR_ANON_CIPHER", "Unencrypted (NULL) or unauthenticated (ADH/AECDH) cipher suites enabled",
			"Endpoint negotiates cipher suites lacking confidentiality or authentication.",
			"Disable eNULL and aNULL cipher suites (!eNULL:!aNULL).")
	}
	if rep.ExportCiphers {
		add(model.SeverityCritical, "VULN_FREAK_EXPORT_CIPHERS", "40/56-bit EXPORT cipher suites enabled (FREAK / LOGJAM)",
			"Legacy export-grade cryptography allows trivial real-time key recovery.",
			"Disable all EXPORT cipher suites (!EXP).")
	}
	if rep.POODLESSLv3 {
		add(model.SeverityHigh, "VULN_POODLE_SSLV3", "SSLv3 enabled (POODLE — CVE-2014-3566)",
			"SSLv3 CBC padding lacks deterministic validation, exposing session cookies/tokens.",
			"Disable SSLv3 completely.")
	}
	if rep.WeakFFDHE {
		add(model.SeverityHigh, "VULN_LOGJAM_WEAK_DHE", fmt.Sprintf("Weak ephemeral Diffie-Hellman prime (%d bits < 2048)", minDHEBits),
			"Finite-field DH groups below 2048 bits are vulnerable to precomputation discrete-log attacks.",
			"Configure RFC 7919 ffdhe2048/ffdhe3072 or disable legacy DHE cipher suites in favor of ECDHE + ML-KEM.")
	} else if rep.CommonFFDHEPrime {
		add(model.SeverityLow, "VULN_COMMON_OAKLEY_DHE_PRIME", "Shared non-RFC7919 Oakley DH group detected",
			fmt.Sprintf("Server uses shared prime %q.", knownCommonPrime),
			"Prefer RFC 7919 negotiated FFDHE groups (ffdhe3072) or TLS 1.3 X25519MLKEM768.")
	}
	if rep.CRIMECompression {
		add(model.SeverityHigh, "VULN_CRIME_TLS_COMPRESSION", "TLS record-layer DEFLATE compression enabled (CRIME — CVE-2012-4929)",
			"TLS-level compression leaks secret tokens via ciphertext length side-channels.",
			"Disable TLS compression (SSL_OP_NO_COMPRESSION).")
	}
	if rep.InsecureRenegotiation {
		add(model.SeverityHigh, "VULN_INSECURE_RENEGOTIATION", "Insecure client-initiated TLS renegotiation (CVE-2009-3555)",
			"Endpoint accepts legacy renegotiation without RFC 5746 renegotiation_info protection.",
			"Enforce RFC 5746 secure renegotiation and disable client-initiated renegotiation.")
	}
	if rep.RC4Supported {
		add(model.SeverityHigh, "VULN_RC4_CIPHERS", "Broken RC4 stream cipher enabled (RFC 7465)",
			"RC4 keystream biases allow plaintext recovery.",
			"Remove all RC4 cipher suites (!RC4).")
	}
	if rep.DeprecatedTLS10Or11 {
		add(model.SeverityMedium, "VULN_DEPRECATED_TLS10_11", "Deprecated TLSv1.0 / TLSv1.1 enabled (RFC 8996)",
			"TLS 1.0 and 1.1 lack modern AEAD primitives and rely on SHA-1/MD5 PRF constructions.",
			"Set minimum protocol version to TLSv1.2 (or TLSv1.3).")
	}
	if rep.Sweet32Block64 {
		add(model.SeverityMedium, "VULN_SWEET32_64BIT_BLOCK", "64-bit block cipher enabled (3DES/IDEA/RC2 — SWEET32 CVE-2016-2183)",
			"64-bit block ciphers suffer birthday-bound collisions after ~32 GB of traffic.",
			"Disable 3DES, DES, IDEA, and RC2 cipher suites (!3DES:!IDEA:!RC2).")
	}
	if rep.StaticRSACiphers {
		add(model.SeverityLow, "VULN_STATIC_RSA_KEX", "Non-forward-secret static RSA key exchange enabled (ROBOT attack surface)",
			"Static RSA cipher suites lack forward secrecy and expose PKCS#1 v1.5 Bleichenbacher oracle risk.",
			"Disable kRSA static key exchange cipher suites and restrict TLS 1.2 to ECDHE/DHE AEAD suites.")
	}
	if rep.WeakCertSignature {
		add(model.SeverityHigh, "VULN_WEAK_CERT_SIGNATURE", "Weak MD5 or SHA-1 signature algorithm detected",
			"Collision-prone hash algorithm observed in non-root certificate chain or MAC.",
			"Reissue certificates with SHA-256/SHA-384 or ML-DSA.")
	}

	return rep, findings
}

func supportsAnyPreTLS13Endpoint(wp *model.TLSProbeReport) bool {
	for _, v := range wp.SupportedVersions {
		if v < model.VersionTLS13 {
			return true
		}
	}
	return false
}
