package tlshandshake

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"math"

	"github.com/jvehent/netsec-observatory/internal/model"
)

// Common NIST FIPS 204 ML-DSA & FIPS 205 SLH-DSA SubjectPublicKeyInfo algorithm OIDs
// so even before Milestone 3's full zcrypto/MTC engine, Milestone 2 CLI summarizes PQC leaf certs accurately!
var knownSPKIOIDs = map[string]struct {
	alg  string
	bits int
}{
	"1.2.840.113549.1.1.1":        {"RSA", 0},
	"1.2.840.10045.2.1":           {"ECDSA", 0},
	"1.3.101.112":                 {"Ed25519", 256},
	"1.3.101.113":                 {"Ed448", 456},
	"2.16.840.1.101.3.4.3.17":     {"ML-DSA-44", 128},
	"2.16.840.1.101.3.4.3.18":     {"ML-DSA-65", 192},
	"2.16.840.1.101.3.4.3.19":     {"ML-DSA-87", 256},
	"2.16.840.1.101.3.4.3.20":     {"SLH-DSA-SHA2-128s", 128},
	"2.16.840.1.101.3.4.3.21":     {"SLH-DSA-SHA2-128f", 128},
	"2.16.840.1.101.3.4.3.22":     {"SLH-DSA-SHA2-192s", 192},
	"2.16.840.1.101.3.4.3.24":     {"SLH-DSA-SHA2-256s", 256},
}

// SummarizeLeafCertDER extracts a lightweight LeafCertSummary from raw leaf DER bytes.
// If Go's strict stdlib x509.ParseCertificate rejects the certificate (e.g., ML-DSA-65 PQC cert
// or legacy ASN.1 quirk), a minimal ASN.1 fallback extracts the fingerprint and SPKI/signature OIDs!
func SummarizeLeafCertDER(der []byte) *model.LeafCertSummary {
	if len(der) == 0 {
		return nil
	}
	sum := sha256.Sum256(der)
	fp := hex.EncodeToString(sum[:])

	cert, err := x509.ParseCertificate(der)
	if err == nil {
		keyAlg := cert.PublicKeyAlgorithm.String()
		keyBits := 0
		switch pub := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			keyBits = pub.N.BitLen()
		case *ecdsa.PublicKey:
			if pub.Curve != nil && pub.Curve.Params() != nil {
				keyBits = pub.Curve.Params().BitSize
			}
		case ed25519.PublicKey:
			keyBits = 256
		}
		sigAlg := cert.SignatureAlgorithm.String()
		// Go 1.26 x509.ParseCertificate succeeds on PQC (e.g., ML-DSA-65) certificates with
		// PublicKeyAlgorithm == UnknownPublicKeyAlgorithm (0); resolve exact PQC OIDs from raw ASN.1!
		if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm || cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			spkiAlg, spkiBits, outerSig := extractRawCertOIDNames(der, cert.RawSubjectPublicKeyInfo)
			if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm && spkiAlg != "" {
				keyAlg = spkiAlg
				keyBits = spkiBits
			}
			if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm && outerSig != "" {
				sigAlg = outerSig
			}
		}
		var issuerOrg string
		if len(cert.Issuer.Organization) > 0 {
			issuerOrg = cert.Issuer.Organization[0]
		}
		days := int(math.Round(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24.0))
		return &model.LeafCertSummary{
			SHA256Fingerprint: fp,
			SubjectCN:         cert.Subject.CommonName,
			IssuerCN:          cert.Issuer.CommonName,
			IssuerOrg:         issuerOrg,
			SANs:              cert.DNSNames,
			KeyAlgorithm:      keyAlg,
			KeyBits:           keyBits,
			SignatureAlg:      sigAlg,
			NotBefore:         cert.NotBefore.UTC(),
			NotAfter:          cert.NotAfter.UTC(),
			ValidityDays:      days,
		}
	}

	// Minimal ASN.1 fallback for PQC (ML-DSA / SLH-DSA) or legacy malformed X.509 certificates!
	summary := &model.LeafCertSummary{
		SHA256Fingerprint: fp,
		KeyAlgorithm:      "UNKNOWN",
		SignatureAlg:      "UNKNOWN",
		ParseNote:         err.Error(),
	}
	type algID struct {
		OID asn1.ObjectIdentifier
	}
	type tbsMin struct {
		Version      int            `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber asn1.RawValue
		SigAlg       algID
		Issuer       asn1.RawValue
		Validity     asn1.RawValue
		Subject      asn1.RawValue
		SPKI         struct {
			Alg algID
			Key asn1.BitString
		}
	}
	type certMin struct {
		TBS    tbsMin
		SigAlg algID
	}
	var parsed certMin
	if _, asn1Err := asn1.Unmarshal(der, &parsed); asn1Err == nil {
		spkiOID := parsed.TBS.SPKI.Alg.OID.String()
		sigOID := parsed.SigAlg.OID.String()
		if k, ok := knownSPKIOIDs[spkiOID]; ok {
			summary.KeyAlgorithm = k.alg
			summary.KeyBits = k.bits
		} else {
			summary.KeyAlgorithm = "OID:" + spkiOID
		}
		if s, ok := knownSPKIOIDs[sigOID]; ok {
			summary.SignatureAlg = s.alg
		} else {
			summary.SignatureAlg = "OID:" + sigOID
		}
	}
	return summary
}

func extractRawCertOIDNames(certDER, rawSPKI []byte) (keyAlg string, keyBits int, sigAlg string) {
	type algID struct {
		OID asn1.ObjectIdentifier
	}
	var spki struct {
		Alg algID
	}
	if _, err := asn1.Unmarshal(rawSPKI, &spki); err == nil {
		oidStr := spki.Alg.OID.String()
		if k, ok := knownSPKIOIDs[oidStr]; ok {
			keyAlg = k.alg
			keyBits = k.bits
		} else if oidStr != "" {
			keyAlg = "OID:" + oidStr
		}
	}
	var outer struct {
		TBS    asn1.RawValue
		SigAlg algID
	}
	if _, err := asn1.Unmarshal(certDER, &outer); err == nil {
		oidStr := outer.SigAlg.OID.String()
		if s, ok := knownSPKIOIDs[oidStr]; ok {
			sigAlg = s.alg
		} else if oidStr != "" {
			sigAlg = "OID:" + oidStr
		}
	}
	return
}
