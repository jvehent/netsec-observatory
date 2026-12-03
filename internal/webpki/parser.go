package webpki

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	stdx509 "crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	zx509 "github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3"
	"github.com/zmap/zlint/v3/lint"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
)

var (
	oidTLSFeature             = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24} // RFC 7633 Must-Staple
	oidEmbeddedSCTList        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidCTPoison               = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
	oidCABForumDV             = "2.23.140.1.2.1"
	oidCABForumOV             = "2.23.140.1.2.2"
	oidCABForumIV             = "2.23.140.1.2.3"
	oidCABForumEV             = "2.23.140.1.1"
	oidMerkleTreeCertDraft    = "1.3.6.1.4.1.44363.47" // Experimental/PLANTS MTC indicator OIDs
	oidMerkleTreeCertProofIETF = "1.3.6.1.5.5.7.1.36"
)

var pqcOIDTable = map[string]struct {
	name string
	bits int
}{
	"2.16.840.1.101.3.4.3.17": {"ML-DSA-44", 128},
	"2.16.840.1.101.3.4.3.18": {"ML-DSA-65", 192},
	"2.16.840.1.101.3.4.3.19": {"ML-DSA-87", 256},
	"2.16.840.1.101.3.4.3.20": {"SLH-DSA-SHA2-128s", 128},
	"2.16.840.1.101.3.4.3.21": {"SLH-DSA-SHA2-128f", 128},
	"2.16.840.1.101.3.4.3.22": {"SLH-DSA-SHA2-192s", 192},
	"2.16.840.1.101.3.4.3.23": {"SLH-DSA-SHA2-192f", 192},
	"2.16.840.1.101.3.4.3.24": {"SLH-DSA-SHA2-256s", 256},
	"2.16.840.1.101.3.4.3.25": {"SLH-DSA-SHA2-256f", 256},
}

// ParseCertificatePermissive parses raw DER certificate bytes using both Go's crypto/x509,
// zmap/zcrypto's permissive X.509 parser, custom PQC/MTC ASN.1 OID decoders, and zlint!
func ParseCertificatePermissive(der []byte, position int, runZLint bool) model.ParsedCertificate {
	s256 := sha256.Sum256(der)
	s1 := sha1.Sum(der)

	out := model.ParsedCertificate{
		PositionInChain:   position,
		CertType:          "x509",
		SHA256Fingerprint: hex.EncodeToString(s256[:]),
		SHA1Fingerprint:   hex.EncodeToString(s1[:]),
		KeyAlgorithm:      "UNKNOWN",
		SignatureAlgorithm: "UNKNOWN",
		ValidationType:    "Unknown",
	}

	// Detect TLS 1.3 / IETF PLANTS Merkle Tree Certificate (MTC) non-X.509 wire structures
	// (X.509 DER certificates always begin with ASN.1 SEQUENCE tag 0x30).
	if len(der) > 0 && der[0] != 0x30 {
		out.CertType = "mtc"
		out.MerkleTreeCertDetected = true
		out.ParseWarnings = append(out.ParseWarnings, "non-ASN.1 SEQUENCE structure detected (candidate Merkle Tree Certificate proof)")
		return out
	}

	stdCert, stdErr := stdx509.ParseCertificate(der)
	zCert, zErr := zx509.ParseCertificate(der)

	if stdCert != nil {
		populateFromStdCert(&out, stdCert)
	} else if zCert != nil {
		populateFromZCert(&out, zCert)
		if stdErr != nil {
			out.ParseWarnings = append(out.ParseWarnings, "stdlib x509 rejected cert ("+stdErr.Error()+"); recovered via permissive zcrypto parser")
		}
	} else {
		if stdErr != nil {
			out.ParseWarnings = append(out.ParseWarnings, stdErr.Error())
		}
		if zErr != nil && (stdErr == nil || zErr.Error() != stdErr.Error()) {
			out.ParseWarnings = append(out.ParseWarnings, zErr.Error())
		}
		populateMinimalASN1(&out, der)
		return out
	}

	// Run zlint on leaf and CA certificates when zCert parsed cleanly and cert is X.509v3
	if runZLint && zCert != nil && !out.IsPQCKey && !out.IsPQCSignature {
		out.ZLint = executeZLint(zCert)
	}

	return out
}

func populateFromStdCert(out *model.ParsedCertificate, c *stdx509.Certificate) {
	spkiSum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	out.SPKISHA256 = hex.EncodeToString(spkiSum[:])
	out.PinSHA256 = base64.StdEncoding.EncodeToString(spkiSum[:])

	subjSPKI := sha256.New()
	subjSPKI.Write(c.RawSubject)
	subjSPKI.Write(c.RawSubjectPublicKeyInfo)
	out.SubjectSPKISHA256 = hex.EncodeToString(subjSPKI.Sum(nil))

	if c.SerialNumber != nil {
		out.SerialHex = strings.ToUpper(hex.EncodeToString(c.SerialNumber.Bytes()))
		if out.SerialHex == "" {
			out.SerialHex = "00"
		}
	}
	out.Version = c.Version
	out.SubjectCN = c.Subject.CommonName
	out.SubjectOrg = c.Subject.Organization
	out.SubjectDN = c.Subject.String()
	out.IssuerCN = c.Issuer.CommonName
	out.IssuerOrg = c.Issuer.Organization
	out.IssuerDN = c.Issuer.String()
	out.IsCA = c.IsCA
	out.IsSelfSigned = bytes.Equal(c.RawSubject, c.RawIssuer)
	if c.BasicConstraintsValid && (c.MaxPathLen > 0 || (c.MaxPathLen == 0 && c.MaxPathLenZero)) {
		v := c.MaxPathLen
		out.MaxPathLen = &v
	}

	out.NotBefore = c.NotBefore.UTC()
	out.NotAfter = c.NotAfter.UTC()
	out.ValidityDays = int(math.Round(c.NotAfter.Sub(c.NotBefore).Hours() / 24.0))

	out.KeyAlgorithm = c.PublicKeyAlgorithm.String()
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.KeyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		if pub.Curve != nil && pub.Curve.Params() != nil {
			out.KeyBits = pub.Curve.Params().BitSize
			out.CurveOrParam = pub.Curve.Params().Name
		}
	case ed25519.PublicKey:
		out.KeyBits = 256
		out.CurveOrParam = "Ed25519"
	case *dsa.PublicKey:
		if pub.P != nil {
			out.KeyBits = pub.P.BitLen()
		}
	}
	out.SignatureAlgorithm = c.SignatureAlgorithm.String()

	if c.PublicKeyAlgorithm == stdx509.UnknownPublicKeyAlgorithm || c.SignatureAlgorithm == stdx509.UnknownSignatureAlgorithm {
		kAlg, kBits, kPQC, sAlg, sPQC := inspectRawAlgOIDs(c.Raw, c.RawSubjectPublicKeyInfo)
		if c.PublicKeyAlgorithm == stdx509.UnknownPublicKeyAlgorithm && kAlg != "" {
			out.KeyAlgorithm = kAlg
			out.KeyBits = kBits
			out.IsPQCKey = kPQC
		}
		if c.SignatureAlgorithm == stdx509.UnknownSignatureAlgorithm && sAlg != "" {
			out.SignatureAlgorithm = sAlg
			out.IsPQCSignature = sPQC
		}
	}

	out.KeyUsage = decodeKeyUsage(c.KeyUsage)
	out.ExtKeyUsage = decodeExtKeyUsage(c.ExtKeyUsage)
	for _, oid := range c.UnknownExtKeyUsage {
		out.ExtKeyUsageOIDs = append(out.ExtKeyUsageOIDs, oid.String())
	}

	out.SANDNSNames = c.DNSNames
	for _, ip := range c.IPAddresses {
		out.SANIPAddresses = append(out.SANIPAddresses, ip.String())
	}
	for _, u := range c.URIs {
		out.SANURIs = append(out.SANURIs, u.String())
	}
	out.SANEmails = c.EmailAddresses

	if len(c.AuthorityKeyId) > 0 {
		out.AuthorityKeyID = strings.ToUpper(hex.EncodeToString(c.AuthorityKeyId))
	}
	if len(c.SubjectKeyId) > 0 {
		out.SubjectKeyID = strings.ToUpper(hex.EncodeToString(c.SubjectKeyId))
	}
	out.AIAIssuers = c.IssuingCertificateURL
	out.OCSPServers = c.OCSPServer
	out.CRLDistributionPoints = c.CRLDistributionPoints

	for _, p := range c.PolicyIdentifiers {
		out.PolicyOIDs = append(out.PolicyOIDs, p.String())
	}
	for _, p := range c.Policies {
		s := p.String()
		if !slices.Contains(out.PolicyOIDs, s) {
			out.PolicyOIDs = append(out.PolicyOIDs, s)
		}
	}
	out.ValidationType = classifyValidationType(out.IsCA, out.PolicyOIDs, out.SubjectOrg)

	out.PermittedDNSDomains = c.PermittedDNSDomains
	out.ExcludedDNSDomains = c.ExcludedDNSDomains
	if len(c.PermittedDNSDomains) > 0 || len(c.PermittedIPRanges) > 0 {
		out.IsTechnicallyConstrained = true
	}

	// Inspect raw X.509v3 extensions for Must-Staple (RFC 7633) and MTC OIDs
	for _, ext := range c.Extensions {
		if ext.Id.Equal(oidTLSFeature) && hasStatusRequestTLSFeature(ext.Value) {
			out.MustStaple = true
		}
		oidStr := ext.Id.String()
		if oidStr == oidMerkleTreeCertDraft || oidStr == oidMerkleTreeCertProofIETF {
			out.MerkleTreeCertDetected = true
		}
	}
}

func populateFromZCert(out *model.ParsedCertificate, z *zx509.Certificate) {
	spkiSum := sha256.Sum256(z.RawSubjectPublicKeyInfo)
	out.SPKISHA256 = hex.EncodeToString(spkiSum[:])
	out.PinSHA256 = base64.StdEncoding.EncodeToString(spkiSum[:])

	subjSPKI := sha256.New()
	subjSPKI.Write(z.RawSubject)
	subjSPKI.Write(z.RawSubjectPublicKeyInfo)
	out.SubjectSPKISHA256 = hex.EncodeToString(subjSPKI.Sum(nil))

	if z.SerialNumber != nil {
		out.SerialHex = strings.ToUpper(hex.EncodeToString(z.SerialNumber.Bytes()))
	}
	out.Version = z.Version
	out.SubjectCN = z.Subject.CommonName
	out.SubjectOrg = z.Subject.Organization
	out.SubjectDN = z.Subject.String()
	out.IssuerCN = z.Issuer.CommonName
	out.IssuerOrg = z.Issuer.Organization
	out.IssuerDN = z.Issuer.String()
	out.IsCA = z.IsCA
	out.IsSelfSigned = bytes.Equal(z.RawSubject, z.RawIssuer)
	out.NotBefore = z.NotBefore.UTC()
	out.NotAfter = z.NotAfter.UTC()
	out.ValidityDays = int(math.Round(z.NotAfter.Sub(z.NotBefore).Hours() / 24.0))
	out.KeyAlgorithm = z.PublicKeyAlgorithm.String()
	out.SignatureAlgorithm = z.SignatureAlgorithm.String()
	out.SANDNSNames = z.DNSNames
	for _, ip := range z.IPAddresses {
		out.SANIPAddresses = append(out.SANIPAddresses, ip.String())
	}
	if len(z.AuthorityKeyId) > 0 {
		out.AuthorityKeyID = strings.ToUpper(hex.EncodeToString(z.AuthorityKeyId))
	}
	if len(z.SubjectKeyId) > 0 {
		out.SubjectKeyID = strings.ToUpper(hex.EncodeToString(z.SubjectKeyId))
	}
	out.AIAIssuers = z.IssuingCertificateURL
	out.OCSPServers = z.OCSPServer
	out.CRLDistributionPoints = z.CRLDistributionPoints
	for _, p := range z.PolicyIdentifiers {
		out.PolicyOIDs = append(out.PolicyOIDs, p.String())
	}
	out.ValidationType = classifyValidationType(out.IsCA, out.PolicyOIDs, out.SubjectOrg)
}

func populateMinimalASN1(out *model.ParsedCertificate, der []byte) {
	type algID struct {
		OID asn1.ObjectIdentifier
	}
	var outer struct {
		TBS struct {
			Raw          asn1.RawContent
			Version      int `asn1:"optional,explicit,default:0,tag:0"`
			SerialNumber asn1.RawValue
			SigAlg       algID
			Issuer       asn1.RawValue
			Validity     asn1.RawValue
			Subject      asn1.RawValue
			SPKI         asn1.RawValue
		}
		SigAlg algID
	}
	if _, err := asn1.Unmarshal(der, &outer); err == nil {
		out.Version = outer.TBS.Version + 1
		spkiSum := sha256.Sum256(outer.TBS.SPKI.FullBytes)
		out.SPKISHA256 = hex.EncodeToString(spkiSum[:])
		out.PinSHA256 = base64.StdEncoding.EncodeToString(spkiSum[:])
		kAlg, kBits, kPQC, sAlg, sPQC := inspectRawAlgOIDs(der, outer.TBS.SPKI.FullBytes)
		if kAlg != "" {
			out.KeyAlgorithm, out.KeyBits, out.IsPQCKey = kAlg, kBits, kPQC
		}
		if sAlg != "" {
			out.SignatureAlgorithm, out.IsPQCSignature = sAlg, sPQC
		}
	}
}

func inspectRawAlgOIDs(certDER, spkiDER []byte) (keyAlg string, keyBits int, keyPQC bool, sigAlg string, sigPQC bool) {
	type algID struct {
		OID asn1.ObjectIdentifier
	}
	var spki struct {
		Alg algID
	}
	if _, err := asn1.Unmarshal(spkiDER, &spki); err == nil {
		oid := spki.Alg.OID.String()
		if p, ok := pqcOIDTable[oid]; ok {
			keyAlg, keyBits, keyPQC = p.name, p.bits, true
		} else if oid != "" {
			keyAlg = "OID:" + oid
		}
	}
	var outer struct {
		TBS    asn1.RawValue
		SigAlg algID
	}
	if _, err := asn1.Unmarshal(certDER, &outer); err == nil {
		oid := outer.SigAlg.OID.String()
		if p, ok := pqcOIDTable[oid]; ok {
			sigAlg, sigPQC = p.name, true
		} else if oid != "" {
			sigAlg = "OID:" + oid
		}
	}
	return
}

func hasStatusRequestTLSFeature(extVal []byte) bool {
	var features []int
	if _, err := asn1.Unmarshal(extVal, &features); err != nil {
		return false
	}
	return slices.Contains(features, 5) // status_request (5)
}

func classifyValidationType(isCA bool, policyOIDs []string, orgs []string) string {
	if isCA {
		return "CA"
	}
	if slices.Contains(policyOIDs, oidCABForumEV) {
		return "EV"
	}
	if slices.Contains(policyOIDs, oidCABForumOV) || slices.Contains(policyOIDs, oidCABForumIV) {
		return "OV"
	}
	if slices.Contains(policyOIDs, oidCABForumDV) {
		return "DV"
	}
	if len(orgs) > 0 {
		return "OV"
	}
	return "DV"
}

func decodeKeyUsage(ku stdx509.KeyUsage) []string {
	var out []string
	mapping := []struct {
		bit  stdx509.KeyUsage
		name string
	}{
		{stdx509.KeyUsageDigitalSignature, "DigitalSignature"},
		{stdx509.KeyUsageContentCommitment, "ContentCommitment"},
		{stdx509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{stdx509.KeyUsageDataEncipherment, "DataEncipherment"},
		{stdx509.KeyUsageKeyAgreement, "KeyAgreement"},
		{stdx509.KeyUsageCertSign, "CertSign"},
		{stdx509.KeyUsageCRLSign, "CRLSign"},
		{stdx509.KeyUsageEncipherOnly, "EncipherOnly"},
		{stdx509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	for _, m := range mapping {
		if (ku & m.bit) != 0 {
			out = append(out, m.name)
		}
	}
	return out
}

func decodeExtKeyUsage(ekus []stdx509.ExtKeyUsage) []string {
	var out []string
	for _, e := range ekus {
		switch e {
		case stdx509.ExtKeyUsageAny:
			out = append(out, "Any")
		case stdx509.ExtKeyUsageServerAuth:
			out = append(out, "ServerAuth")
		case stdx509.ExtKeyUsageClientAuth:
			out = append(out, "ClientAuth")
		case stdx509.ExtKeyUsageCodeSigning:
			out = append(out, "CodeSigning")
		case stdx509.ExtKeyUsageEmailProtection:
			out = append(out, "EmailProtection")
		case stdx509.ExtKeyUsageTimeStamping:
			out = append(out, "TimeStamping")
		case stdx509.ExtKeyUsageOCSPSigning:
			out = append(out, "OCSPSigning")
		default:
			out = append(out, fmt.Sprintf("EKU(%d)", int(e)))
		}
	}
	return out
}

func executeZLint(zCert *zx509.Certificate) *model.ZLintSummary {
	rs := zlint.LintCertificate(zCert)
	if rs == nil {
		return nil
	}
	summary := &model.ZLintSummary{}
	var names []string
	for k := range rs.Results {
		names = append(names, k)
	}
	slices.Sort(names)

	for _, name := range names {
		res := rs.Results[name]
		if res == nil {
			continue
		}
		var statusStr string
		switch res.Status {
		case lint.Error:
			summary.ErrorsCount++
			statusStr = "error"
		case lint.Warn:
			summary.WarningsCount++
			statusStr = "warn"
		case lint.Notice:
			summary.NoticesCount++
			statusStr = "notice"
		case lint.Fatal:
			summary.FatalsCount++
			statusStr = "fatal"
		default:
			continue
		}
		summary.Findings = append(summary.Findings, model.ZLintFinding{
			Name:    name,
			Status:  statusStr,
			Source:  string(res.LintMetadata.Source),
			Details: res.Details,
		})
	}
	return summary
}

// InspectWireChainAnomalies checks the wire-ordered DER certificate sequence for common operational bugs:
// duplicate certs, root CAs unnecessarily transmitted on the wire, or out-of-order issuer ordering.
func InspectWireChainAnomalies(certs []model.ParsedCertificate, rawDERs [][]byte, refs *refsync.Bundle) []string {
	var anomalies []string
	seen := make(map[string]bool)
	for i, c := range certs {
		if seen[c.SHA256Fingerprint] {
			anomalies = append(anomalies, fmt.Sprintf("duplicate certificate at position %d (%s)", i, c.SubjectCN))
		}
		seen[c.SHA256Fingerprint] = true

		if i > 0 && c.IsSelfSigned {
			inRootStore := false
			if refs != nil {
				_, inChrome := refs.ChromeRoots[c.SHA256Fingerprint]
				_, inFF := refs.FirefoxRoots[c.SHA256Fingerprint]
				inRootStore = inChrome || inFF
			}
			if inRootStore {
				anomalies = append(anomalies, fmt.Sprintf("root CA unnecessarily included on wire at position %d (%s)", i, c.SubjectCN))
			} else {
				anomalies = append(anomalies, fmt.Sprintf("self-signed certificate included at position %d (%s)", i, c.SubjectCN))
			}
		}
	}

	// Check sequential Subject -> Issuer linkage along the wire chain
	for i := 0; i+1 < len(rawDERs); i++ {
		child, e1 := stdx509.ParseCertificate(rawDERs[i])
		parent, e2 := stdx509.ParseCertificate(rawDERs[i+1])
		if e1 == nil && e2 == nil && !bytes.Equal(child.RawIssuer, parent.RawSubject) {
			anomalies = append(anomalies, fmt.Sprintf("out-of-order or cross-branch certificate at position %d: cert %d issuer (%s) != cert %d subject (%s)",
				i+1, i, child.Issuer.CommonName, i+1, parent.Subject.CommonName))
		}
	}
	// Suppress unused time import if needed
	_ = time.UTC
	return anomalies
}
