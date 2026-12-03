package webpki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	stdx509 "crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
)

const (
	sctEntryTypeX509    uint16 = 0
	sctEntryTypePrecert uint16 = 1
)

type rawSCT struct {
	Version    uint8
	LogID      [32]byte
	Timestamp  uint64
	Extensions []byte
	HashAlg    uint8
	SigAlg     uint8
	Signature  []byte
}

// ExtractAndVerifyChainSCTs extracts SCTs from all three RFC 6962 channels:
//  1. Leaf X.509 Precertificate SCT List extension (1.3.6.1.4.1.11129.2.4.2)
//  2. TLS Handshake signed_certificate_timestamp extension (0x0012)
//  3. Stapled OCSP response SingleResponse extension (1.3.6.1.4.1.11129.2.4.5)
//
// and cryptographically verifies each SCT signature against Chrome's CT log list!
func ExtractAndVerifyChainSCTs(
	certsDER [][]byte,
	rawTLSSCTExt []byte,
	ocspEmbeddedSCTList []byte,
	refs *refsync.Bundle,
	evalTime time.Time,
) (embedded []model.VerifiedSCT, all []model.VerifiedSCT) {
	if len(certsDER) == 0 {
		return nil, nil
	}
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}

	leafDER := certsDER[0]
	leafCert, _ := stdx509.ParseCertificate(leafDER)

	// Find the issuing intermediate in the chain (or root store) so we have issuer SPKI for PrecertEntry verification!
	issuerSPKI := resolveIssuerSPKI(leafCert, certsDER[1:], refs)

	// 1. Embedded X.509 Precertificate SCTs
	if leafCert != nil {
		reconstructedTBS, tbsErr := reconstructPrecertTBS(leafCert.RawTBSCertificate)
		for _, ext := range leafCert.Extensions {
			if !ext.Id.Equal(oidEmbeddedSCTList) {
				continue
			}
			var sctListBytes []byte
			if _, err := asn1.Unmarshal(ext.Value, &sctListBytes); err != nil {
				continue
			}
			rawSCTs, err := parseTLSSerializedSCTList(sctListBytes)
			if err != nil {
				continue
			}
			for _, rs := range rawSCTs {
				v := verifyOneSCT(rs, "embedded_x509", sctEntryTypePrecert, leafDER, reconstructedTBS, tbsErr, issuerSPKI, refs, evalTime)
				embedded = append(embedded, v)
				all = append(all, v)
			}
		}
	}

	// 2. TLS Handshake Extension (0x0012) SCTs
	if len(rawTLSSCTExt) > 0 {
		if rawSCTs, err := parseTLSSerializedSCTList(rawTLSSCTExt); err == nil {
			for _, rs := range rawSCTs {
				v := verifyOneSCT(rs, "tls_extension", sctEntryTypeX509, leafDER, nil, nil, nil, refs, evalTime)
				all = append(all, v)
			}
		}
	}

	// 3. OCSP Stapled Response SCTs
	if len(ocspEmbeddedSCTList) > 0 {
		if rawSCTs, err := parseTLSSerializedSCTList(ocspEmbeddedSCTList); err == nil {
			for _, rs := range rawSCTs {
				v := verifyOneSCT(rs, "ocsp_staple", sctEntryTypeX509, leafDER, nil, nil, nil, refs, evalTime)
				all = append(all, v)
			}
		}
	}

	return embedded, all
}

func resolveIssuerSPKI(leaf *stdx509.Certificate, extraDERs [][]byte, refs *refsync.Bundle) []byte {
	if leaf == nil {
		return nil
	}
	// Check wire intermediates first
	for _, der := range extraDERs {
		c, err := stdx509.ParseCertificate(der)
		if err != nil {
			continue
		}
		if bytes.Equal(c.RawSubject, leaf.RawIssuer) {
			if len(leaf.AuthorityKeyId) == 0 || len(c.SubjectKeyId) == 0 || bytes.Equal(leaf.AuthorityKeyId, c.SubjectKeyId) {
				return c.RawSubjectPublicKeyInfo
			}
		}
	}
	// Check CCADB preloaded intermediates and root stores if issuer was elided from wire
	if refs != nil {
		subjHex := hex.EncodeToString(leaf.RawIssuer)
		for _, der := range refs.CCADBIntermediatesBySubject[subjHex] {
			if c, err := stdx509.ParseCertificate(der); err == nil {
				if len(leaf.AuthorityKeyId) == 0 || bytes.Equal(leaf.AuthorityKeyId, c.SubjectKeyId) {
					return c.RawSubjectPublicKeyInfo
				}
			}
		}
		for _, sha := range refs.ChromeBySubject[subjHex] {
			if a, ok := refs.ChromeRoots[sha]; ok && a.Cert != nil {
				return a.Cert.RawSubjectPublicKeyInfo
			}
		}
		for _, sha := range refs.FirefoxBySubject[subjHex] {
			if a, ok := refs.FirefoxRoots[sha]; ok && a.Cert != nil {
				return a.Cert.RawSubjectPublicKeyInfo
			}
		}
	}
	return nil
}

func verifyOneSCT(
	rs rawSCT,
	source string,
	entryType uint16,
	leafDER []byte,
	reconstructedTBS []byte,
	tbsErr error,
	issuerSPKI []byte,
	refs *refsync.Bundle,
	evalTime time.Time,
) model.VerifiedSCT {
	logHex := hex.EncodeToString(rs.LogID[:])
	ts := time.UnixMilli(int64(rs.Timestamp)).UTC()

	out := model.VerifiedSCT{
		Source:          source,
		Version:         rs.Version,
		LogIDHex:        logHex,
		LogIDBase64:     base64.StdEncoding.EncodeToString(rs.LogID[:]),
		LogStatus:       "unknown_log",
		Timestamp:       ts,
		FutureTimestamp: ts.After(evalTime.Add(5 * time.Minute)),
		SignatureAlg:    formatSCTSigAlg(rs.HashAlg, rs.SigAlg),
	}

	if refs == nil {
		out.VerificationNote = "no CT log bundle loaded"
		return out
	}
	logInfo, known := refs.CTLogsByHex[logHex]
	if !known {
		out.VerificationNote = "CT log ID not present in Chrome v3 log_list.json"
		return out
	}

	out.LogDescription = logInfo.Description
	out.LogOperator = logInfo.Operator
	out.LogStatus = logInfo.State

	if rs.Version != 0 {
		out.VerificationNote = fmt.Sprintf("unsupported SCT version %d", rs.Version)
		return out
	}
	if rs.HashAlg != 4 { // 4 == SHA-256 in TLS DigitallySigned
		out.VerificationNote = fmt.Sprintf("unsupported SCT hash algorithm %d", rs.HashAlg)
		return out
	}

	var signedInput bytes.Buffer
	signedInput.WriteByte(rs.Version) // sct_version (0 = v1)
	signedInput.WriteByte(0x00)       // signature_type (0 = certificate_timestamp)
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], rs.Timestamp)
	signedInput.Write(tsBytes[:])
	signedInput.Write([]byte{byte(entryType >> 8), byte(entryType)})

	if entryType == sctEntryTypePrecert {
		if tbsErr != nil || len(reconstructedTBS) == 0 {
			out.VerificationNote = fmt.Sprintf("failed to reconstruct precertificate TBS: %v", tbsErr)
			return out
		}
		if len(issuerSPKI) == 0 {
			out.VerificationNote = "missing issuer SPKI to compute precertificate issuer_key_hash"
			return out
		}
		issuerHash := sha256.Sum256(issuerSPKI)
		signedInput.Write(issuerHash[:])
		tLen := len(reconstructedTBS)
		signedInput.Write([]byte{byte(tLen >> 16), byte(tLen >> 8), byte(tLen)})
		signedInput.Write(reconstructedTBS)
	} else {
		cLen := len(leafDER)
		signedInput.Write([]byte{byte(cLen >> 16), byte(cLen >> 8), byte(cLen)})
		signedInput.Write(leafDER)
	}

	extLen := len(rs.Extensions)
	signedInput.Write([]byte{byte(extLen >> 8), byte(extLen)})
	signedInput.Write(rs.Extensions)

	digest := sha256.Sum256(signedInput.Bytes())

	switch pub := logInfo.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(pub, digest[:], rs.Signature) {
			out.SignatureValid = true
		} else {
			out.VerificationNote = "ECDSA signature verification failed"
		}
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], rs.Signature); err == nil {
			out.SignatureValid = true
		} else {
			out.VerificationNote = "RSA signature verification failed: " + err.Error()
		}
	default:
		out.VerificationNote = fmt.Sprintf("unsupported CT log public key type %T", logInfo.PublicKey)
	}
	return out
}

// reconstructPrecertTBS removes the embedded SCT List extension (1.3.6.1.4.1.11129.2.4.2) and CT poison
// extension (1.3.6.1.4.1.11129.2.4.3) from rawTBS using raw ASN.1 TLV surgery so every other field and
// extension retains its exact CA-encoded DER bytes (RFC 6962 Section 3.2).
func reconstructPrecertTBS(rawTBS []byte) ([]byte, error) {
	var tbsSeq asn1.RawValue
	if _, err := asn1.Unmarshal(rawTBS, &tbsSeq); err != nil {
		return nil, err
	}
	var fields []asn1.RawValue
	rest := tbsSeq.Bytes
	for len(rest) > 0 {
		var f asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &f)
		if err != nil {
			return nil, err
		}
		// Check if field is extensions [3] EXPLICIT SEQUENCE OF Extension
		if f.Class == asn1.ClassContextSpecific && f.Tag == 3 && f.IsCompound {
			var extSeq asn1.RawValue
			if _, err := asn1.Unmarshal(f.Bytes, &extSeq); err != nil {
				return nil, err
			}
			var keptExts bytes.Buffer
			extRest := extSeq.Bytes
			for len(extRest) > 0 {
				var extVal asn1.RawValue
				extRest, err = asn1.Unmarshal(extRest, &extVal)
				if err != nil {
					return nil, err
				}
				var extOID struct {
					ID asn1.ObjectIdentifier
				}
				if _, oErr := asn1.Unmarshal(extVal.FullBytes, &extOID); oErr == nil {
					if extOID.ID.Equal(oidEmbeddedSCTList) || extOID.ID.Equal(oidCTPoison) {
						continue
					}
				}
				keptExts.Write(extVal.FullBytes)
			}
			if keptExts.Len() > 0 {
				innerSeq := wrapDER(0x30, keptExts.Bytes())
				explicit3 := wrapDER(0xA3, innerSeq)
				fields = append(fields, asn1.RawValue{FullBytes: explicit3})
			}
			continue
		}
		fields = append(fields, f)
	}

	var rebuiltBody bytes.Buffer
	for _, f := range fields {
		rebuiltBody.Write(f.FullBytes)
	}
	return wrapDER(0x30, rebuiltBody.Bytes()), nil
}

func wrapDER(tag byte, content []byte) []byte {
	n := len(content)
	var hdr []byte
	switch {
	case n < 128:
		hdr = []byte{tag, byte(n)}
	case n < 256:
		hdr = []byte{tag, 0x81, byte(n)}
	case n < 65536:
		hdr = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	default:
		hdr = []byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	out := make([]byte, len(hdr)+n)
	copy(out, hdr)
	copy(out[len(hdr):], content)
	return out
}

func parseTLSSerializedSCTList(b []byte) ([]rawSCT, error) {
	if len(b) < 2 {
		return nil, errors.New("sct list too short")
	}
	listLen := int(binary.BigEndian.Uint16(b[0:2]))
	if 2+listLen > len(b) {
		return nil, errors.New("truncated sct list")
	}
	pos := 2
	end := 2 + listLen
	var out []rawSCT
	for pos+2 <= end {
		itemLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
		pos += 2
		if itemLen < 47 || pos+itemLen > end {
			return nil, errors.New("invalid sct entry length")
		}
		entry := b[pos : pos+itemLen]
		pos += itemLen

		var s rawSCT
		s.Version = entry[0]
		copy(s.LogID[:], entry[1:33])
		s.Timestamp = binary.BigEndian.Uint64(entry[33:41])
		extLen := int(binary.BigEndian.Uint16(entry[41:43]))
		if 43+extLen+4 > len(entry) {
			return nil, errors.New("truncated sct extensions/signature")
		}
		s.Extensions = append([]byte(nil), entry[43:43+extLen]...)
		sigPos := 43 + extLen
		s.HashAlg = entry[sigPos]
		s.SigAlg = entry[sigPos+1]
		sigLen := int(binary.BigEndian.Uint16(entry[sigPos+2 : sigPos+4]))
		if sigPos+4+sigLen > len(entry) {
			return nil, errors.New("truncated sct signature bytes")
		}
		s.Signature = append([]byte(nil), entry[sigPos+4:sigPos+4+sigLen]...)
		out = append(out, s)
	}
	return out, nil
}

func formatSCTSigAlg(hashAlg, sigAlg uint8) string {
	var h string
	switch hashAlg {
	case 4:
		h = "SHA256"
	case 5:
		h = "SHA384"
	default:
		h = fmt.Sprintf("Hash(%d)", hashAlg)
	}
	var s string
	switch sigAlg {
	case 1:
		s = "RSA"
	case 3:
		s = "ECDSA"
	default:
		s = fmt.Sprintf("Sig(%d)", sigAlg)
	}
	return s + "-" + h
}
