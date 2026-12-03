package webpki

import (
	"bytes"
	stdx509 "crypto/x509"
	"encoding/asn1"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/jvehent/netsec-observatory/internal/model"
)

var oidOCSPSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 5}

// AssessOCSPStaple parses and validates a stapled OCSP response against the leaf and issuer certificates,
// also returning any RFC 6962 SignedCertificateTimestampList embedded in the OCSP SingleResponse.
func AssessOCSPStaple(rawStaple []byte, certsDER [][]byte, evalTime time.Time) (*model.OCSPStapleAssessment, []byte) {
	if len(rawStaple) == 0 {
		return &model.OCSPStapleAssessment{Present: false}, nil
	}
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}

	var issuer *stdx509.Certificate
	if len(certsDER) >= 2 {
		if leaf, e1 := stdx509.ParseCertificate(certsDER[0]); e1 == nil {
			for _, der := range certsDER[1:] {
				if cand, e2 := stdx509.ParseCertificate(der); e2 == nil && bytes.Equal(leaf.RawIssuer, cand.RawSubject) {
					issuer = cand
					break
				}
			}
		}
	}

	out := &model.OCSPStapleAssessment{Present: true}
	resp, err := ocsp.ParseResponse(rawStaple, issuer)
	sigValid := (err == nil && issuer != nil)
	if err != nil && issuer != nil {
		// Retry without issuer signature verification so we still extract status/timestamps while flagging SignatureValid=false!
		respNoVerify, err2 := ocsp.ParseResponse(rawStaple, nil)
		if err2 == nil {
			out.Error = err.Error()
			resp = respNoVerify
			err = nil
		}
	}
	if err != nil {
		out.Status = "invalid"
		out.Error = err.Error()
		return out, nil
	}

	out.SignatureValid = sigValid
	out.ProducedAt = resp.ProducedAt.UTC()
	out.ThisUpdate = resp.ThisUpdate.UTC()
	out.NextUpdate = resp.NextUpdate.UTC()
	if !resp.NextUpdate.IsZero() && evalTime.After(resp.NextUpdate) {
		out.Expired = true
	}

	switch resp.Status {
	case ocsp.Good:
		out.Status = "good"
	case ocsp.Revoked:
		out.Status = "revoked"
		out.RevokedAt = resp.RevokedAt.UTC()
		out.RevocationReason = resp.RevocationReason
	default:
		out.Status = "unknown"
	}

	var ocspSCTBytes []byte
	for _, ext := range resp.Extensions {
		if ext.Id.Equal(oidOCSPSCTList) {
			var sctOctets []byte
			if _, uErr := asn1.Unmarshal(ext.Value, &sctOctets); uErr == nil {
				ocspSCTBytes = sctOctets
			}
		}
	}
	return out, ocspSCTBytes
}
