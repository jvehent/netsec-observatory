package model

import "time"

// ZLintFinding represents a single non-pass lint result from zlint (RFC 5280 / CA/B Forum BRs / Mozilla Policy).
type ZLintFinding struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "error", "warn", "notice", "fatal"
	Source  string `json:"source,omitempty"`
	Details string `json:"details,omitempty"`
}

// ZLintSummary aggregates RFC / CA/B Forum Baseline Requirement lint counts and non-passing findings.
type ZLintSummary struct {
	ErrorsCount   int            `json:"errors_count"`
	WarningsCount int            `json:"warnings_count"`
	NoticesCount  int            `json:"notices_count"`
	FatalsCount   int            `json:"fatals_count"`
	Findings      []ZLintFinding `json:"findings,omitempty"`
}

// VerifiedSCT represents a parsed and cryptographically checked Signed Certificate Timestamp (RFC 6962).
type VerifiedSCT struct {
	Source           string    `json:"source"` // "embedded_x509", "tls_extension", "ocsp_staple"
	Version          uint8     `json:"version"`
	LogIDHex         string    `json:"log_id_hex"`
	LogIDBase64      string    `json:"log_id_base64"`
	LogDescription   string    `json:"log_description,omitempty"`
	LogOperator      string    `json:"log_operator,omitempty"`
	LogStatus        string    `json:"log_status"` // "usable", "qualified", "readonly", "retired", "rejected", "unknown_log"
	Timestamp        time.Time `json:"timestamp"`
	FutureTimestamp  bool      `json:"future_timestamp,omitempty"`
	SignatureAlg     string    `json:"signature_algorithm"`
	SignatureValid   bool      `json:"signature_valid"`
	VerificationNote string    `json:"verification_note,omitempty"`
}

// OCSPStapleAssessment summarizes a parsed stapled OCSP response.
type OCSPStapleAssessment struct {
	Present          bool      `json:"present"`
	Status           string    `json:"status"` // "good", "revoked", "unknown", "invalid"
	SignatureValid   bool      `json:"signature_valid"`
	ProducedAt       time.Time `json:"produced_at,omitempty"`
	ThisUpdate       time.Time `json:"this_update,omitempty"`
	NextUpdate       time.Time `json:"next_update,omitempty"`
	Expired          bool      `json:"expired,omitempty"`
	RevokedAt        time.Time `json:"revoked_at,omitempty"`
	RevocationReason int       `json:"revocation_reason,omitempty"`
	Error            string    `json:"error,omitempty"`
}

// ParsedCertificate contains comprehensive WebPKI metadata extracted from a DER X.509 or MTC certificate.
type ParsedCertificate struct {
	PositionInChain          int           `json:"position_in_chain"`
	CertType                 string        `json:"cert_type"` // "x509" | "mtc"
	SHA256Fingerprint        string        `json:"sha256_fingerprint"`
	SHA1Fingerprint          string        `json:"sha1_fingerprint"`
	SPKISHA256               string        `json:"spki_sha256"`
	SubjectSPKISHA256        string        `json:"subject_spki_sha256"`
	PinSHA256                string        `json:"pin_sha256"`
	SerialHex                string        `json:"serial_hex"`
	Version                  int           `json:"version"`
	SubjectCN                string        `json:"subject_cn,omitempty"`
	SubjectOrg               []string      `json:"subject_org,omitempty"`
	SubjectDN                string        `json:"subject_dn"`
	IssuerCN                 string        `json:"issuer_cn,omitempty"`
	IssuerOrg                []string      `json:"issuer_org,omitempty"`
	IssuerDN                 string        `json:"issuer_dn"`
	IsCA                     bool          `json:"is_ca"`
	IsSelfSigned             bool          `json:"is_self_signed"`
	MaxPathLen               *int          `json:"max_path_len,omitempty"`
	NotBefore                time.Time     `json:"not_before"`
	NotAfter                 time.Time     `json:"not_after"`
	ValidityDays             int           `json:"validity_days"`
	KeyAlgorithm             string        `json:"key_algorithm"`
	KeyBits                  int           `json:"key_bits,omitempty"`
	CurveOrParam             string        `json:"curve_or_param,omitempty"`
	SignatureAlgorithm       string        `json:"signature_algorithm"`
	IsPQCKey                 bool          `json:"is_pqc_key,omitempty"`
	IsPQCSignature           bool          `json:"is_pqc_signature,omitempty"`
	KeyUsage                 []string      `json:"key_usage,omitempty"`
	ExtKeyUsage              []string      `json:"ext_key_usage,omitempty"`
	ExtKeyUsageOIDs          []string      `json:"ext_key_usage_oids,omitempty"`
	SANDNSNames              []string      `json:"san_dns_names,omitempty"`
	SANIPAddresses           []string      `json:"san_ip_addresses,omitempty"`
	SANURIs                  []string      `json:"san_uris,omitempty"`
	SANEmails                []string      `json:"san_emails,omitempty"`
	AuthorityKeyID           string        `json:"authority_key_id,omitempty"`
	SubjectKeyID             string        `json:"subject_key_id,omitempty"`
	AIAIssuers               []string      `json:"aia_issuers,omitempty"`
	OCSPServers              []string      `json:"ocsp_servers,omitempty"`
	CRLDistributionPoints    []string      `json:"crl_distribution_points,omitempty"`
	PolicyOIDs               []string      `json:"policy_oids,omitempty"`
	ValidationType           string        `json:"validation_type,omitempty"` // "DV", "OV", "EV", "CA", "Unknown"
	PermittedDNSDomains      []string      `json:"permitted_dns_domains,omitempty"`
	ExcludedDNSDomains       []string      `json:"excluded_dns_domains,omitempty"`
	IsTechnicallyConstrained bool          `json:"is_technically_constrained,omitempty"`
	MustStaple               bool          `json:"must_staple,omitempty"`
	MerkleTreeCertDetected   bool          `json:"merkle_tree_cert_detected,omitempty"`
	EmbeddedSCTs             []VerifiedSCT `json:"embedded_scts,omitempty"`
	ZLint                    *ZLintSummary `json:"zlint,omitempty"`
	ParseWarnings            []string      `json:"parse_warnings,omitempty"`
}

// BrowserTrustStatus enumerates policy-level trust outcomes in Chrome and Firefox.
type BrowserTrustStatus string

const (
	TrustStatusTrusted                     BrowserTrustStatus = "TRUSTED"
	TrustStatusTrustedViaAIA               BrowserTrustStatus = "TRUSTED_VIA_AIA"
	TrustStatusTrustedViaPreloadedInterm   BrowserTrustStatus = "TRUSTED_VIA_PRELOADED_INTERMEDIATE"
	TrustStatusUntrustedIncompleteChain    BrowserTrustStatus = "UNTRUSTED_INCOMPLETE_CHAIN"
	TrustStatusUntrustedUnknownRoot        BrowserTrustStatus = "UNTRUSTED_UNKNOWN_ROOT"
	TrustStatusDistrustedCA                BrowserTrustStatus = "DISTRUSTED_CA"
	TrustStatusExpired                     BrowserTrustStatus = "EXPIRED"
	TrustStatusNotYetValid                 BrowserTrustStatus = "NOT_YET_VALID"
	TrustStatusValidityTooLongSC081        BrowserTrustStatus = "VALIDITY_TOO_LONG_SC081"
	TrustStatusNameMismatch                BrowserTrustStatus = "NAME_MISMATCH"
	TrustStatusCNOnlyRejected              BrowserTrustStatus = "CN_ONLY_REJECTED"
	TrustStatusCTPolicyFailed              BrowserTrustStatus = "CT_POLICY_FAILED"
	TrustStatusRevoked                     BrowserTrustStatus = "REVOKED"
	TrustStatusMustStapleMissing           BrowserTrustStatus = "MUST_STAPLE_MISSING"
	TrustStatusPinMismatch                 BrowserTrustStatus = "PIN_MISMATCH"
	TrustStatusWeakCrypto                  BrowserTrustStatus = "WEAK_CRYPTO"
)

// BrowserTrustVerdict captures the simulated certificate verification outcome for a specific browser.
type BrowserTrustVerdict struct {
	Browser             string             `json:"browser"` // "chrome" | "firefox"
	Trusted             bool               `json:"trusted"`
	Status              BrowserTrustStatus `json:"status"`
	BrowserErrorCode    string             `json:"browser_error_code,omitempty"`
	RootSubject         string             `json:"root_subject,omitempty"`
	RootSHA256          string             `json:"root_sha256,omitempty"`
	ChainSHA256Path     []string           `json:"chain_sha256_path,omitempty"`
	ChainSubjects       []string           `json:"chain_subjects,omitempty"`
	UsedAIA             bool               `json:"used_aia,omitempty"`
	UsedCCADBPreload    bool               `json:"used_ccadb_preload,omitempty"`
	SC081Compliant      bool               `json:"sc081_compliant"`
	SC081MaxAllowedDays int                `json:"sc081_max_allowed_days"`
	CTCompliant         bool               `json:"ct_compliant"`
	ValidSCTCount       int                `json:"valid_sct_count"`
	RequiredSCTCount    int                `json:"required_sct_count"`
	DistinctCTOperators []string           `json:"distinct_ct_operators,omitempty"`
	Revoked             bool               `json:"revoked,omitempty"`
	RevocationSource    string             `json:"revocation_source,omitempty"`
	PinChecked          bool               `json:"pin_checked,omitempty"`
	PinMatched          bool               `json:"pin_matched,omitempty"`
	Warnings            []string           `json:"warnings,omitempty"`
	Reasons             []string           `json:"reasons,omitempty"`
}

// ChainAnalysis holds the complete Milestone 3 WebPKI, CT/SCT, OCSP, zlint, and Chrome/Firefox
// trust simulation results for one observed RawCertChain.
type ChainAnalysis struct {
	ChainSHA256        string                `json:"chain_sha256"`
	HostnameEvaluated  string                `json:"hostname_evaluated,omitempty"`
	SourceProtocol     ProtocolVersion       `json:"source_protocol,omitempty"`
	Persona            string                `json:"persona,omitempty"`
	Certificates       []ParsedCertificate   `json:"certificates"`
	WireOrderAnomalies []string              `json:"wire_order_anomalies,omitempty"`
	AllSCTs            []VerifiedSCT         `json:"all_scts,omitempty"`
	OCSPStaple         *OCSPStapleAssessment `json:"ocsp_staple,omitempty"`
	Chrome             BrowserTrustVerdict   `json:"chrome"`
	Firefox            BrowserTrustVerdict   `json:"firefox"`
}
