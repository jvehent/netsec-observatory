package model

import "time"

// FindingSeverity ranks the operational urgency of an analyzer finding.
type FindingSeverity string

const (
	SeverityCritical FindingSeverity = "critical"
	SeverityHigh     FindingSeverity = "high"
	SeverityMedium   FindingSeverity = "medium"
	SeverityLow      FindingSeverity = "low"
	SeverityInfo     FindingSeverity = "info"
)

// AnalysisFinding represents a deterministic, versioned security finding produced by an analyzer.
type AnalysisFinding struct {
	Analyzer        string          `json:"analyzer"`
	AnalyzerVersion int             `json:"analyzer_version"`
	Severity        FindingSeverity `json:"severity"`
	Code            string          `json:"code"`
	Title           string          `json:"title"`
	Summary         string          `json:"summary"`
	Remediation     string          `json:"remediation,omitempty"`
	Details         map[string]any  `json:"details,omitempty"`
}

// PQCKexStatus classifies endpoint key establishment resilience against ECC shortcuts and CRQCs
// per NSA CSA PP-26-4956 (Dec 2026) and NIST FIPS 203.
type PQCKexStatus string

const (
	PQCKexPure             PQCKexStatus = "PQC_PURE"
	PQCKexHybridStandard   PQCKexStatus = "PQC_HYBRID_STANDARD"
	PQCKexHybridDraft      PQCKexStatus = "PQC_HYBRID_DRAFT"
	PQCKexClassicalFFDHE   PQCKexStatus = "CLASSICAL_FFDHE_STRONG"
	PQCKexClassicalECDHE   PQCKexStatus = "CLASSICAL_ECDHE_ONLY"
	PQCKexWeakOrStatic     PQCKexStatus = "WEAK_OR_STATIC"
	PQCKexNoTLS            PQCKexStatus = "NO_TLS"
)

// PQCAuthStatus classifies leaf certificate authentication / signature cryptography.
type PQCAuthStatus string

const (
	PQCAuthMTC              PQCAuthStatus = "PQC_MTC"
	PQCAuthX509             PQCAuthStatus = "PQC_X509"
	PQCAuthClassicalRSA3072 PQCAuthStatus = "CLASSICAL_RSA_3072_PLUS"
	PQCAuthClassicalRSA2048 PQCAuthStatus = "CLASSICAL_RSA_2048"
	PQCAuthClassicalECC     PQCAuthStatus = "CLASSICAL_ECDSA_EDDSA"
	PQCAuthWeakSig          PQCAuthStatus = "WEAK_SIG"
	PQCAuthUnknown          PQCAuthStatus = "UNKNOWN"
)

// PQCReadinessReport summarizes Post-Quantum Cryptography & ECC exposure status.
type PQCReadinessReport struct {
	KexStatus                PQCKexStatus  `json:"kex_status"`
	AuthStatus               PQCAuthStatus `json:"auth_status"`
	PQCReady                 bool          `json:"pqc_ready"`
	PP264956Compliant        bool          `json:"pp_26_4956_compliant"`
	CNSA2Compliant           bool          `json:"cnsa2_compliant"`
	PreferredGroup           string        `json:"preferred_group,omitempty"`
	PreferredPQCKEM          string        `json:"preferred_pqc_kem,omitempty"`
	SupportedPQCKEMs         []string      `json:"supported_pqc_kems,omitempty"`
	QUICNegotiatedPQC        bool          `json:"quic_negotiated_pqc,omitempty"`
	ClassicalECCOnlyExposure bool          `json:"classical_ecc_only_exposure"`
	PQCMiddleboxIntolerant   bool          `json:"pqc_middlebox_intolerant"`
	Score                    int           `json:"score"`
	Remediation              []string      `json:"remediation,omitempty"`
}

// MozillaLevel represents the highest Mozilla Server Side TLS v5.7 tier achieved.
type MozillaLevel string

const (
	MozillaLevelModern       MozillaLevel = "modern"
	MozillaLevelIntermediate MozillaLevel = "intermediate"
	MozillaLevelOld          MozillaLevel = "old"
	MozillaLevelNonCompliant MozillaLevel = "non_compliant"
)

// MozillaProfileCheck captures evaluation details against a single Mozilla TLS configuration tier.
type MozillaProfileCheck struct {
	Profile     MozillaLevel `json:"profile"`
	Compliant   bool         `json:"compliant"`
	Violations  []string     `json:"violations,omitempty"`
	Remediation []string     `json:"remediation,omitempty"`
}

// MozillaTLSReport holds compliance status and exact remediation diffs for Mozilla Server Side TLS.
type MozillaTLSReport struct {
	AchievedLevel MozillaLevel        `json:"achieved_level"`
	Modern        MozillaProfileCheck `json:"modern"`
	Intermediate  MozillaProfileCheck `json:"intermediate"`
	Old           MozillaProfileCheck `json:"old"`
	OperatorDiff  []string            `json:"operator_diff,omitempty"`
}

// PersonaTrustSummary condenses Chrome and Firefox trust verdicts for one certificate chain/persona.
type PersonaTrustSummary struct {
	Persona       string             `json:"persona"`
	ChainSHA256   string             `json:"chain_sha256"`
	SubjectCN     string             `json:"subject_cn,omitempty"`
	KeyAlgorithm  string             `json:"key_algorithm,omitempty"`
	ValidityDays  int                `json:"validity_days,omitempty"`
	ChromeTrusted bool               `json:"chrome_trusted"`
	ChromeStatus  BrowserTrustStatus `json:"chrome_status"`
	FirefoxTrusted bool              `json:"firefox_trusted"`
	FirefoxStatus BrowserTrustStatus `json:"firefox_status"`
}

// BrowserTrustSummary aggregates Chrome and Firefox trust verdicts across all observed personas.
type BrowserTrustSummary struct {
	EvaluatedChainsCount      int                   `json:"evaluated_chains_count"`
	AllPersonasTrustedChrome  bool                  `json:"all_personas_trusted_chrome"`
	AllPersonasTrustedFirefox bool                  `json:"all_personas_trusted_firefox"`
	PrimaryChromeTrusted      bool                  `json:"primary_chrome_trusted"`
	PrimaryFirefoxTrusted     bool                  `json:"primary_firefox_trusted"`
	PrimaryChromeStatus       BrowserTrustStatus    `json:"primary_chrome_status,omitempty"`
	PrimaryFirefoxStatus      BrowserTrustStatus    `json:"primary_firefox_status,omitempty"`
	TrustDivergence           bool                  `json:"trust_divergence"`
	DivergenceReasons         []string              `json:"divergence_reasons,omitempty"`
	IncompleteWireChain       bool                  `json:"incomplete_wire_chain,omitempty"`
	WireOrderAnomaliesCount   int                   `json:"wire_order_anomalies_count,omitempty"`
	SC081ViolationsCount      int                   `json:"sc081_violations_count,omitempty"`
	ZLintErrorsCount          int                   `json:"zlint_errors_count,omitempty"`
	Personas                  []PersonaTrustSummary `json:"personas,omitempty"`
}

// CTAuditSummary summarizes Certificate Transparency compliance and operator diversity.
type CTAuditSummary struct {
	CTCompliantAllChains      bool     `json:"ct_compliant_all_chains"`
	DeliveryChannels          []string `json:"delivery_channels,omitempty"`
	TotalSCTCount             int      `json:"total_sct_count"`
	ValidSCTCount             int      `json:"valid_sct_count"`
	DistinctOperators         []string `json:"distinct_operators,omitempty"`
	ReliesOnRetiredOrReadonly bool     `json:"relies_on_retired_or_readonly,omitempty"`
	UnknownLogCount           int      `json:"unknown_log_count,omitempty"`
	SingleOperatorRisk        bool     `json:"single_operator_risk,omitempty"`
}

// HTTPDNSPolicySummary audits HSTS, Preload eligibility, redirects, CAA, ECH, and HTTP/3 alignment.
type HTTPDNSPolicySummary struct {
	HSTSStatus            string   `json:"hsts_status"` // "preloaded", "preload_ready", "enabled", "weak_max_age", "invalid_syntax", "missing"
	HSTSMaxAge            int64    `json:"hsts_max_age,omitempty"`
	HSTSIncludeSubDomains bool     `json:"hsts_include_subdomains,omitempty"`
	HSTSPreloadDirective  bool     `json:"hsts_preload_directive,omitempty"`
	HSTSPreloadEligible   bool     `json:"hsts_preload_eligible"`
	HSTSPreloadBlockers   []string `json:"hsts_preload_blockers,omitempty"`
	DeprecatedHPKPPresent bool     `json:"deprecated_hpkp_present,omitempty"`
	RedirectsHTTPToHTTPS  bool     `json:"redirects_http_to_https"`
	FirstHopSameHostHTTPS bool     `json:"first_hop_same_host_https"`
	CAAPresent            bool     `json:"caa_present"`
	CAAAuthorizesIssuer   *bool    `json:"caa_authorizes_issuer,omitempty"`
	ObservedIssuerDomain  string   `json:"observed_issuer_domain,omitempty"`
	ECHAdvertised         bool     `json:"ech_advertised"`
	ECHAccepted           bool     `json:"ech_accepted"`
	HTTP3Supported        bool     `json:"http3_supported"`
	HTTP3Advertised       bool     `json:"http3_advertised"`
	HTTP3Aligned          bool     `json:"http3_aligned"`
}

// VulnSummary tracks classical protocol, cipher, key-exchange, and framing vulnerabilities.
type VulnSummary struct {
	DROWNSSLv2            bool `json:"drown_sslv2"`
	POODLESSLv3           bool `json:"poodle_sslv3"`
	DeprecatedTLS10Or11   bool `json:"deprecated_tls10_or_11"`
	RC4Supported          bool `json:"rc4_supported"`
	Sweet32Block64        bool `json:"sweet32_64bit_block"`
	ExportCiphers         bool `json:"export_ciphers"`
	NullCiphers           bool `json:"null_ciphers"`
	AnonCiphers           bool `json:"anon_ciphers"`
	CRIMECompression      bool `json:"crime_compression"`
	InsecureRenegotiation bool `json:"insecure_renegotiation"`
	WeakFFDHE             bool `json:"weak_ffdhe"`
	CommonFFDHEPrime      bool `json:"common_ffdhe_prime"`
	StaticRSACiphers      bool `json:"static_rsa_ciphers"`
	WeakCertSignature     bool `json:"weak_cert_signature"`
}

// AssertionResult captures the outcome of `netsecobs scan --assert <profile>`.
type AssertionResult struct {
	Profile string   `json:"profile"`
	Passed  bool     `json:"passed"`
	Reasons []string `json:"reasons,omitempty"`
}

// AnalysisBundle is the complete deterministic Milestone 4 evaluation output for a scan observation.
type AnalysisBundle struct {
	AnalyzerVersions map[string]int       `json:"analyzer_versions"`
	EvaluatedAt      time.Time            `json:"evaluated_at"`
	OverallGrade     string               `json:"overall_grade"`
	PQC              PQCReadinessReport   `json:"pqc"`
	Mozilla          MozillaTLSReport     `json:"mozilla"`
	BrowserTrust     BrowserTrustSummary  `json:"browser_trust"`
	CT               CTAuditSummary       `json:"ct"`
	HTTPDNS          HTTPDNSPolicySummary `json:"http_dns"`
	Vulns            VulnSummary          `json:"vulns"`
	Findings         []AnalysisFinding    `json:"findings,omitempty"`
	Assertion        *AssertionResult     `json:"assertion,omitempty"`
}
