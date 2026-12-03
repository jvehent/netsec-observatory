package model

import "time"

// CAARecord represents a DNS Certification Authority Authorization record (RFC 8659).
type CAARecord struct {
	MatchedDomain string `json:"matched_domain"`
	Flag          uint8  `json:"flag"`
	Tag           string `json:"tag"`
	Value         string `json:"value"`
}

// ECHConfigSummary holds parsed metadata from an RFC 9849 / draft-ietf-tls-esni ECHConfigList.
type ECHConfigSummary struct {
	Version    uint16 `json:"version"`
	PublicName string `json:"public_name,omitempty"`
	KEMID      uint16 `json:"kem_id,omitempty"`
	ConfigID   uint8  `json:"config_id"`
}

// HTTPSRecord represents an RFC 9460 DNS HTTPS (Type 65) or SVCB (Type 64) resource record.
type HTTPSRecord struct {
	Priority          uint16             `json:"priority"`
	TargetName        string             `json:"target_name"`
	ALPNs             []string           `json:"alpns,omitempty"`
	NoDefaultALPN     bool               `json:"no_default_alpn,omitempty"`
	Port              uint16             `json:"port,omitempty"`
	IPv4Hints         []string           `json:"ipv4_hints,omitempty"`
	IPv6Hints         []string           `json:"ipv6_hints,omitempty"`
	ECHConfigPresent  bool               `json:"ech_config_present"`
	ECHConfigListB64  string             `json:"ech_config_list_b64,omitempty"`
	ECHConfigListRaw  []byte             `json:"-"`
	ECHConfigs        []ECHConfigSummary `json:"ech_configs,omitempty"`
}

// TLSARecord represents a DANE TLSA (Type 52, RFC 6698) resource record.
type TLSARecord struct {
	PortName     string `json:"port_name"`
	Usage        uint8  `json:"usage"`
	Selector     uint8  `json:"selector"`
	MatchingType uint8  `json:"matching_type"`
	CertAssocHex string `json:"cert_assoc_hex"`
}

// DNSObservation captures all security-relevant DNS records for a scanned hostname.
type DNSObservation struct {
	Hostname         string        `json:"hostname"`
	ResolversUsed    []string      `json:"resolvers_used,omitempty"`
	CNAMEChain       []string      `json:"cname_chain,omitempty"`
	IPv4             []string      `json:"ipv4,omitempty"`
	IPv6             []string      `json:"ipv6,omitempty"`
	FilteredBogonIPs []string      `json:"filtered_bogon_ips,omitempty"`
	CAA              []CAARecord   `json:"caa,omitempty"`
	CAAMatchedDomain string        `json:"caa_matched_domain,omitempty"`
	HTTPS            []HTTPSRecord `json:"https,omitempty"`
	ECHAdvertised    bool          `json:"ech_advertised"`
	H3AdvertisedDNS  bool          `json:"h3_advertised_dns"`
	TLSA             []TLSARecord  `json:"tlsa,omitempty"`
	Errors           []string      `json:"errors,omitempty"`
}

// LeafCertSummary provides a quick human-readable summary of a leaf certificate for CLI output
// (full permissive X.509/MTC/zlint/browser simulation arrives in Milestone 3 over ObservedRawChains).
type LeafCertSummary struct {
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	SubjectCN         string    `json:"subject_cn,omitempty"`
	IssuerCN          string    `json:"issuer_cn,omitempty"`
	IssuerOrg         string    `json:"issuer_org,omitempty"`
	SANs              []string  `json:"sans,omitempty"`
	KeyAlgorithm      string    `json:"key_algorithm"`
	KeyBits           int       `json:"key_bits,omitempty"`
	SignatureAlg      string    `json:"signature_algorithm"`
	NotBefore         time.Time `json:"not_before,omitempty"`
	NotAfter          time.Time `json:"not_after,omitempty"`
	ValidityDays      int       `json:"validity_days,omitempty"`
	ParseNote         string    `json:"parse_note,omitempty"`
}

// PersonaHandshake records the outcome of a full Tier-2 TLS handshake under a specific client persona.
type PersonaHandshake struct {
	Persona             string           `json:"persona"`   // "default", "rsa-only", "ecdsa-only", "no-sni", "ech"
	Transport           string           `json:"transport"` // "tcp" | "quic"
	RemoteIP            string           `json:"remote_ip"`
	Succeeded           bool             `json:"succeeded"`
	UsedRawTLS13Fallback bool            `json:"used_raw_tls13_fallback,omitempty"`
	Error               string           `json:"error,omitempty"`
	Version             ProtocolVersion  `json:"version,omitempty"`
	CipherSuiteID       uint16           `json:"cipher_suite_id,omitempty"`
	CipherSuiteName     string           `json:"cipher_suite_name,omitempty"`
	NegotiatedGroupID   uint16           `json:"negotiated_group_id,omitempty"`
	NegotiatedGroupName string           `json:"negotiated_group_name,omitempty"`
	ServerSigSchemeID   uint16           `json:"server_sig_scheme_id,omitempty"`
	ServerSigSchemeName string           `json:"server_sig_scheme_name,omitempty"`
	ALPN                string           `json:"alpn,omitempty"`
	HelloRetryRequest   bool             `json:"hello_retry_request,omitempty"`
	ECHAccepted         bool             `json:"ech_accepted,omitempty"`
	OCSPStapled         bool             `json:"ocsp_stapled,omitempty"`
	SCTCountTLS         int              `json:"sct_count_tls,omitempty"`
	ChainSHA256         string           `json:"chain_sha256,omitempty"`
	ChainLength         int              `json:"chain_length,omitempty"`
	LeafSummary         *LeafCertSummary `json:"leaf_summary,omitempty"`
}

// QUICObservation captures QUIC / HTTP/3 support and negotiated cryptographic parameters on UDP.
type QUICObservation struct {
	Attempted           bool              `json:"attempted"`
	Port                int               `json:"port"`
	Supported           bool              `json:"supported"`
	Error               string            `json:"error,omitempty"`
	QUICVersion         string            `json:"quic_version,omitempty"`
	TLSVersion          ProtocolVersion   `json:"tls_version,omitempty"`
	CipherSuiteID       uint16            `json:"cipher_suite_id,omitempty"`
	CipherSuiteName     string            `json:"cipher_suite_name,omitempty"`
	NegotiatedGroupID   uint16            `json:"negotiated_group_id,omitempty"`
	NegotiatedGroupName string            `json:"negotiated_group_name,omitempty"`
	ALPN                string            `json:"alpn,omitempty"`
	ChainSHA256         string            `json:"chain_sha256,omitempty"`
	HTTP3Status         int               `json:"http3_status,omitempty"`
	HTTP3ServerHeader   string            `json:"http3_server_header,omitempty"`
	HTTP3AltSvc         string            `json:"http3_alt_svc,omitempty"`
	HTTP3HSTS           *HSTSInfo         `json:"http3_hsts,omitempty"`
	HTTP3Headers        map[string]string `json:"http3_headers,omitempty"`
}

// RedirectHop records a single step in an HTTP redirect chain.
type RedirectHop struct {
	HopNumber    int    `json:"hop_number"`
	RequestURL   string `json:"request_url"`
	StatusCode   int    `json:"status_code"`
	Location     string `json:"location,omitempty"`
	UpgradedTLS  bool   `json:"upgraded_tls,omitempty"`
	SameHost     bool   `json:"same_host,omitempty"`
}

// HSTSInfo holds parsed Strict-Transport-Security directives.
type HSTSInfo struct {
	Present           bool   `json:"present"`
	HeaderCount       int    `json:"header_count"`
	RawHeader         string `json:"raw_header,omitempty"`
	ValidSyntax       bool   `json:"valid_syntax"`
	MaxAge            int64  `json:"max_age"`
	IncludeSubDomains bool   `json:"include_subdomains"`
	Preload           bool   `json:"preload"`
	ParseError        string `json:"parse_error,omitempty"`
}

// HPKPInfo records legacy Public-Key-Pins headers (deprecated in modern browsers, useful for WebPKI hygiene).
type HPKPInfo struct {
	Present           bool     `json:"present"`
	ReportOnly        bool     `json:"report_only,omitempty"`
	RawHeader         string   `json:"raw_header,omitempty"`
	MaxAge            int64    `json:"max_age,omitempty"`
	IncludeSubDomains bool     `json:"include_subdomains,omitempty"`
	PinsSHA256        []string `json:"pins_sha256,omitempty"`
}

// HTTPObservation captures HTTP/80 redirect behavior and HTTPS/443 security headers.
type HTTPObservation struct {
	// Port 80 Cleartext Redirect Audit
	Port80Attempted            bool          `json:"port80_attempted"`
	Port80Open                 bool          `json:"port80_open"`
	Port80Error                string        `json:"port80_error,omitempty"`
	Port80RedirectsToHTTPS     bool          `json:"port80_redirects_to_https"`
	Port80FirstHopSameHostHTTPS bool         `json:"port80_first_hop_same_host_https"` // Required by Chromium HSTS Preload
	Port80Hops                 []RedirectHop `json:"port80_hops,omitempty"`
	Port80FinalURL             string        `json:"port80_final_url,omitempty"`

	// Port 443 (or target port) HTTPS Response Audit
	HTTPSAttempted      bool              `json:"https_attempted"`
	HTTPSReachable      bool              `json:"https_reachable"`
	HTTPSError          string            `json:"https_error,omitempty"`
	HTTPSProtocol       string            `json:"https_protocol,omitempty"` // "HTTP/2.0", "HTTP/1.1"
	HTTPSStatusCode     int               `json:"https_status_code,omitempty"`
	ServerHeader        string            `json:"server_header,omitempty"`
	AltSvc              string            `json:"alt_svc,omitempty"`
	H3AdvertisedAltSvc  bool              `json:"h3_advertised_alt_svc"`
	HSTS                HSTSInfo          `json:"hsts"`
	HPKP                HPKPInfo          `json:"hpkp"`
	SecurityHeaders     map[string]string `json:"security_headers,omitempty"`
}

// EndpointObservation bundles Tier-1 + Tier-2 + QUIC + HTTP observations for a single resolved IP endpoint.
type EndpointObservation struct {
	IP                string             `json:"ip"`
	IPVersion         int                `json:"ip_version"` // 4 or 6
	Port              int                `json:"port"`
	WireProbe         *TLSProbeReport    `json:"wire_probe,omitempty"`
	PersonaHandshakes []PersonaHandshake `json:"persona_handshakes,omitempty"`
	QUIC              *QUICObservation   `json:"quic,omitempty"`
	HTTP              *HTTPObservation   `json:"http,omitempty"`
}

// RawScanObservation is the complete, self-contained observation artifact emitted by `netsecobs scan`
// and Raspberry Pi scanner agents. All downstream parsing and grading runs deterministically over this struct.
type RawScanObservation struct {
	Target            string                `json:"target"`
	Hostname          string                `json:"hostname"`
	Port              int                   `json:"port"`
	ScannedAt         time.Time             `json:"scanned_at"`
	DurationMs        int64                 `json:"duration_ms"`
	DNS               *DNSObservation       `json:"dns,omitempty"`
	Endpoints         []EndpointObservation `json:"endpoints,omitempty"`
	ObservedRawChains []RawCertChain        `json:"observed_raw_chains,omitempty"`
	ChainAnalyses     []ChainAnalysis       `json:"chain_analyses,omitempty"`
	Analysis          *AnalysisBundle       `json:"analysis,omitempty"`
}
