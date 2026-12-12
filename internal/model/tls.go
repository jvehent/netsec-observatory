package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// ProtocolVersion identifies an SSL/TLS wire protocol version.
type ProtocolVersion uint16

const (
	VersionSSL20  ProtocolVersion = 0x0002
	VersionSSL30  ProtocolVersion = 0x0300
	VersionTLS10  ProtocolVersion = 0x0301
	VersionTLS11  ProtocolVersion = 0x0302
	VersionTLS12  ProtocolVersion = 0x0303
	VersionTLS13  ProtocolVersion = 0x0304
	VersionTLS14X ProtocolVersion = 0x0305 // Synthetic higher version for version-intolerance probing
)

// String returns the canonical human-readable protocol name (matching cipherscan/tlsobs conventions).
func (v ProtocolVersion) String() string {
	switch v {
	case VersionSSL20:
		return "SSLv2"
	case VersionSSL30:
		return "SSLv3"
	case VersionTLS10:
		return "TLSv1"
	case VersionTLS11:
		return "TLSv1.1"
	case VersionTLS12:
		return "TLSv1.2"
	case VersionTLS13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04x", uint16(v))
	}
}

// AllTLSProtocolVersions lists all SSL/TLS versions probed by Tier-1 in chronological order.
var AllTLSProtocolVersions = []ProtocolVersion{
	VersionSSL20,
	VersionSSL30,
	VersionTLS10,
	VersionTLS11,
	VersionTLS12,
	VersionTLS13,
}

// OrderingPreference describes whether the server or client dictates algorithm priority.
type OrderingPreference string

const (
	OrderingServer            OrderingPreference = "server"
	OrderingClient            OrderingPreference = "client"
	OrderingConditionalChaCha OrderingPreference = "conditional-chacha"
	OrderingIndeterminate     OrderingPreference = "indeterminate"
	OrderingUnsupported       OrderingPreference = "unsupported"
)

// RawCertChain preserves the exact wire-level certificate chain as transmitted by an endpoint,
// allowing lossless future offline re-parsing without rescanning.
type RawCertChain struct {
	ChainSHA256    string          `json:"chain_sha256"`
	SourceProtocol ProtocolVersion `json:"source_protocol"`
	Persona        string          `json:"persona,omitempty"`
	CertsDER       [][]byte        `json:"certs_der,omitempty"`
	RawChainPEM    string          `json:"raw_chain_pem"`
	// RawWireCertMsg holds the verbatim TLS Handshake Certificate message body (or SSLv2 cert bytes),
	// preserving TLS 1.3 CertificateEntry extensions, MTC proofs, out-of-order/duplicate certs, or malformed ASN.1.
	RawWireCertMsg  []byte `json:"raw_wire_cert_msg,omitempty"`
	RawOCSPStaple   []byte `json:"raw_ocsp_staple,omitempty"`
	RawSCTExtension []byte `json:"raw_sct_extension,omitempty"`
}

// ComputeChainSHA256 computes the canonical content-addressed lowercase SHA-256 hex digest
// over ordered DER certificates (length-prefixed to prevent concatenation collisions), falling
// back to wireMsg only when certsDER is empty.
func ComputeChainSHA256(certsDER [][]byte, wireMsg []byte) string {
	hasher := sha256.New()
	if len(certsDER) > 0 {
		var lenBuf [4]byte
		for _, der := range certsDER {
			lenBuf[0] = byte(len(der) >> 24)
			lenBuf[1] = byte(len(der) >> 16)
			lenBuf[2] = byte(len(der) >> 8)
			lenBuf[3] = byte(len(der))
			hasher.Write(lenBuf[:])
			hasher.Write(der)
		}
	} else {
		hasher.Write(wireMsg)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// IsValidSHA256Hex returns true iff s is a 64-character lowercase hexadecimal SHA-256 digest.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// NewRawCertChain constructs a content-addressed RawCertChain from raw wire bytes and ordered DER certificates.
func NewRawCertChain(proto ProtocolVersion, persona string, wireMsg []byte, certsDER [][]byte, ocspStaple, sctExt []byte) RawCertChain {
	if len(certsDER) > 32 {
		certsDER = certsDER[:32]
	}
	var pemBuf strings.Builder
	for _, der := range certsDER {
		_ = pem.Encode(&pemBuf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		})
	}
	pemStr := pemBuf.String()
	sum := ComputeChainSHA256(certsDER, wireMsg)

	return RawCertChain{
		ChainSHA256:     sum,
		SourceProtocol:  proto,
		Persona:         persona,
		CertsDER:        certsDER,
		RawChainPEM:     pemStr,
		RawWireCertMsg:  append([]byte(nil), wireMsg...),
		RawOCSPStaple:   append([]byte(nil), ocspStaple...),
		RawSCTExtension: append([]byte(nil), sctExt...),
	}
}

// DHEParams records ephemeral finite-field Diffie-Hellman parameters observed in ServerKeyExchange.
type DHEParams struct {
	PrimeBits      int    `json:"prime_bits"`
	Generator      int    `json:"generator"`
	PrimeHexPrefix string `json:"prime_hex_prefix,omitempty"`
	KnownGroup     string `json:"known_group,omitempty"`
}

// NegotiatedCipherEntry represents one cipher suite supported by the target, along with all protocol
// versions on which it was accepted and any ephemeral key-exchange metadata observed on the wire.
type NegotiatedCipherEntry struct {
	Priority       int               `json:"priority"`
	ID             uint32            `json:"id"` // uint16 for SSLv3-TLS1.3; 24-bit 0x010080|0x80000000 tag or 3-byte code for SSLv2
	IsSSLv2        bool              `json:"is_sslv2,omitempty"`
	IANAName       string            `json:"iana_name"`
	OpenSSLName    string            `json:"openssl_name,omitempty"`
	Protocols      []ProtocolVersion `json:"protocols"`
	Kex            string            `json:"kex"`
	Auth           string            `json:"auth"`
	Enc            string            `json:"enc"`
	EncBits        int               `json:"enc_bits"`
	MAC            string            `json:"mac"`
	PFS            bool              `json:"pfs"`
	PFSDescription string            `json:"pfs_description"` // e.g., "ECDH,P-256,256bits" or "DH,2048bits" or "ML-KEM,X25519MLKEM768"
	NegotiatedGroup string           `json:"negotiated_group,omitempty"`
	ServerSigAlg   string            `json:"server_sigalg,omitempty"`
	DHE            *DHEParams        `json:"dhe,omitempty"`
	OCSPStapled    bool              `json:"ocsp_stapled,omitempty"`
	TicketHintSec  *uint32           `json:"ticket_hint_sec,omitempty"`
}

// GroupProbeResult records support and priority for an elliptic curve, FFDHE group, or PQC KEM.
type GroupProbeResult struct {
	Priority         int             `json:"priority"`
	GroupID          uint16          `json:"group_id"`
	Name             string          `json:"name"`
	OpenSSLName      string          `json:"openssl_name,omitempty"`
	Category         string          `json:"category"` // "pqc_pure", "pqc_hybrid", "pqc_draft", "ecdhe", "ffdhe"
	IsPQC            bool            `json:"is_pqc"`
	IsHybrid         bool            `json:"is_hybrid"`
	Protocol         ProtocolVersion `json:"protocol"`
	HelloRetryNeeded bool            `json:"hello_retry_needed,omitempty"`
}

// SigAlgProbeResult records a signature algorithm accepted by the server during ephemeral handshake signing.
type SigAlgProbeResult struct {
	Priority int             `json:"priority"`
	SchemeID uint16          `json:"scheme_id"`
	Name     string          `json:"name"`
	KeyFamily string         `json:"key_family"` // "RSA", "ECDSA", "EdDSA", "PQC"
	Protocol ProtocolVersion `json:"protocol"`
}

// IntoleranceReport summarizes protocol, extension, and MTU/PQC handshake tolerance checks.
type IntoleranceReport struct {
	LargeClientHello512Intolerant bool   `json:"large_client_hello_512_intolerant"`
	VersionIntolerantTLS14        bool   `json:"version_intolerant_tls14"`
	PQKeyShareIntolerant          bool   `json:"pq_key_share_intolerant"`
	PQKeyShareFailureReason       string `json:"pq_key_share_failure_reason,omitempty"`
	FallbackSCSVSupported         bool   `json:"fallback_scsv_supported"`
	SecureRenegotiation           bool   `json:"secure_renegotiation"`
	InsecureRenegotiation         bool   `json:"insecure_renegotiation"`
	CompressionSupported          bool   `json:"compression_supported"`
	CompressionMethod             uint8  `json:"compression_method,omitempty"`
}

// ProtocolCipherOrder holds the server's ordered cipher suite list for a single SSL/TLS protocol version.
type ProtocolCipherOrder struct {
	Protocol   ProtocolVersion  `json:"protocol"`
	Ordering   OrderingPreference `json:"ordering"`
	CipherIDs  []uint32         `json:"cipher_ids"`
	CipherNames []string        `json:"cipher_names"`
}

// TLSProbeReport is the complete Tier-1 wire-level observation for a target endpoint.
type TLSProbeReport struct {
	Target              string                  `json:"target"`
	SNI                 string                  `json:"sni,omitempty"`
	RemoteIP            string                  `json:"remote_ip"`
	ScannedAt           time.Time               `json:"scanned_at"`
	DurationMs          int64                   `json:"duration_ms"`
	HasTLS              bool                    `json:"has_tls"`
	SupportedVersions   []ProtocolVersion       `json:"supported_versions"`
	CipherOrdering      OrderingPreference      `json:"cipher_ordering"`
	PerVersionOrder     []ProtocolCipherOrder   `json:"per_version_order,omitempty"`
	Ciphers             []NegotiatedCipherEntry `json:"ciphers"`
	SupportedGroups     []GroupProbeResult      `json:"supported_groups,omitempty"`
	GroupOrdering       OrderingPreference      `json:"group_ordering,omitempty"`
	CurvesFallback      bool                    `json:"curves_fallback"`
	SupportedSigAlgs    []SigAlgProbeResult     `json:"supported_sigalgs,omitempty"`
	SigAlgOrdering      OrderingPreference      `json:"sigalg_ordering,omitempty"`
	ALPNSelected        string                  `json:"alpn_selected,omitempty"`
	OCSPStapling        bool                    `json:"ocsp_stapling"`
	SCTExtensionPresent bool                    `json:"sct_extension_present"`
	Intolerance         IntoleranceReport       `json:"intolerance"`
	ObservedRawChains   []RawCertChain          `json:"observed_raw_chains,omitempty"`
}
