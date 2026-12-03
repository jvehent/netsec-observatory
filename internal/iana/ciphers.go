package iana

import (
	"fmt"
	"strings"
)

// CipherSuiteInfo describes a registered or draft TLS 2-byte cipher suite.
type CipherSuiteInfo struct {
	ID          uint16
	IANAName    string
	OpenSSLName string
	Kex         string
	Auth        string
	Enc         string
	EncBits     int
	MAC         string
	TLS13       bool
	PFS         bool
	IsExport    bool
	IsAnon      bool
	IsNull      bool
	IsSCSV      bool
}

// DisplayName returns the OpenSSL short name if available (for cipherscan familiarity) or IANAName.
func (c CipherSuiteInfo) DisplayName() string {
	if c.OpenSSLName != "" && !c.TLS13 {
		return c.OpenSSLName
	}
	return c.IANAName
}

// SSLv2CipherSpec describes a 3-byte SSL 2.0 cipher specification.
type SSLv2CipherSpec struct {
	ID          uint32 // 24-bit cipher-spec value (e.g., 0x010080)
	IANAName    string
	OpenSSLName string
	Enc         string
	EncBits     int
	MAC         string
	IsExport    bool
}

// SSLv2CipherSpecs enumerates all SSLv2 3-byte cipher specifications.
var SSLv2CipherSpecs = []SSLv2CipherSpec{
	{ID: 0x010080, IANAName: "SSL_CK_RC4_128_WITH_MD5", OpenSSLName: "RC4-MD5", Enc: "RC4", EncBits: 128, MAC: "MD5"},
	{ID: 0x020080, IANAName: "SSL_CK_RC4_128_EXPORT40_WITH_MD5", OpenSSLName: "EXP-RC4-MD5", Enc: "RC4", EncBits: 40, MAC: "MD5", IsExport: true},
	{ID: 0x030080, IANAName: "SSL_CK_RC2_128_CBC_WITH_MD5", OpenSSLName: "RC2-CBC-MD5", Enc: "RC2", EncBits: 128, MAC: "MD5"},
	{ID: 0x040080, IANAName: "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5", OpenSSLName: "EXP-RC2-CBC-MD5", Enc: "RC2", EncBits: 40, MAC: "MD5", IsExport: true},
	{ID: 0x050080, IANAName: "SSL_CK_IDEA_128_CBC_WITH_MD5", OpenSSLName: "IDEA-CBC-MD5", Enc: "IDEA", EncBits: 128, MAC: "MD5"},
	{ID: 0x060040, IANAName: "SSL_CK_DES_64_CBC_WITH_MD5", OpenSSLName: "DES-CBC-MD5", Enc: "DES", EncBits: 56, MAC: "MD5"},
	{ID: 0x0700C0, IANAName: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5", OpenSSLName: "DES-CBC3-MD5", Enc: "3DES", EncBits: 168, MAC: "MD5"},
	{ID: 0x080080, IANAName: "SSL_CK_RC4_64_WITH_MD5", OpenSSLName: "RC4-64-MD5", Enc: "RC4", EncBits: 64, MAC: "MD5", IsExport: true},
	{ID: 0x000000, IANAName: "SSL_CK_NULL_WITH_MD5", OpenSSLName: "NULL-MD5", Enc: "NULL", EncBits: 0, MAC: "MD5"},
}

const (
	TLS_EMPTY_RENEGOTIATION_INFO_SCSV uint16 = 0x00FF
	TLS_FALLBACK_SCSV                 uint16 = 0x5600

	TLS_AES_128_GCM_SHA256       uint16 = 0x1301
	TLS_AES_256_GCM_SHA384       uint16 = 0x1302
	TLS_CHACHA20_POLY1305_SHA256 uint16 = 0x1303
	TLS_AES_128_CCM_SHA256       uint16 = 0x1304
	TLS_AES_128_CCM_8_SHA256     uint16 = 0x1305
)

var (
	cipherByID     map[uint16]CipherSuiteInfo
	cipherByName   map[string]CipherSuiteInfo
	sslv2ByID      map[uint32]SSLv2CipherSpec
	tls13SuiteIDs  []uint16
	legacySuiteIDs []uint16
)

func init() {
	cipherByID = make(map[uint16]CipherSuiteInfo, len(cipherSuiteList))
	cipherByName = make(map[string]CipherSuiteInfo, len(cipherSuiteList)*2)
	for _, c := range cipherSuiteList {
		cipherByID[c.ID] = c
		cipherByName[strings.ToUpper(c.IANAName)] = c
		if c.OpenSSLName != "" {
			cipherByName[strings.ToUpper(c.OpenSSLName)] = c
		}
		if c.IsSCSV || c.ID == 0x0000 {
			continue
		}
		if c.TLS13 {
			tls13SuiteIDs = append(tls13SuiteIDs, c.ID)
		} else {
			legacySuiteIDs = append(legacySuiteIDs, c.ID)
		}
	}

	sslv2ByID = make(map[uint32]SSLv2CipherSpec, len(SSLv2CipherSpecs))
	for _, s := range SSLv2CipherSpecs {
		sslv2ByID[s.ID] = s
	}
}

// AllCipherSuites returns a copy of all registered TLS cipher suites.
func AllCipherSuites() []CipherSuiteInfo {
	out := make([]CipherSuiteInfo, len(cipherSuiteList))
	copy(out, cipherSuiteList)
	return out
}

// TLS13CipherSuiteIDs returns all TLS 1.3 cipher suite IDs (including CCM, SM4, and integrity-only suites).
func TLS13CipherSuiteIDs() []uint16 {
	out := make([]uint16, len(tls13SuiteIDs))
	copy(out, tls13SuiteIDs)
	return out
}

// PreTLS13CipherSuiteIDs returns all non-SCSV SSLv3–TLS 1.2 cipher suite IDs (~350 suites).
func PreTLS13CipherSuiteIDs() []uint16 {
	out := make([]uint16, len(legacySuiteIDs))
	copy(out, legacySuiteIDs)
	return out
}

// LookupCipherSuite returns metadata for a 2-byte cipher suite ID, synthesizing a descriptive fallback if unknown.
func LookupCipherSuite(id uint16) (CipherSuiteInfo, bool) {
	if c, ok := cipherByID[id]; ok {
		return c, true
	}
	if IsGREASE(id) {
		name := fmt.Sprintf("TLS_GREASE_0x%04X", id)
		return CipherSuiteInfo{ID: id, IANAName: name, OpenSSLName: name, Kex: "GREASE"}, false
	}
	name := fmt.Sprintf("TLS_UNKNOWN_0x%04X", id)
	return CipherSuiteInfo{ID: id, IANAName: name, OpenSSLName: name, Kex: "UNKNOWN", Auth: "UNKNOWN", Enc: "UNKNOWN", MAC: "UNKNOWN"}, false
}

// LookupCipherByName resolves either an IANA name or an OpenSSL cipher name (case-insensitive).
func LookupCipherByName(name string) (CipherSuiteInfo, bool) {
	c, ok := cipherByName[strings.ToUpper(strings.TrimSpace(name))]
	return c, ok
}

// LookupSSLv2Cipher returns metadata for an SSLv2 24-bit cipher specification.
func LookupSSLv2Cipher(id uint32) (SSLv2CipherSpec, bool) {
	if s, ok := sslv2ByID[id]; ok {
		return s, true
	}
	name := fmt.Sprintf("SSL_CK_UNKNOWN_0x%06X", id)
	return SSLv2CipherSpec{ID: id, IANAName: name, OpenSSLName: name, Enc: "UNKNOWN", MAC: "UNKNOWN"}, false
}

// IsGREASE reports whether v is an RFC 8701 GREASE codepoint (0x?A?A where high and low nibbles match).
func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}
