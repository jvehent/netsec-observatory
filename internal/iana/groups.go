package iana

import (
	"fmt"
	"math/big"
	"strings"
)

// GroupCategory classifies a TLS NamedGroup / Key Exchange Mechanism.
const (
	GroupCategoryPQCPure   = "pqc_pure"
	GroupCategoryPQCHybrid = "pqc_hybrid"
	GroupCategoryPQCDraft  = "pqc_draft"
	GroupCategoryECDHE     = "ecdhe"
	GroupCategoryFFDHE     = "ffdhe"
)

// GroupInfo describes an IANA TLS Supported Group (elliptic curve, finite-field DH group, or PQC KEM).
type GroupInfo struct {
	ID          uint16
	IANAName    string
	OpenSSLName string
	ShortPFS    string // e.g., "P-256", "X25519", "X25519MLKEM768"
	Category    string
	Bits        int
	IsPQC       bool
	IsHybrid    bool
	TLS13Only   bool
}

// DisplayName returns the OpenSSL/cipherscan-compatible curve name if set, or IANAName.
func (g GroupInfo) DisplayName() string {
	if g.OpenSSLName != "" {
		return g.OpenSSLName
	}
	return g.IANAName
}

const (
	GroupSecp256r1             uint16 = 0x0017 // 23
	GroupSecp384r1             uint16 = 0x0018 // 24
	GroupSecp521r1             uint16 = 0x0019 // 25
	GroupBrainpoolP256r1       uint16 = 0x001A // 26
	GroupBrainpoolP384r1       uint16 = 0x001B // 27
	GroupBrainpoolP512r1       uint16 = 0x001C // 28
	GroupX25519                uint16 = 0x001D // 29
	GroupX448                  uint16 = 0x001E // 30
	GroupBrainpoolP256r1TLS13  uint16 = 0x001F // 31 (RFC 8734)
	GroupBrainpoolP384r1TLS13  uint16 = 0x0020 // 32
	GroupBrainpoolP512r1TLS13  uint16 = 0x0021 // 33
	GroupCurveSM2              uint16 = 0x0029 // 41 (RFC 8998)
	GroupFFDHE2048             uint16 = 0x0100 // 256 (RFC 7919)
	GroupFFDHE3072             uint16 = 0x0101 // 257
	GroupFFDHE4096             uint16 = 0x0102 // 258
	GroupFFDHE6144             uint16 = 0x0103 // 259
	GroupFFDHE8192             uint16 = 0x0104 // 260
	GroupMLKEM512              uint16 = 0x0200 // 512 (FIPS 203 / draft-connolly-tls-mlkem-key-agreement)
	GroupMLKEM768              uint16 = 0x0201 // 513
	GroupMLKEM1024             uint16 = 0x0202 // 514
	GroupSecP256r1MLKEM768     uint16 = 0x11EB // 4587 (draft-ietf-tls-ecdhe-mlkem)
	GroupX25519MLKEM768        uint16 = 0x11EC // 4588
	GroupSecP384r1MLKEM1024    uint16 = 0x11ED // 4589
	GroupX25519Kyber768Draft00 uint16 = 0x6399 // 25497 (Legacy pre-FIPS-203 Kyber draft)
	GroupSecP256r1Kyber768     uint16 = 0x639A // 25498
)

var groupList = []GroupInfo{
	// Classical binary / Koblitz / NIST / SECG curves (1..25) — includes all 29 cipherscan curves
	{ID: 0x0001, IANAName: "sect163k1", OpenSSLName: "sect163k1", ShortPFS: "K-163", Category: GroupCategoryECDHE, Bits: 163},
	{ID: 0x0002, IANAName: "sect163r1", OpenSSLName: "sect163r1", ShortPFS: "sect163r1", Category: GroupCategoryECDHE, Bits: 163},
	{ID: 0x0003, IANAName: "sect163r2", OpenSSLName: "sect163r2", ShortPFS: "B-163", Category: GroupCategoryECDHE, Bits: 163},
	{ID: 0x0004, IANAName: "sect193r1", OpenSSLName: "sect193r1", ShortPFS: "sect193r1", Category: GroupCategoryECDHE, Bits: 193},
	{ID: 0x0005, IANAName: "sect193r2", OpenSSLName: "sect193r2", ShortPFS: "sect193r2", Category: GroupCategoryECDHE, Bits: 193},
	{ID: 0x0006, IANAName: "sect233k1", OpenSSLName: "sect233k1", ShortPFS: "K-233", Category: GroupCategoryECDHE, Bits: 233},
	{ID: 0x0007, IANAName: "sect233r1", OpenSSLName: "sect233r1", ShortPFS: "B-233", Category: GroupCategoryECDHE, Bits: 233},
	{ID: 0x0008, IANAName: "sect239k1", OpenSSLName: "sect239k1", ShortPFS: "sect239k1", Category: GroupCategoryECDHE, Bits: 239},
	{ID: 0x0009, IANAName: "sect283k1", OpenSSLName: "sect283k1", ShortPFS: "K-283", Category: GroupCategoryECDHE, Bits: 283},
	{ID: 0x000A, IANAName: "sect283r1", OpenSSLName: "sect283r1", ShortPFS: "B-283", Category: GroupCategoryECDHE, Bits: 283},
	{ID: 0x000B, IANAName: "sect409k1", OpenSSLName: "sect409k1", ShortPFS: "K-409", Category: GroupCategoryECDHE, Bits: 409},
	{ID: 0x000C, IANAName: "sect409r1", OpenSSLName: "sect409r1", ShortPFS: "B-409", Category: GroupCategoryECDHE, Bits: 409},
	{ID: 0x000D, IANAName: "sect571k1", OpenSSLName: "sect571k1", ShortPFS: "K-571", Category: GroupCategoryECDHE, Bits: 571},
	{ID: 0x000E, IANAName: "sect571r1", OpenSSLName: "sect571r1", ShortPFS: "B-571", Category: GroupCategoryECDHE, Bits: 571},
	{ID: 0x000F, IANAName: "secp160k1", OpenSSLName: "secp160k1", ShortPFS: "secp160k1", Category: GroupCategoryECDHE, Bits: 160},
	{ID: 0x0010, IANAName: "secp160r1", OpenSSLName: "secp160r1", ShortPFS: "secp160r1", Category: GroupCategoryECDHE, Bits: 160},
	{ID: 0x0011, IANAName: "secp160r2", OpenSSLName: "secp160r2", ShortPFS: "secp160r2", Category: GroupCategoryECDHE, Bits: 160},
	{ID: 0x0012, IANAName: "secp192k1", OpenSSLName: "secp192k1", ShortPFS: "secp192k1", Category: GroupCategoryECDHE, Bits: 192},
	{ID: 0x0013, IANAName: "secp192r1", OpenSSLName: "prime192v1", ShortPFS: "P-192", Category: GroupCategoryECDHE, Bits: 192},
	{ID: 0x0014, IANAName: "secp224k1", OpenSSLName: "secp224k1", ShortPFS: "secp224k1", Category: GroupCategoryECDHE, Bits: 224},
	{ID: 0x0015, IANAName: "secp224r1", OpenSSLName: "secp224r1", ShortPFS: "P-224", Category: GroupCategoryECDHE, Bits: 224},
	{ID: 0x0016, IANAName: "secp256k1", OpenSSLName: "secp256k1", ShortPFS: "secp256k1", Category: GroupCategoryECDHE, Bits: 256},
	{ID: GroupSecp256r1, IANAName: "secp256r1", OpenSSLName: "prime256v1", ShortPFS: "P-256", Category: GroupCategoryECDHE, Bits: 256},
	{ID: GroupSecp384r1, IANAName: "secp384r1", OpenSSLName: "secp384r1", ShortPFS: "P-384", Category: GroupCategoryECDHE, Bits: 384},
	{ID: GroupSecp521r1, IANAName: "secp521r1", OpenSSLName: "secp521r1", ShortPFS: "P-521", Category: GroupCategoryECDHE, Bits: 521},

	// Brainpool & Montgomery & SM2 curves
	{ID: GroupBrainpoolP256r1, IANAName: "brainpoolP256r1", OpenSSLName: "brainpoolP256r1", ShortPFS: "brainpoolP256r1", Category: GroupCategoryECDHE, Bits: 256},
	{ID: GroupBrainpoolP384r1, IANAName: "brainpoolP384r1", OpenSSLName: "brainpoolP384r1", ShortPFS: "brainpoolP384r1", Category: GroupCategoryECDHE, Bits: 384},
	{ID: GroupBrainpoolP512r1, IANAName: "brainpoolP512r1", OpenSSLName: "brainpoolP512r1", ShortPFS: "brainpoolP512r1", Category: GroupCategoryECDHE, Bits: 512},
	{ID: GroupX25519, IANAName: "x25519", OpenSSLName: "X25519", ShortPFS: "X25519", Category: GroupCategoryECDHE, Bits: 253},
	{ID: GroupX448, IANAName: "x448", OpenSSLName: "X448", ShortPFS: "X448", Category: GroupCategoryECDHE, Bits: 448},
	{ID: GroupBrainpoolP256r1TLS13, IANAName: "brainpoolP256r1tls13", OpenSSLName: "brainpoolP256r1tls13", ShortPFS: "brainpoolP256r1tls13", Category: GroupCategoryECDHE, Bits: 256, TLS13Only: true},
	{ID: GroupBrainpoolP384r1TLS13, IANAName: "brainpoolP384r1tls13", OpenSSLName: "brainpoolP384r1tls13", ShortPFS: "brainpoolP384r1tls13", Category: GroupCategoryECDHE, Bits: 384, TLS13Only: true},
	{ID: GroupBrainpoolP512r1TLS13, IANAName: "brainpoolP512r1tls13", OpenSSLName: "brainpoolP512r1tls13", ShortPFS: "brainpoolP512r1tls13", Category: GroupCategoryECDHE, Bits: 512, TLS13Only: true},
	{ID: GroupCurveSM2, IANAName: "curveSM2", OpenSSLName: "SM2", ShortPFS: "SM2", Category: GroupCategoryECDHE, Bits: 256, TLS13Only: true},

	// RFC 7919 Negotiated Finite-Field Diffie-Hellman (FFDHE)
	{ID: GroupFFDHE2048, IANAName: "ffdhe2048", OpenSSLName: "ffdhe2048", ShortPFS: "ffdhe2048", Category: GroupCategoryFFDHE, Bits: 2048},
	{ID: GroupFFDHE3072, IANAName: "ffdhe3072", OpenSSLName: "ffdhe3072", ShortPFS: "ffdhe3072", Category: GroupCategoryFFDHE, Bits: 3072},
	{ID: GroupFFDHE4096, IANAName: "ffdhe4096", OpenSSLName: "ffdhe4096", ShortPFS: "ffdhe4096", Category: GroupCategoryFFDHE, Bits: 4096},
	{ID: GroupFFDHE6144, IANAName: "ffdhe6144", OpenSSLName: "ffdhe6144", ShortPFS: "ffdhe6144", Category: GroupCategoryFFDHE, Bits: 6144},
	{ID: GroupFFDHE8192, IANAName: "ffdhe8192", OpenSSLName: "ffdhe8192", ShortPFS: "ffdhe8192", Category: GroupCategoryFFDHE, Bits: 8192},

	// Post-Quantum Pure ML-KEM (FIPS 203)
	{ID: GroupMLKEM512, IANAName: "MLKEM512", OpenSSLName: "MLKEM512", ShortPFS: "MLKEM512", Category: GroupCategoryPQCPure, Bits: 128, IsPQC: true, TLS13Only: true},
	{ID: GroupMLKEM768, IANAName: "MLKEM768", OpenSSLName: "MLKEM768", ShortPFS: "MLKEM768", Category: GroupCategoryPQCPure, Bits: 192, IsPQC: true, TLS13Only: true},
	{ID: GroupMLKEM1024, IANAName: "MLKEM1024", OpenSSLName: "MLKEM1024", ShortPFS: "MLKEM1024", Category: GroupCategoryPQCPure, Bits: 256, IsPQC: true, TLS13Only: true},

	// Post-Quantum Hybrid ECDHE + ML-KEM (IETF standardized codepoints)
	{ID: GroupSecP256r1MLKEM768, IANAName: "SecP256r1MLKEM768", OpenSSLName: "SecP256r1MLKEM768", ShortPFS: "SecP256r1MLKEM768", Category: GroupCategoryPQCHybrid, Bits: 192, IsPQC: true, IsHybrid: true, TLS13Only: true},
	{ID: GroupX25519MLKEM768, IANAName: "X25519MLKEM768", OpenSSLName: "X25519MLKEM768", ShortPFS: "X25519MLKEM768", Category: GroupCategoryPQCHybrid, Bits: 192, IsPQC: true, IsHybrid: true, TLS13Only: true},
	{ID: GroupSecP384r1MLKEM1024, IANAName: "SecP384r1MLKEM1024", OpenSSLName: "SecP384r1MLKEM1024", ShortPFS: "SecP384r1MLKEM1024", Category: GroupCategoryPQCHybrid, Bits: 256, IsPQC: true, IsHybrid: true, TLS13Only: true},

	// Pre-FIPS-203 Legacy Kyber Drafts
	{ID: GroupX25519Kyber768Draft00, IANAName: "X25519Kyber768Draft00", OpenSSLName: "X25519Kyber768Draft00", ShortPFS: "X25519Kyber768Draft00", Category: GroupCategoryPQCDraft, Bits: 192, IsPQC: true, IsHybrid: true, TLS13Only: true},
	{ID: GroupSecP256r1Kyber768, IANAName: "SecP256r1Kyber768Draft00", OpenSSLName: "SecP256r1Kyber768Draft00", ShortPFS: "SecP256r1Kyber768Draft00", Category: GroupCategoryPQCDraft, Bits: 192, IsPQC: true, IsHybrid: true, TLS13Only: true},
}

var (
	groupByID   map[uint16]GroupInfo
	groupByName map[string]GroupInfo
)

func init() {
	groupByID = make(map[uint16]GroupInfo, len(groupList))
	groupByName = make(map[string]GroupInfo, len(groupList)*3)
	for _, g := range groupList {
		groupByID[g.ID] = g
		groupByName[strings.ToUpper(g.IANAName)] = g
		if g.OpenSSLName != "" {
			groupByName[strings.ToUpper(g.OpenSSLName)] = g
		}
		if g.ShortPFS != "" {
			groupByName[strings.ToUpper(g.ShortPFS)] = g
		}
	}
}

// AllGroups returns all registered TLS NamedGroups and KEMs.
func AllGroups() []GroupInfo {
	out := make([]GroupInfo, len(groupList))
	copy(out, groupList)
	return out
}

// TLS12EllipticCurveIDs returns all classical elliptic curve IDs valid in TLS 1.0–1.2 supported_groups.
func TLS12EllipticCurveIDs() []uint16 {
	var ids []uint16
	for _, g := range groupList {
		if g.Category == GroupCategoryECDHE && !g.TLS13Only {
			ids = append(ids, g.ID)
		}
	}
	return ids
}

// DefaultBroadSupportedGroups returns a widely compatible supported_groups list for general probing.
func DefaultBroadSupportedGroups() []uint16 {
	return []uint16{
		GroupX25519MLKEM768,
		GroupSecP256r1MLKEM768,
		GroupSecP384r1MLKEM1024,
		GroupX25519,
		GroupSecp256r1,
		GroupSecp384r1,
		GroupSecp521r1,
		GroupX448,
		GroupFFDHE2048,
		GroupFFDHE3072,
		GroupFFDHE4096,
	}
}

// LookupGroup resolves a 16-bit NamedGroup / KEM ID.
func LookupGroup(id uint16) (GroupInfo, bool) {
	if g, ok := groupByID[id]; ok {
		return g, true
	}
	name := fmt.Sprintf("unknown_group_0x%04x", id)
	return GroupInfo{ID: id, IANAName: name, OpenSSLName: name, ShortPFS: name, Category: "unknown"}, false
}

// KnownDHPrimes maps big-endian hex prefixes+lengths of well-known standard DH primes (Oakley, RFC 3526, RFC 7919)
// so weak or shared primes (e.g., Oakley Group 1 768b, Oakley Group 2 1024b) are identified automatically.
func IdentifyKnownDHPrime(p *big.Int) string {
	if p == nil {
		return ""
	}
	bits := p.BitLen()
	b := p.Bytes()
	if len(b) < 16 {
		return ""
	}
	prefix := fmt.Sprintf("%x", b[:8])
	suffix := fmt.Sprintf("%x", b[len(b)-8:])
	switch {
	case bits == 768 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		return "Oakley-Group-1-768 (RFC 2409)"
	case bits == 1024 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		return "Oakley-Group-2-1024 (RFC 2409)"
	case bits == 1536 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		return "MODP-1536-Group-5 (RFC 3526)"
	case bits == 2048 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		// Distinguish RFC 3526 Group 14 vs RFC 7919 ffdhe2048 via bytes 8..16
		mid := fmt.Sprintf("%x", b[8:16])
		if mid == "c90fdaa22168c234" {
			return "MODP-2048-Group-14 (RFC 3526)"
		}
		if mid == "adf85458a2bb4a9a" {
			return "ffdhe2048 (RFC 7919)"
		}
	case bits == 3072 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		mid := fmt.Sprintf("%x", b[8:16])
		if mid == "c90fdaa22168c234" {
			return "MODP-3072-Group-15 (RFC 3526)"
		}
		if mid == "adf85458a2bb4a9a" {
			return "ffdhe3072 (RFC 7919)"
		}
	case bits == 4096 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		mid := fmt.Sprintf("%x", b[8:16])
		if mid == "c90fdaa22168c234" {
			return "MODP-4096-Group-16 (RFC 3526)"
		}
		if mid == "adf85458a2bb4a9a" {
			return "ffdhe4096 (RFC 7919)"
		}
	case bits == 6144 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		mid := fmt.Sprintf("%x", b[8:16])
		if mid == "c90fdaa22168c234" {
			return "MODP-6144-Group-17 (RFC 3526)"
		}
		if mid == "adf85458a2bb4a9a" {
			return "ffdhe6144 (RFC 7919)"
		}
	case bits == 8192 && prefix == "ffffffffffffffff" && suffix == "ffffffffffffffff":
		mid := fmt.Sprintf("%x", b[8:16])
		if mid == "c90fdaa22168c234" {
			return "MODP-8192-Group-18 (RFC 3526)"
		}
		if mid == "adf85458a2bb4a9a" {
			return "ffdhe8192 (RFC 7919)"
		}
	}
	return ""
}
