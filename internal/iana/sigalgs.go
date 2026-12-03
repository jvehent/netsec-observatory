package iana

import "fmt"

// SigAlgInfo describes a TLS 1.2 SignatureAndHashAlgorithm or TLS 1.3 SignatureScheme (including PQC ML-DSA).
type SigAlgInfo struct {
	ID        uint16
	Name      string
	KeyFamily string // "RSA", "ECDSA", "EdDSA", "DSA", "PQC"
	Hash      string
	IsPQC     bool
	IsWeak    bool // MD5 or SHA-1
}

const (
	SigRSA_PKCS1_MD5           uint16 = 0x0101
	SigRSA_PKCS1_SHA1          uint16 = 0x0201
	SigDSA_SHA1                uint16 = 0x0202
	SigECDSA_SHA1              uint16 = 0x0203
	SigRSA_PKCS1_SHA224        uint16 = 0x0301
	SigDSA_SHA224              uint16 = 0x0302
	SigECDSA_SHA224            uint16 = 0x0303
	SigRSA_PKCS1_SHA256        uint16 = 0x0401
	SigDSA_SHA256              uint16 = 0x0402
	SigECDSA_Secp256r1_SHA256  uint16 = 0x0403
	SigRSA_PKCS1_SHA384        uint16 = 0x0501
	SigDSA_SHA384              uint16 = 0x0502
	SigECDSA_Secp384r1_SHA384  uint16 = 0x0503
	SigRSA_PKCS1_SHA512        uint16 = 0x0601
	SigDSA_SHA512              uint16 = 0x0602
	SigECDSA_Secp521r1_SHA512  uint16 = 0x0603
	SigRSA_PSS_RSAE_SHA256     uint16 = 0x0804
	SigRSA_PSS_RSAE_SHA384     uint16 = 0x0805
	SigRSA_PSS_RSAE_SHA512     uint16 = 0x0806
	SigEd25519                 uint16 = 0x0807
	SigEd448                   uint16 = 0x0808
	SigRSA_PSS_PSS_SHA256      uint16 = 0x0809
	SigRSA_PSS_PSS_SHA384      uint16 = 0x080A
	SigRSA_PSS_PSS_SHA512      uint16 = 0x080B
	SigECDSA_BrainpoolP256r1   uint16 = 0x081A
	SigECDSA_BrainpoolP384r1   uint16 = 0x081B
	SigECDSA_BrainpoolP512r1   uint16 = 0x081C
	SigMLDSA44                 uint16 = 0x0904 // IETF TLS ML-DSA (FIPS 204)
	SigMLDSA65                 uint16 = 0x0905
	SigMLDSA87                 uint16 = 0x0906
)

var sigAlgList = []SigAlgInfo{
	// Post-Quantum (FIPS 204 ML-DSA)
	{ID: SigMLDSA44, Name: "mldsa44", KeyFamily: "PQC", Hash: "SHAKE256", IsPQC: true},
	{ID: SigMLDSA65, Name: "mldsa65", KeyFamily: "PQC", Hash: "SHAKE256", IsPQC: true},
	{ID: SigMLDSA87, Name: "mldsa87", KeyFamily: "PQC", Hash: "SHAKE256", IsPQC: true},

	// Modern EdDSA & RSA-PSS & ECDSA
	{ID: SigEd25519, Name: "ed25519", KeyFamily: "EdDSA", Hash: "Intrinsic"},
	{ID: SigEd448, Name: "ed448", KeyFamily: "EdDSA", Hash: "Intrinsic"},
	{ID: SigECDSA_Secp256r1_SHA256, Name: "ecdsa_secp256r1_sha256", KeyFamily: "ECDSA", Hash: "SHA256"},
	{ID: SigECDSA_Secp384r1_SHA384, Name: "ecdsa_secp384r1_sha384", KeyFamily: "ECDSA", Hash: "SHA384"},
	{ID: SigECDSA_Secp521r1_SHA512, Name: "ecdsa_secp521r1_sha512", KeyFamily: "ECDSA", Hash: "SHA512"},
	{ID: SigRSA_PSS_RSAE_SHA256, Name: "rsa_pss_rsae_sha256", KeyFamily: "RSA", Hash: "SHA256"},
	{ID: SigRSA_PSS_RSAE_SHA384, Name: "rsa_pss_rsae_sha384", KeyFamily: "RSA", Hash: "SHA384"},
	{ID: SigRSA_PSS_RSAE_SHA512, Name: "rsa_pss_rsae_sha512", KeyFamily: "RSA", Hash: "SHA512"},
	{ID: SigRSA_PSS_PSS_SHA256, Name: "rsa_pss_pss_sha256", KeyFamily: "RSA", Hash: "SHA256"},
	{ID: SigRSA_PSS_PSS_SHA384, Name: "rsa_pss_pss_sha384", KeyFamily: "RSA", Hash: "SHA384"},
	{ID: SigRSA_PSS_PSS_SHA512, Name: "rsa_pss_pss_sha512", KeyFamily: "RSA", Hash: "SHA512"},
	{ID: SigRSA_PKCS1_SHA256, Name: "rsa_pkcs1_sha256", KeyFamily: "RSA", Hash: "SHA256"},
	{ID: SigRSA_PKCS1_SHA384, Name: "rsa_pkcs1_sha384", KeyFamily: "RSA", Hash: "SHA384"},
	{ID: SigRSA_PKCS1_SHA512, Name: "rsa_pkcs1_sha512", KeyFamily: "RSA", Hash: "SHA512"},
	{ID: SigECDSA_BrainpoolP256r1, Name: "ecdsa_brainpoolP256r1tls13_sha256", KeyFamily: "ECDSA", Hash: "SHA256"},
	{ID: SigECDSA_BrainpoolP384r1, Name: "ecdsa_brainpoolP384r1tls13_sha384", KeyFamily: "ECDSA", Hash: "SHA384"},
	{ID: SigECDSA_BrainpoolP512r1, Name: "ecdsa_brainpoolP512r1tls13_sha512", KeyFamily: "ECDSA", Hash: "SHA512"},

	// Legacy TLS 1.2 SHA-224 / DSA / SHA-1 / MD5
	{ID: SigECDSA_SHA224, Name: "ecdsa_sha224", KeyFamily: "ECDSA", Hash: "SHA224"},
	{ID: SigRSA_PKCS1_SHA224, Name: "rsa_pkcs1_sha224", KeyFamily: "RSA", Hash: "SHA224"},
	{ID: SigDSA_SHA256, Name: "dsa_sha256", KeyFamily: "DSA", Hash: "SHA256"},
	{ID: SigDSA_SHA384, Name: "dsa_sha384", KeyFamily: "DSA", Hash: "SHA384"},
	{ID: SigDSA_SHA512, Name: "dsa_sha512", KeyFamily: "DSA", Hash: "SHA512"},
	{ID: SigDSA_SHA224, Name: "dsa_sha224", KeyFamily: "DSA", Hash: "SHA224"},
	{ID: SigECDSA_SHA1, Name: "ecdsa_sha1", KeyFamily: "ECDSA", Hash: "SHA1", IsWeak: true},
	{ID: SigRSA_PKCS1_SHA1, Name: "rsa_pkcs1_sha1", KeyFamily: "RSA", Hash: "SHA1", IsWeak: true},
	{ID: SigDSA_SHA1, Name: "dsa_sha1", KeyFamily: "DSA", Hash: "SHA1", IsWeak: true},
	{ID: SigRSA_PKCS1_MD5, Name: "rsa_pkcs1_md5", KeyFamily: "RSA", Hash: "MD5", IsWeak: true},
}

var sigAlgByID map[uint16]SigAlgInfo

func init() {
	sigAlgByID = make(map[uint16]SigAlgInfo, len(sigAlgList))
	for _, s := range sigAlgList {
		sigAlgByID[s.ID] = s
	}
}

// DefaultBroadSignatureAlgorithms returns a comprehensive list of signature schemes for probing.
func DefaultBroadSignatureAlgorithms() []uint16 {
	out := make([]uint16, len(sigAlgList))
	for i, s := range sigAlgList {
		out[i] = s.ID
	}
	return out
}

// LookupSigAlg returns metadata for a 16-bit TLS signature scheme / SignatureAndHashAlgorithm.
func LookupSigAlg(id uint16) (SigAlgInfo, bool) {
	if s, ok := sigAlgByID[id]; ok {
		return s, true
	}
	name := fmt.Sprintf("unknown_sigalg_0x%04x", id)
	return SigAlgInfo{ID: id, Name: name, KeyFamily: "UNKNOWN", Hash: "UNKNOWN"}, false
}
