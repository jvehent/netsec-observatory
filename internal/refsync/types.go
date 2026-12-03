package refsync

import (
	"crypto"
	"crypto/x509"
	"time"
)

// ChromeConstraint represents a single version/SCT/DNS constraint block on a Chrome Root Store anchor.
type ChromeConstraint struct {
	SCTNotAfter         *time.Time
	SCTAllAfter         *time.Time
	PermittedDNSNames   []string
	MinChromeVersion    string
	MaxVersionExclusive string
}

// ChromeRootAnchor describes a root (or constrained intermediate) anchor in the Chrome Root Store.
type ChromeRootAnchor struct {
	SHA256Hex                string
	CRSRootID                int
	SubjectDN                string
	CertDER                  []byte
	Cert                     *x509.Certificate
	EVPolicyOIDs             []string
	TrustAnchorID            string
	TLSTrustAnchor           bool
	EnforceAnchorExpiry      bool
	EnforceAnchorConstraints bool
	Constraints              []ChromeConstraint
}

// EffectiveSCTNotAfter returns the active sct_not_after timestamp on a Chrome root anchor, if constrained
// for current Chrome versions (i.e., blocks without max_version_exclusive, or unconditional blocks).
func (a ChromeRootAnchor) EffectiveSCTNotAfter() *time.Time {
	for _, c := range a.Constraints {
		if c.MaxVersionExclusive == "" && c.SCTNotAfter != nil {
			return c.SCTNotAfter
		}
	}
	return nil
}

// FirefoxRootAnchor describes a certificate entry from Mozilla NSS certdata.txt.
type FirefoxRootAnchor struct {
	SHA256Hex           string
	SHA1Hex             string
	Label               string
	SubjectDN           string
	CertDER             []byte
	Cert                *x509.Certificate
	ServerAuthTrust     string // "TRUSTED_DELEGATOR", "NOT_TRUSTED", "MUST_VERIFY_TRUST"
	ServerDistrustAfter *time.Time
}

// IsTrustedForTLS reports whether NSS trusts this root as a TLS server-auth delegator (prior to distrust date checks).
func (a FirefoxRootAnchor) IsTrustedForTLS() bool {
	return a.ServerAuthTrust == "CKT_NSS_TRUSTED_DELEGATOR"
}

// CTLogInfo holds metadata and the decoded SPKI public key for a Certificate Transparency log.
type CTLogInfo struct {
	LogIDRaw       [32]byte
	LogIDHex       string
	LogIDBase64    string
	Name           string
	Description    string
	Operator       string
	URL            string
	IsTiled        bool
	PublicKeyDER   []byte
	PublicKey      crypto.PublicKey
	State          string // "usable", "qualified", "readonly", "retired", "rejected", "pending"
	StateTimestamp time.Time
}

// OneCRLRecord represents a revoked intermediate or end-entity entry from Mozilla Remote Settings OneCRL.
type OneCRLRecord struct {
	IssuerDNBase64 string
	SerialBytesHex string
	PubKeyHashB64  string
	SubjectDN      string
}

// StaticPinSet holds SPKI pin-sha256 base64 hashes pinned for a domain in browser static pin tables.
type StaticPinSet struct {
	Name              string
	IncludeSubdomains bool
	GoodPinsB64       []string
}

// HSTSPreloadEntry represents a Chromium HSTS Preload list entry.
type HSTSPreloadEntry struct {
	Domain            string
	ForceHTTPS        bool
	IncludeSubdomains bool
	PinSetName        string
}

// Bundle aggregates all parsed Chrome, Firefox, CT, CCADB, OneCRL, and HSTS reference datasets.
type Bundle struct {
	ChromeVersionMajor int
	CTLogListVersion   string
	CTLogListTimestamp time.Time

	ChromeRoots       map[string]ChromeRootAnchor  // lowercase sha256 hex -> anchor
	ChromeBySubjKeyID map[string][]string          // hex SKI -> []sha256 hex
	ChromeBySubject   map[string][]string          // raw subject hex -> []sha256 hex

	FirefoxRoots       map[string]FirefoxRootAnchor // lowercase sha256 hex -> anchor
	FirefoxBySubjKeyID map[string][]string          // hex SKI -> []sha256 hex
	FirefoxBySubject   map[string][]string          // raw subject hex -> []sha256 hex

	// CCADBPreloadedIntermediates maps hex(RawSubject) -> DER intermediate certificates
	// used by Firefox Remote Settings intermediate preloading.
	CCADBIntermediatesBySubject map[string][][]byte

	CTLogsByHex map[string]CTLogInfo // lowercase 32-byte LogID hex -> CTLogInfo

	OneCRLByPubKeyHash map[string]bool // base64 SPKI SHA-256 -> revoked
	OneCRLByIssuerSer  map[string]bool // hex(rawIssuer)+":"+hex(serialBytes) -> revoked

	ChromeStaticPins  map[string]StaticPinSet // domain -> StaticPinSet
	FirefoxStaticPins map[string]StaticPinSet // domain -> StaticPinSet
	HSTSPreload       map[string]HSTSPreloadEntry
}

// NewEmptyBundle allocates an initialized empty Bundle.
func NewEmptyBundle() *Bundle {
	return &Bundle{
		ChromeRoots:                 make(map[string]ChromeRootAnchor),
		ChromeBySubjKeyID:           make(map[string][]string),
		ChromeBySubject:             make(map[string][]string),
		FirefoxRoots:                make(map[string]FirefoxRootAnchor),
		FirefoxBySubjKeyID:          make(map[string][]string),
		FirefoxBySubject:            make(map[string][]string),
		CCADBIntermediatesBySubject: make(map[string][][]byte),
		CTLogsByHex:                 make(map[string]CTLogInfo),
		OneCRLByPubKeyHash:          make(map[string]bool),
		OneCRLByIssuerSer:           make(map[string]bool),
		ChromeStaticPins:            make(map[string]StaticPinSet),
		FirefoxStaticPins:           make(map[string]StaticPinSet),
		HSTSPreload:                 make(map[string]HSTSPreloadEntry),
	}
}

// RegisterCCADBIntermediate indexes an intermediate CA DER certificate for Firefox preload path-building.
func (b *Bundle) RegisterCCADBIntermediate(der []byte) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	subjKey := hexKey(cert.RawSubject)
	b.CCADBIntermediatesBySubject[subjKey] = append(b.CCADBIntermediatesBySubject[subjKey], append([]byte(nil), der...))
	return nil
}
