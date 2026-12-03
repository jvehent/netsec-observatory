package iana

import "fmt"

// TLS Extension Type IDs (IANA Transport Layer Security ExtensionType Values).
const (
	ExtServerName                  uint16 = 0x0000 // 0
	ExtMaxFragmentLength           uint16 = 0x0001 // 1
	ExtStatusRequest               uint16 = 0x0005 // 5 (OCSP stapling)
	ExtSupportedGroups             uint16 = 0x000A // 10
	ExtECPointFormats              uint16 = 0x000B // 11
	ExtSignatureAlgorithms         uint16 = 0x000D // 13
	ExtALPN                        uint16 = 0x0010 // 16
	ExtStatusRequestV2             uint16 = 0x0011 // 17
	ExtSignedCertificateTimestamp  uint16 = 0x0012 // 18 (RFC 6962 CT)
	ExtPadding                     uint16 = 0x0015 // 21 (RFC 7685 — used for large ClientHello intolerance probing)
	ExtEncryptThenMAC              uint16 = 0x0016 // 22
	ExtExtendedMasterSecret        uint16 = 0x0017 // 23
	ExtCompressCertificate         uint16 = 0x001B // 27 (RFC 8879)
	ExtRecordSizeLimit             uint16 = 0x001C // 28
	ExtSessionTicket               uint16 = 0x0023 // 35
	ExtPreSharedKey                uint16 = 0x0029 // 41
	ExtEarlyData                   uint16 = 0x002A // 42
	ExtSupportedVersions           uint16 = 0x002B // 43
	ExtCookie                      uint16 = 0x002C // 44
	ExtPSKKeyExchangeModes         uint16 = 0x002D // 45
	ExtCertificateAuthorities      uint16 = 0x002F // 47
	ExtPostHandshakeAuth           uint16 = 0x0031 // 49
	ExtSignatureAlgorithmsCert     uint16 = 0x0032 // 50
	ExtKeyShare                    uint16 = 0x0033 // 51
	ExtTrustAnchors                uint16 = 0x003D // 61 (TAI / MTC negotiation)
	ExtNextProtocolNegotiation     uint16 = 0x3374 // 13172 (Legacy NPN)
	ExtApplicationSettings         uint16 = 0x4469 // ALPS
	ExtEncryptedClientHello        uint16 = 0xFE0D // ECH
	ExtRenegotiationInfo           uint16 = 0xFF01 // 65281 (RFC 5746)
)

// TLS Record Content Types.
const (
	RecordTypeChangeCipherSpec uint8 = 20
	RecordTypeAlert            uint8 = 21
	RecordTypeHandshake        uint8 = 22
	RecordTypeApplicationData  uint8 = 23
)

// TLS Handshake Message Types.
const (
	HandshakeTypeClientHello        uint8 = 1
	HandshakeTypeServerHello        uint8 = 2
	HandshakeTypeNewSessionTicket   uint8 = 4
	HandshakeTypeHelloRetryRequest  uint8 = 6 // Historical; RFC 8446 uses ServerHello with special random
	HandshakeTypeEncryptedExt       uint8 = 8
	HandshakeTypeCertificate        uint8 = 11
	HandshakeTypeServerKeyExchange  uint8 = 12
	HandshakeTypeCertificateRequest uint8 = 13
	HandshakeTypeServerHelloDone    uint8 = 14
	HandshakeTypeCertificateVerify  uint8 = 15
	HandshakeTypeClientKeyExchange  uint8 = 16
	HandshakeTypeFinished           uint8 = 20
	HandshakeTypeCertificateStatus  uint8 = 22
)

// TLS Alert Levels and Descriptions.
const (
	AlertLevelWarning uint8 = 1
	AlertLevelFatal   uint8 = 2

	AlertCloseNotify            uint8 = 0
	AlertUnexpectedMessage      uint8 = 10
	AlertBadRecordMAC           uint8 = 20
	AlertHandshakeFailure       uint8 = 40
	AlertBadCertificate         uint8 = 42
	AlertIllegalParameter       uint8 = 47
	AlertDecodeError            uint8 = 50
	AlertProtocolVersion        uint8 = 70
	AlertInsufficientSecurity   uint8 = 71
	AlertInternalError          uint8 = 80
	AlertInappropriateFallback  uint8 = 86
	AlertMissingExtension       uint8 = 109
	AlertUnsupportedExtension   uint8 = 110
	AlertUnrecognizedName       uint8 = 112
	AlertNoApplicationProtocol  uint8 = 120
)

// AlertDescriptionName returns a human-readable string for a TLS alert code.
func AlertDescriptionName(code uint8) string {
	switch code {
	case AlertCloseNotify:
		return "close_notify"
	case AlertUnexpectedMessage:
		return "unexpected_message"
	case AlertBadRecordMAC:
		return "bad_record_mac"
	case AlertHandshakeFailure:
		return "handshake_failure"
	case AlertBadCertificate:
		return "bad_certificate"
	case AlertIllegalParameter:
		return "illegal_parameter"
	case AlertDecodeError:
		return "decode_error"
	case AlertProtocolVersion:
		return "protocol_version"
	case AlertInsufficientSecurity:
		return "insufficient_security"
	case AlertInternalError:
		return "internal_error"
	case AlertInappropriateFallback:
		return "inappropriate_fallback"
	case AlertMissingExtension:
		return "missing_extension"
	case AlertUnsupportedExtension:
		return "unsupported_extension"
	case AlertUnrecognizedName:
		return "unrecognized_name"
	case AlertNoApplicationProtocol:
		return "no_application_protocol"
	default:
		return fmt.Sprintf("alert_%d", code)
	}
}
