package tlsprobe

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
)

// RFC 8446 Section 4.1.3 SHA-256("HelloRetryRequest") magic ServerHello.random value.
var helloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ClientHelloSpec configures a raw wire-level SSLv3–TLS 1.3 ClientHello message.
type ClientHelloSpec struct {
	RecordVersion        model.ProtocolVersion
	ClientVersion        model.ProtocolVersion
	CipherSuites         []uint16
	CompressionMethods   []uint8
	SNI                  string
	IncludeEmptySession  bool
	SupportedVersions    []model.ProtocolVersion
	SupportedGroups      []uint16
	SendECPointFormats   bool
	SignatureAlgorithms  []uint16
	IncludeKeyShareExt   bool // Send key_share extension even if KeyShares is empty (triggers HRR per RFC 8446 4.2.8)
	KeyShares            []KeyShareEntry
	ALPNProtocols        []string
	RequestOCSPStaple    bool
	RequestSCT           bool
	SendRenegotiationExt bool
	SendSessionTicketExt bool
	SendEMSExt           bool
	PadToHandshakeBytes  int // Pads Handshake ClientHello message to at least N bytes via RFC 7685 extension 0x0015
	OmitAllExtensions    bool
}

// ServerFlight holds all parsed cleartext records/messages received in response to a ClientHello.
type ServerFlight struct {
	GotServerHello        bool
	LegacyServerVersion   model.ProtocolVersion
	EffectiveVersion      model.ProtocolVersion
	IsHelloRetryRequest   bool
	ServerRandom          [32]byte
	CipherSuite           uint16
	CompressionMethod     uint8
	SelectedGroup         uint16 // From TLS 1.3 ServerHello/HRR key_share OR TLS 1.2 ECDHE ServerKeyExchange
	ServerSigScheme       uint16 // From TLS 1.2 ServerKeyExchange SignatureAndHashAlgorithm
	DHE                   *model.DHEParams
	ALPNSelected          string
	RenegotiationExtSeen  bool
	StatusRequestExtSeen  bool
	OCSPStaple            []byte
	SCTExtension          []byte
	SessionTicketExtSeen  bool
	SessionTicketHintSec  *uint32
	RawCertWireMsg        []byte
	CertsDER              [][]byte
	SawServerHelloDone    bool
	AlertReceived         bool
	AlertLevel            uint8
	AlertDescription      uint8
}

// BuildClientHelloRecord serializes a complete TLS record containing a ClientHello handshake message.
func BuildClientHelloRecord(spec ClientHelloSpec) ([]byte, error) {
	if len(spec.CipherSuites) == 0 {
		return nil, errors.New("tlsprobe: ClientHello requires at least one cipher suite")
	}
	recVer := spec.RecordVersion
	if recVer == 0 {
		if spec.ClientVersion == model.VersionSSL30 {
			recVer = model.VersionSSL30
		} else {
			recVer = model.VersionTLS10
		}
	}
	cliVer := spec.ClientVersion
	if cliVer == 0 {
		cliVer = model.VersionTLS12
	}

	var randomBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, randomBytes[:]); err != nil {
		return nil, err
	}

	var sessionID []byte
	if !spec.IncludeEmptySession && len(spec.SupportedVersions) > 0 {
		// TLS 1.3 middlebox compatibility mode uses a 32-byte random legacy_session_id.
		sessionID = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, sessionID); err != nil {
			return nil, err
		}
	}

	compMethods := spec.CompressionMethods
	if len(compMethods) == 0 {
		compMethods = []uint8{0x00}
	}

	var body bytes.Buffer
	// client_version (2) + random (32)
	writeUint16(&body, uint16(cliVer))
	body.Write(randomBytes[:])

	// legacy_session_id
	body.WriteByte(uint8(len(sessionID)))
	body.Write(sessionID)

	// cipher_suites
	writeUint16(&body, uint16(len(spec.CipherSuites)*2))
	for _, cs := range spec.CipherSuites {
		writeUint16(&body, cs)
	}

	// legacy_compression_methods
	body.WriteByte(uint8(len(compMethods)))
	body.Write(compMethods)

	// Extensions (omitted only when explicitly requested or pure bare SSLv3 fallback)
	if !spec.OmitAllExtensions {
		var exts bytes.Buffer

		if spec.SNI != "" && net.ParseIP(spec.SNI) == nil {
			sniBytes := []byte(spec.SNI)
			var sniExt bytes.Buffer
			writeUint16(&sniExt, uint16(3+len(sniBytes))) // server_name_list length
			sniExt.WriteByte(0x00)                        // host_name (0)
			writeUint16(&sniExt, uint16(len(sniBytes)))
			sniExt.Write(sniBytes)
			writeExtension(&exts, iana.ExtServerName, sniExt.Bytes())
		}

		if spec.SendEMSExt {
			writeExtension(&exts, iana.ExtExtendedMasterSecret, nil)
		}

		if spec.SendRenegotiationExt {
			// Empty renegotiated_connection vector (1 byte 0x00)
			writeExtension(&exts, iana.ExtRenegotiationInfo, []byte{0x00})
		}

		if len(spec.SupportedGroups) > 0 {
			var sg bytes.Buffer
			writeUint16(&sg, uint16(len(spec.SupportedGroups)*2))
			for _, g := range spec.SupportedGroups {
				writeUint16(&sg, g)
			}
			writeExtension(&exts, iana.ExtSupportedGroups, sg.Bytes())
		}

		if spec.SendECPointFormats {
			// uncompressed (0), ansiX962_compressed_prime (1), ansiX962_compressed_char2 (2)
			writeExtension(&exts, iana.ExtECPointFormats, []byte{0x03, 0x00, 0x01, 0x02})
		}

		if spec.SendSessionTicketExt {
			writeExtension(&exts, iana.ExtSessionTicket, nil)
		}

		if len(spec.ALPNProtocols) > 0 {
			var list bytes.Buffer
			for _, p := range spec.ALPNProtocols {
				if len(p) == 0 || len(p) > 255 {
					continue
				}
				list.WriteByte(uint8(len(p)))
				list.WriteString(p)
			}
			var alpn bytes.Buffer
			writeUint16(&alpn, uint16(list.Len()))
			alpn.Write(list.Bytes())
			writeExtension(&exts, iana.ExtALPN, alpn.Bytes())
		}

		if spec.RequestOCSPStaple {
			// status_type = ocsp(1), responder_id_list = empty(0x0000), request_extensions = empty(0x0000)
			writeExtension(&exts, iana.ExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00})
		}

		if spec.RequestSCT {
			writeExtension(&exts, iana.ExtSignedCertificateTimestamp, nil)
		}

		if len(spec.SignatureAlgorithms) > 0 {
			var sa bytes.Buffer
			writeUint16(&sa, uint16(len(spec.SignatureAlgorithms)*2))
			for _, s := range spec.SignatureAlgorithms {
				writeUint16(&sa, s)
			}
			writeExtension(&exts, iana.ExtSignatureAlgorithms, sa.Bytes())
		}

		if len(spec.SupportedVersions) > 0 {
			var sv bytes.Buffer
			sv.WriteByte(uint8(len(spec.SupportedVersions) * 2))
			for _, v := range spec.SupportedVersions {
				writeUint16(&sv, uint16(v))
			}
			writeExtension(&exts, iana.ExtSupportedVersions, sv.Bytes())
			// TLS 1.3 clients offering tickets also include psk_key_exchange_modes (psk_dhe_ke = 1)
			writeExtension(&exts, iana.ExtPSKKeyExchangeModes, []byte{0x01, 0x01})
		}

		if spec.IncludeKeyShareExt || len(spec.KeyShares) > 0 {
			var ksList bytes.Buffer
			for _, ks := range spec.KeyShares {
				writeUint16(&ksList, ks.Group)
				writeUint16(&ksList, uint16(len(ks.Data)))
				ksList.Write(ks.Data)
			}
			var ksExt bytes.Buffer
			writeUint16(&ksExt, uint16(ksList.Len()))
			ksExt.Write(ksList.Bytes())
			writeExtension(&exts, iana.ExtKeyShare, ksExt.Bytes())
		}

		// Optional RFC 7685 padding extension (for >512-byte large ClientHello intolerance testing)
		if spec.PadToHandshakeBytes > 0 {
			// Total handshake message length = 4 (handshake header) + body.Len() + 2 (exts len) + exts.Len()
			curHandshakeLen := 4 + body.Len() + 2 + exts.Len()
			if curHandshakeLen < spec.PadToHandshakeBytes {
				needed := spec.PadToHandshakeBytes - curHandshakeLen
				padPayloadLen := 0
				if needed > 4 {
					padPayloadLen = needed - 4
				}
				writeExtension(&exts, iana.ExtPadding, make([]byte, padPayloadLen))
			}
		}

		if exts.Len() > 0 {
			writeUint16(&body, uint16(exts.Len()))
			body.Write(exts.Bytes())
		}
	}

	if body.Len() > 65531 {
		return nil, errors.New("tlsprobe: ClientHello body exceeds single TLS record limit")
	}

	// Wrap in Handshake header (type=1, uint24 length) and TLS Record header (type=22, version, uint16 length)
	hsLen := body.Len()
	recPayloadLen := 4 + hsLen
	out := make([]byte, 5+recPayloadLen)
	out[0] = iana.RecordTypeHandshake
	binary.BigEndian.PutUint16(out[1:3], uint16(recVer))
	binary.BigEndian.PutUint16(out[3:5], uint16(recPayloadLen))
	out[5] = iana.HandshakeTypeClientHello
	out[6] = byte(hsLen >> 16)
	out[7] = byte(hsLen >> 8)
	out[8] = byte(hsLen)
	copy(out[9:], body.Bytes())
	return out, nil
}

// ExecuteClientHello sends spec over conn, reads the server's cleartext response flight,
// sends a polite close_notify if a handshake started, and returns the parsed ServerFlight.
func ExecuteClientHello(conn net.Conn, deadline time.Time, spec ClientHelloSpec) (*ServerFlight, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	pkt, err := BuildClientHelloRecord(spec)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	flight, err := ReadServerFlight(conn)
	if flight != nil && flight.GotServerHello {
		// Best-effort polite close_notify alert before closing socket
		ver := uint16(flight.LegacyServerVersion)
		if ver == 0 {
			ver = uint16(model.VersionTLS12)
		}
		_ = conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = conn.Write([]byte{
			iana.RecordTypeAlert,
			byte(ver >> 8), byte(ver),
			0x00, 0x02,
			iana.AlertLevelWarning, iana.AlertCloseNotify,
		})
	}
	return flight, err
}

// ReadServerFlight reads TLS records from r, reassembling fragmented or coalesced handshake messages
// until ServerHelloDone (TLS <= 1.2), TLS 1.3 ServerHello/HRR, or a TLS Alert is received.
func ReadServerFlight(r io.Reader) (*ServerFlight, error) {
	flight := &ServerFlight{}
	var hsBuf bytes.Buffer

	// Bound total records read to prevent an infinite stream from a tarpit/broken server.
	for recordsRead := 0; recordsRead < 32; recordsRead++ {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if flight.GotServerHello {
				return flight, nil
			}
			return nil, err
		}

		contentType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		// RFC 8446 max TLSPlaintext is 16384 (+ small allowance for non-compliant legacy middleboxes up to 32768)
		if recLen < 0 || recLen > 32768 {
			return nil, fmt.Errorf("tlsprobe: invalid TLS record length %d (content_type=0x%02x)", recLen, contentType)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			if flight.GotServerHello {
				return flight, nil
			}
			return nil, err
		}

		switch contentType {
		case iana.RecordTypeAlert:
			if len(payload) >= 2 {
				flight.AlertReceived = true
				flight.AlertLevel = payload[0]
				flight.AlertDescription = payload[1]
			}
			return flight, nil

		case iana.RecordTypeChangeCipherSpec, iana.RecordTypeApplicationData:
			// Once the server enters encrypted records (e.g., TLS 1.3 post-ServerHello or TLS 1.2 abbreviated resumption),
			// no further cleartext handshake messages remain.
			return flight, nil

		case iana.RecordTypeHandshake:
			hsBuf.Write(payload)
			done, err := drainHandshakeMessages(&hsBuf, flight)
			if err != nil {
				return flight, err
			}
			if done {
				return flight, nil
			}

		default:
			return nil, fmt.Errorf("tlsprobe: non-TLS response record content_type=0x%02x", contentType)
		}
	}
	return flight, nil
}

func drainHandshakeMessages(hsBuf *bytes.Buffer, flight *ServerFlight) (bool, error) {
	for hsBuf.Len() >= 4 {
		b := hsBuf.Bytes()
		msgType := b[0]
		msgLen := (int(b[1]) << 16) | (int(b[2]) << 8) | int(b[3])
		if msgLen > 262144 {
			return false, fmt.Errorf("tlsprobe: excessive handshake message length %d", msgLen)
		}
		if hsBuf.Len() < 4+msgLen {
			// Wait for subsequent TLS record(s) to finish this fragmented handshake message.
			return false, nil
		}

		rawHandshakeMsg := make([]byte, 4+msgLen)
		_, _ = hsBuf.Read(rawHandshakeMsg)
		msgBody := rawHandshakeMsg[4:]

		switch msgType {
		case iana.HandshakeTypeServerHello:
			if err := parseServerHello(msgBody, flight); err != nil {
				return false, err
			}
			// In TLS 1.3 (or HRR), everything after ServerHello is encrypted (or client must retry).
			if flight.EffectiveVersion == model.VersionTLS13 || flight.IsHelloRetryRequest {
				return true, nil
			}

		case iana.HandshakeTypeCertificate:
			// Preserve exact handshake message body verbatim for future offline re-parsing.
			flight.RawCertWireMsg = append([]byte(nil), msgBody...)
			certs, err := parseTLS12CertificateList(msgBody)
			if err == nil {
				flight.CertsDER = certs
			}

		case iana.HandshakeTypeCertificateStatus:
			if len(msgBody) >= 4 && msgBody[0] == 0x01 {
				ocspLen := (int(msgBody[1]) << 16) | (int(msgBody[2]) << 8) | int(msgBody[3])
				if 4+ocspLen <= len(msgBody) {
					flight.OCSPStaple = append([]byte(nil), msgBody[4:4+ocspLen]...)
				}
			}

		case iana.HandshakeTypeNewSessionTicket:
			if len(msgBody) >= 4 {
				hint := binary.BigEndian.Uint32(msgBody[0:4])
				flight.SessionTicketHintSec = &hint
			}

		case iana.HandshakeTypeServerKeyExchange:
			parseServerKeyExchange(msgBody, flight)

		case iana.HandshakeTypeServerHelloDone:
			flight.SawServerHelloDone = true
			return true, nil
		}
	}
	return false, nil
}

func parseServerHello(body []byte, flight *ServerFlight) error {
	// server_version(2) + random(32) + session_id_len(1)
	if len(body) < 35 {
		return errors.New("tlsprobe: ServerHello too short")
	}
	flight.GotServerHello = true
	flight.LegacyServerVersion = model.ProtocolVersion(binary.BigEndian.Uint16(body[0:2]))
	flight.EffectiveVersion = flight.LegacyServerVersion
	copy(flight.ServerRandom[:], body[2:34])
	if flight.ServerRandom == helloRetryRequestRandom {
		flight.IsHelloRetryRequest = true
	}

	sidLen := int(body[34])
	idx := 35 + sidLen
	if idx+3 > len(body) {
		return errors.New("tlsprobe: truncated ServerHello cipher/compression")
	}
	flight.CipherSuite = binary.BigEndian.Uint16(body[idx : idx+2])
	flight.CompressionMethod = body[idx+2]
	idx += 3

	if idx == len(body) {
		return nil // No extensions
	}
	if idx+2 > len(body) {
		return errors.New("tlsprobe: truncated ServerHello extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(body[idx : idx+2]))
	idx += 2
	if idx+extTotal > len(body) {
		extTotal = len(body) - idx
	}
	end := idx + extTotal

	for idx+4 <= end {
		extType := binary.BigEndian.Uint16(body[idx : idx+2])
		extLen := int(binary.BigEndian.Uint16(body[idx+2 : idx+4]))
		idx += 4
		if idx+extLen > end {
			break
		}
		extData := body[idx : idx+extLen]
		idx += extLen

		switch extType {
		case iana.ExtSupportedVersions:
			if len(extData) == 2 {
				flight.EffectiveVersion = model.ProtocolVersion(binary.BigEndian.Uint16(extData))
			}
		case iana.ExtKeyShare:
			// In HelloRetryRequest, key_share is 2 bytes (selected_group).
			// In regular TLS 1.3 ServerHello, key_share begins with 2-byte group + 2-byte len + key_exchange.
			if len(extData) >= 2 {
				flight.SelectedGroup = binary.BigEndian.Uint16(extData[0:2])
			}
		case iana.ExtALPN:
			if len(extData) >= 3 {
				protoLen := int(extData[2])
				if 3+protoLen <= len(extData) {
					flight.ALPNSelected = string(extData[3 : 3+protoLen])
				}
			}
		case iana.ExtRenegotiationInfo:
			flight.RenegotiationExtSeen = true
		case iana.ExtStatusRequest:
			flight.StatusRequestExtSeen = true
		case iana.ExtSignedCertificateTimestamp:
			flight.SCTExtension = append([]byte(nil), extData...)
		case iana.ExtSessionTicket:
			flight.SessionTicketExtSeen = true
		}
	}
	return nil
}

func parseTLS12CertificateList(body []byte) ([][]byte, error) {
	if len(body) < 3 {
		return nil, errors.New("tlsprobe: Certificate message too short")
	}
	totalLen := (int(body[0]) << 16) | (int(body[1]) << 8) | int(body[2])
	if 3+totalLen > len(body) {
		totalLen = len(body) - 3
	}
	idx := 3
	end := 3 + totalLen
	const maxWireCertsPerChain = 32
	var certs [][]byte
	for idx+3 <= end && len(certs) < maxWireCertsPerChain {
		cLen := (int(body[idx]) << 16) | (int(body[idx+1]) << 8) | int(body[idx+2])
		idx += 3
		if cLen <= 0 || idx+cLen > end {
			break
		}
		cert := make([]byte, cLen)
		copy(cert, body[idx:idx+cLen])
		certs = append(certs, cert)
		idx += cLen
	}
	return certs, nil
}

func parseServerKeyExchange(body []byte, flight *ServerFlight) {
	suite, _ := iana.LookupCipherSuite(flight.CipherSuite)
	idx := 0

	// Skip PSK identity hint for *_PSK ephemeral suites
	if suite.Kex == "ECDHE_PSK" || suite.Kex == "DHE_PSK" {
		if idx+2 > len(body) {
			return
		}
		hintLen := int(binary.BigEndian.Uint16(body[idx : idx+2]))
		idx += 2 + hintLen
	}

	switch suite.Kex {
	case "ECDHE", "ECDHE_PSK":
		// ECParameters: curve_type(1) + NamedCurve(2) + ECPoint(1 + point_len)
		if idx+4 > len(body) {
			return
		}
		curveType := body[idx]
		if curveType != 3 { // 3 == named_curve
			return
		}
		flight.SelectedGroup = binary.BigEndian.Uint16(body[idx+1 : idx+3])
		pointLen := int(body[idx+3])
		idx += 4 + pointLen
		if flight.EffectiveVersion == model.VersionTLS12 && !suite.IsAnon && idx+2 <= len(body) {
			flight.ServerSigScheme = binary.BigEndian.Uint16(body[idx : idx+2])
		}

	case "DHE", "DHE_PSK":
		// ServerDHParams: dh_p(2+len) + dh_g(2+len) + dh_Ys(2+len)
		dhP, nextIdx, ok := readUint16Prefixed(body, idx)
		if !ok {
			return
		}
		dhG, nextIdx, ok := readUint16Prefixed(body, nextIdx)
		if !ok {
			return
		}
		_, nextIdx, ok = readUint16Prefixed(body, nextIdx)
		if !ok {
			return
		}
		pInt := new(big.Int).SetBytes(dhP)
		gInt := new(big.Int).SetBytes(dhG)
		prefixLen := len(dhP)
		if prefixLen > 8 {
			prefixLen = 8
		}
		flight.DHE = &model.DHEParams{
			PrimeBits:      pInt.BitLen(),
			Generator:      int(gInt.Int64()),
			PrimeHexPrefix: hex.EncodeToString(dhP[:prefixLen]),
			KnownGroup:     iana.IdentifyKnownDHPrime(pInt),
		}
		if flight.EffectiveVersion == model.VersionTLS12 && !suite.IsAnon && nextIdx+2 <= len(body) {
			flight.ServerSigScheme = binary.BigEndian.Uint16(body[nextIdx : nextIdx+2])
		}
	}
}

func readUint16Prefixed(b []byte, idx int) ([]byte, int, bool) {
	if idx+2 > len(b) {
		return nil, idx, false
	}
	n := int(binary.BigEndian.Uint16(b[idx : idx+2]))
	idx += 2
	if idx+n > len(b) {
		return nil, idx, false
	}
	return b[idx : idx+n], idx + n, true
}

func writeUint16(buf *bytes.Buffer, v uint16) {
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], v)
	buf.Write(tmp[:])
}

func writeExtension(buf *bytes.Buffer, extType uint16, payload []byte) {
	writeUint16(buf, extType)
	writeUint16(buf, uint16(len(payload)))
	buf.Write(payload)
}
