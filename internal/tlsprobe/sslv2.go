package tlsprobe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
)

const (
	sslv2MsgClientHello = 0x01
	sslv2MsgServerHello = 0x04
)

// SSLv2ServerHello captures the parsed cleartext response from an SSL 2.0 endpoint.
type SSLv2ServerHello struct {
	CertificateDER []byte
	CipherSpecs    []uint32
	RawCertChain   model.RawCertChain
}

// BuildSSLv2ClientHello constructs an SSL 2.0 CLIENT-HELLO record offering cipherSpecs.
// If cipherSpecs is empty, all known SSLv2 3-byte cipher specifications are advertised.
func BuildSSLv2ClientHello(cipherSpecs []uint32) ([]byte, error) {
	if len(cipherSpecs) == 0 {
		for _, spec := range iana.SSLv2CipherSpecs {
			if spec.ID != 0 {
				cipherSpecs = append(cipherSpecs, spec.ID)
			}
		}
	}
	csLen := len(cipherSpecs) * 3
	challenge := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, challenge); err != nil {
		return nil, err
	}

	// Body: msg_type(1) + version(2) + cipher_specs_len(2) + session_id_len(2) + challenge_len(2) + specs + challenge
	bodyLen := 9 + csLen + len(challenge)
	if bodyLen > 0x7FFF {
		return nil, errors.New("sslv2: client hello too large")
	}

	pkt := make([]byte, 2+bodyLen)
	// 2-byte SSLv2 record header: high bit set (0x8000 | bodyLen)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(0x8000|bodyLen))
	pkt[2] = sslv2MsgClientHello
	binary.BigEndian.PutUint16(pkt[3:5], uint16(model.VersionSSL20))
	binary.BigEndian.PutUint16(pkt[5:7], uint16(csLen))
	binary.BigEndian.PutUint16(pkt[7:9], 0) // session_id_len = 0
	binary.BigEndian.PutUint16(pkt[9:11], uint16(len(challenge)))

	offset := 11
	for _, spec := range cipherSpecs {
		pkt[offset] = byte(spec >> 16)
		pkt[offset+1] = byte(spec >> 8)
		pkt[offset+2] = byte(spec)
		offset += 3
	}
	copy(pkt[offset:], challenge)
	return pkt, nil
}

// ParseSSLv2ServerHello parses an SSL 2.0 SERVER-HELLO message body (excluding the 2/3-byte record length prefix).
func ParseSSLv2ServerHello(body []byte) (*SSLv2ServerHello, error) {
	// SSLv2 SERVER-HELLO layout:
	//   byte 0:      msg_type == 0x04
	//   byte 1:      session_id_hit
	//   byte 2:      certificate_type (0x01 == SSL_CT_X509_CERTIFICATE)
	//   bytes 3..4:  server_version (0x0002)
	//   bytes 5..6:  certificate_length
	//   bytes 7..8:  cipher_specs_length
	//   bytes 9..10: connection_id_length
	if len(body) < 11 {
		return nil, errors.New("sslv2: server hello too short")
	}
	if body[0] != sslv2MsgServerHello {
		return nil, fmt.Errorf("sslv2: unexpected message type 0x%02x", body[0])
	}
	ver := binary.BigEndian.Uint16(body[3:5])
	if ver != uint16(model.VersionSSL20) {
		return nil, fmt.Errorf("sslv2: unexpected server version 0x%04x", ver)
	}

	certLen := int(binary.BigEndian.Uint16(body[5:7]))
	csLen := int(binary.BigEndian.Uint16(body[7:9]))
	connIDLen := int(binary.BigEndian.Uint16(body[9:11]))

	if 11+certLen+csLen+connIDLen > len(body) {
		return nil, errors.New("sslv2: truncated server hello payload")
	}
	if csLen%3 != 0 {
		return nil, fmt.Errorf("sslv2: invalid cipher_specs_length %d", csLen)
	}

	certBytes := append([]byte(nil), body[11:11+certLen]...)
	csBytes := body[11+certLen : 11+certLen+csLen]

	var specs []uint32
	for i := 0; i < len(csBytes); i += 3 {
		id := (uint32(csBytes[i]) << 16) | (uint32(csBytes[i+1]) << 8) | uint32(csBytes[i+2])
		specs = append(specs, id)
	}

	var chain model.RawCertChain
	if len(certBytes) > 0 {
		chain = model.NewRawCertChain(model.VersionSSL20, "sslv2", certBytes, [][]byte{certBytes}, nil, nil)
	}

	return &SSLv2ServerHello{
		CertificateDER: certBytes,
		CipherSpecs:    specs,
		RawCertChain:   chain,
	}, nil
}

// ProbeSSLv2Conn sends an SSLv2 CLIENT-HELLO over conn and parses the resulting SERVER-HELLO.
func ProbeSSLv2Conn(conn net.Conn, deadline time.Time, cipherSpecs []uint32) (*SSLv2ServerHello, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	ch, err := BuildSSLv2ClientHello(cipherSpecs)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(ch); err != nil {
		return nil, err
	}

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	// If the server responded with a TLS/SSLv3 Alert record (0x15 0x03 ...), SSLv2 is rejected.
	if hdr[0] == iana.RecordTypeAlert || hdr[0] == iana.RecordTypeHandshake {
		return nil, errors.New("sslv2: server replied with SSLv3/TLS record instead of SSLv2")
	}

	var recLen int
	if (hdr[0] & 0x80) != 0 {
		recLen = int(binary.BigEndian.Uint16(hdr[:]) & 0x7FFF)
	} else {
		// 3-byte SSLv2 header (with padding byte)
		var b3 [1]byte
		if _, err := io.ReadFull(conn, b3[:]); err != nil {
			return nil, err
		}
		recLen = (int(hdr[0]&0x3F) << 8) | int(hdr[1])
	}
	if recLen <= 0 || recLen > 32768 {
		return nil, fmt.Errorf("sslv2: invalid record length %d", recLen)
	}

	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return ParseSSLv2ServerHello(body)
}
