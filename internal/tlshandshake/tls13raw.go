package tlshandshake

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
)

const handshakeTypeCompressedCertificate uint8 = 25 // RFC 8879

// TLS13RawResult holds the decrypted cleartext artifacts of a raw TLS 1.3 handshake flight.
type TLS13RawResult struct {
	CipherSuite       uint16
	SelectedGroup     uint16
	ALPNSelected      string
	ServerSigScheme   uint16
	RawCertWireMsg    []byte
	CertsDER          [][]byte
	OCSPStaple        []byte
	SCTExtension      []byte
	HelloRetryRequest bool
}

// TLS13RawProbeOptions customizes a raw TLS 1.3 handshake + handshake-flight decryption probe.
type TLS13RawProbeOptions struct {
	SNI                 string
	CipherSuites        []uint16
	SupportedGroups     []uint16
	SignatureAlgorithms []uint16
	ALPNProtocols       []string
	Timeout             time.Duration
}

type tls13EphemeralKeys struct {
	x25519Priv   *ecdh.PrivateKey
	p256Priv     *ecdh.PrivateKey
	mlkem768Priv *mlkem.DecapsulationKey768
}

// ProbeTLS13RawHandshake performs a real wire-level TLS 1.3 ClientHello (supporting custom SignatureAlgorithms
// for RSA-only / ECDSA-only / PQC personas, AES-GCM, ChaCha20-Poly1305, AND AES-CCM / AES-CCM-8!), derives
// `server_handshake_traffic_secret` via RFC 8446 Section 7.1, and decrypts the server's EncryptedExtensions,
// Certificate (or RFC 8879 CompressedCertificate), and CertificateVerify messages—preserving the verbatim
// raw TLS 1.3 Certificate wire message even for ML-DSA/MTC or malformed ASN.1 certificates!
func ProbeTLS13RawHandshake(ctx context.Context, dial func(context.Context) (net.Conn, error), opts TLS13RawProbeOptions) (*TLS13RawResult, error) {
	keys, err := generateTLS13EphemeralKeys()
	if err != nil {
		return nil, err
	}
	if len(opts.CipherSuites) == 0 {
		opts.CipherSuites = []uint16{0x1301, 0x1302, 0x1303, 0x1304, 0x1305}
	}
	if len(opts.SupportedGroups) == 0 {
		opts.SupportedGroups = []uint16{iana.GroupX25519MLKEM768, iana.GroupSecP256r1MLKEM768, iana.GroupMLKEM768, iana.GroupX25519, iana.GroupSecp256r1}
	}
	if len(opts.SignatureAlgorithms) == 0 {
		opts.SignatureAlgorithms = iana.DefaultBroadSignatureAlgorithms()
	}
	if len(opts.ALPNProtocols) == 0 {
		opts.ALPNProtocols = []string{"h2", "http/1.1"}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	chHandshake, chRecord, err := buildTLS13RawClientHello(opts, keys, nil, 0)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(chRecord); err != nil {
		return nil, err
	}

	shHandshake, cipherID, groupID, serverShare, cookie, isHRR, err := readTLS13ServerHelloRecord(conn)
	if err != nil {
		return nil, err
	}

	var transcript [][]byte
	hrrUsed := false
	if isHRR {
		hrrUsed = true
		hashFn, ok := tls13HashForCipher(cipherID)
		if !ok {
			return nil, fmt.Errorf("tls13raw: unsupported cipher 0x%04x for HRR transcript", cipherID)
		}
		// RFC 8446 Section 4.4.1: message_hash synthetic handshake message (type=254)
		h1 := hashFn()
		h1.Write(chHandshake)
		chHash := h1.Sum(nil)
		msgHash := make([]byte, 4+len(chHash))
		msgHash[0] = 254
		msgHash[3] = byte(len(chHash))
		copy(msgHash[4:], chHash)

		ch2Handshake, ch2Record, err := buildTLS13RawClientHello(opts, keys, cookie, groupID)
		if err != nil {
			return nil, err
		}
		// Send middlebox compatibility ChangeCipherSpec + ClientHello2
		_, _ = conn.Write([]byte{iana.RecordTypeChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01})
		if _, err := conn.Write(ch2Record); err != nil {
			return nil, err
		}
		sh2Handshake, cid2, gid2, share2, _, isHRR2, err := readTLS13ServerHelloRecord(conn)
		if err != nil {
			return nil, err
		}
		if isHRR2 {
			return nil, errors.New("tls13raw: server sent two consecutive HelloRetryRequests")
		}
		cipherID, groupID, serverShare = cid2, gid2, share2
		transcript = [][]byte{msgHash, shHandshake, ch2Handshake, sh2Handshake}
	} else {
		transcript = [][]byte{chHandshake, shHandshake}
	}

	sharedSecret, err := computeTLS13SharedSecret(keys, groupID, serverShare)
	if err != nil {
		return nil, err
	}
	aead, serverIV, err := deriveTLS13ServerHandshakeAEAD(cipherID, sharedSecret, transcript)
	if err != nil {
		return nil, err
	}

	res := &TLS13RawResult{
		CipherSuite:       cipherID,
		SelectedGroup:     groupID,
		HelloRetryRequest: hrrUsed,
	}

	var hsPlain bytes.Buffer
	var seq uint64
	for records := 0; records < 32; records++ {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			break
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen < 0 || recLen > 32768 {
			return nil, fmt.Errorf("tls13raw: invalid record length %d", recLen)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			break
		}

		if hdr[0] == iana.RecordTypeChangeCipherSpec {
			continue // RFC 8446 middlebox compatibility CCS ignored without incrementing seq
		}
		if hdr[0] == iana.RecordTypeAlert {
			if len(payload) >= 2 {
				return nil, fmt.Errorf("tls13raw: server cleartext alert %s", iana.AlertDescriptionName(payload[1]))
			}
			return nil, errors.New("tls13raw: server alert")
		}
		if hdr[0] != iana.RecordTypeApplicationData {
			return nil, fmt.Errorf("tls13raw: unexpected record type 0x%02x", hdr[0])
		}

		nonce := make([]byte, 12)
		copy(nonce, serverIV)
		var seqBytes [8]byte
		binary.BigEndian.PutUint64(seqBytes[:], seq)
		for i := 0; i < 8; i++ {
			nonce[4+i] ^= seqBytes[i]
		}
		seq++

		plain, err := aead.Open(nil, nonce, payload, hdr[:])
		if err != nil {
			return nil, fmt.Errorf("tls13raw: record decrypt failed: %w", err)
		}
		// Strip trailing zero padding to find inner content type byte
		idx := len(plain) - 1
		for idx >= 0 && plain[idx] == 0 {
			idx--
		}
		if idx < 0 {
			return nil, errors.New("tls13raw: all-zero inner plaintext")
		}
		innerType := plain[idx]
		innerContent := plain[:idx]

		if innerType == iana.RecordTypeAlert {
			if len(innerContent) >= 2 {
				return nil, fmt.Errorf("tls13raw: encrypted alert %s", iana.AlertDescriptionName(innerContent[1]))
			}
			return nil, errors.New("tls13raw: encrypted alert")
		}
		if innerType != iana.RecordTypeHandshake {
			continue
		}

		hsPlain.Write(innerContent)
		done, err := parseTLS13HandshakeMessages(&hsPlain, res)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
	}

	if len(res.CertsDER) == 0 && len(res.RawCertWireMsg) == 0 {
		return nil, errors.New("tls13raw: handshake stream ended before Certificate message")
	}
	return res, nil
}

func parseTLS13HandshakeMessages(buf *bytes.Buffer, res *TLS13RawResult) (bool, error) {
	for buf.Len() >= 4 {
		b := buf.Bytes()
		msgType := b[0]
		msgLen := (int(b[1]) << 16) | (int(b[2]) << 8) | int(b[3])
		if msgLen > 524288 {
			return false, fmt.Errorf("tls13raw: oversized handshake message %d", msgLen)
		}
		if buf.Len() < 4+msgLen {
			return false, nil
		}
		msg := make([]byte, 4+msgLen)
		_, _ = buf.Read(msg)
		body := msg[4:]

		switch msgType {
		case iana.HandshakeTypeEncryptedExt:
			parseTLS13EncryptedExtensions(body, res)

		case iana.HandshakeTypeCertificate:
			res.RawCertWireMsg = append([]byte(nil), body...)
			parseTLS13CertificateMessage(body, res)

		case handshakeTypeCompressedCertificate:
			// Preserve raw compressed certificate message if decompression fails, or decompress zlib (alg=1)
			if len(body) >= 8 {
				alg := binary.BigEndian.Uint16(body[0:2])
				uncompLen := (int(body[2]) << 16) | (int(body[3]) << 8) | int(body[4])
				compLen := (int(body[5]) << 16) | (int(body[6]) << 8) | int(body[7])
				if alg == 1 && 8+compLen <= len(body) && uncompLen <= 524288 {
					zr, err := zlib.NewReader(bytes.NewReader(body[8 : 8+compLen]))
					if err == nil {
						uncomp, readErr := io.ReadAll(io.LimitReader(zr, int64(uncompLen+1)))
						_ = zr.Close()
						if readErr == nil && len(uncomp) == uncompLen {
							res.RawCertWireMsg = uncomp
							parseTLS13CertificateMessage(uncomp, res)
							continue
						}
					}
				}
			}
			res.RawCertWireMsg = append([]byte(nil), body...)

		case iana.HandshakeTypeCertificateVerify:
			if len(body) >= 2 {
				res.ServerSigScheme = binary.BigEndian.Uint16(body[0:2])
			}

		case iana.HandshakeTypeFinished:
			return true, nil
		}
	}
	return false, nil
}

func parseTLS13EncryptedExtensions(body []byte, res *TLS13RawResult) {
	if len(body) < 2 {
		return
	}
	total := int(binary.BigEndian.Uint16(body[0:2]))
	idx := 2
	end := 2 + total
	if end > len(body) {
		end = len(body)
	}
	for idx+4 <= end {
		extType := binary.BigEndian.Uint16(body[idx : idx+2])
		extLen := int(binary.BigEndian.Uint16(body[idx+2 : idx+4]))
		idx += 4
		if idx+extLen > end {
			break
		}
		extData := body[idx : idx+extLen]
		idx += extLen
		if extType == iana.ExtALPN && len(extData) >= 3 {
			pLen := int(extData[2])
			if 3+pLen <= len(extData) {
				res.ALPNSelected = string(extData[3 : 3+pLen])
			}
		}
	}
}

func parseTLS13CertificateMessage(body []byte, res *TLS13RawResult) {
	// RFC 8446 Section 4.4.2:
	//   opaque certificate_request_context<0..2^8-1>;
	//   CertificateEntry certificate_list<0..2^24-1>;
	if len(body) < 4 {
		return
	}
	ctxLen := int(body[0])
	idx := 1 + ctxLen
	if idx+3 > len(body) {
		return
	}
	listLen := (int(body[idx]) << 16) | (int(body[idx+1]) << 8) | int(body[idx+2])
	idx += 3
	end := idx + listLen
	if end > len(body) {
		end = len(body)
	}
	const maxTLS13WireCerts = 32
	isFirst := true
	for idx+3 <= end && len(res.CertsDER) < maxTLS13WireCerts {
		certLen := (int(body[idx]) << 16) | (int(body[idx+1]) << 8) | int(body[idx+2])
		idx += 3
		if certLen <= 0 || idx+certLen+2 > end {
			break
		}
		certBytes := make([]byte, certLen)
		copy(certBytes, body[idx:idx+certLen])
		res.CertsDER = append(res.CertsDER, certBytes)
		idx += certLen

		extLen := int(binary.BigEndian.Uint16(body[idx : idx+2]))
		idx += 2
		if idx+extLen > end {
			break
		}
		extSlice := body[idx : idx+extLen]
		idx += extLen

		if isFirst {
			isFirst = false
			parseTLS13CertEntryExtensions(extSlice, res)
		}
	}
}

func parseTLS13CertEntryExtensions(extSlice []byte, res *TLS13RawResult) {
	pos := 0
	for pos+4 <= len(extSlice) {
		eType := binary.BigEndian.Uint16(extSlice[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(extSlice[pos+2 : pos+4]))
		pos += 4
		if pos+eLen > len(extSlice) {
			break
		}
		eData := extSlice[pos : pos+eLen]
		pos += eLen
		switch eType {
		case iana.ExtStatusRequest:
			if len(eData) >= 4 && eData[0] == 1 {
				oLen := (int(eData[1]) << 16) | (int(eData[2]) << 8) | int(eData[3])
				if 4+oLen <= len(eData) {
					res.OCSPStaple = append([]byte(nil), eData[4:4+oLen]...)
				}
			}
		case iana.ExtSignedCertificateTimestamp:
			res.SCTExtension = append([]byte(nil), eData...)
		}
	}
}

func generateTLS13EphemeralKeys() (*tls13EphemeralKeys, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &tls13EphemeralKeys{
		x25519Priv:   xPriv,
		p256Priv:     pPriv,
		mlkem768Priv: dk768,
	}, nil
}

func buildTLS13RawClientHello(opts TLS13RawProbeOptions, keys *tls13EphemeralKeys, cookie []byte, forceSingleShareGroup uint16) ([]byte, []byte, error) {
	var randBytes [32]byte
	var sessID [32]byte
	_, _ = io.ReadFull(rand.Reader, randBytes[:])
	_, _ = io.ReadFull(rand.Reader, sessID[:])

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	body.Write(randBytes[:])
	body.WriteByte(32)
	body.Write(sessID[:])

	body.Write([]byte{byte((len(opts.CipherSuites) * 2) >> 8), byte(len(opts.CipherSuites) * 2)})
	for _, cs := range opts.CipherSuites {
		body.Write([]byte{byte(cs >> 8), byte(cs)})
	}
	body.Write([]byte{0x01, 0x00}) // compression null

	var exts bytes.Buffer
	if opts.SNI != "" && net.ParseIP(opts.SNI) == nil {
		sb := []byte(opts.SNI)
		var sni bytes.Buffer
		sni.Write([]byte{byte((3 + len(sb)) >> 8), byte(3 + len(sb)), 0x00, byte(len(sb) >> 8), byte(len(sb))})
		sni.Write(sb)
		appendTLSExt(&exts, iana.ExtServerName, sni.Bytes())
	}

	// supported_versions: TLS 1.3 (0x0304)
	appendTLSExt(&exts, iana.ExtSupportedVersions, []byte{0x02, 0x03, 0x04})
	appendTLSExt(&exts, iana.ExtPSKKeyExchangeModes, []byte{0x01, 0x01})

	if len(cookie) > 0 {
		var ck bytes.Buffer
		ck.Write([]byte{byte(len(cookie) >> 8), byte(len(cookie))})
		ck.Write(cookie)
		appendTLSExt(&exts, iana.ExtCookie, ck.Bytes())
	}

	// supported_groups
	var sg bytes.Buffer
	sg.Write([]byte{byte((len(opts.SupportedGroups) * 2) >> 8), byte(len(opts.SupportedGroups) * 2)})
	for _, g := range opts.SupportedGroups {
		sg.Write([]byte{byte(g >> 8), byte(g)})
	}
	appendTLSExt(&exts, iana.ExtSupportedGroups, sg.Bytes())

	// signature_algorithms
	var sa bytes.Buffer
	sa.Write([]byte{byte((len(opts.SignatureAlgorithms) * 2) >> 8), byte(len(opts.SignatureAlgorithms) * 2)})
	for _, s := range opts.SignatureAlgorithms {
		sa.Write([]byte{byte(s >> 8), byte(s)})
	}
	appendTLSExt(&exts, iana.ExtSignatureAlgorithms, sa.Bytes())

	// status_request, SCT, compress_certificate (zlib=1)
	appendTLSExt(&exts, iana.ExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00})
	appendTLSExt(&exts, iana.ExtSignedCertificateTimestamp, nil)
	appendTLSExt(&exts, iana.ExtCompressCertificate, []byte{0x02, 0x00, 0x01})

	// ALPN
	if len(opts.ALPNProtocols) > 0 {
		var alpnList bytes.Buffer
		for _, p := range opts.ALPNProtocols {
			alpnList.WriteByte(byte(len(p)))
			alpnList.WriteString(p)
		}
		var alpn bytes.Buffer
		alpn.Write([]byte{byte(alpnList.Len() >> 8), byte(alpnList.Len())})
		alpn.Write(alpnList.Bytes())
		appendTLSExt(&exts, iana.ExtALPN, alpn.Bytes())
	}

	// key_share
	var shareGroups []uint16
	if forceSingleShareGroup != 0 {
		shareGroups = []uint16{forceSingleShareGroup}
	} else {
		for _, g := range opts.SupportedGroups {
			switch g {
			case iana.GroupX25519MLKEM768, iana.GroupSecP256r1MLKEM768, iana.GroupMLKEM768, iana.GroupX25519, iana.GroupSecp256r1:
				shareGroups = append(shareGroups, g)
			}
		}
	}
	var ksVec bytes.Buffer
	for _, g := range shareGroups {
		pub := encodeClientShareForKeys(keys, g)
		if len(pub) == 0 {
			continue
		}
		ksVec.Write([]byte{byte(g >> 8), byte(g), byte(len(pub) >> 8), byte(len(pub))})
		ksVec.Write(pub)
	}
	var ksExt bytes.Buffer
	ksExt.Write([]byte{byte(ksVec.Len() >> 8), byte(ksVec.Len())})
	ksExt.Write(ksVec.Bytes())
	appendTLSExt(&exts, iana.ExtKeyShare, ksExt.Bytes())

	body.Write([]byte{byte(exts.Len() >> 8), byte(exts.Len())})
	body.Write(exts.Bytes())

	hsLen := body.Len()
	hsMsg := make([]byte, 4+hsLen)
	hsMsg[0] = iana.HandshakeTypeClientHello
	hsMsg[1] = byte(hsLen >> 16)
	hsMsg[2] = byte(hsLen >> 8)
	hsMsg[3] = byte(hsLen)
	copy(hsMsg[4:], body.Bytes())

	rec := make([]byte, 5+len(hsMsg))
	rec[0] = iana.RecordTypeHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hsMsg)))
	copy(rec[5:], hsMsg)
	return hsMsg, rec, nil
}

func encodeClientShareForKeys(keys *tls13EphemeralKeys, group uint16) []byte {
	switch group {
	case iana.GroupX25519:
		return keys.x25519Priv.PublicKey().Bytes()
	case iana.GroupSecp256r1:
		return keys.p256Priv.PublicKey().Bytes()
	case iana.GroupMLKEM768:
		return keys.mlkem768Priv.EncapsulationKey().Bytes()
	case iana.GroupX25519MLKEM768:
		out := make([]byte, 0, mlkem.EncapsulationKeySize768+32)
		out = append(out, keys.mlkem768Priv.EncapsulationKey().Bytes()...)
		out = append(out, keys.x25519Priv.PublicKey().Bytes()...)
		return out
	case iana.GroupSecP256r1MLKEM768:
		out := make([]byte, 0, 65+mlkem.EncapsulationKeySize768)
		out = append(out, keys.p256Priv.PublicKey().Bytes()...)
		out = append(out, keys.mlkem768Priv.EncapsulationKey().Bytes()...)
		return out
	default:
		return nil
	}
}

func computeTLS13SharedSecret(keys *tls13EphemeralKeys, group uint16, serverShare []byte) ([]byte, error) {
	switch group {
	case iana.GroupX25519:
		peer, err := ecdh.X25519().NewPublicKey(serverShare)
		if err != nil {
			return nil, err
		}
		return keys.x25519Priv.ECDH(peer)

	case iana.GroupSecp256r1:
		peer, err := ecdh.P256().NewPublicKey(serverShare)
		if err != nil {
			return nil, err
		}
		return keys.p256Priv.ECDH(peer)

	case iana.GroupMLKEM768:
		return keys.mlkem768Priv.Decapsulate(serverShare)

	case iana.GroupX25519MLKEM768:
		if len(serverShare) != mlkem.CiphertextSize768+32 {
			return nil, fmt.Errorf("tls13raw: invalid X25519MLKEM768 server share len %d", len(serverShare))
		}
		mlkemSS, err := keys.mlkem768Priv.Decapsulate(serverShare[:mlkem.CiphertextSize768])
		if err != nil {
			return nil, err
		}
		peer, err := ecdh.X25519().NewPublicKey(serverShare[mlkem.CiphertextSize768:])
		if err != nil {
			return nil, err
		}
		ecdhSS, err := keys.x25519Priv.ECDH(peer)
		if err != nil {
			return nil, err
		}
		return append(mlkemSS, ecdhSS...), nil

	case iana.GroupSecP256r1MLKEM768:
		if len(serverShare) != 65+mlkem.CiphertextSize768 {
			return nil, fmt.Errorf("tls13raw: invalid SecP256r1MLKEM768 server share len %d", len(serverShare))
		}
		peer, err := ecdh.P256().NewPublicKey(serverShare[:65])
		if err != nil {
			return nil, err
		}
		ecdhSS, err := keys.p256Priv.ECDH(peer)
		if err != nil {
			return nil, err
		}
		mlkemSS, err := keys.mlkem768Priv.Decapsulate(serverShare[65:])
		if err != nil {
			return nil, err
		}
		return append(ecdhSS, mlkemSS...), nil

	default:
		return nil, fmt.Errorf("tls13raw: unsupported key_share group 0x%04x", group)
	}
}

var tls13HRRRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

func readTLS13ServerHelloRecord(r io.Reader) (hsMsg []byte, cipherID uint16, groupID uint16, serverShare []byte, cookie []byte, isHRR bool, err error) {
	var hdr [5]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		err = fmt.Errorf("tls13raw: invalid record len %d", recLen)
		return
	}
	payload := make([]byte, recLen)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	if hdr[0] == iana.RecordTypeAlert {
		if len(payload) >= 2 {
			err = fmt.Errorf("tls13raw: server rejected ClientHello with %s", iana.AlertDescriptionName(payload[1]))
			return
		}
		err = errors.New("tls13raw: server alert")
		return
	}
	if hdr[0] != iana.RecordTypeHandshake || len(payload) < 39 || payload[0] != iana.HandshakeTypeServerHello {
		err = errors.New("tls13raw: expected ServerHello handshake message")
		return
	}
	shLen := (int(payload[1]) << 16) | (int(payload[2]) << 8) | int(payload[3])
	if 4+shLen > len(payload) {
		err = errors.New("tls13raw: fragmented ServerHello")
		return
	}
	hsMsg = payload[:4+shLen]
	body := hsMsg[4:]

	var rnd [32]byte
	copy(rnd[:], body[2:34])
	isHRR = (rnd == tls13HRRRandom)

	sidLen := int(body[34])
	pos := 35 + sidLen
	if pos+5 > len(body) {
		err = errors.New("tls13raw: truncated ServerHello")
		return
	}
	cipherID = binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 3 // cipher(2) + compression(1)
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(body) {
		end = len(body)
	}

	gotTLS13 := false
	for pos+4 <= end {
		eType := binary.BigEndian.Uint16(body[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+eLen > end {
			break
		}
		eData := body[pos : pos+eLen]
		pos += eLen
		switch eType {
		case iana.ExtSupportedVersions:
			if len(eData) == 2 && binary.BigEndian.Uint16(eData) == uint16(model.VersionTLS13) {
				gotTLS13 = true
			}
		case iana.ExtKeyShare:
			if isHRR && len(eData) == 2 {
				groupID = binary.BigEndian.Uint16(eData)
			} else if len(eData) >= 4 {
				groupID = binary.BigEndian.Uint16(eData[0:2])
				sLen := int(binary.BigEndian.Uint16(eData[2:4]))
				if 4+sLen <= len(eData) {
					serverShare = append([]byte(nil), eData[4:4+sLen]...)
				}
			}
		case iana.ExtCookie:
			if len(eData) >= 2 {
				cLen := int(binary.BigEndian.Uint16(eData[0:2]))
				if 2+cLen <= len(eData) {
					cookie = append([]byte(nil), eData[2:2+cLen]...)
				}
			}
		}
	}
	if !gotTLS13 {
		err = errors.New("tls13raw: server negotiated pre-TLS1.3")
	}
	return
}

func tls13HashForCipher(cipherID uint16) (func() hash.Hash, bool) {
	switch cipherID {
	case 0x1301, 0x1303, 0x1304, 0x1305:
		return sha256.New, true
	case 0x1302:
		return sha512.New384, true
	default:
		return nil, false
	}
}

func deriveTLS13ServerHandshakeAEAD(cipherID uint16, sharedSecret []byte, transcript [][]byte) (cipher.AEAD, []byte, error) {
	hashFn, ok := tls13HashForCipher(cipherID)
	if !ok {
		return nil, nil, fmt.Errorf("tls13raw: unsupported TLS 1.3 cipher 0x%04x", cipherID)
	}
	hashLen := hashFn().Size()
	zeros := make([]byte, hashLen)

	earlySecret := hkdfExtract(hashFn, zeros, zeros)
	emptyHash := hashFn().Sum(nil)
	derivedSecret := hkdfExpandLabel(hashFn, earlySecret, "derived", emptyHash, hashLen)
	handshakeSecret := hkdfExtract(hashFn, derivedSecret, sharedSecret)

	th := hashFn()
	for _, m := range transcript {
		th.Write(m)
	}
	sHSTraffic := hkdfExpandLabel(hashFn, handshakeSecret, "s hs traffic", th.Sum(nil), hashLen)

	var keyLen int
	switch cipherID {
	case 0x1301, 0x1304, 0x1305:
		keyLen = 16
	case 0x1302, 0x1303:
		keyLen = 32
	}

	key := hkdfExpandLabel(hashFn, sHSTraffic, "key", nil, keyLen)
	iv := hkdfExpandLabel(hashFn, sHSTraffic, "iv", nil, 12)

	switch cipherID {
	case 0x1301, 0x1302:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, nil, err
		}
		aead, err := cipher.NewGCM(blk)
		return aead, iv, err
	case 0x1303:
		aead, err := chacha20poly1305.New(key)
		return aead, iv, err
	case 0x1304:
		aead, err := newAESCCM(key, 16)
		return aead, iv, err
	case 0x1305:
		aead, err := newAESCCM(key, 8)
		return aead, iv, err
	default:
		return nil, nil, fmt.Errorf("tls13raw: unknown AEAD for 0x%04x", cipherID)
	}
}

func hkdfExtract(hashFn func() hash.Hash, salt, ikm []byte) []byte {
	mac := hmac.New(hashFn, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabel(hashFn func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	var hkdfLabel bytes.Buffer
	hkdfLabel.Write([]byte{byte(length >> 8), byte(length), byte(len(fullLabel))})
	hkdfLabel.WriteString(fullLabel)
	hkdfLabel.WriteByte(byte(len(context)))
	hkdfLabel.Write(context)

	info := hkdfLabel.Bytes()
	var out []byte
	var prev []byte
	counter := byte(1)
	for len(out) < length {
		mac := hmac.New(hashFn, secret)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
		counter++
	}
	return out[:length]
}

// aesCCM implements RFC 3610 AES-CCM for 12-byte nonces (L=3) and 8- or 16-byte tags,
// enabling full TLS 1.3 decryption against IoT/constrained TLS_AES_128_CCM(_8)_SHA256 endpoints.
type aesCCM struct {
	blk     cipher.Block
	tagSize int
}

func newAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &aesCCM{blk: blk, tagSize: tagSize}, nil
}

func (c *aesCCM) NonceSize() int { return 12 }
func (c *aesCCM) Overhead() int  { return c.tagSize }

func (c *aesCCM) Seal(_, _, _, _ []byte) []byte {
	panic("aesCCM: Seal not used in scanner")
}

func (c *aesCCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 12 || len(ciphertext) < c.tagSize {
		return nil, errors.New("aesCCM: invalid input size")
	}
	msgLen := len(ciphertext) - c.tagSize
	encMsg := ciphertext[:msgLen]
	encTag := ciphertext[msgLen:]

	// L = 15 - 12 = 3. Counter block A_i: flags(0x02 = L-1) || nonce(12) || i(3 bytes)
	var a0 [16]byte
	a0[0] = 0x02
	copy(a0[1:13], nonce)
	var s0 [16]byte
	c.blk.Encrypt(s0[:], a0[:])

	expectedTag := make([]byte, c.tagSize)
	for i := 0; i < c.tagSize; i++ {
		expectedTag[i] = encTag[i] ^ s0[i]
	}

	plain := make([]byte, msgLen)
	numBlocks := (msgLen + 15) / 16
	for blkIdx := 1; blkIdx <= numBlocks; blkIdx++ {
		var ai [16]byte
		ai[0] = 0x02
		copy(ai[1:13], nonce)
		ai[13] = byte(blkIdx >> 16)
		ai[14] = byte(blkIdx >> 8)
		ai[15] = byte(blkIdx)
		var si [16]byte
		c.blk.Encrypt(si[:], ai[:])
		start := (blkIdx - 1) * 16
		end := start + 16
		if end > msgLen {
			end = msgLen
		}
		for j := start; j < end; j++ {
			plain[j] = encMsg[j] ^ si[j-start]
		}
	}

	// Verify CBC-MAC over B_0 || AAD || Plaintext
	var macBuf bytes.Buffer
	hasAAD := len(additionalData) > 0
	b0Flags := byte(((c.tagSize - 2) / 2) << 3)
	b0Flags |= 0x02 // L-1 = 2
	if hasAAD {
		b0Flags |= 0x40
	}
	var b0 [16]byte
	b0[0] = b0Flags
	copy(b0[1:13], nonce)
	b0[13] = byte(msgLen >> 16)
	b0[14] = byte(msgLen >> 8)
	b0[15] = byte(msgLen)
	macBuf.Write(b0[:])

	if hasAAD {
		var aadLenHdr [2]byte
		binary.BigEndian.PutUint16(aadLenHdr[:], uint16(len(additionalData)))
		macBuf.Write(aadLenHdr[:])
		macBuf.Write(additionalData)
		if rem := (2 + len(additionalData)) % 16; rem != 0 {
			macBuf.Write(make([]byte, 16-rem))
		}
	}
	macBuf.Write(plain)
	if rem := len(plain) % 16; rem != 0 {
		macBuf.Write(make([]byte, 16-rem))
	}

	var x [16]byte
	macBytes := macBuf.Bytes()
	for i := 0; i < len(macBytes); i += 16 {
		for j := 0; j < 16; j++ {
			x[j] ^= macBytes[i+j]
		}
		c.blk.Encrypt(x[:], x[:])
	}

	if !hmac.Equal(x[:c.tagSize], expectedTag) {
		return nil, errors.New("aesCCM: authentication failed")
	}
	return append(dst, plain...), nil
}

func appendTLSExt(buf *bytes.Buffer, extType uint16, payload []byte) {
	buf.Write([]byte{byte(extType >> 8), byte(extType), byte(len(payload) >> 8), byte(len(payload))})
	buf.Write(payload)
}
