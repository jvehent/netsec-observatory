package tlsprobe

import (
	"bytes"
	"crypto/mlkem"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
)

func TestSSLv2WireRoundTrip(t *testing.T) {
	ch, err := BuildSSLv2ClientHello([]uint32{0x010080, 0x0700C0, 0x020080})
	if err != nil {
		t.Fatalf("BuildSSLv2ClientHello: %v", err)
	}
	if (ch[0] & 0x80) == 0 {
		t.Fatalf("expected SSLv2 2-byte header MSB set")
	}
	if ch[2] != sslv2MsgClientHello {
		t.Fatalf("expected msg_type=1, got %d", ch[2])
	}

	// Build a synthetic SSLv2 SERVER-HELLO body carrying a dummy DER cert and 2 cipher specs
	fakeCert := []byte{0x30, 0x82, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF}
	specs := []byte{0x01, 0x00, 0x80, 0x02, 0x00, 0x80}
	connID := []byte("0123456789abcdef")

	var sh bytes.Buffer
	sh.WriteByte(sslv2MsgServerHello)
	sh.WriteByte(0x00) // session_id_hit
	sh.WriteByte(0x01) // X.509 cert
	writeUint16(&sh, uint16(model.VersionSSL20))
	writeUint16(&sh, uint16(len(fakeCert)))
	writeUint16(&sh, uint16(len(specs)))
	writeUint16(&sh, uint16(len(connID)))
	sh.Write(fakeCert)
	sh.Write(specs)
	sh.Write(connID)

	parsed, err := ParseSSLv2ServerHello(sh.Bytes())
	if err != nil {
		t.Fatalf("ParseSSLv2ServerHello: %v", err)
	}
	if len(parsed.CipherSpecs) != 2 || parsed.CipherSpecs[0] != 0x010080 || parsed.CipherSpecs[1] != 0x020080 {
		t.Fatalf("unexpected SSLv2 cipher specs: %#v", parsed.CipherSpecs)
	}
	if !bytes.Equal(parsed.CertificateDER, fakeCert) {
		t.Fatalf("certificate DER mismatch")
	}
	if !strings.Contains(parsed.RawCertChain.RawChainPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("expected RawChainPEM to contain PEM block")
	}
}

func TestFragmentedTLS12DHEFlightAndVerbatimRawChain(t *testing.T) {
	// Construct a ServerHello + Certificate (2 certs) + CertificateStatus (OCSP) +
	// ServerKeyExchange (512-bit Logjam DHE prime + rsa_pkcs1_sha256) + ServerHelloDone,
	// and split the handshake bytes across tiny 19-byte TLS records to stress reassembly!
	var stream bytes.Buffer
	appendHS := func(hsType uint8, payload []byte) {
		stream.WriteByte(hsType)
		stream.WriteByte(byte(len(payload) >> 16))
		stream.WriteByte(byte(len(payload) >> 8))
		stream.WriteByte(byte(len(payload)))
		stream.Write(payload)
	}

	// 1. ServerHello (TLS 1.2, DHE-RSA-AES128-GCM-SHA256 = 0x009E, DEFLATE=1, renegotiation_info + status_request)
	var sh bytes.Buffer
	writeUint16(&sh, uint16(model.VersionTLS12))
	sh.Write(make([]byte, 32)) // random
	sh.WriteByte(0)            // session_id len
	writeUint16(&sh, 0x009E)   // cipher
	sh.WriteByte(0x01)         // compression = DEFLATE (CRIME!)
	var exts bytes.Buffer
	writeExtension(&exts, iana.ExtRenegotiationInfo, []byte{0x00})
	writeExtension(&exts, iana.ExtStatusRequest, nil)
	writeExtension(&exts, iana.ExtSignedCertificateTimestamp, []byte{0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD})
	writeUint16(&sh, uint16(exts.Len()))
	sh.Write(exts.Bytes())
	appendHS(iana.HandshakeTypeServerHello, sh.Bytes())

	// 2. Certificate (2 certs)
	cert1 := []byte{0x30, 0x03, 0x01, 0x02, 0x03}
	cert2 := []byte{0x30, 0x04, 0x04, 0x05, 0x06, 0x07}
	var certList bytes.Buffer
	for _, c := range [][]byte{cert1, cert2} {
		certList.WriteByte(0)
		certList.WriteByte(0)
		certList.WriteByte(byte(len(c)))
		certList.Write(c)
	}
	var certMsg bytes.Buffer
	certMsg.WriteByte(0)
	certMsg.WriteByte(0)
	certMsg.WriteByte(byte(certList.Len()))
	certMsg.Write(certList.Bytes())
	appendHS(iana.HandshakeTypeCertificate, certMsg.Bytes())

	// 3. CertificateStatus (stapled OCSP)
	ocspBytes := []byte{0x30, 0x06, 0xDE, 0xAD, 0xCA, 0xFE, 0x01, 0x02}
	var csMsg bytes.Buffer
	csMsg.WriteByte(0x01)
	csMsg.WriteByte(0)
	csMsg.WriteByte(0)
	csMsg.WriteByte(byte(len(ocspBytes)))
	csMsg.Write(ocspBytes)
	appendHS(iana.HandshakeTypeCertificateStatus, csMsg.Bytes())

	// 4. ServerKeyExchange: 512-bit DH prime (64 bytes, MSB=0x80) + g=2 + Ys + sigalg=0x0401
	dhP := make([]byte, 64)
	dhP[0] = 0x80
	dhP[63] = 0x01
	dhG := []byte{0x02}
	dhYs := make([]byte, 64)
	dhYs[0] = 0x40
	var ske bytes.Buffer
	writeUint16(&ske, uint16(len(dhP)))
	ske.Write(dhP)
	writeUint16(&ske, uint16(len(dhG)))
	ske.Write(dhG)
	writeUint16(&ske, uint16(len(dhYs)))
	ske.Write(dhYs)
	writeUint16(&ske, iana.SigRSA_PKCS1_SHA256)
	writeUint16(&ske, 4)
	ske.Write([]byte{1, 2, 3, 4})
	appendHS(iana.HandshakeTypeServerKeyExchange, ske.Bytes())

	// 5. ServerHelloDone
	appendHS(iana.HandshakeTypeServerHelloDone, nil)

	// Fragment across 19-byte TLS records
	var wireRecords bytes.Buffer
	rawHS := stream.Bytes()
	for i := 0; i < len(rawHS); i += 19 {
		end := i + 19
		if end > len(rawHS) {
			end = len(rawHS)
		}
		chunk := rawHS[i:end]
		wireRecords.WriteByte(iana.RecordTypeHandshake)
		writeUint16(&wireRecords, uint16(model.VersionTLS12))
		writeUint16(&wireRecords, uint16(len(chunk)))
		wireRecords.Write(chunk)
	}

	flight, err := ReadServerFlight(&wireRecords)
	if err != nil {
		t.Fatalf("ReadServerFlight: %v", err)
	}
	if !flight.GotServerHello || !flight.SawServerHelloDone {
		t.Fatalf("incomplete flight: %+v", flight)
	}
	if flight.CipherSuite != 0x009E || flight.CompressionMethod != 1 || !flight.RenegotiationExtSeen {
		t.Fatalf("unexpected ServerHello fields: %+v", flight)
	}
	if len(flight.CertsDER) != 2 || !bytes.Equal(flight.CertsDER[0], cert1) || !bytes.Equal(flight.CertsDER[1], cert2) {
		t.Fatalf("parsed CertsDER mismatch: %v", flight.CertsDER)
	}
	if !bytes.Equal(flight.RawCertWireMsg, certMsg.Bytes()) {
		t.Fatalf("RawCertWireMsg was not preserved verbatim")
	}
	if !bytes.Equal(flight.OCSPStaple, ocspBytes) {
		t.Fatalf("OCSPStaple mismatch")
	}
	if flight.DHE == nil || flight.DHE.PrimeBits != 512 || flight.DHE.Generator != 2 {
		t.Fatalf("DHE params mismatch: %+v", flight.DHE)
	}
	if flight.ServerSigScheme != iana.SigRSA_PKCS1_SHA256 {
		t.Fatalf("ServerSigScheme = 0x%04x, want 0x0401", flight.ServerSigScheme)
	}
}

func TestHelloRetryRequestAndFIPS203KeyShareValidity(t *testing.T) {
	// Verify all generated ML-KEM and hybrid ML-KEM key shares pass Go stdlib FIPS 203 encapsulation checks!
	cache := newKeyShareCache()

	ks768, ok := cache.Get(iana.GroupMLKEM768)
	if !ok || len(ks768) != mlkem.EncapsulationKeySize768 {
		t.Fatalf("MLKEM768 share len = %d", len(ks768))
	}
	if _, err := mlkem.NewEncapsulationKey768(ks768); err != nil {
		t.Fatalf("MLKEM768 share failed FIPS 203 modulus check: %v", err)
	}

	ksHybrid, ok := cache.Get(iana.GroupX25519MLKEM768)
	if !ok || len(ksHybrid) != 1216 {
		t.Fatalf("X25519MLKEM768 share len = %d, want 1216", len(ksHybrid))
	}
	if _, err := mlkem.NewEncapsulationKey768(ksHybrid[:1184]); err != nil {
		t.Fatalf("X25519MLKEM768 ML-KEM prefix failed FIPS 203 check: %v", err)
	}

	ksP384Hybrid, ok := cache.Get(iana.GroupSecP384r1MLKEM1024)
	if !ok || len(ksP384Hybrid) != 1665 {
		t.Fatalf("SecP384r1MLKEM1024 share len = %d, want 1665", len(ksP384Hybrid))
	}
	if _, err := mlkem.NewEncapsulationKey1024(ksP384Hybrid[97:]); err != nil {
		t.Fatalf("SecP384r1MLKEM1024 ML-KEM suffix failed FIPS 203 check: %v", err)
	}

	ks512, ok := cache.Get(iana.GroupMLKEM512)
	if !ok || len(ks512) != 800 {
		t.Fatalf("MLKEM512 share len = %d, want 800", len(ks512))
	}
	// Verify every 12-bit coefficient in MLKEM512 share is < 3329
	for i := 0; i < 768; i += 3 {
		c0 := uint16(ks512[i]) | (uint16(ks512[i+1]&0x0F) << 8)
		c1 := (uint16(ks512[i+1]) >> 4) | (uint16(ks512[i+2]) << 4)
		if c0 >= 3329 || c1 >= 3329 {
			t.Fatalf("MLKEM512 coefficient out of FIPS 203 range: c0=%d c1=%d", c0, c1)
		}
	}

	// Verify HelloRetryRequest parsing
	var sh bytes.Buffer
	writeUint16(&sh, uint16(model.VersionTLS12))
	sh.Write(helloRetryRequestRandom[:])
	sh.WriteByte(0)
	writeUint16(&sh, 0x1302)
	sh.WriteByte(0)
	var exts bytes.Buffer
	var sv [2]byte
	binary.BigEndian.PutUint16(sv[:], uint16(model.VersionTLS13))
	writeExtension(&exts, iana.ExtSupportedVersions, sv[:])
	var ksGroup [2]byte
	binary.BigEndian.PutUint16(ksGroup[:], iana.GroupX25519MLKEM768)
	writeExtension(&exts, iana.ExtKeyShare, ksGroup[:])
	writeUint16(&sh, uint16(exts.Len()))
	sh.Write(exts.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(iana.RecordTypeHandshake)
	writeUint16(&rec, uint16(model.VersionTLS12))
	writeUint16(&rec, uint16(4+sh.Len()))
	rec.WriteByte(iana.HandshakeTypeServerHello)
	rec.WriteByte(0)
	rec.WriteByte(byte(sh.Len() >> 8))
	rec.WriteByte(byte(sh.Len()))
	rec.Write(sh.Bytes())

	fl, err := ReadServerFlight(&rec)
	if err != nil {
		t.Fatalf("ReadServerFlight HRR: %v", err)
	}
	if !fl.IsHelloRetryRequest || fl.EffectiveVersion != model.VersionTLS13 || fl.SelectedGroup != iana.GroupX25519MLKEM768 {
		t.Fatalf("unexpected HRR parse: %+v", fl)
	}
}
