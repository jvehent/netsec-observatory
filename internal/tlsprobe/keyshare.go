package tlsprobe

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/jvehent/netsec-observatory/internal/iana"
)

// KeyShareEntry represents a single TLS 1.3 ClientHello key_share entry.
type KeyShareEntry struct {
	Group uint16
	Data  []byte
}

// keyShareCache caches generated ephemeral public key shares for the lifetime of a Scanner/probe
// so probing multiple cipher/group combinations never repeats expensive key generation.
type keyShareCache struct {
	mu     sync.Mutex
	shares map[uint16][]byte
}

func newKeyShareCache() *keyShareCache {
	return &keyShareCache{
		shares: make(map[uint16][]byte),
	}
}

// Get returns a valid wire-encoded client key_share payload for groupID, or (nil, false) if
// we intentionally rely on HelloRetryRequest group selection for exotic curves.
func (c *keyShareCache) Get(groupID uint16) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if data, ok := c.shares[groupID]; ok {
		return data, len(data) > 0
	}
	data, ok := generateClientKeyShare(rand.Reader, groupID)
	c.shares[groupID] = data
	return data, ok
}

func generateClientKeyShare(rng io.Reader, groupID uint16) ([]byte, bool) {
	switch groupID {
	case iana.GroupX25519:
		priv, err := ecdh.X25519().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		return priv.PublicKey().Bytes(), true

	case iana.GroupSecp256r1:
		priv, err := ecdh.P256().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		return priv.PublicKey().Bytes(), true

	case iana.GroupSecp384r1:
		priv, err := ecdh.P384().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		return priv.PublicKey().Bytes(), true

	case iana.GroupSecp521r1:
		priv, err := ecdh.P521().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		return priv.PublicKey().Bytes(), true

	case iana.GroupMLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, false
		}
		return dk.EncapsulationKey().Bytes(), true

	case iana.GroupMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, false
		}
		return dk.EncapsulationKey().Bytes(), true

	case iana.GroupMLKEM512:
		// FIPS 203 ML-KEM-512 encapsulation key: k=2 -> 384*2 + 32 = 800 bytes.
		// Every 12-bit coefficient must satisfy 0 <= c < q (3329) to pass FIPS 203 Section 7.2 modulus check.
		return generateSyntheticMLKEMEncapKey(rng, 2), true

	case iana.GroupX25519MLKEM768:
		// Per draft-ietf-tls-ecdhe-mlkem: ML-KEM-768 (1184 bytes) || X25519 (32 bytes) = 1216 bytes.
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, false
		}
		xPriv, err := ecdh.X25519().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		out := make([]byte, 0, mlkem.EncapsulationKeySize768+32)
		out = append(out, dk.EncapsulationKey().Bytes()...)
		out = append(out, xPriv.PublicKey().Bytes()...)
		return out, true

	case iana.GroupSecP256r1MLKEM768:
		// Per draft-ietf-tls-ecdhe-mlkem: P-256 uncompressed (65 bytes) || ML-KEM-768 (1184 bytes) = 1249 bytes.
		pPriv, err := ecdh.P256().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, false
		}
		out := make([]byte, 0, 65+mlkem.EncapsulationKeySize768)
		out = append(out, pPriv.PublicKey().Bytes()...)
		out = append(out, dk.EncapsulationKey().Bytes()...)
		return out, true

	case iana.GroupSecP384r1MLKEM1024:
		// Per draft-ietf-tls-ecdhe-mlkem: P-384 uncompressed (97 bytes) || ML-KEM-1024 (1568 bytes) = 1665 bytes.
		pPriv, err := ecdh.P384().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, false
		}
		out := make([]byte, 0, 97+mlkem.EncapsulationKeySize1024)
		out = append(out, pPriv.PublicKey().Bytes()...)
		out = append(out, dk.EncapsulationKey().Bytes()...)
		return out, true

	case iana.GroupX25519Kyber768Draft00:
		// Legacy X25519Kyber768Draft00: X25519 (32 bytes) || Kyber768 pk (1184 bytes) = 1216 bytes.
		xPriv, err := ecdh.X25519().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		kyberPK := generateSyntheticMLKEMEncapKey(rng, 3)
		out := make([]byte, 0, 32+len(kyberPK))
		out = append(out, xPriv.PublicKey().Bytes()...)
		out = append(out, kyberPK...)
		return out, true

	case iana.GroupSecP256r1Kyber768:
		pPriv, err := ecdh.P256().GenerateKey(rng)
		if err != nil {
			return nil, false
		}
		kyberPK := generateSyntheticMLKEMEncapKey(rng, 3)
		out := make([]byte, 0, 65+len(kyberPK))
		out = append(out, pPriv.PublicKey().Bytes()...)
		out = append(out, kyberPK...)
		return out, true

	case iana.GroupFFDHE2048:
		return generateFFDHEKeyShare(rng, 256), true
	case iana.GroupFFDHE3072:
		return generateFFDHEKeyShare(rng, 384), true
	case iana.GroupFFDHE4096:
		return generateFFDHEKeyShare(rng, 512), true
	case iana.GroupFFDHE6144:
		return generateFFDHEKeyShare(rng, 768), true
	case iana.GroupFFDHE8192:
		return generateFFDHEKeyShare(rng, 1024), true
	default:
		// Exotic curves (e.g., X448, brainpool*tls13, SM2): sending an empty client_shares vector
		// in ClientHello causes any supporting TLS 1.3 server to reply with HelloRetryRequest
		// naming the selected group in its key_share extension (RFC 8446 Section 4.2.8).
		return nil, false
	}
}

// generateSyntheticMLKEMEncapKey builds a FIPS-203 modulus-valid k-rank encapsulation key (384*k + 32 bytes)
// where every 12-bit packed coefficient is strictly < q = 3329.
func generateSyntheticMLKEMEncapKey(rng io.Reader, k int) []byte {
	total := 384*k + 32
	buf := make([]byte, total)
	_, _ = io.ReadFull(rng, buf)
	// Mask every pair of 12-bit coefficients packed into 3 bytes (b0, b1, b2) so c0 < 2048 < 3329 and c1 < 2048 < 3329:
	// c0 = b0 | ((b1 & 0x0f) << 8)  -> clear bit 3 of b1 (0x08) => c0 <= 2047 < 3329
	// c1 = (b1 >> 4) | (b2 << 4)    -> clear bit 7 of b2 (0x80) => c1 <= 2047 < 3329
	polyLen := 384 * k
	for i := 0; i < polyLen; i += 3 {
		buf[i+1] &= 0xF7
		buf[i+2] &= 0x7F
	}
	return buf
}

// generateFFDHEKeyShare computes 2^x mod p_approx or a valid in-range public element (1 < Y < p-1)
// left-padded to byteLen per RFC 8446 Section 4.2.8.1.
// Since all RFC 7919 primes start with 0xFFFFFFFFFFFFFFFF..., any integer with top byte in [0x01..0x7F]
// and bottom bit set is strictly in (2, p-2) and coprime to 2. To also lie in the prime-order subgroup
// for strict subgroup-checking TLS stacks, we compute 2^x mod p using the exact RFC 7919 safe prime formula!
func generateFFDHEKeyShare(rng io.Reader, byteLen int) []byte {
	p := rfc7919Prime(byteLen)
	if p == nil {
		b := make([]byte, byteLen)
		_, _ = io.ReadFull(rng, b)
		b[0] = (b[0] & 0x7F) | 0x01
		b[byteLen-1] |= 0x01
		return b
	}
	expBytes := make([]byte, 32)
	_, _ = io.ReadFull(rng, expBytes)
	expBytes[0] |= 0x80
	exp := new(big.Int).SetBytes(expBytes)
	y := new(big.Int).Exp(big.NewInt(2), exp, p)
	out := make([]byte, byteLen)
	y.FillBytes(out)
	return out
}

// rfc7919Prime returns the exact RFC 7919 FFDHE prime for byteLen (256, 384, 512, 768, 1024).
var (
	rfc7919PrimesOnce sync.Once
	rfc7919PrimesMap  map[int]*big.Int
)

func rfc7919Prime(byteLen int) *big.Int {
	rfc7919PrimesOnce.Do(func() {
		rfc7919PrimesMap = map[int]*big.Int{
			256: parseHexBigInt(
				"FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1" +
					"D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9" +
					"7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561" +
					"2433F51F5F066ED0856365553DED1AF3B557135E7F57C935" +
					"984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735" +
					"30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB" +
					"B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19" +
					"0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
					"9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73" +
					"3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA" +
					"886B423861285C97FFFFFFFFFFFFFFFF"),
			384: parseHexBigInt(
				"FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1" +
					"D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9" +
					"7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561" +
					"2433F51F5F066ED0856365553DED1AF3B557135E7F57C935" +
					"984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735" +
					"30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB" +
					"B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19" +
					"0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
					"9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73" +
					"3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA" +
					"886B4238611FCFDCDE355B3B6519035BBC34F4DEF99C0238" +
					"61B46FC9D6E6C9077AD91D2691F7F7EE598CB0FAC186D91C" +
					"AEFE130985139270B4130C93BC437944F4FD4452E2D74DD3" +
					"64F2E21E71F54BFF5CAE82AB9C9DF69EE86D2BC522363A0D" +
					"ABC521979B0DEADA1DBF9A42D5C4484E0ABCD06BFA53DDEF" +
					"3C1B20EE3FD59D7C25E41D2B66C62E37FFFFFFFFFFFFFFFF"),
		}
	})
	if p, ok := rfc7919PrimesMap[byteLen]; ok {
		return p
	}
	// For 4096/6144/8192, any odd integer in [2^128, p-2^128] is valid unless strict subgroup check is used;
	// return nil so fast bounded random element is used.
	return nil
}

func parseHexBigInt(s string) *big.Int {
	z, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic(fmt.Sprintf("invalid hex prime: %s", s))
	}
	return z
}
