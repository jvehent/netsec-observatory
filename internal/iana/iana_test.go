package iana_test

import (
	"math/big"
	"testing"

	"github.com/jvehent/netsec-observatory/internal/iana"
)

func TestCipherSuiteRegistryCompleteness(t *testing.T) {
	all := iana.AllCipherSuites()
	if len(all) < 350 {
		t.Fatalf("expected >= 350 cipher suites in registry, got %d", len(all))
	}

	mustExist := []struct {
		id      uint16
		iana    string
		openssl string
		tls13   bool
		pfs     bool
		export  bool
	}{
		{0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXP-RC4-MD5", false, false, true},
		{0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA", false, false, false},
		{0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", false, false, false},
		{0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256", false, true, false},
		{0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", false, true, false},
		{0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", false, true, false},
		{0x1301, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", true, true, false},
		{0x1302, "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", true, true, false},
		{0x1303, "TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", true, true, false},
		{0x1304, "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256", true, true, false},
		{0x00C6, "TLS_SM4_GCM_SM3", "TLS_SM4_GCM_SM3", true, true, false},
	}

	for _, tc := range mustExist {
		got, ok := iana.LookupCipherSuite(tc.id)
		if !ok {
			t.Fatalf("cipher 0x%04X missing from registry", tc.id)
		}
		if got.IANAName != tc.iana {
			t.Errorf("0x%04X IANAName = %q, want %q", tc.id, got.IANAName, tc.iana)
		}
		if got.OpenSSLName != tc.openssl {
			t.Errorf("0x%04X OpenSSLName = %q, want %q", tc.id, got.OpenSSLName, tc.openssl)
		}
		if got.TLS13 != tc.tls13 {
			t.Errorf("0x%04X TLS13 = %v, want %v", tc.id, got.TLS13, tc.tls13)
		}
		if got.PFS != tc.pfs {
			t.Errorf("0x%04X PFS = %v, want %v", tc.id, got.PFS, tc.pfs)
		}
		if got.IsExport != tc.export {
			t.Errorf("0x%04X IsExport = %v, want %v", tc.id, got.IsExport, tc.export)
		}

		byName, ok := iana.LookupCipherByName(tc.openssl)
		if !ok || byName.ID != tc.id {
			t.Errorf("LookupCipherByName(%q) failed: got 0x%04X ok=%v", tc.openssl, byName.ID, ok)
		}
	}

	if !iana.IsGREASE(0x0A0A) || !iana.IsGREASE(0xFAFA) || iana.IsGREASE(0x1301) {
		t.Errorf("IsGREASE detection mismatch")
	}
}

func TestGroupsAndPQCKEMRegistry(t *testing.T) {
	pqcGroups := []uint16{
		iana.GroupMLKEM512,
		iana.GroupMLKEM768,
		iana.GroupMLKEM1024,
		iana.GroupSecP256r1MLKEM768,
		iana.GroupX25519MLKEM768,
		iana.GroupSecP384r1MLKEM1024,
		iana.GroupX25519Kyber768Draft00,
	}
	for _, gid := range pqcGroups {
		g, ok := iana.LookupGroup(gid)
		if !ok || !g.IsPQC {
			t.Fatalf("expected PQC group 0x%04X to be registered with IsPQC=true, got ok=%v %+v", gid, ok, g)
		}
	}

	// Verify RFC 7919 ffdhe2048 prime identification
	ffdhe2048Hex := "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1" +
		"D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9" +
		"7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561" +
		"2433F51F5F066ED0856365553DED1AF3B557135E7F57C935" +
		"984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735" +
		"30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB" +
		"B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19" +
		"0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
		"9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73" +
		"3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA" +
		"886B423861285C97FFFFFFFFFFFFFFFF"
	p, _ := new(big.Int).SetString(ffdhe2048Hex, 16)
	if got := iana.IdentifyKnownDHPrime(p); got != "ffdhe2048 (RFC 7919)" {
		t.Errorf("IdentifyKnownDHPrime = %q, want ffdhe2048 (RFC 7919)", got)
	}
}
