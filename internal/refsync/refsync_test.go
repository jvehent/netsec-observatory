package refsync_test

import (
	"testing"

	"github.com/jvehent/netsec-observatory/internal/refsync"
)

func TestDefaultEmbeddedBundleLoadsAuthoritativeStores(t *testing.T) {
	b, err := refsync.DefaultBundle()
	if err != nil {
		t.Fatalf("DefaultBundle failed: %v", err)
	}
	if b.ChromeVersionMajor < 40 || len(b.ChromeRoots) < 80 {
		t.Fatalf("unexpected Chrome Root Store stats: version=%d count=%d", b.ChromeVersionMajor, len(b.ChromeRoots))
	}

	ffTLSCount := 0
	ffDistrustAfterCount := 0
	for _, r := range b.FirefoxRoots {
		if r.IsTrustedForTLS() {
			ffTLSCount++
		}
		if r.ServerDistrustAfter != nil {
			ffDistrustAfterCount++
		}
	}
	if ffTLSCount < 80 {
		t.Fatalf("expected >= 80 TLS-trusted roots in Mozilla NSS certdata.txt, got %d", ffTLSCount)
	}
	if ffDistrustAfterCount == 0 {
		t.Fatalf("expected at least one CKA_NSS_SERVER_DISTRUST_AFTER rule parsed from Mozilla NSS certdata.txt")
	}

	if len(b.CTLogsByHex) < 50 {
		t.Fatalf("expected >= 50 CT logs parsed from Chrome v3 log_list.json, got %d", len(b.CTLogsByHex))
	}

	// Verify ISRG Root X1 (Let's Encrypt) is present in both Chrome and Firefox stores!
	const isrgRootX1SHA256 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
	if _, ok := b.ChromeRoots[isrgRootX1SHA256]; !ok {
		t.Errorf("ISRG Root X1 missing from ChromeRoots")
	}
	if ff, ok := b.FirefoxRoots[isrgRootX1SHA256]; !ok || !ff.IsTrustedForTLS() {
		t.Errorf("ISRG Root X1 missing or untrusted in FirefoxRoots: ok=%v %+v", ok, ff)
	}
}
