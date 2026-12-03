package refsync

import (
	"bytes"
	"compress/gzip"
	"context"
	"embed"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

//go:embed embedded/*.gz
var embeddedFS embed.FS

// Upstream authoritative URLs for live `netsecobs sync-refs`.
const (
	URLChromeRootTextproto = "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT"
	URLChromeRootCerts     = "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT"
	URLMozillaCertdata     = "https://hg-edge.mozilla.org/projects/nss/raw-file/tip/lib/ckfw/builtins/certdata.txt"
	URLChromeCTLogListV3   = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
	URLMozillaOneCRL       = "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/intermediates/records"
	URLCCADBIntermediates  = "https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV"
)

var (
	defaultBundleOnce sync.Once
	defaultBundle     *Bundle
	defaultBundleErr  error
)

// DefaultBundle loads and caches the embedded authoritative Chrome Root Store, Mozilla NSS Root Store,
// and Chrome v3 CT Log List snapshot (~15 ms once per process).
func DefaultBundle() (*Bundle, error) {
	defaultBundleOnce.Do(func() {
		defaultBundle, defaultBundleErr = LoadBundleFromDir("")
	})
	return defaultBundle, defaultBundleErr
}

// LoadBundleFromDir loads the embedded baseline snapshot and overlays any fresher synced files found in refsDir.
func LoadBundleFromDir(refsDir string) (*Bundle, error) {
	b := NewEmptyBundle()

	loadRawOrEmbedded := func(syncedFilename, embeddedPath string) ([]byte, error) {
		if refsDir != "" {
			p := filepath.Join(refsDir, syncedFilename)
			if raw, err := os.ReadFile(p); err == nil && len(raw) > 0 {
				return raw, nil
			}
		}
		f, err := embeddedFS.Open(embeddedPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		return io.ReadAll(gz)
	}

	chromeProto, err := loadRawOrEmbedded("chrome_root_store.textproto", "embedded/chrome_root_store.textproto.gz")
	if err != nil {
		return nil, fmt.Errorf("refsync: load chrome textproto: %w", err)
	}
	chromeCerts, err := loadRawOrEmbedded("chrome_root_store.certs", "embedded/chrome_root_store.certs.gz")
	if err != nil {
		return nil, fmt.Errorf("refsync: load chrome certs: %w", err)
	}
	if err := ParseChromeRootStore(chromeProto, chromeCerts, b); err != nil {
		return nil, fmt.Errorf("refsync: parse chrome root store: %w", err)
	}

	mozCertdata, err := loadRawOrEmbedded("mozilla_certdata.txt", "embedded/mozilla_certdata.txt.gz")
	if err != nil {
		return nil, fmt.Errorf("refsync: load mozilla certdata: %w", err)
	}
	if err := ParseMozillaCertdata(mozCertdata, b); err != nil {
		return nil, fmt.Errorf("refsync: parse mozilla certdata: %w", err)
	}

	ctJSON, err := loadRawOrEmbedded("ct_log_list.json", "embedded/ct_log_list.json.gz")
	if err != nil {
		return nil, fmt.Errorf("refsync: load ct log list: %w", err)
	}
	if err := ParseCTLogListV3(ctJSON, b); err != nil {
		return nil, fmt.Errorf("refsync: parse ct log list: %w", err)
	}

	// Optional overlaid synced datasets (OneCRL & CCADB Preloaded Intermediates)
	if refsDir != "" {
		if oneCRLBytes, err := os.ReadFile(filepath.Join(refsDir, "mozilla_onecrl.json")); err == nil {
			_ = ParseOneCRLJSON(oneCRLBytes, b)
		}
		if ccadbBytes, err := os.ReadFile(filepath.Join(refsDir, "ccadb_intermediates.csv")); err == nil {
			_ = ParseCCADBIntermediatesCSV(ccadbBytes, b)
		}
	}

	return b, nil
}

// SyncResult summarizes files updated by SyncAll.
type SyncResult struct {
	OutDir              string   `json:"out_dir"`
	ChromeRootsCount    int      `json:"chrome_roots_count"`
	FirefoxRootsCount   int      `json:"firefox_roots_count"`
	CTLogsCount         int      `json:"ct_logs_count"`
	OneCRLCount         int      `json:"onecrl_records_count"`
	CCADBIntermSubjects int      `json:"ccadb_intermediate_subjects"`
	UpdatedFiles        []string `json:"updated_files"`
}

// SyncAll downloads live Chrome Root Store, Mozilla NSS certdata.txt, Chrome v3 CT logs,
// Mozilla OneCRL, and CCADB Preloaded Intermediates into outDir and validates parsing.
func SyncAll(ctx context.Context, outDir string, includeCCADB bool) (*SyncResult, error) {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 45 * time.Second}

	fetch := func(url string, decodeBase64 bool) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024*1024))
		if err != nil {
			return nil, err
		}
		if decodeBase64 {
			decoded, dErr := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(body)))
			if dErr != nil {
				return nil, dErr
			}
			return decoded, nil
		}
		return body, nil
	}

	type job struct {
		filename string
		url      string
		b64      bool
	}
	jobs := []job{
		{"chrome_root_store.textproto", URLChromeRootTextproto, true},
		{"chrome_root_store.certs", URLChromeRootCerts, true},
		{"mozilla_certdata.txt", URLMozillaCertdata, false},
		{"ct_log_list.json", URLChromeCTLogListV3, false},
		{"mozilla_onecrl.json", URLMozillaOneCRL, false},
	}
	if includeCCADB {
		jobs = append(jobs, job{"ccadb_intermediates.csv", URLCCADBIntermediates, false})
	}

	var updated []string
	for _, j := range jobs {
		data, err := fetch(j.url, j.b64)
		if err != nil {
			return nil, fmt.Errorf("sync %s: %w", j.filename, err)
		}
		dst := filepath.Join(outDir, j.filename)
		if err := os.WriteFile(dst, data, 0644); err != nil {
			return nil, err
		}
		updated = append(updated, dst)
	}

	b, err := LoadBundleFromDir(outDir)
	if err != nil {
		return nil, err
	}

	ffTrusted := 0
	for _, r := range b.FirefoxRoots {
		if r.IsTrustedForTLS() {
			ffTrusted++
		}
	}

	return &SyncResult{
		OutDir:              outDir,
		ChromeRootsCount:    len(b.ChromeRoots),
		FirefoxRootsCount:   ffTrusted,
		CTLogsCount:         len(b.CTLogsByHex),
		OneCRLCount:         len(b.OneCRLByIssuerSer) + len(b.OneCRLByPubKeyHash),
		CCADBIntermSubjects: len(b.CCADBIntermediatesBySubject),
		UpdatedFiles:        updated,
	}, nil
}
