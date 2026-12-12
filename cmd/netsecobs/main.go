package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jvehent/netsec-observatory/internal/analyzer"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/refsync"
	"github.com/jvehent/netsec-observatory/internal/store"
	"github.com/jvehent/netsec-observatory/internal/tlshandshake"
	"github.com/jvehent/netsec-observatory/internal/trustsim"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printRootUsage(os.Stderr)
		return 1
	}

	switch args[0] {
	case "-h", "--help", "help":
		printRootUsage(os.Stdout)
		return 0
	case "version", "--version":
		fmt.Println("netsecobs v1.0.0")
		return 0
	case "scan":
		return runScanCmd(args[1:])
	case "cert":
		return runCertCmd(args[1:])
	case "sync-refs":
		return runSyncRefsCmd(args[1:])
	case "replay":
		return runReplayCmd(args[1:])
	case "campaign":
		return runCampaignCmd(args[1:])
	case "chains":
		return runChainsCmd(args[1:])
	case "paths":
		return runPathsCmd(args[1:])
	case "issuereecount":
		return runIssuerEECountCmd(args[1:])
	case "query":
		return runQueryCmd(args[1:])
	case "report":
		return runReportCmd(args[1:])
	default:
		// Support convenient shorthand `netsecobs example.com` or `netsecobs -j example.com`
		return runScanCmd(args)
	}
}

func printRootUsage(w *os.File) {
	fmt.Fprintf(w, `Usage:
  netsecobs scan [flags] <host[:port]>
  netsecobs cert [flags] <pem-file>
  netsecobs campaign <create|list|status|pause|resume> [flags]
  netsecobs chains <get|export> [flags] <target>
  netsecobs paths [flags] <cert-sha256>
  netsecobs issuereecount [flags] [ca-sha256]
  netsecobs query [flags] "<sql>"
  netsecobs report [flags] [summary|pqc|protocols|ciphers|cas|trust-divergences|sc081|hsts]
  netsecobs replay [flags]
  netsecobs sync-refs [flags]
  netsecobs [flags] <host[:port]>

Subcommands:
  scan           Perform a full DNS + SSLv2..TLSv1.3 + PQC + QUIC/H3 + HTTP/HSTS + Chrome/Firefox WebPKI scan
  cert           Offline X.509/MTC parser, zlint, SCT verifier, and Chrome/Firefox simulator over a PEM file
  campaign       Create, inspect, pause, or resume domain scan campaigns
  chains         Fetch or bulk-export verbatim raw PEM/wire certificate chains (.pem / .tar.zst)
  paths          Trace CA trust paths upward in pki.db from any certificate SHA-256
  issuereecount  Count distinct subscriber certificates anchored under each CA in pki.db
  query          Execute SQL across scans_YYYY_MM.db with pki.db and state.db auto-attached
  report         Generate Markdown, CSV, or JSON research reports (summary, pqc, protocols, cas, sc081, ...)
  replay         Offline re-parse stored raw certificate chains and re-run analyzers over SQLite shards
  sync-refs      Download fresh Chrome Root Store, Mozilla NSS, Chrome CT log_list, OneCRL, and CCADB feeds
  version     Print version information
  help        Show this help text

Run 'netsecobs <subcommand> --help' for subcommand flags.
`)
}

func runScanCmd(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		jsonOut      bool
		ipv4Only     bool
		ipv6Only     bool
		scanAllIPs   bool
		noQUIC       bool
		noHTTP       bool
		httpPort     int
		allowPrivate bool
		resolversCSV string
		timeout      time.Duration
		saveChains    string
		refsDir       string
		assertProfile string
		scanProfile   string
		excludeCIDRs  string
		noColor       bool
	)

	fs.BoolVar(&jsonOut, "json", false, "Output complete RawScanObservation as JSON")
	fs.BoolVar(&jsonOut, "j", false, "Output complete RawScanObservation as JSON (shorthand)")
	fs.BoolVar(&ipv4Only, "ipv4", false, "Scan IPv4 (A) endpoints only")
	fs.BoolVar(&ipv4Only, "4", false, "Scan IPv4 (A) endpoints only (shorthand)")
	fs.BoolVar(&ipv6Only, "ipv6", false, "Scan IPv6 (AAAA) endpoints only")
	fs.BoolVar(&ipv6Only, "6", false, "Scan IPv6 (AAAA) endpoints only (shorthand)")
	fs.BoolVar(&scanAllIPs, "all-ips", false, "Scan every resolved A/AAAA address instead of primary v4+v6")
	fs.BoolVar(&noQUIC, "no-quic", false, "Disable UDP QUIC / HTTP/3 probing")
	fs.BoolVar(&noHTTP, "no-http", false, "Disable HTTP/80 redirect and HTTPS/443 security header probing")
	fs.IntVar(&httpPort, "http-port", 80, "TCP port for cleartext HTTP->HTTPS redirect check (-1 to disable)")
	fs.BoolVar(&allowPrivate, "allow-private", false, "Allow scanning private/loopback RFC1918 targets (for local testing)")
	fs.StringVar(&resolversCSV, "resolver", "", "Comma-separated DNS resolver host:port list (defaults to system /etc/resolv.conf)")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "Per-probe connect and handshake timeout")
	fs.StringVar(&saveChains, "save-chains", "", "Directory where verbatim raw certificate chains (.pem, .wire.bin, .ocsp.der) are written")
	fs.StringVar(&refsDir, "refs-dir", "", "Optional directory of synced WebPKI reference feeds (defaults to embedded snapshot)")
	fs.StringVar(&assertProfile, "assert", "", "Assert security policy profile (modern|intermediate|old|pqc-hybrid|cnsa2|trusted); exits 2 on violation")
	fs.StringVar(&scanProfile, "profile", "exhaustive", "Scan depth profile (exhaustive | standard | fast)")
	fs.StringVar(&excludeCIDRs, "exclude-cidrs", "", "Optional comma-separated do-not-scan CIDRs")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"-http-port": true, "--http-port": true,
		"-resolver": true, "--resolver": true,
		"-timeout": true, "--timeout": true,
		"-save-chains": true, "--save-chains": true,
		"-refs-dir": true, "--refs-dir": true,
		"-assert": true, "--assert": true,
		"-profile": true, "--profile": true,
		"-exclude-cidrs": true, "--exclude-cidrs": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "error: expected exactly one <host[:port]> target, got %d\n\n", fs.NArg())
		fs.Usage()
		return 2
	}
	if ipv4Only && ipv6Only {
		fmt.Fprintln(os.Stderr, "error: --ipv4 and --ipv6 are mutually exclusive")
		return 2
	}
	if assertProfile != "" {
		if _, err := analyzer.EvaluateAssertion(&model.RawScanObservation{}, assertProfile); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
	}

	target := fs.Arg(0)
	opts := tlshandshake.DefaultScanOptions()
	opts.ScanProfile = scanProfile
	opts.ConnectTimeout = timeout
	opts.HandshakeTimeout = timeout
	opts.IPv4Only = ipv4Only
	opts.IPv6Only = ipv6Only
	opts.ScanAllIPs = scanAllIPs
	opts.DisableQUIC = noQUIC
	opts.DisableHTTP = noHTTP
	opts.HTTPPort = httpPort
	opts.AllowPrivateIPs = allowPrivate
	opts.RefsDir = refsDir

	if excludeCIDRs != "" {
		for _, raw := range strings.Split(excludeCIDRs, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			pfx, pErr := netip.ParsePrefix(raw)
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "error: invalid --exclude-cidrs prefix %q: %v\n", raw, pErr)
				return 2
			}
			opts.ExcludedCIDRs = append(opts.ExcludedCIDRs, pfx)
		}
	}

	if resolversCSV != "" {
		for _, r := range strings.Split(resolversCSV, ",") {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			if !strings.Contains(r, ":") {
				r += ":53"
			}
			opts.DNSResolvers = append(opts.DNSResolvers, r)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	engine := tlshandshake.NewEngine(opts)
	obs, err := engine.Scan(ctx, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
		return 1
	}

	var savedFiles []string
	if saveChains != "" {
		files, saveErr := writeRawChainsToDir(saveChains, obs.ObservedRawChains)
		if saveErr != nil {
			fmt.Fprintf(os.Stderr, "error saving raw chains: %v\n", saveErr)
			return 1
		}
		savedFiles = files
	}

	var assertRes *model.AssertionResult
	if assertProfile != "" {
		ar, aErr := analyzer.EvaluateAssertion(obs, assertProfile)
		if aErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", aErr)
			return 2
		}
		assertRes = &ar
		if obs.Analysis != nil {
			obs.Analysis.Assertion = assertRes
		}
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(obs); err != nil {
			fmt.Fprintf(os.Stderr, "json encode failed: %v\n", err)
			return 1
		}
		if assertRes != nil && !assertRes.Passed {
			return 2
		}
		return 0
	}

	useColor := !noColor && os.Getenv("NO_COLOR") == "" && isStdoutTerminal()
	renderScanObservation(os.Stdout, obs, savedFiles, useColor)
	if assertRes != nil && !assertRes.Passed {
		return 2
	}
	return 0
}

func runCertCmd(args []string) int {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		host     string
		refsDir  string
		jsonOut  bool
		noColor  bool
		enableAIA bool
	)
	fs.StringVar(&host, "host", "", "Optional hostname to verify SANs and static pins against")
	fs.StringVar(&refsDir, "refs-dir", "", "Optional directory of synced WebPKI reference feeds")
	fs.BoolVar(&enableAIA, "aia", false, "Allow live HTTP AIA intermediate chasing in Chrome simulation")
	fs.BoolVar(&jsonOut, "json", false, "Output ChainAnalysis as JSON")
	fs.BoolVar(&jsonOut, "j", false, "Output ChainAnalysis as JSON (shorthand)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"-host": true, "--host": true,
		"-refs-dir": true, "--refs-dir": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "error: expected <pem-file> path")
		fs.Usage()
		return 2
	}

	fCert, err := os.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", fs.Arg(0), err)
		return 1
	}
	const maxCertFileBytes = 16 * 1024 * 1024
	rawBytes, err := io.ReadAll(io.LimitReader(fCert, maxCertFileBytes+1))
	_ = fCert.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", fs.Arg(0), err)
		return 1
	}
	if len(rawBytes) > maxCertFileBytes {
		fmt.Fprintf(os.Stderr, "error: certificate file exceeds %d byte safety limit\n", maxCertFileBytes)
		return 1
	}

	var ders [][]byte
	rest := rawBytes
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			ders = append(ders, blk.Bytes)
		}
	}
	if len(ders) == 0 && len(rawBytes) > 0 {
		// Treat as raw single DER certificate
		ders = [][]byte{rawBytes}
	}
	if len(ders) == 0 {
		fmt.Fprintln(os.Stderr, "error: no certificates found in input file")
		return 1
	}

	var refs *refsync.Bundle
	if refsDir != "" {
		refs, err = refsync.LoadBundleFromDir(refsDir)
	} else {
		refs, err = refsync.DefaultBundle()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "load reference bundle: %v\n", err)
		return 1
	}

	sim, err := trustsim.NewSimulator(trustsim.Options{
		Refs:            refs,
		RunZLint:        true,
		EnableChromeAIA: enableAIA,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init simulator: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rawChain := model.NewRawCertChain(0, "offline-file", nil, ders, nil, nil)
	analysis := sim.EvaluateChain(ctx, rawChain, host)

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(analysis)
		return 0
	}

	useColor := !noColor && os.Getenv("NO_COLOR") == "" && isStdoutTerminal()
	renderChainAnalyses(os.Stdout, []model.ChainAnalysis{analysis}, makePalette(useColor))
	return 0
}

func runSyncRefsCmd(args []string) int {
	fs := flag.NewFlagSet("sync-refs", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		outDir       string
		includeCCADB bool
		jsonOut      bool
	)
	fs.StringVar(&outDir, "dir", "./data/refs", "Target directory for downloaded WebPKI reference feeds")
	fs.BoolVar(&includeCCADB, "ccadb", true, "Also download CCADB PublicAllIntermediateCertsWithPEMCSV for Firefox intermediate preloading")
	fs.BoolVar(&jsonOut, "json", false, "Output sync summary as JSON")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := refsync.SyncAll(ctx, outDir, includeCCADB)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sync-refs failed: %v\n", err)
		return 1
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	fmt.Printf("Synced WebPKI references into %s:\n", res.OutDir)
	fmt.Printf("  Chrome Root Store anchors : %d\n", res.ChromeRootsCount)
	fmt.Printf("  Firefox TLS Root anchors  : %d\n", res.FirefoxRootsCount)
	fmt.Printf("  Chrome v3 CT Logs         : %d\n", res.CTLogsCount)
	fmt.Printf("  Mozilla OneCRL entries    : %d\n", res.OneCRLCount)
	fmt.Printf("  CCADB Interm Subjects     : %d\n", res.CCADBIntermSubjects)
	return 0
}

func runReplayCmd(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		dataDir       string
		refsDir       string
		reparseChains bool
		runZLint      bool
		sinceStr      string
		shardKey      string
		jsonOut       bool
	)
	fs.StringVar(&dataDir, "data-dir", "./data", "Data directory containing state.db, pki.db, and scans_YYYY_MM.db")
	fs.StringVar(&refsDir, "refs-dir", "", "Optional directory of synced WebPKI reference feeds")
	fs.BoolVar(&reparseChains, "reparse-chains", false, "Re-parse verbatim raw_chain_pem / raw_wire_cert_msg in pki.db before re-evaluating scans")
	fs.BoolVar(&runZLint, "zlint", false, "Re-run zlint over leaf certificates during --reparse-chains")
	fs.StringVar(&sinceStr, "since", "", "Optional RFC3339 or YYYY-MM-DD lower bound on scanned_at")
	fs.StringVar(&shardKey, "shard", "", "Optional single monthly shard key (e.g. 2026_12)")
	fs.BoolVar(&jsonOut, "json", false, "Output replay summary as JSON")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	var since time.Time
	if sinceStr != "" {
		if t, err := time.Parse(time.RFC3339, sinceStr); err == nil {
			since = t
		} else if t2, err2 := time.Parse("2006-01-02", sinceStr); err2 == nil {
			since = t2
		} else {
			fmt.Fprintf(os.Stderr, "invalid --since %q (expected YYYY-MM-DD or RFC3339)\n", sinceStr)
			return 2
		}
	}

	mgr, err := store.Open(store.Options{
		DataDir:         dataDir,
		RefsDir:         refsDir,
		EnableChromeAIA: false,
		RunZLint:        runZLint,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := mgr.Replay(ctx, store.ReplayOptions{
		ReparseChains: reparseChains,
		RunZLint:      runZLint,
		Since:         since,
		ShardKey:      shardKey,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "replay failed: %v\n", err)
		return 1
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	fmt.Printf("Offline replay completed in %dms (%.0f scans/sec): reparsed_chains=%d replayed_scans=%d\n",
		res.DurationMs, res.ScansPerSec, res.ReparsedChains, res.ReplayedScans)
	return 0
}

func writeRawChainsToDir(dir string, chains []model.RawCertChain) ([]string, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	var written []string
	for _, ch := range chains {
		if !model.IsValidSHA256Hex(ch.ChainSHA256) {
			continue
		}
		if ch.RawChainPEM != "" {
			pemPath := filepath.Join(dir, ch.ChainSHA256+".pem")
			if err := os.WriteFile(pemPath, []byte(ch.RawChainPEM), 0644); err != nil {
				return nil, err
			}
			written = append(written, pemPath)
		}
		if len(ch.RawWireCertMsg) > 0 {
			wirePath := filepath.Join(dir, ch.ChainSHA256+".wire.bin")
			if err := os.WriteFile(wirePath, ch.RawWireCertMsg, 0644); err != nil {
				return nil, err
			}
			written = append(written, wirePath)
		}
		if len(ch.RawOCSPStaple) > 0 {
			ocspPath := filepath.Join(dir, ch.ChainSHA256+".ocsp.der")
			if err := os.WriteFile(ocspPath, ch.RawOCSPStaple, 0644); err != nil {
				return nil, err
			}
			written = append(written, ocspPath)
		}
	}
	return written, nil
}

func reorderFlagsFirst(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func isStdoutTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
