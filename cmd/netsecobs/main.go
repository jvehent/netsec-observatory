package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/tlshandshake"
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
		fmt.Println("netsecobs v0.2.0 (Milestone 2)")
		return 0
	case "scan":
		return runScanCmd(args[1:])
	default:
		// Support convenient shorthand `netsecobs example.com` or `netsecobs -j example.com`
		// just like `cipherscan` and `tlsobs`!
		return runScanCmd(args)
	}
}

func printRootUsage(w *os.File) {
	fmt.Fprintf(w, `Usage:
  netsecobs scan [flags] <host[:port]>
  netsecobs [flags] <host[:port]>

Subcommands:
  scan        Perform a full standalone DNS + SSLv2..TLSv1.3 + PQC + QUIC/HTTP/3 + HTTP/HSTS scan
  version     Print version information
  help        Show this help text

Run 'netsecobs scan --help' for scan flags.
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
		saveChains   string
		noColor      bool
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
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")

	// Allow flags after positional target too (e.g. `netsecobs scan example.com -j`)
	reordered := reorderFlagsFirst(args)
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

	target := fs.Arg(0)
	opts := tlshandshake.DefaultScanOptions()
	opts.ConnectTimeout = timeout
	opts.HandshakeTimeout = timeout
	opts.IPv4Only = ipv4Only
	opts.IPv6Only = ipv6Only
	opts.ScanAllIPs = scanAllIPs
	opts.DisableQUIC = noQUIC
	opts.DisableHTTP = noHTTP
	opts.HTTPPort = httpPort
	opts.AllowPrivateIPs = allowPrivate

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

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(obs); err != nil {
			fmt.Fprintf(os.Stderr, "json encode failed: %v\n", err)
			return 1
		}
		return 0
	}

	useColor := !noColor && os.Getenv("NO_COLOR") == "" && isStdoutTerminal()
	renderScanObservation(os.Stdout, obs, savedFiles, useColor)
	return 0
}

func writeRawChainsToDir(dir string, chains []model.RawCertChain) ([]string, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	var written []string
	for _, ch := range chains {
		if ch.ChainSHA256 == "" {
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

// reorderFlagsFirst moves flags before positional arguments so `netsecobs scan example.com -j` works naturally.
func reorderFlagsFirst(args []string) []string {
	valueFlags := map[string]bool{
		"-http-port": true, "--http-port": true,
		"-resolver": true, "--resolver": true,
		"-timeout": true, "--timeout": true,
		"-save-chains": true, "--save-chains": true,
	}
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
