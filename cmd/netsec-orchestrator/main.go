package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jvehent/netsec-observatory/internal/fleet"
	"github.com/jvehent/netsec-observatory/internal/store"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("netsec-orchestrator", flag.ContinueOnError)
	var (
		listenAddr      string
		dataDir         string
		refsDir         string
		mirrorChainsDir string
		authToken       string
		allowAnyIP      bool
		extraCIDRsCSV   string
		leaseDur        time.Duration
		enableAIA       bool
		runZLint        bool
		campaignFile    string
		campaignName    string
		campaignMode    string
		campaignProfile string
	)

	fs.StringVar(&listenAddr, "listen", "127.0.0.1:8080", "HTTP listen address (bind to 127.0.0.1:8080 or Tailscale 100.x.y.z:8080)")
	fs.StringVar(&dataDir, "data-dir", "./data", "Directory storing state.db, pki.db, and monthly scans_YYYY_MM.db shards")
	fs.StringVar(&refsDir, "refs-dir", "", "Optional directory of synced WebPKI reference feeds")
	fs.StringVar(&mirrorChainsDir, "mirror-chains-dir", "", "Optional content-addressed raw chain directory (<dir>/<ab>/<cd>/<sha256>.pem)")
	fs.StringVar(&authToken, "auth-token", os.Getenv("NETSECOBS_TOKEN"), "Optional Bearer token required on agent/operator API calls")
	fs.BoolVar(&allowAnyIP, "allow-any-agent-ip", false, "Allow agent API calls from non-Tailscale/non-loopback IPs")
	fs.StringVar(&extraCIDRsCSV, "allow-cidrs", "", "Comma-separated extra CIDRs permitted to access the agent/operator API")
	fs.DurationVar(&leaseDur, "lease-duration", 3*time.Minute, "Duration of each agent batch lease before automatic recovery")
	fs.BoolVar(&enableAIA, "enable-aia", true, "Enable Chrome HTTP AIA intermediate chasing during ingestion")
	fs.BoolVar(&runZLint, "zlint", true, "Run zlint RFC 5280 / CA/B Forum BR lints on newly discovered certificates")
	fs.StringVar(&campaignFile, "load-campaign", "", "Optional domain list / Tranco CSV file to load into a new campaign on startup")
	fs.StringVar(&campaignName, "campaign-name", "", "Optional name for --load-campaign")
	fs.StringVar(&campaignMode, "campaign-mode", "any-vantage", "Campaign mode for --load-campaign (any-vantage | all-vantages)")
	fs.StringVar(&campaignProfile, "campaign-profile", "standard", "Scan profile for --load-campaign (standard | fast | exhaustive)")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	var extraCIDRs []netip.Prefix
	if extraCIDRsCSV != "" {
		for _, raw := range strings.Split(extraCIDRsCSV, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "invalid CIDR %q: %v\n", raw, err)
				return 2
			}
			extraCIDRs = append(extraCIDRs, pfx)
		}
	}

	mgr, err := store.Open(store.Options{
		DataDir:         dataDir,
		RefsDir:         refsDir,
		MirrorChainsDir: mirrorChainsDir,
		EnableChromeAIA: enableAIA,
		RunZLint:        runZLint,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open store in %s: %v\n", dataDir, err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if campaignFile != "" {
		f, err := os.Open(campaignFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open campaign file %s: %v\n", campaignFile, err)
			return 1
		}
		targets, pErr := store.ParseDomainList(f, 443, 0)
		_ = f.Close()
		if pErr != nil {
			fmt.Fprintf(os.Stderr, "parse campaign file %s: %v\n", campaignFile, pErr)
			return 1
		}
		cr, cErr := mgr.CreateCampaign(ctx, store.CreateCampaignRequest{
			Name:        campaignName,
			Mode:        campaignMode,
			ScanProfile: campaignProfile,
			Targets:     targets,
		})
		if cErr != nil {
			fmt.Fprintf(os.Stderr, "create campaign failed: %v\n", cErr)
			return 1
		}
		log.Printf("Loaded campaign #%d (%q): %d targets (mode=%s profile=%s)",
			cr.ID, cr.Name, cr.TotalTargets, cr.Mode, cr.ScanProfile)
	}

	apiSrv := fleet.NewServer(fleet.ServerOptions{
		Store:           mgr,
		AuthToken:       authToken,
		AllowAnyAgentIP: allowAnyIP,
		ExtraAgentCIDRs: extraCIDRs,
		LeaseDuration:   leaseDur,
	})

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           apiSrv,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("netsec-orchestrator listening on http://%s (data_dir=%s)", listenAddr, mgr.DataDir())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		log.Printf("shutting down netsec-orchestrator...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return 0
	case srvErr := <-errCh:
		if srvErr != nil {
			fmt.Fprintf(os.Stderr, "http server error: %v\n", srvErr)
			return 1
		}
		return 0
	}
}
