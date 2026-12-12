package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jvehent/netsec-observatory/internal/fleet"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cfg := fleet.DefaultAgentConfig()

	fs := flag.NewFlagSet("netsec-agent", flag.ContinueOnError)
	var resolversCSV string

	fs.StringVar(&cfg.OrchestratorURL, "orchestrator", cfg.OrchestratorURL, "Orchestrator base URL over Tailscale or localhost (e.g. http://100.64.0.1:8080)")
	fs.StringVar(&cfg.AuthToken, "auth-token", os.Getenv("NETSECOBS_TOKEN"), "Optional shared Bearer token")
	fs.StringVar(&cfg.AgentID, "agent-id", cfg.AgentID, "Unique agent identifier")
	fs.StringVar(&cfg.VantageLabel, "vantage", cfg.VantageLabel, "Geographic/network vantage label (e.g. pi-us-east, pi-eu-west, pi-ap-south)")
	fs.StringVar(&cfg.GeoCountry, "country", "", "Optional ISO-3166 country code of this scanner vantage")
	fs.IntVar(&cfg.ASN, "asn", 0, "Optional Autonomous System Number of this scanner vantage")
	fs.IntVar(&cfg.Workers, "workers", cfg.Workers, "Concurrent endpoint scanner goroutines (35 recommended for Raspberry Pi 4/5)")
	fs.IntVar(&cfg.LeaseBatchSize, "lease-batch", cfg.LeaseBatchSize, "Number of target domains leased per pull")
	fs.IntVar(&cfg.SubmitBatchSize, "submit-batch", cfg.SubmitBatchSize, "Number of completed observations streamed per Zstd upload")
	fs.DurationVar(&cfg.ConnectTimeout, "connect-timeout", cfg.ConnectTimeout, "Per-probe TCP/DNS connect timeout")
	fs.DurationVar(&cfg.HandshakeTimeout, "handshake-timeout", cfg.HandshakeTimeout, "Per-probe TLS/HTTP handshake timeout")
	fs.DurationVar(&cfg.QUICTimeout, "quic-timeout", 0, "Optional explicit UDP QUIC handshake timeout")
	fs.StringVar(&resolversCSV, "resolver", "", "Optional comma-separated DNS resolver host:port list (e.g. 1.1.1.1:53,8.8.8.8:53)")
	fs.Float64Var(&cfg.MaxTargetsPerSec, "max-rate", 0, "Optional max targets/sec token-bucket cap (0 = unlimited)")
	fs.Float64Var(&cfg.MaxMbps, "max-mbps", 0, "Optional approximate max bandwidth cap in Mbps (0 = unlimited)")
	fs.DurationVar(&cfg.PerIPMinGap, "per-ip-gap", 0, "Optional minimum spacing between scans to the same IP (defaults to 150ms on public Internet scans)")
	fs.IntVar(&cfg.PerIPMaxConcurrent, "per-ip-concurrency", 0, "Optional max concurrent scans to the same IP (defaults to 2 on public Internet scans)")
	fs.BoolVar(&cfg.DisableQUIC, "no-quic", false, "Disable UDP QUIC / HTTP/3 probing")
	fs.BoolVar(&cfg.DisableHTTP, "no-http", false, "Disable HTTP/80 redirect and HTTPS header probing")
	fs.IntVar(&cfg.HTTPPort, "http-port", 80, "TCP port for HTTP redirect probe (-1 to disable)")
	fs.BoolVar(&cfg.AllowPrivateIPs, "allow-private", false, "Allow scanning RFC1918/loopback targets (local testing only)")
	fs.BoolVar(&cfg.ExitWhenIdle, "exit-when-idle", false, "Exit cleanly with code 0 when no pending campaign jobs remain")
	fs.StringVar(&cfg.UserAgent, "user-agent", "", "Custom HTTP User-Agent string")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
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
			cfg.DNSResolvers = append(cfg.DNSResolvers, r)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	agent := fleet.NewAgent(cfg)
	log.Printf("netsec-agent %s (vantage=%s workers=%d) polling %s (zero-disk-write mode)",
		cfg.AgentID, cfg.VantageLabel, cfg.Workers, cfg.OrchestratorURL)
	if err := agent.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "netsec-agent error: %v\n", err)
		return 1
	}
	log.Printf("netsec-agent %s finished cleanly (completed=%d failed=%d)",
		cfg.AgentID, agent.Completed(), agent.Failed())
	return 0
}
