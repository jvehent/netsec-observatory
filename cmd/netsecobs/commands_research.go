package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/jvehent/netsec-observatory/internal/fleet"
	"github.com/jvehent/netsec-observatory/internal/netguard"
	"github.com/jvehent/netsec-observatory/internal/store"
)

func openReadStore(dataDir string) (*store.Manager, error) {
	return store.Open(store.Options{
		DataDir:         dataDir,
		EnableChromeAIA: false,
		RunZLint:        false,
	})
}

func runCampaignCmd(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(os.Stderr, `Usage:
  netsecobs campaign create [flags] <domains-file>
  netsecobs campaign list   [flags]
  netsecobs campaign status [flags] <campaign-id>
  netsecobs campaign pause  [flags] <campaign-id>
  netsecobs campaign resume [flags] <campaign-id>`)
		return 0
	}

	sub := args[0]
	fs := flag.NewFlagSet("campaign "+sub, flag.ContinueOnError)
	var (
		dataDir         string
		orchestratorURL string
		authToken       string
		name            string
		mode            string
		vantagesCSV     string
		profile         string
		maxDomains      int
		jsonOut         bool
	)
	fs.StringVar(&dataDir, "data-dir", "./data", "Local data directory (used when --orchestrator is not specified)")
	fs.StringVar(&orchestratorURL, "orchestrator", "", "Optional running netsec-orchestrator URL (e.g. http://127.0.0.1:8080)")
	fs.StringVar(&authToken, "auth-token", os.Getenv("NETSECOBS_TOKEN"), "Optional Bearer token for --orchestrator")
	fs.StringVar(&name, "name", "", "Campaign name")
	fs.StringVar(&mode, "mode", "any-vantage", "Campaign mode (any-vantage | all-vantages)")
	fs.StringVar(&vantagesCSV, "vantages", "", "Comma-separated vantage labels for all-vantages mode")
	fs.StringVar(&profile, "profile", "standard", "Scan profile (standard | fast | exhaustive)")
	fs.IntVar(&maxDomains, "max", 0, "Optional cap on domains loaded from file (0 = all)")
	fs.BoolVar(&jsonOut, "json", false, "Output as JSON")

	reordered := reorderFlagsFirst(args[1:], map[string]bool{
		"-data-dir": true, "--data-dir": true,
		"-orchestrator": true, "--orchestrator": true,
		"-auth-token": true, "--auth-token": true,
		"-name": true, "--name": true,
		"-mode": true, "--mode": true,
		"-vantages": true, "--vantages": true,
		"-profile": true, "--profile": true,
		"-max": true, "--max": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if orchestratorURL != "" {
		return runCampaignViaHTTP(ctx, sub, fs.Args(), orchestratorURL, authToken, name, mode, vantagesCSV, profile, maxDomains, jsonOut)
	}

	mgr, err := openReadStore(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	switch sub {
	case "create":
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "error: expected <domains-file>")
			return 2
		}
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "open %s: %v\n", fs.Arg(0), err)
			return 1
		}
		targets, pErr := store.ParseDomainList(f, 443, maxDomains)
		_ = f.Close()
		if pErr != nil {
			fmt.Fprintf(os.Stderr, "parse %s: %v\n", fs.Arg(0), pErr)
			return 1
		}
		var vantages []string
		for _, v := range strings.Split(vantagesCSV, ",") {
			if strings.TrimSpace(v) != "" {
				vantages = append(vantages, strings.TrimSpace(v))
			}
		}
		cr, err := mgr.CreateCampaign(ctx, store.CreateCampaignRequest{
			Name:        name,
			Mode:        mode,
			Vantages:    vantages,
			ScanProfile: profile,
			Targets:     targets,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "create campaign: %v\n", err)
			return 1
		}
		printCampaigns([]store.CampaignRecord{*cr}, jsonOut)
		return 0

	case "list":
		list, err := mgr.ListCampaigns()
		if err != nil {
			fmt.Fprintf(os.Stderr, "list campaigns: %v\n", err)
			return 1
		}
		printCampaigns(list, jsonOut)
		return 0

	case "status":
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "error: expected <campaign-id>")
			return 2
		}
		id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid campaign-id")
			return 2
		}
		cr, err := mgr.GetCampaign(id)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 1
		}
		printCampaigns([]store.CampaignRecord{*cr}, jsonOut)
		return 0

	case "pause", "resume":
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "error: expected <campaign-id>")
			return 2
		}
		id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid campaign-id")
			return 2
		}
		targetStatus := "paused"
		if sub == "resume" {
			targetStatus = "running"
		}
		if err := mgr.SetCampaignStatus(id, targetStatus); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 1
		}
		cr, _ := mgr.GetCampaign(id)
		if cr != nil {
			printCampaigns([]store.CampaignRecord{*cr}, jsonOut)
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown campaign subcommand %q\n", sub)
		return 2
	}
}

func runCampaignViaHTTP(ctx context.Context, sub string, posArgs []string, baseURL, token, name, mode, vantagesCSV, profile string, maxDomains int, jsonOut bool) int {
	base := strings.TrimRight(baseURL, "/")
	doReq := func(method, path string, body any, dst any) error {
		var bodyReader *bytes.Reader
		if body != nil {
			b, err := fleet.EncodeZstdJSON(body)
			if err != nil {
				return err
			}
			bodyReader = bytes.NewReader(b)
		} else {
			bodyReader = bytes.NewReader(nil)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, bodyReader)
		if err != nil {
			return err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", "zstd")
		}
		req.Header.Set("Accept-Encoding", "zstd")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if dst != nil {
			return fleet.DecodeJSONBody(resp.Header, resp.Body, 64*1024*1024, dst)
		}
		return nil
	}

	switch sub {
	case "create":
		if len(posArgs) != 1 {
			fmt.Fprintln(os.Stderr, "error: expected <domains-file>")
			return 2
		}
		f, err := os.Open(posArgs[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "open %s: %v\n", posArgs[0], err)
			return 1
		}
		targets, pErr := store.ParseDomainList(f, 443, maxDomains)
		_ = f.Close()
		if pErr != nil {
			fmt.Fprintf(os.Stderr, "parse %s: %v\n", posArgs[0], pErr)
			return 1
		}
		var vantages []string
		for _, v := range strings.Split(vantagesCSV, ",") {
			if strings.TrimSpace(v) != "" {
				vantages = append(vantages, strings.TrimSpace(v))
			}
		}
		var cr store.CampaignRecord
		if err := doReq(http.MethodPost, "/api/v1/campaigns", store.CreateCampaignRequest{
			Name: name, Mode: mode, Vantages: vantages, ScanProfile: profile, Targets: targets,
		}, &cr); err != nil {
			fmt.Fprintf(os.Stderr, "orchestrator create campaign failed: %v\n", err)
			return 1
		}
		printCampaigns([]store.CampaignRecord{cr}, jsonOut)
		return 0
	case "list":
		var list []store.CampaignRecord
		if err := doReq(http.MethodGet, "/api/v1/campaigns", nil, &list); err != nil {
			fmt.Fprintf(os.Stderr, "orchestrator list campaigns failed: %v\n", err)
			return 1
		}
		printCampaigns(list, jsonOut)
		return 0
	case "status":
		if len(posArgs) != 1 {
			fmt.Fprintln(os.Stderr, "error: expected <campaign-id>")
			return 2
		}
		var cr store.CampaignRecord
		if err := doReq(http.MethodGet, "/api/v1/campaigns/"+posArgs[0], nil, &cr); err != nil {
			fmt.Fprintf(os.Stderr, "orchestrator status failed: %v\n", err)
			return 1
		}
		printCampaigns([]store.CampaignRecord{cr}, jsonOut)
		return 0
	case "pause", "resume":
		if len(posArgs) != 1 {
			fmt.Fprintln(os.Stderr, "error: expected <campaign-id>")
			return 2
		}
		st := "paused"
		if sub == "resume" {
			st = "running"
		}
		var cr store.CampaignRecord
		if err := doReq(http.MethodPost, "/api/v1/campaigns/"+posArgs[0]+"/status", map[string]string{"status": st}, &cr); err != nil {
			fmt.Fprintf(os.Stderr, "orchestrator %s failed: %v\n", sub, err)
			return 1
		}
		printCampaigns([]store.CampaignRecord{cr}, jsonOut)
		return 0
	default:
		return 2
	}
}

func printCampaigns(list []store.CampaignRecord, jsonOut bool) {
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tPROFILE\tMODE\tTOTAL\tDONE\tFAILED\tPENDING\tLEASED")
	for _, c := range list {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\n",
			c.ID, c.Name, c.Status, c.ScanProfile, c.Mode,
			c.TotalTargets, c.CompletedCount, c.FailedCount, c.PendingCount, c.LeasedCount)
	}
	_ = tw.Flush()
}

func runChainsCmd(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(os.Stderr, `Usage:
  netsecobs chains get    [--data-dir ./data] <chain-sha256-or-domain>
  netsecobs chains export [--data-dir ./data] [--limit 0] <dest-dir-or-archive.tar.zst>`)
		return 0
	}
	sub := args[0]
	fs := flag.NewFlagSet("chains "+sub, flag.ContinueOnError)
	var (
		dataDir  string
		shardKey string
		limit    int
	)
	fs.StringVar(&dataDir, "data-dir", "./data", "Data directory")
	fs.StringVar(&shardKey, "shard", "", "Optional scans_YYYY_MM shard")
	fs.IntVar(&limit, "limit", 0, "Optional maximum chains to export (0 = all)")

	reordered := reorderFlagsFirst(args[1:], map[string]bool{
		"-data-dir": true, "--data-dir": true,
		"-shard": true, "--shard": true,
		"-limit": true, "--limit": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "error: expected target argument")
		return 2
	}

	mgr, err := openReadStore(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	switch sub {
	case "get":
		rec, err := mgr.GetRawChain(context.Background(), fs.Arg(0), shardKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 1
		}
		fmt.Print(rec.RawChainPEM)
		return 0
	case "export":
		cnt, err := mgr.ExportRawChains(context.Background(), fs.Arg(0), limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "export failed: %v\n", err)
			return 1
		}
		fmt.Printf("Exported %d verbatim raw certificate chain(s) to %s\n", cnt, fs.Arg(0))
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown chains subcommand %q\n", sub)
		return 2
	}
}

func runPathsCmd(args []string) int {
	fs := flag.NewFlagSet("paths", flag.ContinueOnError)
	var dataDir string
	var jsonOut bool
	fs.StringVar(&dataDir, "data-dir", "./data", "Data directory")
	fs.BoolVar(&jsonOut, "json", false, "Output JSON")
	reordered := reorderFlagsFirst(args, map[string]bool{"-data-dir": true, "--data-dir": true})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "Usage: netsecobs paths [--data-dir ./data] <cert-sha256-prefix>")
		return 2
	}

	mgr, err := openReadStore(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	edges, err := mgr.TraceCertPaths(context.Background(), fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "paths query failed: %v\n", err)
		return 1
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(edges)
		return 0
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DEPTH\tCHILD_CN\tCHILD_SHA256\t->\tPARENT_CN\tPARENT_ORG\tPARENT_SHA256")
	for _, e := range edges {
		cShort, pShort := e.ChildSHA256, e.ParentSHA256
		if len(cShort) > 16 {
			cShort = cShort[:16]
		}
		if len(pShort) > 16 {
			pShort = pShort[:16]
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t->\t%s\t%s\t%s\n",
			e.Depth, netguard.SanitizeTerminal(e.ChildCN), cShort,
			netguard.SanitizeTerminal(e.ParentCN), netguard.SanitizeTerminal(e.ParentOrg), pShort)
	}
	_ = tw.Flush()
	return 0
}

func runIssuerEECountCmd(args []string) int {
	fs := flag.NewFlagSet("issuereecount", flag.ContinueOnError)
	var dataDir string
	var limit int
	var jsonOut bool
	fs.StringVar(&dataDir, "data-dir", "./data", "Data directory")
	fs.IntVar(&limit, "limit", 50, "Maximum CA rows to return")
	fs.BoolVar(&jsonOut, "json", false, "Output JSON")
	reordered := reorderFlagsFirst(args, map[string]bool{
		"-data-dir": true, "--data-dir": true,
		"-limit": true, "--limit": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	prefix := ""
	if fs.NArg() >= 1 {
		prefix = fs.Arg(0)
	}

	mgr, err := openReadStore(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	rows, err := mgr.ComputeIssuerEECounts(context.Background(), prefix, limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "issuereecount failed: %v\n", err)
		return 1
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rows)
		return 0
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SUBSCRIBER_CERTS\tCA_CN\tCA_ORG\tSELF_SIGNED\tSHA256")
	for _, r := range rows {
		shaShort := r.CertSHA256
		if len(shaShort) > 16 {
			shaShort = shaShort[:16]
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%v\t%s\n",
			r.EndEntityCount, netguard.SanitizeTerminal(r.SubjectCN),
			netguard.SanitizeTerminal(r.SubjectOrg), r.IsSelfSigned, shaShort)
	}
	_ = tw.Flush()
	return 0
}

func runQueryCmd(args []string) int {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	var (
		dataDir  string
		shardKey string
		sqlFile  string
		format   string
	)
	fs.StringVar(&dataDir, "data-dir", "./data", "Data directory")
	fs.StringVar(&shardKey, "shard", "", "Optional scans_YYYY_MM shard (defaults to latest)")
	fs.StringVar(&sqlFile, "file", "", "Optional .sql file path to execute")
	fs.StringVar(&format, "format", "table", "Output format: table | markdown | csv | json")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"-data-dir": true, "--data-dir": true,
		"-shard": true, "--shard": true,
		"-file": true, "--file": true,
		"-format": true, "--format": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}

	var queryText string
	if sqlFile != "" {
		b, err := os.ReadFile(sqlFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", sqlFile, err)
			return 1
		}
		queryText = string(b)
	} else if fs.NArg() >= 1 {
		queryText = strings.Join(fs.Args(), " ")
	} else {
		fmt.Fprintln(os.Stderr, "Usage: netsecobs query [--data-dir ./data] [--file query.sql] \"<SQL>\"")
		return 2
	}

	mgr, err := openReadStore(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	tbl, err := mgr.ExecuteQuery(context.Background(), shardKey, queryText)
	if err != nil {
		fmt.Fprintf(os.Stderr, "SQL error: %v\n", err)
		return 1
	}

	switch strings.ToLower(format) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(tbl)
	case "csv":
		cw := csv.NewWriter(os.Stdout)
		_ = cw.Write(tbl.Columns)
		for _, r := range tbl.Rows {
			_ = cw.Write(r)
		}
		cw.Flush()
	case "markdown", "md":
		doc := &store.ReportDocument{
			ReportType: "custom-query",
			Sections:   []store.ReportSection{{Title: "Query Result", Columns: tbl.Columns, Rows: tbl.Rows}},
		}
		out, _ := store.FormatReport(doc, "markdown")
		fmt.Print(out)
	default:
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, strings.Join(tbl.Columns, "\t"))
		for _, r := range tbl.Rows {
			clean := make([]string, len(r))
			for i, cell := range r {
				clean[i] = netguard.SanitizeTerminal(cell)
			}
			fmt.Fprintln(tw, strings.Join(clean, "\t"))
		}
		_ = tw.Flush()
	}
	return 0
}

func runReportCmd(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	var (
		dataDir    string
		shardKey   string
		campaignID int64
		format     string
		outFile    string
	)
	fs.StringVar(&dataDir, "data-dir", "./data", "Data directory")
	fs.StringVar(&shardKey, "shard", "", "Optional scans_YYYY_MM shard (defaults to latest)")
	fs.Int64Var(&campaignID, "campaign", 0, "Optional campaign ID filter (0 = all scans in shard)")
	fs.StringVar(&format, "format", "markdown", "Output format: markdown | csv | json")
	fs.StringVar(&outFile, "out", "", "Optional output file path (defaults to stdout)")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"-data-dir": true, "--data-dir": true,
		"-shard": true, "--shard": true,
		"-campaign": true, "--campaign": true,
		"-format": true, "--format": true,
		"-out": true, "--out": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	kind := "summary"
	if fs.NArg() >= 1 {
		kind = fs.Arg(0)
	}

	mgr, err := openReadStore(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		return 1
	}
	defer func() { _ = mgr.Close() }()

	doc, err := mgr.GenerateReport(context.Background(), shardKey, campaignID, kind)
	if err != nil {
		fmt.Fprintf(os.Stderr, "report generation failed: %v\n", err)
		return 1
	}
	rendered, err := store.FormatReport(doc, format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "format report failed: %v\n", err)
		return 1
	}
	if outFile != "" {
		if err := os.WriteFile(outFile, []byte(rendered), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", outFile, err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "Wrote %s report to %s\n", kind, outFile)
		return 0
	}
	fmt.Print(rendered)
	return 0
}
