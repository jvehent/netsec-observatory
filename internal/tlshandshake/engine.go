package tlshandshake

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jvehent/netsec-observatory/internal/analyzer"
	"github.com/jvehent/netsec-observatory/internal/dnsprobe"
	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/netguard"
	"github.com/jvehent/netsec-observatory/internal/refsync"
	"github.com/jvehent/netsec-observatory/internal/tlsprobe"
	"github.com/jvehent/netsec-observatory/internal/trustsim"
)

// ScanOptions configures the full Tier-1 + Tier-2 + QUIC/HTTP/3 + HTTP + DNS endpoint scanner.
type ScanOptions struct {
	ScanProfile          string // "exhaustive" (default CLI), "standard" (campaign), "fast" (1M Internet survey)
	ConnectTimeout       time.Duration
	HandshakeTimeout     time.Duration
	QUICTimeout          time.Duration
	DNSResolvers         []string
	AllowPrivateIPs      bool
	ExcludedDomains      []string
	ExcludedCIDRs        []netip.Prefix
	AcquireTargetIP      func(ctx context.Context, ip string) (release func(), err error)
	IPv4Only             bool
	IPv6Only             bool
	ScanAllIPs           bool // By default scans primary IPv4 + primary IPv6; true scans every resolved A/AAAA
	SingleStackPreferred bool // When true (used in "fast" survey mode), scans primary IPv4 (or IPv6 if v4 absent)
	DisableQUIC          bool
	DisableHTTP          bool
	DisableChainAnalysis bool // Set true on stateless remote Pi agents so WebPKI/trustsim runs centrally on Orchestrator
	RefsDir              string
	SharedSimulator      *trustsim.Simulator
	SharedRefs           *refsync.Bundle
	HTTPPort             int // Default 80; <0 skips Port 80 redirect check
	UserAgent            string
}

// DefaultScanOptions returns standard production options for `netsecobs scan` and Raspberry Pi agents.
func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		ConnectTimeout:   5 * time.Second,
		HandshakeTimeout: 5 * time.Second,
		HTTPPort:         80,
		UserAgent:        defaultScannerUserAgent,
	}
}

// Engine coordinates DNS, Tier-1 raw wire probing, Tier-2 multi-persona handshakes, QUIC/HTTP/3, and HTTP/HSTS.
type Engine struct {
	opts ScanOptions
}

// NewEngine creates a full scan Engine.
func NewEngine(opts ScanOptions) *Engine {
	if opts.ConnectTimeout <= 0 {
		opts.ConnectTimeout = 5 * time.Second
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 5 * time.Second
	}
	if opts.HTTPPort == 0 {
		opts.HTTPPort = 80
	}
	if opts.UserAgent == "" {
		opts.UserAgent = defaultScannerUserAgent
	}
	return &Engine{opts: opts}
}

// Scan executes a complete Milestone 2 observation against target ("example.com", "example.com:8443", "[::1]:443").
func (e *Engine) Scan(ctx context.Context, target string) (*model.RawScanObservation, error) {
	start := time.Now()
	host, port, err := parseTargetHostPort(target, 443)
	if err != nil {
		return nil, err
	}
	if matchDomainOptOut(host, e.opts.ExcludedDomains) {
		return nil, fmt.Errorf("target %q is excluded by do-not-scan policy", host)
	}

	dnsOpts := dnsprobe.DefaultOptions()
	dnsOpts.Resolvers = e.opts.DNSResolvers
	dnsOpts.AllowPrivateIPs = e.opts.AllowPrivateIPs
	dnsOpts.ExcludedCIDRs = e.opts.ExcludedCIDRs
	dnsOpts.Port = port
	dnsOpts.Timeout = e.opts.ConnectTimeout

	dnsProber := dnsprobe.NewProber(dnsOpts)
	dnsObs, dnsErr := dnsProber.Probe(ctx, host)
	if dnsErr != nil {
		return nil, dnsErr
	}

	targetIPs := e.selectTargetIPs(dnsObs)
	if len(targetIPs) == 0 {
		return nil, fmt.Errorf("no routable IP addresses resolved for %s", host)
	}

	// Discover ECHConfigList if advertised in DNS HTTPS RR
	var echConfigList []byte
	var dnsQUICPort int
	if dnsObs != nil {
		for _, h := range dnsObs.HTTPS {
			if len(echConfigList) == 0 && len(h.ECHConfigListRaw) > 0 {
				echConfigList = h.ECHConfigListRaw
			}
			if dnsQUICPort == 0 && h.Port > 0 {
				candPort := int(h.Port)
				if e.opts.AllowPrivateIPs || netguard.IsAllowedAlternateQUICPort(candPort) {
					for _, alpn := range h.ALPNs {
						if alpn == "h3" {
							dnsQUICPort = candPort
						}
					}
				}
			}
		}
	}

	sni := ""
	if net.ParseIP(host) == nil && strings.Contains(host, ".") {
		sni = host
	}

	out := &model.RawScanObservation{
		Target:    target,
		Hostname:  host,
		Port:      port,
		ScannedAt: start.UTC(),
		DNS:       dnsObs,
	}

	var chainMu sync.Mutex
	seenChains := make(map[string]int)
	registerChain := func(ch model.RawCertChain) {
		if ch.ChainSHA256 == "" {
			return
		}
		chainMu.Lock()
		defer chainMu.Unlock()
		if idx, exists := seenChains[ch.ChainSHA256]; exists {
			// Enrich existing chain entry if a subsequent probe captured raw wire message / OCSP / SCT bytes!
			existing := &out.ObservedRawChains[idx]
			if len(existing.RawWireCertMsg) == 0 && len(ch.RawWireCertMsg) > 0 {
				existing.RawWireCertMsg = ch.RawWireCertMsg
			}
			if len(existing.RawOCSPStaple) == 0 && len(ch.RawOCSPStaple) > 0 {
				existing.RawOCSPStaple = ch.RawOCSPStaple
			}
			if len(existing.RawSCTExtension) == 0 && len(ch.RawSCTExtension) > 0 {
				existing.RawSCTExtension = ch.RawSCTExtension
			}
			return
		}
		seenChains[ch.ChainSHA256] = len(out.ObservedRawChains)
		out.ObservedRawChains = append(out.ObservedRawChains, ch)
	}

	isFast := strings.EqualFold(e.opts.ScanProfile, "fast")

	for _, ipStr := range targetIPs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := netguard.ValidateEndpointIP(ipStr, e.opts.AllowPrivateIPs, e.opts.ExcludedCIDRs); err != nil {
			return nil, err
		}

		// Enforce per-IP active-concurrency and minimum-spacing rate coordination BEFORE opening connections!
		var releaseIP func()
		if e.opts.AcquireTargetIP != nil {
			rel, gErr := e.opts.AcquireTargetIP(ctx, ipStr)
			if gErr != nil {
				return nil, gErr
			}
			releaseIP = rel
		}

		addrObj, _ := netip.ParseAddr(ipStr)
		ipVer := 4
		if addrObj.Is6() {
			ipVer = 6
		}
		ep := model.EndpointObservation{
			IP:        ipStr,
			IPVersion: ipVer,
			Port:      port,
		}

		// 1. Tier-1 Raw Wire-Protocol Probe (SSLv2..TLSv1.3, ciphers, groups/KEMs, sigalgs, intolerance)
		wireOpts := tlsprobe.DefaultOptions()
		wireOpts.ConnectTimeout = e.opts.ConnectTimeout
		wireOpts.HandshakeTimeout = e.opts.HandshakeTimeout
		wireOpts.FastSurveyMode = isFast
		wireOpts.EnforcePublicIPs = !e.opts.AllowPrivateIPs
		wireOpts.ExcludedCIDRs = e.opts.ExcludedCIDRs
		wireOpts.SNI = sni
		if sni == "" {
			wireOpts.DisableSNI = true
		}
		wireScanner := tlsprobe.NewScanner(wireOpts)
		wireRep, wireErr := wireScanner.Probe(ctx, formatIPPort(ipStr, port))
		if wireErr == nil && wireRep != nil {
			ep.WireProbe = wireRep
			for _, ch := range wireRep.ObservedRawChains {
				registerChain(ch)
			}
		}

		// Run Tier-2 Multi-Persona Sweep, HTTP/HSTS/Redirect Probing, and QUIC/HTTP/3 Probing concurrently!
		if ep.WireProbe == nil || ep.WireProbe.HasTLS {
			var laneWG sync.WaitGroup

			// Lane A: Tier-2 Multi-Persona Full Handshakes (default/PQC, rsa/ecdsa dual-cert check, no-sni, ECH)
			laneWG.Add(1)
			go func() {
				defer laneWG.Done()
				ep.PersonaHandshakes = e.runMultiPersonaSweep(ctx, ipStr, port, sni, echConfigList, isFast, registerChain)
			}()

			// Lane B: HTTP Port-80 Redirect Audit & HTTPS Port-443 Header / HSTS Collection
			// (+ triggers QUIC on alternate Alt-Svc UDP port if advertised)
			if !e.opts.DisableHTTP {
				laneWG.Add(1)
				go func() {
					defer laneWG.Done()
					ep.HTTP = ProbeHTTP(ctx, HTTPProbeOptions{
						Hostname:        host,
						IP:              ipStr,
						HTTPSPort:       port,
						HTTPPort:        e.opts.HTTPPort,
						Timeout:         e.opts.HandshakeTimeout,
						UserAgent:       e.opts.UserAgent,
						AllowPrivateIPs: e.opts.AllowPrivateIPs,
						ExcludedCIDRs:   e.opts.ExcludedCIDRs,
					})
				}()
			}

			// Lane C: QUIC / HTTP/3 Probe on UDP
			if !e.opts.DisableQUIC {
				laneWG.Add(1)
				go func() {
					defer laneWG.Done()
					quicPort := port
					if dnsQUICPort > 0 {
						quicPort = dnsQUICPort
					}
					qTimeout := e.opts.QUICTimeout
					if qTimeout <= 0 {
						qTimeout = e.opts.HandshakeTimeout
						if (isFast || strings.EqualFold(e.opts.ScanProfile, "standard")) && qTimeout > 2200*time.Millisecond && dnsQUICPort == 0 {
							qTimeout = 2200 * time.Millisecond
						}
					}
					quicObs, quicChain := ProbeQUIC(ctx, QUICProbeOptions{
						Hostname:        host,
						IP:              ipStr,
						Port:            quicPort,
						Timeout:         qTimeout,
						UserAgent:       e.opts.UserAgent,
						AllowPrivateIPs: e.opts.AllowPrivateIPs,
						ExcludedCIDRs:   e.opts.ExcludedCIDRs,
					})
					ep.QUIC = quicObs
					if quicChain != nil {
						registerChain(*quicChain)
					}
				}()
			}

			laneWG.Wait()

			// If HTTP Alt-Svc advertised a custom non-default UDP port for h3 and initial UDP:443 failed, probe that Alt-Svc port
			// ONLY if the advertised UDP port passes anti-amplification / privileged-port validation!
			if !e.opts.DisableQUIC && ep.HTTP != nil && ep.HTTP.H3AdvertisedAltSvc && (ep.QUIC == nil || !ep.QUIC.Supported) {
				if _, altPort := ParseAltSvcHTTP3(ep.HTTP.AltSvc); altPort > 0 && altPort != port && altPort != dnsQUICPort &&
					(e.opts.AllowPrivateIPs || netguard.IsAllowedAlternateQUICPort(altPort)) {
					quicObs, quicChain := ProbeQUIC(ctx, QUICProbeOptions{
						Hostname:        host,
						IP:              ipStr,
						Port:            altPort,
						Timeout:         e.opts.HandshakeTimeout,
						UserAgent:       e.opts.UserAgent,
						AllowPrivateIPs: e.opts.AllowPrivateIPs,
						ExcludedCIDRs:   e.opts.ExcludedCIDRs,
					})
					ep.QUIC = quicObs
					if quicChain != nil {
						registerChain(*quicChain)
					}
				}
			}
		}

		if releaseIP != nil {
			releaseIP()
		}
		out.Endpoints = append(out.Endpoints, ep)
	}

	// 5. WebPKI Parsing, zlint, 3-channel SCT Verification, Chrome & Firefox Browser Trust Simulation,
	//    and Milestone 4 Deterministic Security Analyzers
	if !e.opts.DisableChainAnalysis {
		refs := e.opts.SharedRefs
		if refs == nil {
			if e.opts.RefsDir != "" {
				refs, _ = refsync.LoadBundleFromDir(e.opts.RefsDir)
			} else {
				refs, _ = refsync.DefaultBundle()
			}
		}
		if len(out.ObservedRawChains) > 0 {
			sim := e.opts.SharedSimulator
			if sim == nil {
				sim, _ = trustsim.NewSimulator(trustsim.Options{
					Refs:            refs,
					RunZLint:        true,
					EnableChromeAIA: true,
				})
			}
			if sim != nil {
				evalHost := ""
				if net.ParseIP(host) == nil {
					evalHost = host
				}
				for _, ch := range out.ObservedRawChains {
					out.ChainAnalyses = append(out.ChainAnalyses, sim.EvaluateChain(ctx, ch, evalHost))
				}
			}
		}
		out.Analysis = analyzer.Evaluate(out, refs)
	}

	out.DurationMs = time.Since(start).Milliseconds()
	return out, nil
}

func (e *Engine) selectTargetIPs(dnsObs *model.DNSObservation) []string {
	if dnsObs == nil {
		return nil
	}
	if (e.opts.SingleStackPreferred || strings.EqualFold(e.opts.ScanProfile, "fast")) && !e.opts.ScanAllIPs && !e.opts.IPv6Only {
		if len(dnsObs.IPv4) > 0 {
			return []string{dnsObs.IPv4[0]}
		}
		if !e.opts.IPv4Only && len(dnsObs.IPv6) > 0 {
			return []string{dnsObs.IPv6[0]}
		}
		return nil
	}
	var ips []string
	if !e.opts.IPv6Only {
		if e.opts.ScanAllIPs {
			ips = append(ips, dnsObs.IPv4...)
		} else if len(dnsObs.IPv4) > 0 {
			ips = append(ips, dnsObs.IPv4[0])
		}
	}
	if !e.opts.IPv4Only {
		if e.opts.ScanAllIPs {
			ips = append(ips, dnsObs.IPv6...)
		} else if len(dnsObs.IPv6) > 0 {
			ips = append(ips, dnsObs.IPv6[0])
		}
	}
	return ips
}

func (e *Engine) runMultiPersonaSweep(
	ctx context.Context,
	ip string,
	port int,
	sni string,
	echConfigList []byte,
	fastMode bool,
	registerChain func(model.RawCertChain),
) []model.PersonaHandshake {
	var results []model.PersonaHandshake

	// Persona 1: Default Modern + Hybrid PQC (Go 1.26 crypto/tls with automatic raw TLS 1.3 fallback for ML-DSA/CCM/malformed certs!)
	defRes, defChain := e.runStdlibOrRawPersona(ctx, ip, port, "default", sni, nil, nil)
	if defChain != nil {
		registerChain(*defChain)
	}
	results = append(results, defRes)

	defIsRSA := defRes.LeafSummary != nil && strings.Contains(strings.ToUpper(defRes.LeafSummary.KeyAlgorithm), "RSA")
	defIsECC := defRes.LeafSummary != nil && (strings.Contains(strings.ToUpper(defRes.LeafSummary.KeyAlgorithm), "ECDSA") || strings.Contains(strings.ToUpper(defRes.LeafSummary.KeyAlgorithm), "ED25519"))

	// Persona 2: RSA-only signature algorithms / ciphers (uncovers secondary RSA fallback cert on dual-cert servers!)
	// In fastMode, skip if default already returned an RSA certificate!
	if !fastMode || !defIsRSA {
		rsaRes, rsaChain := e.runSignaturePersona(ctx, ip, port, "rsa-only", sni,
			[]uint16{
				iana.SigRSA_PSS_RSAE_SHA256,
				iana.SigRSA_PSS_RSAE_SHA384,
				iana.SigRSA_PSS_RSAE_SHA512,
				iana.SigRSA_PSS_PSS_SHA256,
				iana.SigRSA_PKCS1_SHA256,
				iana.SigRSA_PKCS1_SHA384,
				iana.SigRSA_PKCS1_SHA512,
				iana.SigRSA_PKCS1_SHA1,
			},
			[]uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			},
		)
		if rsaChain != nil {
			registerChain(*rsaChain)
		}
		results = append(results, rsaRes)
	}

	// Persona 3: ECDSA/EdDSA-only signature algorithms / ciphers (uncovers ECDSA chain when RSA is primary)
	// In fastMode, skip if default already returned an ECDSA/Ed25519 certificate!
	if !fastMode || !defIsECC {
		ecdsaRes, ecdsaChain := e.runSignaturePersona(ctx, ip, port, "ecdsa-only", sni,
			[]uint16{
				iana.SigECDSA_Secp256r1_SHA256,
				iana.SigECDSA_Secp384r1_SHA384,
				iana.SigECDSA_Secp521r1_SHA512,
				iana.SigEd25519,
				iana.SigECDSA_SHA1,
			},
			[]uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			},
		)
		if ecdsaChain != nil {
			registerChain(*ecdsaChain)
		}
		results = append(results, ecdsaRes)
	}

	// Persona 4: No-SNI (discovers default IP catch-all certificate; skipped in fast survey mode when SNI succeeded)
	if sni != "" && (!fastMode || !defRes.Succeeded) {
		noSNIRes, noSNIChain := e.runStdlibOrRawPersona(ctx, ip, port, "no-sni", "", nil, nil)
		if noSNIChain != nil {
			registerChain(*noSNIChain)
		}
		results = append(results, noSNIRes)
	}

	// Persona 5: Encrypted Client Hello (ECH) if advertised in DNS HTTPS RR!
	if len(echConfigList) > 0 && sni != "" {
		echRes, echChain := e.runStdlibOrRawPersona(ctx, ip, port, "ech", sni, nil, echConfigList)
		if echChain != nil {
			registerChain(*echChain)
		}
		results = append(results, echRes)
	}

	return results
}

func (e *Engine) runStdlibOrRawPersona(
	ctx context.Context,
	ip string,
	port int,
	persona string,
	sni string,
	tls12Ciphers []uint16,
	echConfigList []byte,
) (model.PersonaHandshake, *model.RawCertChain) {
	obs := model.PersonaHandshake{
		Persona:   persona,
		Transport: "tcp",
		RemoteIP:  ip,
	}

	dial := func(dCtx context.Context) (net.Conn, error) {
		d := netguard.NewDialer(e.opts.ConnectTimeout, e.opts.AllowPrivateIPs, e.opts.ExcludedCIDRs)
		return d.DialContext(dCtx, "tcp", formatIPPort(ip, port))
	}

	var capturedRaw [][]byte
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			n := len(rawCerts)
			if n > 32 {
				n = 32
			}
			capturedRaw = make([][]byte, n)
			for i := 0; i < n; i++ {
				capturedRaw[i] = append([]byte(nil), rawCerts[i]...)
			}
			return nil
		},
	}
	if len(tls12Ciphers) > 0 {
		cfg.CipherSuites = tls12Ciphers
		cfg.MaxVersion = tls.VersionTLS12
	}
	if len(echConfigList) > 0 {
		cfg.MinVersion = tls.VersionTLS13
		cfg.EncryptedClientHelloConfigList = echConfigList
		cfg.EncryptedClientHelloRejectionVerify = func(tls.ConnectionState) error {
			return nil // Record ECHAccepted=false cleanly without failing on untrusted test roots
		}
	}

	rawConn, err := dial(ctx)
	if err != nil {
		obs.Error = err.Error()
		return obs, nil
	}
	_ = rawConn.SetDeadline(time.Now().Add(e.opts.HandshakeTimeout))
	tlsConn := tls.Client(rawConn, cfg)
	hsErr := tlsConn.HandshakeContext(ctx)
	cs := tlsConn.ConnectionState()
	_ = tlsConn.Close()

	if hsErr == nil {
		obs.Succeeded = true
		obs.Version = model.ProtocolVersion(cs.Version)
		obs.CipherSuiteID = cs.CipherSuite
		if cInfo, ok := iana.LookupCipherSuite(cs.CipherSuite); ok {
			obs.CipherSuiteName = cInfo.DisplayName()
		}
		obs.NegotiatedGroupID = uint16(cs.CurveID)
		if gInfo, ok := iana.LookupGroup(uint16(cs.CurveID)); ok {
			obs.NegotiatedGroupName = gInfo.DisplayName()
		}
		obs.ALPN = cs.NegotiatedProtocol
		obs.HelloRetryRequest = cs.HelloRetryRequest
		obs.ECHAccepted = cs.ECHAccepted
		obs.OCSPStapled = len(cs.OCSPResponse) > 0
		obs.SCTCountTLS = len(cs.SignedCertificateTimestamps)

		if len(capturedRaw) == 0 && len(cs.PeerCertificates) > 0 {
			for _, pc := range cs.PeerCertificates {
				capturedRaw = append(capturedRaw, append([]byte(nil), pc.Raw...))
			}
		}

		// When TLS 1.3 succeeded, also try a quick raw TLS 1.3 capture on "default" if needed, or synthesize RawCertChain
		if len(capturedRaw) > 0 {
			var sctConcat bytes.Buffer
			for _, s := range cs.SignedCertificateTimestamps {
				sctConcat.Write(s)
			}
			ch := model.NewRawCertChain(obs.Version, persona, nil, capturedRaw, cs.OCSPResponse, sctConcat.Bytes())
			obs.ChainSHA256 = ch.ChainSHA256
			obs.ChainLength = len(capturedRaw)
			obs.LeafSummary = SummarizeLeafCertDER(capturedRaw[0])
			return obs, &ch
		}
		return obs, nil
	}

	// Automatic Raw TLS 1.3 Fallback!
	// Triggered when stdlib crypto/tls fails on TLS_AES_128_CCM(_8)_SHA256, Post-Quantum ML-DSA/SLH-DSA/MTC
	// certificates, or legacy malformed X.509 ASN.1!
	if len(tls12Ciphers) == 0 && len(echConfigList) == 0 {
		if rawRes, rawErr := ProbeTLS13RawHandshake(ctx, dial, TLS13RawProbeOptions{
			SNI:     sni,
			Timeout: e.opts.HandshakeTimeout,
		}); rawErr == nil && rawRes != nil {
			return populateFromRawTLS13(obs, persona, rawRes)
		}
	}

	obs.Error = hsErr.Error()
	return obs, nil
}

func (e *Engine) runSignaturePersona(
	ctx context.Context,
	ip string,
	port int,
	persona string,
	sni string,
	sigAlgs []uint16,
	tls12Ciphers []uint16,
) (model.PersonaHandshake, *model.RawCertChain) {
	dial := func(dCtx context.Context) (net.Conn, error) {
		d := netguard.NewDialer(e.opts.ConnectTimeout, e.opts.AllowPrivateIPs, e.opts.ExcludedCIDRs)
		return d.DialContext(dCtx, "tcp", formatIPPort(ip, port))
	}

	// First try TLS 1.3 with restricted signature_algorithms via ProbeTLS13RawHandshake (since Go's crypto/tls
	// does not allow restricting TLS 1.3 client signature_algorithms!).
	if rawRes, err := ProbeTLS13RawHandshake(ctx, dial, TLS13RawProbeOptions{
		SNI:                 sni,
		SignatureAlgorithms: sigAlgs,
		Timeout:             e.opts.HandshakeTimeout,
	}); err == nil && rawRes != nil {
		obs := model.PersonaHandshake{
			Persona:   persona,
			Transport: "tcp",
			RemoteIP:  ip,
		}
		return populateFromRawTLS13(obs, persona, rawRes)
	}

	// Otherwise fall back to TLS <= 1.2 cipher-restricted handshake (e.g., ECDHE-RSA-* vs ECDHE-ECDSA-*)
	return e.runStdlibOrRawPersona(ctx, ip, port, persona, sni, tls12Ciphers, nil)
}

func populateFromRawTLS13(obs model.PersonaHandshake, persona string, rawRes *TLS13RawResult) (model.PersonaHandshake, *model.RawCertChain) {
	obs.Succeeded = true
	obs.UsedRawTLS13Fallback = true
	obs.Version = model.VersionTLS13
	obs.CipherSuiteID = rawRes.CipherSuite
	if cInfo, ok := iana.LookupCipherSuite(rawRes.CipherSuite); ok {
		obs.CipherSuiteName = cInfo.DisplayName()
	}
	obs.NegotiatedGroupID = rawRes.SelectedGroup
	if gInfo, ok := iana.LookupGroup(rawRes.SelectedGroup); ok {
		obs.NegotiatedGroupName = gInfo.DisplayName()
	}
	obs.ServerSigSchemeID = rawRes.ServerSigScheme
	if sInfo, ok := iana.LookupSigAlg(rawRes.ServerSigScheme); ok {
		obs.ServerSigSchemeName = sInfo.Name
	}
	obs.ALPN = rawRes.ALPNSelected
	obs.HelloRetryRequest = rawRes.HelloRetryRequest
	obs.OCSPStapled = len(rawRes.OCSPStaple) > 0
	if len(rawRes.SCTExtension) > 0 {
		obs.SCTCountTLS = 1
	}

	ch := model.NewRawCertChain(model.VersionTLS13, persona, rawRes.RawCertWireMsg, rawRes.CertsDER, rawRes.OCSPStaple, rawRes.SCTExtension)
	obs.ChainSHA256 = ch.ChainSHA256
	obs.ChainLength = len(rawRes.CertsDER)
	if len(rawRes.CertsDER) > 0 {
		obs.LeafSummary = SummarizeLeafCertDER(rawRes.CertsDER[0])
	}
	return obs, &ch
}

func parseTargetHostPort(target string, defaultPort int) (string, int, error) {
	t := strings.TrimSpace(target)
	if idx := strings.Index(t, "://"); idx != -1 {
		t = t[idx+3:]
	}
	if idx := strings.IndexByte(t, '/'); idx != -1 {
		t = t[:idx]
	}
	if t == "" {
		return "", 0, fmt.Errorf("empty target")
	}
	if host, portStr, err := net.SplitHostPort(t); err == nil {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", target)
		}
		return strings.Trim(host, "[]"), p, nil
	}
	if strings.Count(t, ":") > 1 && !strings.HasPrefix(t, "[") {
		return t, defaultPort, nil
	}
	if strings.Contains(t, ":") {
		return "", 0, fmt.Errorf("invalid target %q", target)
	}
	return t, defaultPort, nil
}

// Unused helper guard if slices needed in future filters
var _ = slices.Contains[[]string, string]

func matchDomainOptOut(host string, excluded []string) bool {
	if len(excluded) == 0 {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, pat := range excluded {
		p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pat), "."))
		if p == "" {
			continue
		}
		if h == p || strings.HasSuffix(h, "."+p) {
			return true
		}
	}
	return false
}
