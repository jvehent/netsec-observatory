package tlsprobe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/netguard"
)

// DialFunc establishes a raw TCP (or custom in-memory pipe) connection to addr.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Options tunes the behavior of the Tier-1 wire-protocol TLS Scanner.
type Options struct {
	ConnectTimeout   time.Duration
	HandshakeTimeout time.Duration
	InterProbeDelay  time.Duration
	SNI              string
	DisableSNI       bool
	ProbeGroups      bool
	ProbeSigAlgs     bool
	ProbeIntolerance bool
	FastSurveyMode   bool // High-throughput Internet survey mode: full protocol/PQC/top-cipher/vuln coverage in ~10 probes
	EnforcePublicIPs bool // Enforce socket-level bogon/private IP blocking right before connect(2)
	ExcludedCIDRs    []netip.Prefix
	Dial             DialFunc
}

// DefaultOptions returns balanced defaults suitable for both standalone CLI and Raspberry Pi agents.
func DefaultOptions() Options {
	return Options{
		ConnectTimeout:   5 * time.Second,
		HandshakeTimeout: 5 * time.Second,
		ProbeGroups:      true,
		ProbeSigAlgs:     true,
		ProbeIntolerance: true,
	}
}

var globalKeyShareCache = newKeyShareCache()

// Scanner executes Tier-1 raw wire-protocol SSLv2–TLS 1.3 + PQC probes against network endpoints.
type Scanner struct {
	opts       Options
	ksCache    *keyShareCache
	tcpDead    bool
	tcpChecked bool
}

// NewScanner constructs a Tier-1 Scanner with the given options.
func NewScanner(opts Options) *Scanner {
	if opts.ConnectTimeout <= 0 {
		opts.ConnectTimeout = 5 * time.Second
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 5 * time.Second
	}
	return &Scanner{
		opts:    opts,
		ksCache: globalKeyShareCache,
	}
}

// Probe performs exhaustive SSLv2–TLS 1.3 version, cipher, group/PQC KEM, sigalg, and intolerance probing.
func (s *Scanner) Probe(ctx context.Context, target string) (*model.TLSProbeReport, error) {
	start := time.Now()
	host, port, err := normalizeHostPort(target, "443")
	if err != nil {
		return nil, err
	}
	dialAddr := net.JoinHostPort(host, port)

	sni := s.opts.SNI
	if sni == "" && !s.opts.DisableSNI && net.ParseIP(host) == nil && strings.Contains(host, ".") {
		sni = host
	}

	report := &model.TLSProbeReport{
		Target:    dialAddr,
		SNI:       sni,
		ScannedAt: start.UTC(),
	}

	seenChains := make(map[string]bool)
	recordChain := func(proto model.ProtocolVersion, persona string, flight *ServerFlight) {
		if flight == nil || (len(flight.RawCertWireMsg) == 0 && len(flight.CertsDER) == 0) {
			return
		}
		ch := model.NewRawCertChain(proto, persona, flight.RawCertWireMsg, flight.CertsDER, flight.OCSPStaple, flight.SCTExtension)
		if !seenChains[ch.ChainSHA256] {
			seenChains[ch.ChainSHA256] = true
			report.ObservedRawChains = append(report.ObservedRawChains, ch)
		}
	}

	// Map cipher ID -> aggregated NegotiatedCipherEntry across protocol versions
	type cipherAcc struct {
		entry model.NegotiatedCipherEntry
	}
	cipherMap := make(map[uint32]*cipherAcc)
	var orderedCipherKeys []uint32

	addCipherObservation := func(proto model.ProtocolVersion, id uint32, isSSLv2 bool, flight *ServerFlight) {
		acc, exists := cipherMap[id]
		if !exists {
			var entry model.NegotiatedCipherEntry
			if isSSLv2 {
				spec, _ := iana.LookupSSLv2Cipher(id & 0x00FFFFFF)
				entry = model.NegotiatedCipherEntry{
					ID:             id & 0x00FFFFFF,
					IsSSLv2:        true,
					IANAName:       spec.IANAName,
					OpenSSLName:    spec.OpenSSLName,
					Kex:            "RSA",
					Auth:           "RSA",
					Enc:            spec.Enc,
					EncBits:        spec.EncBits,
					MAC:            spec.MAC,
					PFS:            false,
					PFSDescription: "None",
				}
			} else {
				info, _ := iana.LookupCipherSuite(uint16(id))
				entry = model.NegotiatedCipherEntry{
					ID:             id,
					IANAName:       info.IANAName,
					OpenSSLName:    info.OpenSSLName,
					Kex:            info.Kex,
					Auth:           info.Auth,
					Enc:            info.Enc,
					EncBits:        info.EncBits,
					MAC:            info.MAC,
					PFS:            info.PFS,
					PFSDescription: formatPFSDescription(info, flight),
				}
			}
			acc = &cipherAcc{entry: entry}
			cipherMap[id] = acc
			orderedCipherKeys = append(orderedCipherKeys, id)
		}
		if !slices.Contains(acc.entry.Protocols, proto) {
			acc.entry.Protocols = append(acc.entry.Protocols, proto)
		}
		if flight != nil {
			if flight.SelectedGroup != 0 && acc.entry.NegotiatedGroup == "" {
				if g, ok := iana.LookupGroup(flight.SelectedGroup); ok {
					acc.entry.NegotiatedGroup = g.DisplayName()
				}
			}
			if flight.ServerSigScheme != 0 && acc.entry.ServerSigAlg == "" {
				if sa, ok := iana.LookupSigAlg(flight.ServerSigScheme); ok {
					acc.entry.ServerSigAlg = sa.Name
				}
			}
			if flight.DHE != nil && acc.entry.DHE == nil {
				acc.entry.DHE = flight.DHE
				info, _ := iana.LookupCipherSuite(uint16(id))
				acc.entry.PFSDescription = formatPFSDescription(info, flight)
			}
			if len(flight.OCSPStaple) > 0 || flight.StatusRequestExtSeen {
				acc.entry.OCSPStapled = true
				report.OCSPStapling = true
			}
			if len(flight.SCTExtension) > 0 {
				report.SCTExtensionPresent = true
			}
			if flight.SessionTicketHintSec != nil && acc.entry.TicketHintSec == nil {
				acc.entry.TicketHintSec = flight.SessionTicketHintSec
			}
			if flight.ALPNSelected != "" && report.ALPNSelected == "" {
				report.ALPNSelected = flight.ALPNSelected
			}
			if flight.RenegotiationExtSeen {
				report.Intolerance.SecureRenegotiation = true
			}
		}
	}

	// 1. Probe TLS 1.3, TLS 1.2, TLS 1.1, TLS 1.0, SSLv3 (highest to lowest so primary priority reflects modern preference,
	//    while also recording exact per-version priority order in PerVersionOrder!)
	probeOrder := []model.ProtocolVersion{
		model.VersionTLS13,
		model.VersionTLS12,
		model.VersionTLS11,
		model.VersionTLS10,
		model.VersionSSL30,
	}

	for _, ver := range probeOrder {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if s.tcpDead {
			break
		}
		var verOrder model.ProtocolCipherOrder
		var flights map[uint16]*ServerFlight
		if ver == model.VersionTLS13 {
			verOrder, flights = s.enumerateTLS13Ciphers(ctx, dialAddr, sni, report)
		} else {
			verOrder, flights = s.enumerateLegacyVersionCiphers(ctx, dialAddr, sni, ver, report)
		}
		if len(verOrder.CipherIDs) == 0 {
			continue
		}
		report.HasTLS = true
		report.SupportedVersions = append(report.SupportedVersions, ver)
		report.PerVersionOrder = append(report.PerVersionOrder, verOrder)

		for _, cid32 := range verOrder.CipherIDs {
			cid := uint16(cid32)
			fl := flights[cid]
			recordChain(ver, ver.String(), fl)
			addCipherObservation(ver, cid32, false, fl)
		}
	}

	// 2. Probe SSLv2 (single-flight 3-byte cipher spec discovery)
	if !s.tcpDead {
		if sslv2Hello, err := s.probeSSLv2(ctx, dialAddr, report); err == nil && sslv2Hello != nil && len(sslv2Hello.CipherSpecs) > 0 {
			report.HasTLS = true
			report.SupportedVersions = append(report.SupportedVersions, model.VersionSSL20)
			if len(sslv2Hello.RawCertChain.RawChainPEM) > 0 && !seenChains[sslv2Hello.RawCertChain.ChainSHA256] {
				seenChains[sslv2Hello.RawCertChain.ChainSHA256] = true
				report.ObservedRawChains = append(report.ObservedRawChains, sslv2Hello.RawCertChain)
			}
			var sslv2Order model.ProtocolCipherOrder
			sslv2Order.Protocol = model.VersionSSL20
			sslv2Order.Ordering = model.OrderingServer
			for _, specID := range sslv2Hello.CipherSpecs {
				taggedID := 0x80000000 | specID
				specInfo, _ := iana.LookupSSLv2Cipher(specID)
				sslv2Order.CipherIDs = append(sslv2Order.CipherIDs, specID)
				sslv2Order.CipherNames = append(sslv2Order.CipherNames, specInfo.OpenSSLName)
				addCipherObservation(model.VersionSSL20, taggedID, true, nil)
			}
			report.PerVersionOrder = append(report.PerVersionOrder, sslv2Order)
		}
	}

	// Sort SupportedVersions chronologically (SSLv2 .. TLSv1.3) for clean reporting
	slices.Sort(report.SupportedVersions)

	if !report.HasTLS {
		report.CipherOrdering = model.OrderingUnsupported
		report.DurationMs = time.Since(start).Milliseconds()
		return report, nil
	}

	// Overall cipher ordering reflects the highest supported protocol version's ordering
	if len(report.PerVersionOrder) > 0 {
		report.CipherOrdering = report.PerVersionOrder[0].Ordering
	}

	// Finalize Ciphers slice with 1-based priorities and chronological protocol lists
	report.Ciphers = make([]model.NegotiatedCipherEntry, 0, len(orderedCipherKeys))
	for i, k := range orderedCipherKeys {
		entry := cipherMap[k].entry
		entry.Priority = i + 1
		slices.Sort(entry.Protocols)
		report.Ciphers = append(report.Ciphers, entry)
	}

	// 3. Group / Curve / PQC KEM Enumeration
	if s.opts.ProbeGroups {
		s.probeSupportedGroups(ctx, dialAddr, sni, report)
	}

	// 4. Ephemeral Signature Algorithm Enumeration (TLS 1.2 ServerKeyExchange)
	if s.opts.ProbeSigAlgs && !s.opts.FastSurveyMode && slices.Contains(report.SupportedVersions, model.VersionTLS12) {
		s.probeTLS12SigAlgs(ctx, dialAddr, sni, report)
	}

	// 5. Intolerance, Compression, Renegotiation & Fallback SCSV Checks
	if s.opts.ProbeIntolerance && !s.opts.FastSurveyMode {
		s.probeIntoleranceAndFeatures(ctx, dialAddr, sni, report)
	}

	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

func (s *Scanner) dial(ctx context.Context, addr string) (net.Conn, error) {
	if s.tcpDead {
		return nil, fmt.Errorf("tcp endpoint unreachable")
	}
	if s.opts.InterProbeDelay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(s.opts.InterProbeDelay):
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, s.opts.ConnectTimeout)
	defer cancel()
	var conn net.Conn
	var err error
	if s.opts.Dial != nil {
		conn, err = s.opts.Dial(dialCtx, "tcp", addr)
	} else {
		d := netguard.NewDialer(s.opts.ConnectTimeout, !s.opts.EnforcePublicIPs, s.opts.ExcludedCIDRs)
		conn, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if !s.tcpChecked {
		s.tcpChecked = true
		if err != nil && ctx.Err() == nil {
			// Very first TCP SYN failed (connection refused, host/network unreachable, or connect timeout):
			// fail fast so dead/firewalled endpoints don't waste 30+ dial retries!
			s.tcpDead = true
		}
	}
	return conn, err
}

func (s *Scanner) runHello(ctx context.Context, addr string, spec ClientHelloSpec, report *model.TLSProbeReport) (*ServerFlight, error) {
	conn, err := s.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if report != nil && report.RemoteIP == "" && conn.RemoteAddr() != nil {
		if h, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String()); splitErr == nil {
			report.RemoteIP = h
		} else {
			report.RemoteIP = conn.RemoteAddr().String()
		}
	}
	deadline := time.Now().Add(s.opts.HandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return ExecuteClientHello(conn, deadline, spec)
}

func (s *Scanner) probeSSLv2(ctx context.Context, addr string, report *model.TLSProbeReport) (*SSLv2ServerHello, error) {
	conn, err := s.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if report != nil && report.RemoteIP == "" && conn.RemoteAddr() != nil {
		if h, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String()); splitErr == nil {
			report.RemoteIP = h
		}
	}
	deadline := time.Now().Add(s.opts.HandshakeTimeout)
	return ProbeSSLv2Conn(conn, deadline, nil)
}

func (s *Scanner) defaultTLS13KeyShares(groups []uint16) []KeyShareEntry {
	var shares []KeyShareEntry
	// Include primary PQC + X25519 + P-256 shares by default so most servers complete in 1 RTT without HRR
	for _, gid := range groups {
		switch gid {
		case iana.GroupX25519MLKEM768, iana.GroupX25519, iana.GroupSecp256r1:
			if data, ok := s.ksCache.Get(gid); ok {
				shares = append(shares, KeyShareEntry{Group: gid, Data: data})
			}
		}
	}
	return shares
}

func (s *Scanner) baseTLS13Spec(sni string, ciphers []uint16) ClientHelloSpec {
	groups := iana.DefaultBroadSupportedGroups()
	return ClientHelloSpec{
		RecordVersion:       model.VersionTLS10,
		ClientVersion:       model.VersionTLS12,
		CipherSuites:        ciphers,
		SNI:                 sni,
		SupportedVersions:   []model.ProtocolVersion{model.VersionTLS13},
		SupportedGroups:     groups,
		SignatureAlgorithms: iana.DefaultBroadSignatureAlgorithms(),
		IncludeKeyShareExt:  true,
		KeyShares:           s.defaultTLS13KeyShares(groups),
		ALPNProtocols:       []string{"h2", "http/1.1"},
		RequestOCSPStaple:   true,
		RequestSCT:          true,
	}
}

func (s *Scanner) enumerateTLS13Ciphers(ctx context.Context, addr, sni string, report *model.TLSProbeReport) (model.ProtocolCipherOrder, map[uint16]*ServerFlight) {
	candidates := iana.TLS13CipherSuiteIDs()
	flights := make(map[uint16]*ServerFlight)
	var discovered []uint16

	remaining := append([]uint16(nil), candidates...)
	for len(remaining) > 0 {
		spec := s.baseTLS13Spec(sni, remaining)
		fl, err := s.runHello(ctx, addr, spec, report)
		if err != nil || fl == nil || !fl.GotServerHello || fl.EffectiveVersion != model.VersionTLS13 {
			// If PQC key_share caused middlebox timeout/reset on first try, retry once with classical-only key_share!
			if len(discovered) == 0 && err != nil && !s.tcpDead {
				classicalGroups := []uint16{iana.GroupX25519, iana.GroupSecp256r1, iana.GroupSecp384r1, iana.GroupSecp521r1, iana.GroupFFDHE2048}
				spec.SupportedGroups = classicalGroups
				spec.KeyShares = s.defaultTLS13KeyShares([]uint16{iana.GroupX25519, iana.GroupSecp256r1})
				fl, err = s.runHello(ctx, addr, spec, report)
				if err == nil && fl != nil && fl.GotServerHello && fl.EffectiveVersion == model.VersionTLS13 {
					report.Intolerance.PQKeyShareIntolerant = true
					report.Intolerance.PQKeyShareFailureReason = "pqc_keyshare_dropped_classical_succeeded"
				}
			}
			if err != nil || fl == nil || !fl.GotServerHello || fl.EffectiveVersion != model.VersionTLS13 {
				break
			}
		}
		chosen := fl.CipherSuite
		if !slices.Contains(remaining, chosen) {
			break
		}
		discovered = append(discovered, chosen)
		flights[chosen] = fl
		remaining = removeUint16(remaining, chosen)
	}

	order := model.ProtocolCipherOrder{Protocol: model.VersionTLS13}
	if len(discovered) == 0 {
		return order, flights
	}
	order.Ordering = s.checkCipherOrdering(ctx, addr, discovered, func(cs []uint16) ClientHelloSpec {
		return s.baseTLS13Spec(sni, cs)
	}, model.VersionTLS13)
	for _, id := range discovered {
		info, _ := iana.LookupCipherSuite(id)
		order.CipherIDs = append(order.CipherIDs, uint32(id))
		order.CipherNames = append(order.CipherNames, info.DisplayName())
	}
	return order, flights
}

func (s *Scanner) baseLegacySpec(sni string, ver model.ProtocolVersion, ciphers []uint16, omitExts bool) ClientHelloSpec {
	recVer := model.VersionTLS10
	if ver == model.VersionSSL30 {
		recVer = model.VersionSSL30
	}
	spec := ClientHelloSpec{
		RecordVersion:        recVer,
		ClientVersion:        ver,
		CipherSuites:         ciphers,
		SNI:                  sni,
		IncludeEmptySession:  true,
		SupportedGroups:      iana.TLS12EllipticCurveIDs(),
		SendECPointFormats:   true,
		SendRenegotiationExt: true,
		SendSessionTicketExt: true,
		SendEMSExt:           true,
		RequestOCSPStaple:    true,
		RequestSCT:           true,
		ALPNProtocols:        []string{"h2", "http/1.1"},
		OmitAllExtensions:    omitExts,
	}
	if ver == model.VersionTLS12 {
		spec.SignatureAlgorithms = iana.DefaultBroadSignatureAlgorithms()
	}
	return spec
}

func (s *Scanner) enumerateLegacyVersionCiphers(ctx context.Context, addr, sni string, ver model.ProtocolVersion, report *model.TLSProbeReport) (model.ProtocolCipherOrder, map[uint16]*ServerFlight) {
	if s.opts.FastSurveyMode {
		return s.enumerateLegacyFastSurvey(ctx, addr, sni, ver, report)
	}
	allLegacy := iana.PreTLS13CipherSuiteIDs()
	// Partition ~350 cipher IDs into compact 60-cipher chunks (< 256 bytes of cipher IDs) so small-buffer
	// legacy SSLv3/TLS1.0 appliances never reject our ClientHello due to size intolerance.
	const chunkSize = 60
	flights := make(map[uint16]*ServerFlight)
	var foundSet []uint16
	omitExts := false
	protoRejected := false

	for start := 0; start < len(allLegacy) && !protoRejected && !s.tcpDead; start += chunkSize {
		end := start + chunkSize
		if end > len(allLegacy) {
			end = len(allLegacy)
		}
		remaining := append([]uint16(nil), allLegacy[start:end]...)
		for len(remaining) > 0 {
			spec := s.baseLegacySpec(sni, ver, remaining, omitExts)
			fl, err := s.runHello(ctx, addr, spec, report)
			// For SSLv3 / TLS 1.0 appliances intolerant of extensions altogether, retry once bare
			if (err != nil || fl == nil || !fl.GotServerHello) && start == 0 && len(foundSet) == 0 && !omitExts && ver <= model.VersionTLS10 {
				specBare := s.baseLegacySpec(sni, ver, remaining, true)
				if flBare, errBare := s.runHello(ctx, addr, specBare, report); errBare == nil && flBare != nil && flBare.GotServerHello && flBare.EffectiveVersion == ver {
					omitExts = true
					fl = flBare
					err = nil
				}
			}
			if fl != nil && fl.AlertReceived && fl.AlertDescription == 70 && len(foundSet) == 0 {
				// RFC 5246 §7.2.2 fatal alert `protocol_version (70)`: server explicitly rejects `ver`!
				protoRejected = true
				break
			}
			if err != nil || fl == nil || !fl.GotServerHello || fl.EffectiveVersion != ver {
				break
			}
			chosen := fl.CipherSuite
			if !slices.Contains(remaining, chosen) {
				break
			}
			if !slices.Contains(foundSet, chosen) {
				foundSet = append(foundSet, chosen)
				flights[chosen] = fl
			}
			remaining = removeUint16(remaining, chosen)
		}
	}

	order := model.ProtocolCipherOrder{Protocol: ver}
	if len(foundSet) == 0 {
		return order, flights
	}

	// If ciphers were discovered across multiple chunks, run a unified preference-ordering pass over foundSet
	// so the resulting list reflects the server's true global preference order across all chunks!
	ordered := foundSet
	if len(foundSet) > 1 {
		var unified []uint16
		rem := append([]uint16(nil), foundSet...)
		for len(rem) > 0 {
			fl, err := s.runHello(ctx, addr, s.baseLegacySpec(sni, ver, rem, omitExts), report)
			if err != nil || fl == nil || !fl.GotServerHello || fl.EffectiveVersion != ver || !slices.Contains(rem, fl.CipherSuite) {
				break
			}
			unified = append(unified, fl.CipherSuite)
			rem = removeUint16(rem, fl.CipherSuite)
		}
		if len(unified) == len(foundSet) {
			ordered = unified
		}
	}

	order.Ordering = s.checkCipherOrdering(ctx, addr, ordered, func(cs []uint16) ClientHelloSpec {
		return s.baseLegacySpec(sni, ver, cs, omitExts)
	}, ver)

	for _, id := range ordered {
		info, _ := iana.LookupCipherSuite(id)
		order.CipherIDs = append(order.CipherIDs, uint32(id))
		order.CipherNames = append(order.CipherNames, info.DisplayName())
	}
	return order, flights
}

// checkCipherOrdering ports cipherscan's 3-cipher rotation test (accounting for servers like Google/Cloudflare
// that boost ChaCha20-Poly1305 only when placed first by the client while otherwise enforcing server ordering).
func (s *Scanner) checkCipherOrdering(
	ctx context.Context,
	addr string,
	ordered []uint16,
	buildSpec func([]uint16) ClientHelloSpec,
	ver model.ProtocolVersion,
) model.OrderingPreference {
	if len(ordered) < 2 {
		return model.OrderingServer
	}
	var rotated []uint16
	if len(ordered) >= 3 {
		rotated = []uint16{ordered[2], ordered[1], ordered[0]}
	} else {
		rotated = []uint16{ordered[1], ordered[0]}
	}
	fl, err := s.runHello(ctx, addr, buildSpec(rotated), nil)
	if err != nil || fl == nil || !fl.GotServerHello || fl.EffectiveVersion != ver {
		return model.OrderingServer
	}
	if fl.CipherSuite == ordered[0] {
		return model.OrderingServer
	}
	if fl.CipherSuite == rotated[0] {
		// Check if rotated[0] is ChaCha20-Poly1305 and a 2nd test without ChaCha first still enforces server order
		rotInfo, _ := iana.LookupCipherSuite(rotated[0])
		if len(ordered) >= 3 && strings.Contains(strings.ToUpper(rotInfo.Enc), "CHACHA20") {
			alt := []uint16{ordered[1], ordered[0]}
			if fl2, err2 := s.runHello(ctx, addr, buildSpec(alt), nil); err2 == nil && fl2 != nil && fl2.GotServerHello && fl2.CipherSuite == ordered[0] {
				return model.OrderingConditionalChaCha
			}
		}
		return model.OrderingClient
	}
	return model.OrderingIndeterminate
}

func (s *Scanner) probeSupportedGroups(ctx context.Context, addr, sni string, report *model.TLSProbeReport) {
	if slices.Contains(report.SupportedVersions, model.VersionTLS13) {
		var tls13Ciphers []uint16
		for _, po := range report.PerVersionOrder {
			if po.Protocol == model.VersionTLS13 {
				for _, cid := range po.CipherIDs {
					tls13Ciphers = append(tls13Ciphers, uint16(cid))
				}
			}
		}
		if len(tls13Ciphers) > 0 {
			var candidates []uint16
			if s.opts.FastSurveyMode {
				candidates = []uint16{
					iana.GroupMLKEM768,
					iana.GroupMLKEM1024,
					iana.GroupX25519MLKEM768,
					iana.GroupSecP256r1MLKEM768,
					iana.GroupSecP384r1MLKEM1024,
					iana.GroupX25519Kyber768Draft00,
					iana.GroupX25519,
					iana.GroupSecp256r1,
					iana.GroupSecp384r1,
					iana.GroupFFDHE2048,
					iana.GroupFFDHE3072,
				}
			} else {
				// Candidate TLS 1.3 groups: PQC hybrid + PQC pure + PQC drafts + classical ECDH + Brainpool TLS 1.3 + FFDHE
				for _, g := range iana.AllGroups() {
					if g.IsPQC || g.Category == iana.GroupCategoryFFDHE || g.TLS13Only ||
						g.ID == iana.GroupX25519 || g.ID == iana.GroupX448 ||
						g.ID == iana.GroupSecp256r1 || g.ID == iana.GroupSecp384r1 || g.ID == iana.GroupSecp521r1 {
						candidates = append(candidates, g.ID)
					}
				}
			}

			var discovered []uint16
			hrrMap := make(map[uint16]bool)
			rem := append([]uint16(nil), candidates...)
			consecutiveFails := 0
			for len(rem) > 0 {
				if s.opts.FastSurveyMode && len(discovered) >= 4 {
					break
				}
				// Send empty client_shares in key_share extension during group enumeration!
				// Why? Under RFC 8446 Section 4.2.8, sending key_share=[] with supported_groups=rem
				// forces the server to evaluate ALL groups in rem equally (without biasing toward whichever
				// subset happened to carry a pre-generated key_share!) and reply with HRR naming its true #1 pick!
				// Then, if a server dislikes empty key_share, we fall back to providing key_shares directly.
				spec := ClientHelloSpec{
					RecordVersion:       model.VersionTLS10,
					ClientVersion:       model.VersionTLS12,
					CipherSuites:        tls13Ciphers,
					SNI:                 sni,
					SupportedVersions:   []model.ProtocolVersion{model.VersionTLS13},
					SupportedGroups:     rem,
					SignatureAlgorithms: iana.DefaultBroadSignatureAlgorithms(),
					IncludeKeyShareExt:  true,
					KeyShares:           nil,
				}
				fl, err := s.runHello(ctx, addr, spec, nil)
				usedDirectShare := false
				if err != nil || fl == nil || !fl.GotServerHello || fl.SelectedGroup == 0 {
					// Fallback: populate key_shares for the front candidates
					var shares []KeyShareEntry
					for _, gid := range rem {
						if len(shares) >= 2 {
							break
						}
						if data, ok := s.ksCache.Get(gid); ok {
							shares = append(shares, KeyShareEntry{Group: gid, Data: data})
						}
					}
					if len(shares) == 0 {
						break
					}
					spec.KeyShares = shares
					usedDirectShare = true
					fl, err = s.runHello(ctx, addr, spec, nil)
					if err != nil || fl == nil || !fl.GotServerHello || fl.SelectedGroup == 0 {
						consecutiveFails++
						if consecutiveFails >= 3 {
							break
						}
						// Eliminate the unresponsive head group and continue checking remaining groups
						rem = rem[1:]
						continue
					}
				}
				consecutiveFails = 0
				chosen := fl.SelectedGroup
				if !slices.Contains(rem, chosen) {
					break
				}
				// Verify that when we DO supply a real key_share for `chosen`, the server accepts it in a normal ServerHello
				if !usedDirectShare {
					if data, ok := s.ksCache.Get(chosen); ok {
						verifySpec := spec
						verifySpec.SupportedGroups = []uint16{chosen}
						verifySpec.KeyShares = []KeyShareEntry{{Group: chosen, Data: data}}
						if vFl, vErr := s.runHello(ctx, addr, verifySpec, nil); vErr == nil && vFl != nil && vFl.GotServerHello && !vFl.IsHelloRetryRequest {
							hrrMap[chosen] = false
						} else {
							hrrMap[chosen] = fl.IsHelloRetryRequest
						}
					} else {
						hrrMap[chosen] = fl.IsHelloRetryRequest
					}
				}
				discovered = append(discovered, chosen)
				rem = removeUint16(rem, chosen)
			}

			for i, gid := range discovered {
				gInfo, _ := iana.LookupGroup(gid)
				report.SupportedGroups = append(report.SupportedGroups, model.GroupProbeResult{
					Priority:         i + 1,
					GroupID:          gid,
					Name:             gInfo.IANAName,
					OpenSSLName:      gInfo.OpenSSLName,
					Category:         gInfo.Category,
					IsPQC:            gInfo.IsPQC,
					IsHybrid:         gInfo.IsHybrid,
					Protocol:         model.VersionTLS13,
					HelloRetryNeeded: hrrMap[gid],
				})
			}
			// Check group ordering preference (server vs client)
			if len(discovered) >= 2 {
				rev := []uint16{discovered[len(discovered)-1], discovered[0]}
				spec := ClientHelloSpec{
					RecordVersion:       model.VersionTLS10,
					ClientVersion:       model.VersionTLS12,
					CipherSuites:        tls13Ciphers,
					SNI:                 sni,
					SupportedVersions:   []model.ProtocolVersion{model.VersionTLS13},
					SupportedGroups:     rev,
					SignatureAlgorithms: iana.DefaultBroadSignatureAlgorithms(),
					IncludeKeyShareExt:  true,
				}
				if fl, err := s.runHello(ctx, addr, spec, nil); err == nil && fl != nil && fl.GotServerHello {
					if fl.SelectedGroup == discovered[0] {
						report.GroupOrdering = model.OrderingServer
					} else if fl.SelectedGroup == rev[0] {
						report.GroupOrdering = model.OrderingClient
					}
				}
			} else if len(discovered) == 1 {
				report.GroupOrdering = model.OrderingServer
			}
		}
	}

	// Also enumerate TLS <= 1.2 classical elliptic curves if an ECDHE cipher is enabled on TLS 1.2/1.1/1.0
	var ecdheVer model.ProtocolVersion
	var ecdheCiphers []uint16
	var fallbackNonECDHE []uint16
	for _, po := range report.PerVersionOrder {
		if po.Protocol == model.VersionTLS13 || po.Protocol == model.VersionSSL20 {
			continue
		}
		for _, cid32 := range po.CipherIDs {
			cid := uint16(cid32)
			info, _ := iana.LookupCipherSuite(cid)
			if info.Kex == "ECDHE" {
				ecdheCiphers = append(ecdheCiphers, cid)
			} else {
				fallbackNonECDHE = append(fallbackNonECDHE, cid)
			}
		}
		if len(ecdheCiphers) > 0 {
			ecdheVer = po.Protocol
			break
		}
	}

	if ecdheVer != 0 && len(ecdheCiphers) > 0 {
		remCurves := iana.TLS12EllipticCurveIDs()
		if s.opts.FastSurveyMode {
			remCurves = []uint16{iana.GroupX25519, iana.GroupSecp256r1, iana.GroupSecp384r1, iana.GroupSecp521r1, 0x0015}
		}
		var foundCurves []uint16
		for len(remCurves) > 0 {
			if s.opts.FastSurveyMode && len(foundCurves) >= 3 {
				break
			}
			spec := s.baseLegacySpec(sni, ecdheVer, ecdheCiphers, false)
			spec.SupportedGroups = remCurves
			fl, err := s.runHello(ctx, addr, spec, nil)
			if err != nil || fl == nil || !fl.GotServerHello || fl.SelectedGroup == 0 || !slices.Contains(remCurves, fl.SelectedGroup) {
				break
			}
			foundCurves = append(foundCurves, fl.SelectedGroup)
			remCurves = removeUint16(remCurves, fl.SelectedGroup)
		}
		basePrio := len(report.SupportedGroups)
		for i, cid := range foundCurves {
			gInfo, _ := iana.LookupGroup(cid)
			report.SupportedGroups = append(report.SupportedGroups, model.GroupProbeResult{
				Priority:    basePrio + i + 1,
				GroupID:     cid,
				Name:        gInfo.IANAName,
				OpenSSLName: gInfo.OpenSSLName,
				Category:    gInfo.Category,
				Protocol:    ecdheVer,
			})
		}
		if report.GroupOrdering == "" && len(foundCurves) >= 2 {
			rev := []uint16{foundCurves[len(foundCurves)-1], foundCurves[0]}
			spec := s.baseLegacySpec(sni, ecdheVer, ecdheCiphers, false)
			spec.SupportedGroups = rev
			if fl, err := s.runHello(ctx, addr, spec, nil); err == nil && fl != nil && fl.GotServerHello {
				if fl.SelectedGroup == foundCurves[0] {
					report.GroupOrdering = model.OrderingServer
				} else if fl.SelectedGroup == rev[0] {
					report.GroupOrdering = model.OrderingClient
				}
			}
		} else if report.GroupOrdering == "" && len(foundCurves) == 1 {
			report.GroupOrdering = model.OrderingServer
		}

		// Curves fallback check (cipherscan test_curves_fallback): when only an unsupported curve is offered alongside
		// a supported non-ECDHE cipher, does the server cleanly fall back to the non-ECDHE cipher?
		if len(remCurves) > 0 && len(fallbackNonECDHE) > 0 {
			combined := append(append([]uint16(nil), ecdheCiphers...), fallbackNonECDHE...)
			spec := s.baseLegacySpec(sni, ecdheVer, combined, false)
			spec.SupportedGroups = []uint16{remCurves[0]}
			if fl, err := s.runHello(ctx, addr, spec, nil); err == nil && fl != nil && fl.GotServerHello && slices.Contains(fallbackNonECDHE, fl.CipherSuite) {
				report.CurvesFallback = true
			}
		}
	}
}

func (s *Scanner) probeTLS12SigAlgs(ctx context.Context, addr, sni string, report *model.TLSProbeReport) {
	var ephCiphers []uint16
	for _, po := range report.PerVersionOrder {
		if po.Protocol == model.VersionTLS12 {
			for _, cid32 := range po.CipherIDs {
				cid := uint16(cid32)
				info, _ := iana.LookupCipherSuite(cid)
				if (info.Kex == "ECDHE" || info.Kex == "DHE") && !info.IsAnon {
					ephCiphers = append(ephCiphers, cid)
				}
			}
		}
	}
	if len(ephCiphers) == 0 {
		return
	}

	rem := iana.DefaultBroadSignatureAlgorithms()
	var found []uint16
	for len(rem) > 0 {
		spec := s.baseLegacySpec(sni, model.VersionTLS12, ephCiphers, false)
		spec.SignatureAlgorithms = rem
		fl, err := s.runHello(ctx, addr, spec, nil)
		if err != nil || fl == nil || !fl.GotServerHello || fl.ServerSigScheme == 0 || !slices.Contains(rem, fl.ServerSigScheme) {
			break
		}
		found = append(found, fl.ServerSigScheme)
		rem = removeUint16(rem, fl.ServerSigScheme)
	}
	for i, scheme := range found {
		sa, _ := iana.LookupSigAlg(scheme)
		report.SupportedSigAlgs = append(report.SupportedSigAlgs, model.SigAlgProbeResult{
			Priority:  i + 1,
			SchemeID:  scheme,
			Name:      sa.Name,
			KeyFamily: sa.KeyFamily,
			Protocol:  model.VersionTLS12,
		})
	}
	if len(found) >= 2 {
		rev := []uint16{found[len(found)-1], found[0]}
		spec := s.baseLegacySpec(sni, model.VersionTLS12, ephCiphers, false)
		spec.SignatureAlgorithms = rev
		if fl, err := s.runHello(ctx, addr, spec, nil); err == nil && fl != nil && fl.GotServerHello {
			if fl.ServerSigScheme == found[0] {
				report.SigAlgOrdering = model.OrderingServer
			} else if fl.ServerSigScheme == rev[0] {
				report.SigAlgOrdering = model.OrderingClient
			}
		}
	} else if len(found) == 1 {
		report.SigAlgOrdering = model.OrderingServer
	}
}

func (s *Scanner) probeIntoleranceAndFeatures(ctx context.Context, addr, sni string, report *model.TLSProbeReport) {
	if len(report.PerVersionOrder) == 0 {
		return
	}
	topOrder := report.PerVersionOrder[0]
	highestVer := topOrder.Protocol
	if highestVer == model.VersionSSL20 {
		return
	}
	var topCiphers []uint16
	for _, cid := range topOrder.CipherIDs {
		topCiphers = append(topCiphers, uint16(cid))
	}

	// 1. DEFLATE Compression test (CRIME) on highest non-TLS1.3 version (TLS 1.3 forbids compression)
	for _, po := range report.PerVersionOrder {
		if po.Protocol < model.VersionTLS13 && po.Protocol >= model.VersionSSL30 && len(po.CipherIDs) > 0 {
			spec := s.baseLegacySpec(sni, po.Protocol, []uint16{uint16(po.CipherIDs[0])}, false)
			spec.CompressionMethods = []uint8{0x01, 0x00} // DEFLATE (1), null (0)
			if fl, err := s.runHello(ctx, addr, spec, nil); err == nil && fl != nil && fl.GotServerHello && fl.CompressionMethod != 0 {
				report.Intolerance.CompressionSupported = true
				report.Intolerance.CompressionMethod = fl.CompressionMethod
			}
			// Also verify secure renegotiation if not yet recorded
			if !report.Intolerance.SecureRenegotiation {
				if fl2, err2 := s.runHello(ctx, addr, s.baseLegacySpec(sni, po.Protocol, []uint16{uint16(po.CipherIDs[0])}, false), nil); err2 == nil && fl2 != nil && fl2.GotServerHello {
					if fl2.RenegotiationExtSeen {
						report.Intolerance.SecureRenegotiation = true
					} else {
						report.Intolerance.InsecureRenegotiation = true
					}
				}
			}
			break
		}
	}

	// 2. Large ClientHello (>512 bytes) intolerance test
	var padSpec ClientHelloSpec
	if highestVer == model.VersionTLS13 {
		padSpec = s.baseTLS13Spec(sni, topCiphers)
		// Use compact classical key_share first so only RFC 7685 padding brings size to 520 bytes
		padSpec.SupportedGroups = []uint16{iana.GroupX25519, iana.GroupSecp256r1, iana.GroupSecp384r1}
		padSpec.KeyShares = s.defaultTLS13KeyShares([]uint16{iana.GroupX25519, iana.GroupSecp256r1})
	} else {
		padSpec = s.baseLegacySpec(sni, highestVer, topCiphers, false)
	}
	padSpec.PadToHandshakeBytes = 520
	if fl, err := s.runHello(ctx, addr, padSpec, nil); err != nil || fl == nil || !fl.GotServerHello {
		report.Intolerance.LargeClientHello512Intolerant = true
	}

	// 3. Version intolerance test (synthetic TLS 1.4 = 0x0305)
	if highestVer == model.VersionTLS13 {
		vSpec := s.baseTLS13Spec(sni, topCiphers)
		vSpec.SupportedVersions = []model.ProtocolVersion{model.VersionTLS14X, model.VersionTLS13}
		if fl, err := s.runHello(ctx, addr, vSpec, nil); err != nil || fl == nil || !fl.GotServerHello {
			report.Intolerance.VersionIntolerantTLS14 = true
		}
	} else {
		vSpec := s.baseLegacySpec(sni, model.VersionTLS14X, topCiphers, false)
		if fl, err := s.runHello(ctx, addr, vSpec, nil); err != nil || fl == nil || !fl.GotServerHello {
			report.Intolerance.VersionIntolerantTLS14 = true
		}
	}

	// 4. PQC key_share (~1.3 KB ClientHello) middlebox fragmentation intolerance check:
	//    If TLS 1.3 works with classical X25519/P-256 key_shares, test offering X25519MLKEM768 + X25519 together.
	//    A conformant server that doesn't support ML-KEM must still pick X25519 (or send HRR), NEVER drop/reset TCP!
	if slices.Contains(report.SupportedVersions, model.VersionTLS13) {
		pqSpec := s.baseTLS13Spec(sni, topCiphers)
		pqSpec.SupportedGroups = []uint16{iana.GroupX25519MLKEM768, iana.GroupX25519, iana.GroupSecp256r1, iana.GroupSecp384r1}
		pqSpec.KeyShares = s.defaultTLS13KeyShares([]uint16{iana.GroupX25519MLKEM768, iana.GroupX25519, iana.GroupSecp256r1})
		if fl, err := s.runHello(ctx, addr, pqSpec, nil); err != nil || fl == nil || !fl.GotServerHello {
			report.Intolerance.PQKeyShareIntolerant = true
			if err != nil {
				report.Intolerance.PQKeyShareFailureReason = err.Error()
			} else if fl != nil && fl.AlertReceived {
				report.Intolerance.PQKeyShareFailureReason = iana.AlertDescriptionName(fl.AlertDescription)
			} else {
				report.Intolerance.PQKeyShareFailureReason = "no_server_hello"
			}
		}
	}

	// 5. TLS_FALLBACK_SCSV (RFC 7507) downgrade protection check when >= 2 protocol versions are supported
	for _, po := range report.PerVersionOrder {
		if po.Protocol < highestVer && po.Protocol >= model.VersionSSL30 && len(po.CipherIDs) > 0 {
			fbCiphers := []uint16{uint16(po.CipherIDs[0]), iana.TLS_FALLBACK_SCSV}
			fbSpec := s.baseLegacySpec(sni, po.Protocol, fbCiphers, false)
			if fl, err := s.runHello(ctx, addr, fbSpec, nil); err == nil && fl != nil && fl.AlertReceived && fl.AlertDescription == iana.AlertInappropriateFallback {
				report.Intolerance.FallbackSCSVSupported = true
			}
			break
		}
	}
}

func formatPFSDescription(info iana.CipherSuiteInfo, flight *ServerFlight) string {
	if info.TLS13 {
		if flight != nil && flight.SelectedGroup != 0 {
			if g, ok := iana.LookupGroup(flight.SelectedGroup); ok {
				if g.IsPQC {
					return fmt.Sprintf("PQC,%s", g.ShortPFS)
				}
				return fmt.Sprintf("ECDH,%s,%dbits", g.ShortPFS, g.Bits)
			}
		}
		return "TLS1.3-Ephemeral"
	}
	if !info.PFS {
		return "None"
	}
	if (info.Kex == "ECDHE" || info.Kex == "ECDHE_PSK") && flight != nil && flight.SelectedGroup != 0 {
		if g, ok := iana.LookupGroup(flight.SelectedGroup); ok {
			return fmt.Sprintf("ECDH,%s,%dbits", g.ShortPFS, g.Bits)
		}
	}
	if (info.Kex == "DHE" || info.Kex == "DHE_PSK") && flight != nil && flight.DHE != nil {
		return fmt.Sprintf("DH,%dbits", flight.DHE.PrimeBits)
	}
	return info.Kex
}

func normalizeHostPort(target, defaultPort string) (string, string, error) {
	t := strings.TrimSpace(target)
	if idx := strings.Index(t, "://"); idx != -1 {
		t = t[idx+3:]
	}
	if idx := strings.IndexByte(t, '/'); idx != -1 {
		t = t[:idx]
	}
	if t == "" {
		return "", "", fmt.Errorf("empty target")
	}
	if host, port, err := net.SplitHostPort(t); err == nil {
		if host == "" || port == "" {
			return "", "", fmt.Errorf("invalid host:port %q", target)
		}
		return host, port, nil
	}
	// Bare IPv6 address without brackets or bare hostname without port
	if strings.Count(t, ":") > 1 && !strings.HasPrefix(t, "[") {
		return t, defaultPort, nil
	}
	if strings.Contains(t, ":") {
		return "", "", fmt.Errorf("invalid target %q", target)
	}
	return t, defaultPort, nil
}

func removeUint16(slice []uint16, target uint16) []uint16 {
	out := make([]uint16, 0, len(slice))
	for _, v := range slice {
		if v != target {
			out = append(out, v)
		}
	}
	return out
}

// surveyLegacyCiphers covers all commonly deployed + dangerous legacy SSLv3..TLS 1.2 suites in a single compact list
// (~64 suites = 128 bytes of cipher IDs, safe even for small-buffer legacy stacks!) so Internet-wide survey mode
// detects ECDHE/DHE/AEAD/CBC/3DES/RC4/EXPORT/NULL/ANON/Static-RSA without 6x chunk round-trips.
var surveyLegacyCiphers = []uint16{
	// Modern ECDHE AEAD (ECDSA & RSA)
	0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
	// DHE AEAD
	0x009E, 0x009F, 0xCCAA,
	// ECDHE CBC (SHA256 / SHA384 / SHA1)
	0xC023, 0xC027, 0xC024, 0xC028, 0xC009, 0xC013, 0xC00A, 0xC014,
	// DHE CBC
	0x0067, 0x006B, 0x0033, 0x0039,
	// Static RSA AEAD & CBC
	0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035,
	//CCM / Camellia / Aria
	0xC0AC, 0xC0AD, 0x009C, 0xC072, 0xC076, 0x0041, 0x0084,
	// 3DES (SWEET32)
	0xC008, 0xC012, 0x0016, 0x000A,
	// RC4 (Broken)
	0xC007, 0xC011, 0x0005, 0x0004,
	// Single DES / IDEA / RC2 / SEED
	0x0009, 0x0015, 0x0007, 0x0096,
	// EXPORT (FREAK / LOGJAM)
	0x0003, 0x0006, 0x0008, 0x0011, 0x0014, 0x0062, 0x0064,
	// NULL & ANON (eNULL / aNULL)
	0x0001, 0x0002, 0x003B, 0xC006, 0xC010, 0x0018, 0x0034, 0x003A, 0x00A6, 0xC018, 0xC019,
}

func (s *Scanner) enumerateLegacyFastSurvey(ctx context.Context, addr, sni string, ver model.ProtocolVersion, report *model.TLSProbeReport) (model.ProtocolCipherOrder, map[uint16]*ServerFlight) {
	flights := make(map[uint16]*ServerFlight)
	var discovered []uint16
	remaining := append([]uint16(nil), surveyLegacyCiphers...)
	omitExts := false

	// For TLS 1.2, enumerate up to top 8 suites + server ordering check;
	// for deprecated TLS 1.1 / TLS 1.0 / SSLv3, 1-2 probes suffice to confirm version + top cipher!
	maxCiphers := 8
	if ver < model.VersionTLS12 {
		maxCiphers = 2
	}

	for len(remaining) > 0 && len(discovered) < maxCiphers && !s.tcpDead {
		spec := s.baseLegacySpec(sni, ver, remaining, omitExts)
		fl, err := s.runHello(ctx, addr, spec, report)
		if (err != nil || fl == nil || !fl.GotServerHello) && len(discovered) == 0 && !omitExts && ver <= model.VersionTLS10 && !s.tcpDead {
			if flBare, errBare := s.runHello(ctx, addr, s.baseLegacySpec(sni, ver, remaining, true), report); errBare == nil && flBare != nil && flBare.GotServerHello && flBare.EffectiveVersion == ver {
				omitExts = true
				fl = flBare
				err = nil
			}
		}
		if err != nil || fl == nil || !fl.GotServerHello || fl.EffectiveVersion != ver {
			break
		}
		chosen := fl.CipherSuite
		if !slices.Contains(remaining, chosen) {
			break
		}
		discovered = append(discovered, chosen)
		flights[chosen] = fl
		remaining = removeUint16(remaining, chosen)
	}

	order := model.ProtocolCipherOrder{Protocol: ver}
	if len(discovered) == 0 {
		return order, flights
	}
	if ver == model.VersionTLS12 && len(discovered) >= 2 {
		order.Ordering = s.checkCipherOrdering(ctx, addr, discovered, func(cs []uint16) ClientHelloSpec {
			return s.baseLegacySpec(sni, ver, cs, omitExts)
		}, ver)
	} else {
		order.Ordering = model.OrderingServer
	}
	for _, id := range discovered {
		info, _ := iana.LookupCipherSuite(id)
		order.CipherIDs = append(order.CipherIDs, uint32(id))
		order.CipherNames = append(order.CipherNames, info.DisplayName())
	}
	return order, flights
}
