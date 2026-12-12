package dnsprobe

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/netguard"
)

// Options configures the security DNS resolver.
type Options struct {
	// Resolvers specifies upstream DNS server host:port addresses.
	// If empty, /etc/resolv.conf nameservers are loaded with fallback to 1.1.1.1:53 and 8.8.8.8:53.
	Resolvers []string
	// Timeout per DNS query.
	Timeout time.Duration
	// AllowPrivateIPs disables RFC1918/loopback/link-local bogon filtering (strictly for local testing).
	AllowPrivateIPs bool
	// ExcludedCIDRs lists operator do-not-scan IP prefixes blocked right at DNS resolution.
	ExcludedCIDRs []netip.Prefix
	// Port is the target service port used when constructing _<port>._tcp.<host> TLSA/HTTPS service queries (default 443).
	Port int
}

// DefaultOptions returns safe production defaults with bogon/DNS-rebinding filtering enabled.
func DefaultOptions() Options {
	return Options{
		Timeout:         3 * time.Second,
		AllowPrivateIPs: false,
		Port:            443,
	}
}

var resolverRRCounter atomic.Uint64

// Prober queries A, AAAA, CNAME, CAA (upward tree walk), HTTPS/SVCB (with ECH decoding), and TLSA records.
type Prober struct {
	opts      Options
	resolvers []string
	clientUDP *dns.Client
	clientTCP *dns.Client
}

// NewProber creates a DNS Prober.
func NewProber(opts Options) *Prober {
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Port <= 0 {
		opts.Port = 443
	}
	resolvers := opts.Resolvers
	if len(resolvers) == 0 {
		resolvers = loadSystemResolvers()
	}
	return &Prober{
		opts:      opts,
		resolvers: resolvers,
		clientUDP: &dns.Client{Net: "udp", Timeout: opts.Timeout, UDPSize: 4096},
		clientTCP: &dns.Client{Net: "tcp", Timeout: opts.Timeout},
	}
}

// Probe resolves all security-relevant DNS records for host (or wraps a literal IP cleanly).
func (p *Prober) Probe(ctx context.Context, host string) (*model.DNSObservation, error) {
	cleanHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	obs := &model.DNSObservation{
		Hostname:      cleanHost,
		ResolversUsed: append([]string(nil), p.resolvers...),
	}

	// If target is already an IP literal, validate bogon/exclusion policy and return directly without DNS queries.
	if addr, err := netip.ParseAddr(cleanHost); err == nil {
		addr = addr.Unmap()
		if !p.opts.AllowPrivateIPs && IsBogonOrPrivateIP(addr) {
			obs.FilteredBogonIPs = append(obs.FilteredBogonIPs, addr.String())
			return obs, fmt.Errorf("dnsprobe: refusing private/bogon IP target %s", addr.String())
		}
		if p.isExcludedCIDR(addr) {
			obs.FilteredBogonIPs = append(obs.FilteredBogonIPs, addr.String())
			return obs, fmt.Errorf("dnsprobe: target IP %s is excluded by do-not-scan CIDR policy", addr.String())
		}
		if addr.Is4() {
			obs.IPv4 = []string{addr.String()}
		} else {
			obs.IPv6 = []string{addr.String()}
		}
		return obs, nil
	}

	if err := netguard.ValidateHostname(cleanHost); err != nil {
		return obs, fmt.Errorf("dnsprobe: invalid target hostname %q: %w", cleanHost, err)
	}
	if !p.opts.AllowPrivateIPs && netguard.IsNonPublicSpecialDomain(cleanHost) {
		return obs, fmt.Errorf("dnsprobe: refusing non-public/special-use domain %q", cleanHost)
	}

	fqdn := dns.Fqdn(cleanHost)

	// 1. A & CNAME (checked first so NXDOMAIN domains short-circuit in 1 UDP packet!)
	msgA, errA := p.query(ctx, fqdn, dns.TypeA)
	if errA == nil && msgA != nil {
		for _, rr := range msgA.Answer {
			switch r := rr.(type) {
			case *dns.CNAME:
				t := strings.TrimSuffix(r.Target, ".")
				if !slices.Contains(obs.CNAMEChain, t) {
					obs.CNAMEChain = append(obs.CNAMEChain, t)
				}
			case *dns.A:
				if addr, ok := netip.AddrFromSlice(r.A.To4()); ok {
					p.recordIP(obs, addr)
				}
			}
		}
		// If authoritative/recursive response is NXDOMAIN with no CNAME, the domain does not exist
		if msgA.Rcode == dns.RcodeNameError && len(obs.CNAMEChain) == 0 && len(obs.IPv4) == 0 {
			return obs, nil
		}
	} else if errA != nil {
		obs.Errors = append(obs.Errors, fmt.Sprintf("A: %v", errA))
	}

	// Run 2 (AAAA), 3 (CAA walk), 4 (HTTPS/SVCB), and 5 (TLSA) concurrently!
	var obsMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(4)

	// 2. AAAA
	go func() {
		defer wg.Done()
		if msgAAAA, err := p.query(ctx, fqdn, dns.TypeAAAA); err == nil && msgAAAA != nil {
			obsMu.Lock()
			for _, rr := range msgAAAA.Answer {
				switch r := rr.(type) {
				case *dns.CNAME:
					t := strings.TrimSuffix(r.Target, ".")
					if !slices.Contains(obs.CNAMEChain, t) {
						obs.CNAMEChain = append(obs.CNAMEChain, t)
					}
				case *dns.AAAA:
					if addr, ok := netip.AddrFromSlice(r.AAAA.To16()); ok {
						p.recordIP(obs, addr.Unmap())
					}
				}
			}
			obsMu.Unlock()
		} else if err != nil {
			obsMu.Lock()
			obs.Errors = append(obs.Errors, fmt.Sprintf("AAAA: %v", err))
			obsMu.Unlock()
		}
	}()

	// 3. CAA upward label walk per RFC 8659 Section 3
	go func() {
		defer wg.Done()
		caaRecs, matched := p.findCAAWalk(ctx, cleanHost)
		if len(caaRecs) > 0 {
			obsMu.Lock()
			obs.CAA = caaRecs
			obs.CAAMatchedDomain = matched
			obsMu.Unlock()
		}
	}()

	// 4. HTTPS RR (RFC 9460 Type 65)
	go func() {
		defer wg.Done()
		httpsQName := fqdn
		if p.opts.Port != 443 {
			httpsQName = dns.Fqdn(fmt.Sprintf("_%d._https.%s", p.opts.Port, cleanHost))
		}
		if msgHTTPS, err := p.query(ctx, httpsQName, dns.TypeHTTPS); err == nil && msgHTTPS != nil {
			var recs []model.HTTPSRecord
			echAdv := false
			h3Adv := false
			for _, rr := range msgHTTPS.Answer {
				if h, ok := rr.(*dns.HTTPS); ok {
					rec := parseSVCBParams(&h.SVCB)
					if rec.ECHConfigPresent {
						echAdv = true
					}
					for _, alpn := range rec.ALPNs {
						if alpn == "h3" || strings.HasPrefix(alpn, "h3-") {
							h3Adv = true
						}
					}
					recs = append(recs, rec)
				}
			}
			if len(recs) > 0 {
				obsMu.Lock()
				obs.HTTPS = recs
				if echAdv {
					obs.ECHAdvertised = true
				}
				if h3Adv {
					obs.H3AdvertisedDNS = true
				}
				obsMu.Unlock()
			}
		}
	}()

	// 5. TLSA (DANE RFC 6698: _<port>._tcp.<host>)
	go func() {
		defer wg.Done()
		tlsaName := dns.Fqdn(fmt.Sprintf("_%d._tcp.%s", p.opts.Port, cleanHost))
		if msgTLSA, err := p.query(ctx, tlsaName, dns.TypeTLSA); err == nil && msgTLSA != nil {
			var recs []model.TLSARecord
			for _, rr := range msgTLSA.Answer {
				if t, ok := rr.(*dns.TLSA); ok {
					recs = append(recs, model.TLSARecord{
						PortName:     strings.TrimSuffix(tlsaName, "."),
						Usage:        t.Usage,
						Selector:     t.Selector,
						MatchingType: t.MatchingType,
						CertAssocHex: strings.ToUpper(t.Certificate),
					})
				}
			}
			if len(recs) > 0 {
				obsMu.Lock()
				obs.TLSA = recs
				obsMu.Unlock()
			}
		}
	}()

	wg.Wait()

	if len(obs.IPv4) == 0 && len(obs.IPv6) == 0 && len(obs.FilteredBogonIPs) > 0 {
		return obs, fmt.Errorf("dnsprobe: all resolved IPs for %s were blocked by private/bogon rebinding filter (%v)", cleanHost, obs.FilteredBogonIPs)
	}
	return obs, nil
}

func (p *Prober) isExcludedCIDR(addr netip.Addr) bool {
	u := addr.Unmap()
	for _, pfx := range p.opts.ExcludedCIDRs {
		if pfx.Contains(u) {
			return true
		}
	}
	return false
}

func (p *Prober) recordIP(obs *model.DNSObservation, addr netip.Addr) {
	if (!p.opts.AllowPrivateIPs && IsBogonOrPrivateIP(addr)) || p.isExcludedCIDR(addr) {
		s := addr.String()
		if !slices.Contains(obs.FilteredBogonIPs, s) {
			obs.FilteredBogonIPs = append(obs.FilteredBogonIPs, s)
		}
		return
	}
	s := addr.String()
	if addr.Is4() {
		if !slices.Contains(obs.IPv4, s) {
			obs.IPv4 = append(obs.IPv4, s)
		}
	} else {
		if !slices.Contains(obs.IPv6, s) {
			obs.IPv6 = append(obs.IPv6, s)
		}
	}
}

const maxCAAWalkQueries = 6

func (p *Prober) findCAAWalk(ctx context.Context, cleanHost string) ([]model.CAARecord, string) {
	labels := strings.Split(cleanHost, ".")
	// Cap upward CAA walk to at most maxCAAWalkQueries queries so deeply nested hostnames
	// (up to 127 DNS labels) cannot trigger 126x DNS query amplification.
	var candidates []string
	for i := 0; i < len(labels)-1; i++ {
		if len(candidates) >= maxCAAWalkQueries-2 && i < len(labels)-3 {
			continue
		}
		candidates = append(candidates, strings.Join(labels[i:], "."))
	}
	for _, candidate := range candidates {
		msg, err := p.query(ctx, dns.Fqdn(candidate), dns.TypeCAA)
		if err != nil || msg == nil {
			continue
		}
		var found []model.CAARecord
		for _, rr := range msg.Answer {
			if caa, ok := rr.(*dns.CAA); ok {
				found = append(found, model.CAARecord{
					MatchedDomain: candidate,
					Flag:          caa.Flag,
					Tag:           strings.ToLower(caa.Tag),
					Value:         netguard.ClampString(caa.Value, 1024),
				})
			}
		}
		if len(found) > 0 {
			return found, candidate
		}
	}
	return nil, ""
}

func parseSVCBParams(svcb *dns.SVCB) model.HTTPSRecord {
	rec := model.HTTPSRecord{
		Priority:   svcb.Priority,
		TargetName: strings.TrimSuffix(svcb.Target, "."),
	}
	for _, kv := range svcb.Value {
		switch v := kv.(type) {
		case *dns.SVCBAlpn:
			rec.ALPNs = append(rec.ALPNs, v.Alpn...)
		case *dns.SVCBNoDefaultAlpn:
			rec.NoDefaultALPN = true
		case *dns.SVCBPort:
			rec.Port = v.Port
		case *dns.SVCBIPv4Hint:
			for _, ip := range v.Hint {
				rec.IPv4Hints = append(rec.IPv4Hints, ip.String())
			}
		case *dns.SVCBIPv6Hint:
			for _, ip := range v.Hint {
				rec.IPv6Hints = append(rec.IPv6Hints, ip.String())
			}
		case *dns.SVCBECHConfig:
			if len(v.ECH) > 0 {
				rec.ECHConfigPresent = true
				rec.ECHConfigListRaw = append([]byte(nil), v.ECH...)
				rec.ECHConfigListB64 = base64.StdEncoding.EncodeToString(v.ECH)
				rec.ECHConfigs = ParseECHConfigList(v.ECH)
			}
		}
	}
	return rec
}

// ParseECHConfigList parses wire-encoded RFC 9849 ECHConfigList bytes to extract version, config_id,
// HPKE kem_id, and public_name without failing if unknown future ECH versions appear.
func ParseECHConfigList(raw []byte) []model.ECHConfigSummary {
	if len(raw) < 4 {
		return nil
	}
	totalLen := int(binary.BigEndian.Uint16(raw[0:2]))
	if 2+totalLen > len(raw) {
		return nil
	}
	var out []model.ECHConfigSummary
	idx := 2
	end := 2 + totalLen
	for idx+4 <= end {
		ver := binary.BigEndian.Uint16(raw[idx : idx+2])
		cfgLen := int(binary.BigEndian.Uint16(raw[idx+2 : idx+4]))
		idx += 4
		if idx+cfgLen > end {
			break
		}
		contents := raw[idx : idx+cfgLen]
		idx += cfgLen

		summary := model.ECHConfigSummary{Version: ver}
		// Standard ECH v18+ / RFC 9849 version 0xfe0d ECHConfigContents layout:
		//   HpkeKeyConfig: config_id(1) + kem_id(2) + public_key(2+pkLen) + cipher_suites(2+csLen)
		//   maximum_name_length(1)
		//   public_name(1+nameLen)
		//   extensions(2+extLen)
		if ver == 0xFE0D && len(contents) >= 7 {
			summary.ConfigID = contents[0]
			summary.KEMID = binary.BigEndian.Uint16(contents[1:3])
			pkLen := int(binary.BigEndian.Uint16(contents[3:5]))
			pos := 5 + pkLen
			if pos+2 <= len(contents) {
				csLen := int(binary.BigEndian.Uint16(contents[pos : pos+2]))
				pos += 2 + csLen
				if pos+2 <= len(contents) {
					pos++ // skip maximum_name_length
					nameLen := int(contents[pos])
					pos++
					if pos+nameLen <= len(contents) {
						summary.PublicName = string(contents[pos : pos+nameLen])
					}
				}
			}
		}
		out = append(out, summary)
	}
	return out
}

func (p *Prober) query(ctx context.Context, fqdn string, qtype uint16) (*dns.Msg, error) {
	req := new(dns.Msg)
	req.SetQuestion(fqdn, qtype)
	req.RecursionDesired = true
	req.SetEdns0(4096, false)

	n := len(p.resolvers)
	if n == 0 {
		return nil, fmt.Errorf("no resolvers configured")
	}
	startIdx := int(resolverRRCounter.Add(1) % uint64(n))

	var lastErr error
	for offset := 0; offset < n; offset++ {
		resolver := p.resolvers[(startIdx+offset)%n]
		resp, _, err := p.clientUDP.ExchangeContext(ctx, req, resolver)
		if err == nil && resp != nil && resp.Truncated {
			resp, _, err = p.clientTCP.ExchangeContext(ctx, req, resolver)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError {
			return resp, nil
		}
		lastErr = fmt.Errorf("rcode=%s", dns.RcodeToString[resp.Rcode])
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no resolvers configured")
	}
	return nil, lastErr
}

// IsBogonOrPrivateIP returns true if addr is loopback, RFC1918 private, CGNAT/Tailscale (100.64/10),
// link-local/cloud-metadata, multicast, unspecified, documentation, NAT64/6to4/Teredo, or IPv6 ULA—protecting
// scanner hosts and remote Raspberry Pi agents from SSRF and DNS-rebinding attacks.
func IsBogonOrPrivateIP(addr netip.Addr) bool {
	return netguard.IsBogonOrPrivateIP(addr)
}

func loadSystemResolvers() []string {
	var out []string
	f, err := os.Open("/etc/resolv.conf")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") || line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				ipStr := fields[1]
				if _, parseErr := netip.ParseAddr(ipStr); parseErr == nil {
					out = append(out, net.JoinHostPort(ipStr, "53"))
				}
			}
		}
	}
	if len(out) == 0 {
		out = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	// Keep hex imported cleanly if extended
	_ = hex.EncodeToString
	return out
}
