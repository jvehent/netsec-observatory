package netguard

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// Comprehensive bogon, private, loopback, link-local, CGNAT/Tailscale, cloud metadata,
// multicast, documentation, benchmarking, and IPv6-to-IPv4 translation prefixes.
var bogonPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // Unspecified / "this network"
	netip.MustParsePrefix("10.0.0.0/8"),         // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),      // RFC 6598 CGNAT & Tailscale IPv4 tailnet
	netip.MustParsePrefix("127.0.0.0/8"),        // Loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // Link-local & AWS/GCP/Azure metadata (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),      // RFC 1918 private
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),     // RFC 1918 private
	netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),        // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved / broadcast
	netip.MustParsePrefix("::/128"),             // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),            // IPv6 loopback
	netip.MustParsePrefix("::/96"),              // Deprecated IPv4-compatible IPv6 (::127.0.0.1)
	netip.MustParsePrefix("64:ff9b::/96"),       // RFC 6052 NAT64 well-known IPv4 translation prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),     // RFC 8215 local-use NAT64 translation prefix
	netip.MustParsePrefix("100::/64"),           // RFC 6666 discard-only prefix
	netip.MustParsePrefix("2001::/32"),          // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:2::/48"),        // RFC 5180 benchmarking
	netip.MustParsePrefix("2001:10::/28"),       // ORCHID
	netip.MustParsePrefix("2001:db8::/32"),      // Documentation IPv6
	netip.MustParsePrefix("2002::/16"),          // RFC 3056 6to4 tunneling (can embed 127.0.0.1 / 169.254.169.254)
	netip.MustParsePrefix("fc00::/7"),           // RFC 4193 IPv6 ULA (includes Tailscale fd7a:115c:a1e0::/48)
	netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
	netip.MustParsePrefix("fec0::/10"),          // Deprecated IPv6 site-local
	netip.MustParsePrefix("ff00::/8"),           // IPv6 multicast
}

var specialNonPublicTLDs = map[string]bool{
	"localhost":   true,
	"local":       true,
	"onion":       true,
	"internal":    true,
	"invalid":     true,
	"localdomain": true,
	"lan":         true,
	"intranet":    true,
	"corp":        true,
	"home":        true,
}

// Known UDP amplification / local discovery ports that must never be targeted via untrusted Alt-Svc or DNS HTTPS port hints.
var blockedUDPAltPorts = map[int]bool{
	1900:  true, // SSDP / UPnP
	3702:  true, // WS-Discovery
	5353:  true, // mDNS
	5355:  true, // LLMNR
	10074: true,
	11211: true, // Memcached UDP
	27015: true, // Source engine reflection
}

// Allowed privileged (<1024) TLS ports for bulk campaign domain imports; blocks SSH (22), SMTP (25), DNS (53), SMB (445), etc.
var allowedPrivilegedTLSPorts = map[int]bool{
	443: true, // HTTPS
	465: true, // SMTPS
	636: true, // LDAPS
	853: true, // DoT / DoQ
	993: true, // IMAPS
	995: true, // POP3S
}

// IsBogonOrPrivateIP returns true if addr is non-public, loopback, private, Tailscale/CGNAT,
// cloud metadata, multicast, reserved, or an IPv6-to-IPv4 translation/tunnel range.
func IsBogonOrPrivateIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	unmapped := addr.Unmap()
	if unmapped.IsLoopback() || unmapped.IsPrivate() || unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() || unmapped.IsMulticast() || unmapped.IsUnspecified() {
		return true
	}
	for _, pfx := range bogonPrefixes {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

// IsNonPublicSpecialDomain returns true for RFC 6761 / RFC 7686 / internal special-use domain names
// (e.g., localhost, *.local, *.onion, *.internal, *.home.arpa) that must not be queried on public resolvers
// or probed during Internet scans unless AllowPrivateIPs is enabled.
func IsNonPublicSpecialDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return true
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".home.arpa") || strings.HasSuffix(h, ".in-addr.arpa") || strings.HasSuffix(h, ".ip6.arpa") {
		return true
	}
	idx := strings.LastIndexByte(h, '.')
	if idx < 0 {
		// Single-label unqualified internal hostname (e.g., "router", "intranet", "db")
		return true
	}
	tld := h[idx+1:]
	return specialNonPublicTLDs[tld]
}

// ValidateHostname checks RFC 1035 hostname length (<=253), label lengths (1..63), and printable ASCII hygiene.
func ValidateHostname(host string) error {
	clean := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if clean == "" {
		return fmt.Errorf("empty hostname")
	}
	if _, err := netip.ParseAddr(clean); err == nil {
		return nil
	}
	if len(clean) > 253 {
		return fmt.Errorf("hostname exceeds 253 bytes (%d)", len(clean))
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if c <= 0x20 || c >= 0x7F || strings.ContainsRune("/\\?#%@\"'<> \t\r\n", rune(c)) {
			return fmt.Errorf("invalid character 0x%02x in hostname", c)
		}
	}
	labels := strings.Split(clean, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("invalid DNS label length %d", len(lbl))
		}
	}
	return nil
}

// ValidateEndpointIP enforces public-IP bogon rules (unless allowPrivate is true) and CIDR opt-out exclusions.
func ValidateEndpointIP(ipStr string, allowPrivate bool, blockedCIDRs []netip.Prefix) error {
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(ipStr), "[]"))
	if err != nil {
		return fmt.Errorf("netguard: invalid IP %q: %w", ipStr, err)
	}
	unmapped := addr.Unmap()
	if !allowPrivate && IsBogonOrPrivateIP(unmapped) {
		return fmt.Errorf("netguard: blocked private/bogon IP %s", unmapped.String())
	}
	for _, pfx := range blockedCIDRs {
		if pfx.Contains(unmapped) {
			return fmt.Errorf("netguard: IP %s is excluded by do-not-scan CIDR %s", unmapped.String(), pfx.String())
		}
	}
	return nil
}

// DialControl returns a `net.Dialer.Control` callback that atomically inspects the kernel peer IP:port
// after DNS resolution and immediately before `connect(2)`—eliminating DNS-rebinding TOCTOU races.
func DialControl(allowPrivate bool, blockedCIDRs []netip.Prefix) func(network, address string, c syscall.RawConn) error {
	if allowPrivate && len(blockedCIDRs) == 0 {
		return nil
	}
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}
		// Strip IPv6 zone if present
		if pct := strings.IndexByte(host, '%'); pct != -1 {
			host = host[:pct]
		}
		return ValidateEndpointIP(host, allowPrivate, blockedCIDRs)
	}
}

// NewDialer constructs a `net.Dialer` hardened with `DialControl` against SSRF, DNS rebinding, and excluded CIDRs.
func NewDialer(timeout time.Duration, allowPrivate bool, blockedCIDRs []netip.Prefix) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: DialControl(allowPrivate, blockedCIDRs),
	}
}

// IsAllowedAlternateQUICPort validates UDP ports discovered dynamically from untrusted DNS HTTPS RRs or HTTP Alt-Svc headers.
// Prevents cross-protocol UDP amplification/port-bouncing against DNS (53), NTP (123), SNMP (161), SSDP (1900), Memcached (11211), etc.
func IsAllowedAlternateQUICPort(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	if port == 443 || port == 8443 {
		return true
	}
	if port < 1024 {
		return false
	}
	return !blockedUDPAltPorts[port]
}

// IsAllowedBulkTargetPort checks whether a port parsed from an untrusted bulk domain list / CSV is safe to scan.
func IsAllowedBulkTargetPort(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	if port < 1024 {
		return allowedPrivilegedTLSPorts[port]
	}
	return true
}

// ClampString truncates s to at most maxBytes on a valid UTF-8 rune boundary.
func ClampString(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if cut == 0 {
		return s[:maxBytes]
	}
	return s[:cut]
}

// SanitizeTerminal strips C0 and C1 control characters (including ANSI ESC 0x1B, OSC 0x9D, CR 0x0D, BS 0x08, NUL 0x00)
// from untrusted network/certificate strings so malicious scanned servers cannot inject terminal escape sequences.
func SanitizeTerminal(s string) string {
	if s == "" {
		return ""
	}
	needsClean := false
	for _, r := range s {
		if r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) || r == '\u202e' || r == '\u202d' {
			needsClean = true
			break
		}
	}
	if !needsClean {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			sb.WriteByte(' ')
		case r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F):
			// Strip raw ESC, BEL, BS, CR, C1 CSI/OSC control bytes
		case r == '\u202e' || r == '\u202d':
			// Strip Unicode BiDi override spoofing characters
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
