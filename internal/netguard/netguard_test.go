package netguard_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jvehent/netsec-observatory/internal/netguard"
)

func TestBogonAndIPv6TranslationBypassProtection(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"127.0.0.1",
		"10.1.2.3",
		"172.16.5.4",
		"192.168.1.1",
		"169.254.169.254", // Cloud metadata
		"100.105.157.53",  // Tailscale CGNAT
		"224.0.0.1",
		"::1",
		"::",
		"::ffff:127.0.0.1",       // IPv4-mapped loopback
		"::ffff:169.254.169.254", // IPv4-mapped metadata
		"::127.0.0.1",            // IPv4-compatible IPv6
		"64:ff9b::a9fe:a9fe",     // NAT64 metadata translation
		"64:ff9b:1::1",           // Local-use NAT64
		"2002:7f00:0001::1",      // 6to4 embedding 127.0.0.1
		"2001::1",                // Teredo
		"fd7a:115c:a1e0::1",      // Tailscale IPv6 ULA
		"fe80::1",                // Link-local
		"fec0::1",                // Deprecated site-local
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !netguard.IsBogonOrPrivateIP(addr) {
			t.Errorf("expected IsBogonOrPrivateIP(%s) == true, got false", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"199.47.252.56",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if netguard.IsBogonOrPrivateIP(addr) {
			t.Errorf("expected IsBogonOrPrivateIP(%s) == false, got true", s)
		}
	}
}

func TestDialerControlBlocksLoopbackAndExcludedCIDRsBeforeConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		if c, aErr := ln.Accept(); aErr == nil {
			_ = c.Close()
			accepted <- struct{}{}
		}
	}()

	// 1. Public-only dialer must block connect(2) to 127.0.0.1 before any SYN reaches the listener!
	dPublic := netguard.NewDialer(2*time.Second, false, nil)
	if conn, dErr := dPublic.DialContext(context.Background(), "tcp", ln.Addr().String()); dErr == nil {
		_ = conn.Close()
		t.Fatalf("expected NewDialer(allowPrivate=false) to block 127.0.0.1")
	}

	// 2. Even with allowPrivate=true, an explicit do-not-scan CIDR must block connect(2)!
	blockedCIDR := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	dExcluded := netguard.NewDialer(2*time.Second, true, blockedCIDR)
	if conn, dErr := dExcluded.DialContext(context.Background(), "tcp", ln.Addr().String()); dErr == nil {
		_ = conn.Close()
		t.Fatalf("expected NewDialer with blockedCIDR 127.0.0.0/8 to block connect")
	}

	select {
	case <-accepted:
		t.Fatalf("blocked dialer must abort in Control before TCP handshake reaches listener!")
	default:
	}
}

func TestPortAndSpecialDomainAndTerminalSanitization(t *testing.T) {
	for _, badDom := range []string{"localhost", "nas.local", "secret.onion", "db.internal", "gw.home.arpa", "intranet"} {
		if !netguard.IsNonPublicSpecialDomain(badDom) {
			t.Errorf("expected %q to be classified as non-public special domain", badDom)
		}
	}
	if netguard.IsNonPublicSpecialDomain("j.vehent.org") {
		t.Errorf("expected j.vehent.org to be public")
	}

	for _, badUDP := range []int{0, 22, 53, 80, 123, 161, 1900, 5353, 11211} {
		if netguard.IsAllowedAlternateQUICPort(badUDP) {
			t.Errorf("expected UDP port %d to be blocked for Alt-Svc/HTTPS QUIC probing", badUDP)
		}
	}
	for _, okUDP := range []int{443, 8443, 8444} {
		if !netguard.IsAllowedAlternateQUICPort(okUDP) {
			t.Errorf("expected UDP port %d to be allowed for QUIC probing", okUDP)
		}
	}

	for _, badBulk := range []int{21, 22, 23, 25, 53, 80, 110, 445} {
		if netguard.IsAllowedBulkTargetPort(badBulk) {
			t.Errorf("expected privileged non-TLS port %d to be blocked in bulk domain imports", badBulk)
		}
	}
	for _, okBulk := range []int{443, 465, 853, 993, 8443} {
		if !netguard.IsAllowedBulkTargetPort(okBulk) {
			t.Errorf("expected TLS port %d to be allowed in bulk domain imports", okBulk)
		}
	}

	malicious := "evil.example\x1b]52;c;cHduZWQ=\x07\x1b[2J\r\u202eFAKE"
	clean := netguard.SanitizeTerminal(malicious)
	if strings.ContainsAny(clean, "\x1b\x07\r\u202e") {
		t.Fatalf("SanitizeTerminal failed to strip escape/BiDi characters: %q", clean)
	}
}
