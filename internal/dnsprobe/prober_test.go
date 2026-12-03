package dnsprobe_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jvehent/netsec-observatory/internal/dnsprobe"
)

func buildSyntheticECHConfigList(configID uint8, kemID uint16, publicName string) []byte {
	var contents bytes.Buffer
	contents.WriteByte(configID)
	var u2 [2]byte
	binary.BigEndian.PutUint16(u2[:], kemID)
	contents.Write(u2[:])
	// 32-byte dummy HPKE public key
	binary.BigEndian.PutUint16(u2[:], 32)
	contents.Write(u2[:])
	contents.Write(make([]byte, 32))
	// 4-byte HPKE cipher suite (KDF=0x0001, AEAD=0x0001)
	binary.BigEndian.PutUint16(u2[:], 4)
	contents.Write(u2[:])
	contents.Write([]byte{0x00, 0x01, 0x00, 0x01})
	// max_name_length
	contents.WriteByte(64)
	// public_name
	contents.WriteByte(byte(len(publicName)))
	contents.WriteString(publicName)
	// empty extensions
	contents.Write([]byte{0x00, 0x00})

	var cfg bytes.Buffer
	binary.BigEndian.PutUint16(u2[:], 0xFE0D)
	cfg.Write(u2[:])
	binary.BigEndian.PutUint16(u2[:], uint16(contents.Len()))
	cfg.Write(u2[:])
	cfg.Write(contents.Bytes())

	var list bytes.Buffer
	binary.BigEndian.PutUint16(u2[:], uint16(cfg.Len()))
	list.Write(u2[:])
	list.Write(cfg.Bytes())
	return list.Bytes()
}

func TestDNSProberFullRecordsAndBogonRebindingGuard(t *testing.T) {
	echRaw := buildSyntheticECHConfigList(7, 0x0020, "cloudflare-ech.com")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if len(r.Question) == 0 {
			_ = w.WriteMsg(m)
			return
		}
		q := r.Question[0]
		switch {
		case q.Name == "app.sub.example.test." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer,
				&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "edge.example.test."},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
				// Inject a malicious RFC1918 rebinding record alongside the public IP to verify filtering!
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.168.1.1")},
			)
		case q.Name == "app.sub.example.test." && q.Qtype == dns.TypeAAAA:
			m.Answer = append(m.Answer,
				&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
			)
		case q.Name == "example.test." && q.Qtype == dns.TypeCAA:
			// CAA sits at apex example.test., requiring upward walk from app.sub.example.test!
			m.Answer = append(m.Answer,
				&dns.CAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300}, Flag: 0, Tag: "issue", Value: "letsencrypt.org"},
			)
		case q.Name == "app.sub.example.test." && q.Qtype == dns.TypeHTTPS:
			m.Answer = append(m.Answer, &dns.HTTPS{
				SVCB: dns.SVCB{
					Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
					Priority: 1,
					Target:   ".",
					Value: []dns.SVCBKeyValue{
						&dns.SVCBAlpn{Alpn: []string{"h3", "h2"}},
						&dns.SVCBECHConfig{ECH: echRaw},
					},
				},
			})
		case q.Name == "_443._tcp.app.sub.example.test." && q.Qtype == dns.TypeTLSA:
			m.Answer = append(m.Answer, &dns.TLSA{
				Hdr:          dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 300},
				Usage:        3,
				Selector:     1,
				MatchingType: 1,
				Certificate:  "deadbeefcafe",
			})
		case q.Name == "rebind-only.example.test." && q.Qtype == dns.TypeA:
			// Also test Tailscale CGNAT 100.64.0.0/10 blocking!
			m.Answer = append(m.Answer,
				&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("100.100.100.100")},
			)
		}
		_ = w.WriteMsg(m)
	})

	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	opts := dnsprobe.DefaultOptions()
	opts.Resolvers = []string{pc.LocalAddr().String()}
	prober := dnsprobe.NewProber(opts)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	obs, err := prober.Probe(ctx, "app.sub.example.test")
	if err != nil {
		t.Fatalf("Probe failed: %v", err)
	}
	if len(obs.IPv4) != 1 || obs.IPv4[0] != "93.184.216.34" {
		t.Fatalf("IPv4 = %v, want [93.184.216.34]", obs.IPv4)
	}
	if len(obs.FilteredBogonIPs) != 1 || obs.FilteredBogonIPs[0] != "192.168.1.1" {
		t.Fatalf("expected 192.168.1.1 filtered as bogon, got %v", obs.FilteredBogonIPs)
	}
	if len(obs.IPv6) != 1 || obs.IPv6[0] != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("IPv6 = %v", obs.IPv6)
	}
	if obs.CAAMatchedDomain != "example.test" || len(obs.CAA) != 1 || obs.CAA[0].Value != "letsencrypt.org" {
		t.Fatalf("CAA upward walk failed: matched=%q caa=%+v", obs.CAAMatchedDomain, obs.CAA)
	}
	if !obs.ECHAdvertised || !obs.H3AdvertisedDNS || len(obs.HTTPS) != 1 {
		t.Fatalf("HTTPS/ECH parse failed: %+v", obs)
	}
	if len(obs.HTTPS[0].ECHConfigs) != 1 || obs.HTTPS[0].ECHConfigs[0].PublicName != "cloudflare-ech.com" {
		t.Fatalf("ECHConfigList parse mismatch: %+v", obs.HTTPS[0].ECHConfigs)
	}
	if len(obs.TLSA) != 1 || obs.TLSA[0].CertAssocHex != "DEADBEEFCAFE" {
		t.Fatalf("TLSA parse mismatch: %+v", obs.TLSA)
	}

	// Pure rebinding domain (resolving solely to Tailscale 100.100.100.100) must return an error!
	if _, err := prober.Probe(ctx, "rebind-only.example.test"); err == nil {
		t.Fatalf("expected DNS rebinding guard error when domain resolves solely to 100.64.0.0/10")
	}
	if !dnsprobe.IsBogonOrPrivateIP(netip.MustParseAddr("fd7a:115c:a1e0::1")) {
		t.Fatalf("expected Tailscale IPv6 ULA to be classified as private/bogon")
	}
}
