package tlshandshake

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/netguard"
)

const defaultScannerUserAgent = "NetSecObservatory/0.2 (+https://github.com/jvehent/netsec-observatory)"

var trackedSecurityHeaders = []string{
	"Content-Security-Policy",
	"X-Content-Type-Options",
	"X-Frame-Options",
	"Referrer-Policy",
	"Permissions-Policy",
	"Cross-Origin-Opener-Policy",
}

// HTTPProbeOptions configures HTTP/80 redirect auditing and HTTPS header collection.
type HTTPProbeOptions struct {
	Hostname        string
	IP              string
	HTTPSPort       int
	HTTPPort        int // Defaults to 80; set < 0 to disable Port 80 check
	Timeout         time.Duration
	UserAgent       string
	AllowPrivateIPs bool
	ExcludedCIDRs   []netip.Prefix
}

// ProbeHTTP performs the Port 80 cleartext redirect audit and Port 443 (or HTTPSPort) HTTPS header inspection.
func ProbeHTTP(ctx context.Context, opts HTTPProbeOptions) *model.HTTPObservation {
	if opts.HTTPSPort <= 0 {
		opts.HTTPSPort = 443
	}
	if opts.HTTPPort == 0 {
		opts.HTTPPort = 80
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = defaultScannerUserAgent
	}

	obs := &model.HTTPObservation{}

	if opts.HTTPPort > 0 {
		probePort80(ctx, opts, obs)
	}
	probeHTTPSHeaders(ctx, opts, obs)
	return obs
}

func probePort80(ctx context.Context, opts HTTPProbeOptions, obs *model.HTTPObservation) {
	obs.Port80Attempted = true
	dialer := netguard.NewDialer(opts.Timeout, opts.AllowPrivateIPs, opts.ExcludedCIDRs)
	tr := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 * 1024,
		ResponseHeaderTimeout:  opts.Timeout,
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, formatIPPort(opts.IP, opts.HTTPPort))
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	hostHeader := opts.Hostname
	if hostHeader == "" {
		hostHeader = opts.IP
	}
	curURL := fmt.Sprintf("http://%s/", hostForURL(hostHeader))

	for hop := 1; hop <= 5; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, curURL, nil)
		if err != nil {
			obs.Port80Error = err.Error()
			return
		}
		req.Header.Set("User-Agent", opts.UserAgent)

		resp, err := client.Do(req)
		if err != nil {
			if hop == 1 {
				obs.Port80Error = err.Error()
			}
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		obs.Port80Open = true
		loc := netguard.ClampString(resp.Header.Get("Location"), 4096)
		rh := model.RedirectHop{
			HopNumber:  hop,
			RequestURL: netguard.ClampString(curURL, 4096),
			StatusCode: resp.StatusCode,
			Location:   loc,
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			baseU, _ := url.Parse(curURL)
			nextU, parseErr := baseU.Parse(loc)
			if parseErr == nil {
				nextHost := strings.ToLower(nextU.Hostname())
				rh.SameHost = strings.EqualFold(nextHost, hostHeader)
				rh.UpgradedTLS = strings.EqualFold(nextU.Scheme, "https")
				obs.Port80Hops = append(obs.Port80Hops, rh)
				obs.Port80FinalURL = netguard.ClampString(nextU.String(), 4096)

				if rh.UpgradedTLS {
					obs.Port80RedirectsToHTTPS = true
					if hop == 1 && rh.SameHost {
						obs.Port80FirstHopSameHostHTTPS = true
					}
					// Once redirected to HTTPS (or another host), stop cleartext port-80 walking!
					return
				}
				if !rh.SameHost {
					// Cleartext redirect to a different host (e.g., http://example.com -> http://www.example.com):
					// record hop and stop rather than dialing unvalidated external hosts.
					return
				}
				curURL = nextU.String()
				continue
			}
		}

		obs.Port80Hops = append(obs.Port80Hops, rh)
		obs.Port80FinalURL = curURL
		return
	}
}

func probeHTTPSHeaders(ctx context.Context, opts HTTPProbeOptions, obs *model.HTTPObservation) {
	obs.HTTPSAttempted = true
	sni := ""
	if opts.Hostname != "" && net.ParseIP(opts.Hostname) == nil {
		sni = opts.Hostname
	}

	dialer := netguard.NewDialer(opts.Timeout, opts.AllowPrivateIPs, opts.ExcludedCIDRs)
	// Note: Setting DialContext + TLSClientConfig + ForceAttemptHTTP2=true enables Go's standard HTTP/2
	// ALPN negotiation ("h2", "http/1.1") while pinning the underlying TCP connection to opts.IP:opts.HTTPSPort!
	tr := &http.Transport{
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 64 * 1024,
		ResponseHeaderTimeout:  opts.Timeout,
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, formatIPPort(opts.IP, opts.HTTPSPort))
		},
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // Cert trust is evaluated separately in full detail over ObservedRawChains
			MinVersion:         tls.VersionTLS10,
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	urlHost := opts.Hostname
	if urlHost == "" {
		urlHost = opts.IP
	}
	targetURL := fmt.Sprintf("https://%s/", hostForURL(urlHost))
	if opts.HTTPSPort != 443 {
		targetURL = fmt.Sprintf("https://%s/", formatIPPort(urlHost, opts.HTTPSPort))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		obs.HTTPSError = err.Error()
		return
	}
	req.Header.Set("User-Agent", opts.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		obs.HTTPSError = err.Error()
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()

	obs.HTTPSReachable = true
	obs.HTTPSProtocol = resp.Proto
	obs.HTTPSStatusCode = resp.StatusCode
	obs.ServerHeader = netguard.ClampString(resp.Header.Get("Server"), 1024)
	obs.AltSvc = netguard.ClampString(strings.Join(resp.Header.Values("Alt-Svc"), ", "), 4096)
	obs.H3AdvertisedAltSvc, _ = ParseAltSvcHTTP3(obs.AltSvc)

	obs.HSTS = ParseHSTSHeaders(resp.Header.Values("Strict-Transport-Security"))
	obs.HSTS.RawHeader = netguard.ClampString(obs.HSTS.RawHeader, 4096)
	obs.HPKP = ParseHPKPHeaders(
		resp.Header.Values("Public-Key-Pins"),
		resp.Header.Values("Public-Key-Pins-Report-Only"),
	)
	obs.HPKP.RawHeader = netguard.ClampString(obs.HPKP.RawHeader, 4096)
	if len(obs.HPKP.PinsSHA256) > 32 {
		obs.HPKP.PinsSHA256 = obs.HPKP.PinsSHA256[:32]
	}

	secHeaders := make(map[string]string)
	for _, hName := range trackedSecurityHeaders {
		if v := resp.Header.Get(hName); v != "" {
			secHeaders[hName] = netguard.ClampString(v, 4096)
		}
	}
	if len(secHeaders) > 0 {
		obs.SecurityHeaders = secHeaders
	}
}

func formatIPPort(hostOrIP string, port int) string {
	return net.JoinHostPort(strings.Trim(hostOrIP, "[]"), fmt.Sprintf("%d", port))
}

func hostForURL(hostOrIP string) string {
	if strings.Contains(hostOrIP, ":") && !strings.HasPrefix(hostOrIP, "[") {
		return "[" + hostOrIP + "]"
	}
	return hostOrIP
}
