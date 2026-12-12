package tlshandshake

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/jvehent/netsec-observatory/internal/iana"
	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/netguard"
)

func init() {
	// Suppress quic-go's global log.Printf warning on unprivileged Linux hosts / Raspberry Pis
	// with default net.core.rmem_max so CLI --json and terminal output stay clean.
	if os.Getenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING") == "" {
		_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
}

// QUICProbeOptions configures UDP QUIC + HTTP/3 probing.
type QUICProbeOptions struct {
	Hostname        string
	IP              string
	Port            int
	Timeout         time.Duration
	UserAgent       string
	AllowPrivateIPs bool
	ExcludedCIDRs   []netip.Prefix
}

// ProbeQUIC dials a QUIC connection (advertising HTTP/3 and hybrid PQC ML-KEM key shares),
// extracts the negotiated TLS 1.3 parameters and verbatim raw certificate chain, and performs
// an HTTP/3 request to collect HTTP/3 response headers.
func ProbeQUIC(ctx context.Context, opts QUICProbeOptions) (*model.QUICObservation, *model.RawCertChain) {
	if opts.Port <= 0 {
		opts.Port = 443
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 4 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = defaultScannerUserAgent
	}

	obs := &model.QUICObservation{
		Attempted: true,
		Port:      opts.Port,
	}

	if err := netguard.ValidateEndpointIP(opts.IP, opts.AllowPrivateIPs, opts.ExcludedCIDRs); err != nil {
		obs.Error = err.Error()
		return obs, nil
	}

	qCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	sni := ""
	if opts.Hostname != "" && net.ParseIP(opts.Hostname) == nil {
		sni = opts.Hostname
	}

	var capturedRawCerts [][]byte
	tlsConf := http3.ConfigureTLSConfig(&tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			n := len(rawCerts)
			if n > 32 {
				n = 32
			}
			capturedRawCerts = make([][]byte, n)
			for i := 0; i < n; i++ {
				capturedRawCerts[i] = append([]byte(nil), rawCerts[i]...)
			}
			return nil
		},
	})

	quicConf := &quic.Config{
		HandshakeIdleTimeout: opts.Timeout,
		MaxIdleTimeout:       opts.Timeout,
	}

	udpAddr := formatIPPort(opts.IP, opts.Port)
	qConn, err := quic.DialAddr(qCtx, udpAddr, tlsConf, quicConf)
	if err != nil {
		obs.Error = err.Error()
		return obs, nil
	}
	defer func() {
		_ = qConn.CloseWithError(0, "done")
	}()

	cs := qConn.ConnectionState()
	obs.Supported = true
	obs.QUICVersion = cs.Version.String()
	obs.TLSVersion = model.ProtocolVersion(cs.TLS.Version)
	obs.CipherSuiteID = cs.TLS.CipherSuite
	if cInfo, ok := iana.LookupCipherSuite(cs.TLS.CipherSuite); ok {
		obs.CipherSuiteName = cInfo.DisplayName()
	}
	obs.NegotiatedGroupID = uint16(cs.TLS.CurveID)
	if gInfo, ok := iana.LookupGroup(uint16(cs.TLS.CurveID)); ok {
		obs.NegotiatedGroupName = gInfo.DisplayName()
	}
	obs.ALPN = cs.TLS.NegotiatedProtocol

	if len(capturedRawCerts) == 0 && len(cs.TLS.PeerCertificates) > 0 {
		for _, pc := range cs.TLS.PeerCertificates {
			capturedRawCerts = append(capturedRawCerts, append([]byte(nil), pc.Raw...))
		}
	}

	var rawChain *model.RawCertChain
	if len(capturedRawCerts) > 0 {
		var sctConcat bytes.Buffer
		for _, sct := range cs.TLS.SignedCertificateTimestamps {
			sctConcat.Write(sct)
		}
		ch := model.NewRawCertChain(model.VersionTLS13, "quic-h3", nil, capturedRawCerts, cs.TLS.OCSPResponse, sctConcat.Bytes())
		rawChain = &ch
		obs.ChainSHA256 = ch.ChainSHA256
	}

	// Execute an HTTP/3 GET / over the already-established QUIC connection!
	h3Tr := &http3.Transport{
		TLSClientConfig:        tlsConf,
		QUICConfig:             quicConf,
		MaxResponseHeaderBytes: 64 * 1024,
	}
	defer func() { _ = h3Tr.Close() }()

	h3ClientConn := h3Tr.NewClientConn(qConn)
	urlHost := opts.Hostname
	if urlHost == "" {
		urlHost = opts.IP
	}
	reqURL := fmt.Sprintf("https://%s/", hostForURL(urlHost))
	if opts.Port != 443 {
		reqURL = fmt.Sprintf("https://%s/", formatIPPort(urlHost, opts.Port))
	}

	req, reqErr := http.NewRequestWithContext(qCtx, http.MethodGet, reqURL, nil)
	if reqErr == nil {
		req.Header.Set("User-Agent", opts.UserAgent)
		if resp, rtErr := h3ClientConn.RoundTrip(req); rtErr == nil && resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			obs.HTTP3Status = resp.StatusCode
			obs.HTTP3ServerHeader = netguard.ClampString(resp.Header.Get("Server"), 1024)
			obs.HTTP3AltSvc = netguard.ClampString(strings.Join(resp.Header.Values("Alt-Svc"), ", "), 4096)
			if hstsVals := resp.Header.Values("Strict-Transport-Security"); len(hstsVals) > 0 {
				parsedHSTS := ParseHSTSHeaders(hstsVals)
				parsedHSTS.RawHeader = netguard.ClampString(parsedHSTS.RawHeader, 4096)
				obs.HTTP3HSTS = &parsedHSTS
			}
			hdrs := make(map[string]string)
			for _, k := range trackedSecurityHeaders {
				if v := resp.Header.Get(k); v != "" {
					hdrs[k] = netguard.ClampString(v, 4096)
				}
			}
			if len(hdrs) > 0 {
				obs.HTTP3Headers = hdrs
			}
		}
	}

	return obs, rawChain
}
