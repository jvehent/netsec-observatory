package fleet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/jvehent/netsec-observatory/internal/store"
)

// LeaseRequest is sent by `netsec-agent` to `POST /api/v1/agent/lease`.
type LeaseRequest struct {
	AgentID      string `json:"agent_id"`
	Hostname     string `json:"hostname"`
	VantageLabel string `json:"vantage_label"`
	GeoCountry   string `json:"geo_country,omitempty"`
	ASN          int    `json:"asn,omitempty"`
	Version      string `json:"version,omitempty"`
	Workers      int    `json:"workers"`
	Limit        int    `json:"limit"`
}

// LeaseResponse returns leased scan jobs to a `netsec-agent`.
type LeaseResponse struct {
	Jobs       []store.LeasedJob `json:"jobs"`
	ServerTime time.Time         `json:"server_time"`
}

// SubmitRequest uploads a batch of completed or failed scan observations (`Content-Encoding: zstd` supported).
type SubmitRequest struct {
	AgentID      string                `json:"agent_id"`
	VantageLabel string                `json:"vantage_label"`
	Items        []store.SubmittedItem `json:"items"`
}

// SubmitResponse acknowledges durable WAL persistence of a submitted batch.
type SubmitResponse struct {
	Accepted int     `json:"accepted"`
	ScanIDs  []int64 `json:"scan_ids,omitempty"`
}

var (
	zstdOnce sync.Once
	zEnc     *zstd.Encoder
	zDec     *zstd.Decoder

	tailscaleIPv4Prefix = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleIPv6Prefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func initZstd() {
	zstdOnce.Do(func() {
		zEnc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
		zDec, _ = zstd.NewReader(nil)
	})
}

// EncodeZstdJSON marshals v to JSON and compresses it with Zstd.
func EncodeZstdJSON(v any) ([]byte, error) {
	initZstd()
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return zEnc.EncodeAll(raw, make([]byte, 0, len(raw)/3)), nil
}

// DecodeJSONBody decodes an HTTP request or response body, transparently decompressing `Content-Encoding: zstd`.
func DecodeJSONBody(headers http.Header, body io.Reader, maxBytes int64, dst any) error {
	initZstd()
	if maxBytes <= 0 {
		maxBytes = 64 * 1024 * 1024
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxBytes))
	if err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(headers.Get("Content-Encoding")), "zstd") {
		raw, err = zDec.DecodeAll(raw, nil)
		if err != nil {
			return fmt.Errorf("zstd decode failed: %w", err)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	return dec.Decode(dst)
}

// WriteJSONResponse writes v as JSON, compressing with Zstd if the client advertised `Accept-Encoding: zstd`
// and the payload exceeds 1 KB.
func WriteJSONResponse(w http.ResponseWriter, r *http.Request, status int, v any) {
	initZstd()
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if len(raw) > 1024 && r != nil && strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "zstd") {
		compressed := zEnc.EncodeAll(raw, make([]byte, 0, len(raw)/3))
		w.Header().Set("Content-Encoding", "zstd")
		w.WriteHeader(status)
		_, _ = w.Write(compressed)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// IsAllowedAgentAddr enforces that agent API callers originate from localhost (`127.0.0.0/8`, `::1`),
// Tailscale CGNAT/ULA space (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), or explicit extra CIDRs.
func IsAllowedAgentAddr(remoteAddr string, extra []netip.Prefix) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || tailscaleIPv4Prefix.Contains(addr) || tailscaleIPv6Prefix.Contains(addr) {
		return true
	}
	for _, p := range extra {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
