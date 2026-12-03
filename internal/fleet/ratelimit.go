package fleet

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// TokenBucket implements a lightweight goroutine-safe token bucket limiter for connections/sec or bytes/sec.
type TokenBucket struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	lastUpdate time.Time
}

// NewTokenBucket creates a token bucket with the specified steady-state rate and burst capacity.
// If ratePerSec <= 0, Wait returns immediately without throttling.
func NewTokenBucket(ratePerSec, burst float64) *TokenBucket {
	if burst < 1 {
		burst = ratePerSec
	}
	if burst < 1 {
		burst = 1
	}
	return &TokenBucket{
		ratePerSec: ratePerSec,
		burst:      burst,
		tokens:     burst,
		lastUpdate: time.Now(),
	}
}

// Wait blocks until n tokens are available or ctx is cancelled.
func (tb *TokenBucket) Wait(ctx context.Context, n float64) error {
	if tb == nil || tb.ratePerSec <= 0 || n <= 0 {
		return nil
	}
	for {
		tb.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(tb.lastUpdate).Seconds()
		if elapsed > 0 {
			tb.tokens += elapsed * tb.ratePerSec
			if tb.tokens > tb.burst {
				tb.tokens = tb.burst
			}
			tb.lastUpdate = now
		}
		if tb.tokens >= n {
			tb.tokens -= n
			tb.mu.Unlock()
			return nil
		}
		deficit := n - tb.tokens
		waitDur := time.Duration((deficit / tb.ratePerSec) * float64(time.Second))
		tb.mu.Unlock()

		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// HostRateCoordinator spaces consecutive scans targeting the same destination IP or /24 (/48 IPv6) subnet
// so co-hosted origin servers are never hammered back-to-back.
type HostRateCoordinator struct {
	mu          sync.Mutex
	minIPGap    time.Duration
	lastByIP    map[netip.Addr]time.Time
	lastByBlock map[netip.Prefix]time.Time
}

// NewHostRateCoordinator constructs a per-IP / per-prefix spacing coordinator.
func NewHostRateCoordinator(minIPGap time.Duration) *HostRateCoordinator {
	return &HostRateCoordinator{
		minIPGap:    minIPGap,
		lastByIP:    make(map[netip.Addr]time.Time),
		lastByBlock: make(map[netip.Prefix]time.Time),
	}
}

// WaitIP enforces polite minimum spacing before probing ipStr.
func (c *HostRateCoordinator) WaitIP(ctx context.Context, ipStr string) error {
	if c == nil || c.minIPGap <= 0 {
		return nil
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()

	var pfx netip.Prefix
	if addr.Is4() {
		pfx, _ = addr.Prefix(24)
	} else {
		pfx, _ = addr.Prefix(48)
	}

	c.mu.Lock()
	// Bound map size in long 1M-domain runs so memory never grows unbounded!
	if len(c.lastByIP) > 65536 {
		clear(c.lastByIP)
		clear(c.lastByBlock)
	}
	now := time.Now()
	nextOK := now
	if t, ok := c.lastByIP[addr]; ok && t.Add(c.minIPGap).After(nextOK) {
		nextOK = t.Add(c.minIPGap)
	}
	blockGap := c.minIPGap / 4
	if blockGap > 0 {
		if t, ok := c.lastByBlock[pfx]; ok && t.Add(blockGap).After(nextOK) {
			nextOK = t.Add(blockGap)
		}
	}
	c.lastByIP[addr] = nextOK
	c.lastByBlock[pfx] = nextOK
	waitDur := nextOK.Sub(now)
	c.mu.Unlock()

	if waitDur <= 0 {
		return nil
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
