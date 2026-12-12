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

// HostRateCoordinator bounds concurrent active scans per destination IP AND spaces consecutive scans
// targeting the same destination IP or /24 (/48 IPv6) subnet BEFORE connections open, protecting
// co-hosted origin servers and small VPS/appliances from connection storms.
type HostRateCoordinator struct {
	mu                 sync.Mutex
	minIPGap           time.Duration
	maxConcurrentPerIP int
	activeByIP         map[netip.Addr]int
	notifyCh           chan struct{}
	lastByIP           map[netip.Addr]time.Time
	lastByBlock        map[netip.Prefix]time.Time
}

// NewHostRateCoordinator constructs a per-IP / per-prefix spacing coordinator.
func NewHostRateCoordinator(minIPGap time.Duration) *HostRateCoordinator {
	return NewHostRateCoordinatorWithConcurrency(minIPGap, 0)
}

// NewHostRateCoordinatorWithConcurrency constructs a coordinator enforcing both maxConcurrentPerIP
// active scans per destination IP and minIPGap spacing between consecutive scans to that IP.
func NewHostRateCoordinatorWithConcurrency(minIPGap time.Duration, maxConcurrentPerIP int) *HostRateCoordinator {
	return &HostRateCoordinator{
		minIPGap:           minIPGap,
		maxConcurrentPerIP: maxConcurrentPerIP,
		activeByIP:         make(map[netip.Addr]int),
		notifyCh:           make(chan struct{}),
		lastByIP:           make(map[netip.Addr]time.Time),
		lastByBlock:        make(map[netip.Prefix]time.Time),
	}
}

// AcquireIP blocks until the caller may begin scanning ipStr (respecting maxConcurrentPerIP and minIPGap)
// and returns an idempotent release function that MUST be called when probing ipStr completes.
func (c *HostRateCoordinator) AcquireIP(ctx context.Context, ipStr string) (func(), error) {
	noop := func() {}
	if c == nil || (c.minIPGap <= 0 && c.maxConcurrentPerIP <= 0) {
		return noop, nil
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return noop, nil
	}
	addr = addr.Unmap()

	var pfx netip.Prefix
	if addr.Is4() {
		pfx, _ = addr.Prefix(24)
	} else {
		pfx, _ = addr.Prefix(48)
	}

	// 1. Wait for per-IP active concurrency slot if maxConcurrentPerIP > 0
	for {
		c.mu.Lock()
		if c.maxConcurrentPerIP <= 0 || c.activeByIP[addr] < c.maxConcurrentPerIP {
			c.activeByIP[addr]++
			// Compute spacing delay while holding lock
			var waitDur time.Duration
			if c.minIPGap > 0 {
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
				waitDur = nextOK.Sub(now)
			}
			c.mu.Unlock()

			var once sync.Once
			release := func() {
				once.Do(func() {
					c.mu.Lock()
					cur := c.activeByIP[addr] - 1
					if cur <= 0 {
						delete(c.activeByIP, addr)
					} else {
						c.activeByIP[addr] = cur
					}
					ch := c.notifyCh
					c.notifyCh = make(chan struct{})
					c.mu.Unlock()
					close(ch)
				})
			}

			if waitDur > 0 {
				timer := time.NewTimer(waitDur)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					release()
					return noop, ctx.Err()
				case <-timer.C:
				}
			}
			return release, nil
		}
		waitCh := c.notifyCh
		c.mu.Unlock()

		select {
		case <-ctx.Done():
			return noop, ctx.Err()
		case <-waitCh:
		}
	}
}

// WaitIP enforces polite minimum spacing for ipStr.
func (c *HostRateCoordinator) WaitIP(ctx context.Context, ipStr string) error {
	rel, err := c.AcquireIP(ctx, ipStr)
	if rel != nil {
		rel()
	}
	return err
}
