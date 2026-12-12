package store

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"math/bits"
	"strconv"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/netguard"
)

// DomainTarget represents a single domain (and optional rank/port) loaded into a scan campaign.
type DomainTarget struct {
	Domain     string `json:"domain"`
	Port       int    `json:"port"`
	TrancoRank int    `json:"tranco_rank,omitempty"`
}

// PermuteIndex maps index i in [0, n) to a unique pseudo-random index in [0, n)
// using a balanced cycle-walking Feistel network in O(1) memory.
// This ensures domains co-hosted on the same IP/ASN or adjacent in alphabetical/rank lists
// are spread evenly across a campaign without allocating giant shuffle buffers.
func PermuteIndex(i, n int, seed uint64) int {
	if n <= 1 || i < 0 || i >= n {
		return i
	}
	// Choose smallest even bit-width 2*k such that (1 << (2*k)) >= n
	totalBits := bits.Len(uint(n - 1))
	if totalBits < 2 {
		totalBits = 2
	}
	if totalBits%2 != 0 {
		totalBits++
	}
	halfBits := uint(totalBits / 2)
	halfMask := uint64((1 << halfBits) - 1)

	x := uint64(i)
	for {
		l := (x >> halfBits) & halfMask
		r := x & halfMask
		for round := uint64(0); round < 4; round++ {
			f := feistelRound(r, round, seed) & halfMask
			l, r = r, l^f
		}
		x = (l << halfBits) | r
		if x < uint64(n) {
			return int(x)
		}
	}
}

func feistelRound(val, round, seed uint64) uint64 {
	var buf [24]byte
	binary.LittleEndian.PutUint64(buf[0:8], val)
	binary.LittleEndian.PutUint64(buf[8:16], round)
	binary.LittleEndian.PutUint64(buf[16:24], seed)
	h := fnv.New64a()
	_, _ = h.Write(buf[:])
	z := h.Sum64()
	// SplitMix64 finalizer
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// ParseDomainList parses either a Tranco/Alexa CSV (`1,google.com`) or a line-delimited domain list
// (`example.com`, `example.com:8443`), ignoring blank lines and `#` comments, deduplicating targets,
// and optionally capping at maxDomains (>0).
func ParseDomainList(r io.Reader, defaultPort int, maxDomains int) ([]DomainTarget, error) {
	if defaultPort <= 0 {
		defaultPort = 443
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	seen := make(map[string]bool)
	var out []DomainTarget

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rank := 0
		rawTarget := line

		if commaIdx := strings.IndexByte(line, ','); commaIdx > 0 {
			left := strings.TrimSpace(line[:commaIdx])
			right := strings.TrimSpace(line[commaIdx+1:])
			// Skip header row like "rank,domain"
			if strings.EqualFold(left, "rank") && strings.EqualFold(right, "domain") {
				continue
			}
			if rNum, err := strconv.Atoi(left); err == nil && rNum > 0 {
				rank = rNum
				// Handle multi-column CSVs by taking the 2nd column
				if nextComma := strings.IndexByte(right, ','); nextComma >= 0 {
					right = strings.TrimSpace(right[:nextComma])
				}
				rawTarget = right
			}
		}

		rawTarget = strings.TrimPrefix(rawTarget, "https://")
		rawTarget = strings.TrimPrefix(rawTarget, "http://")
		if slash := strings.IndexByte(rawTarget, '/'); slash >= 0 {
			rawTarget = rawTarget[:slash]
		}
		rawTarget = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(rawTarget, ".")))
		if rawTarget == "" {
			continue
		}

		host := rawTarget
		port := defaultPort
		hasExplicitPort := false
		if colon := strings.LastIndexByte(rawTarget, ':'); colon > 0 && !strings.Contains(rawTarget, "]") && strings.Count(rawTarget, ":") == 1 {
			p, err := strconv.Atoi(rawTarget[colon+1:])
			if err != nil || p <= 0 || p > 65535 {
				continue
			}
			host = rawTarget[:colon]
			port = p
			hasExplicitPort = true
		}
		if host == "" || netguard.ValidateHostname(host) != nil || netguard.IsNonPublicSpecialDomain(host) {
			continue
		}
		if hasExplicitPort && !netguard.IsAllowedBulkTargetPort(port) {
			continue
		}

		dedupKey := fmt.Sprintf("%s:%d", host, port)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true
		out = append(out, DomainTarget{
			Domain:     host,
			Port:       port,
			TrancoRank: rank,
		})
		if maxDomains > 0 && len(out) >= maxDomains {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ReverseDNS converts "www.j.vehent.org" -> "org.vehent.j.www" for B-tree prefix indexing on cert_sans.
func ReverseDNS(name string) string {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" {
		return ""
	}
	parts := strings.Split(n, ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, ".")
}
