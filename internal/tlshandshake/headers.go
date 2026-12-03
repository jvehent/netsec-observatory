package tlshandshake

import (
	"strconv"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/model"
)

// ParseHSTSHeaders parses HTTP Strict-Transport-Security header values per RFC 6797 Section 6.1.
func ParseHSTSHeaders(values []string) model.HSTSInfo {
	if len(values) == 0 {
		return model.HSTSInfo{Present: false}
	}
	// Per RFC 6797 Section 8.1, if multiple HSTS headers are present, user agents process the first one,
	// though Chromium HSTS preload flags duplicate headers; we record HeaderCount so analyzers can flag it.
	raw := strings.TrimSpace(values[0])
	info := model.HSTSInfo{
		Present:     true,
		HeaderCount: len(values),
		RawHeader:   raw,
	}

	seenDirectives := make(map[string]bool)
	hasMaxAge := false
	parts := strings.Split(raw, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var name, val string
		hasEq := false
		if eqIdx := strings.IndexByte(part, '='); eqIdx != -1 {
			name = strings.ToLower(strings.TrimSpace(part[:eqIdx]))
			val = strings.TrimSpace(part[eqIdx+1:])
			hasEq = true
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
		} else {
			name = strings.ToLower(part)
		}

		if seenDirectives[name] {
			info.ParseError = "duplicate directive: " + name
			return info
		}
		seenDirectives[name] = true

		switch name {
		case "max-age":
			if !hasEq || val == "" {
				info.ParseError = "max-age directive missing value"
				return info
			}
			sec, err := strconv.ParseInt(val, 10, 64)
			if err != nil || sec < 0 {
				info.ParseError = "invalid max-age integer: " + val
				return info
			}
			info.MaxAge = sec
			hasMaxAge = true
		case "includesubdomains":
			if hasEq {
				info.ParseError = "includeSubDomains must not have a value"
				return info
			}
			info.IncludeSubDomains = true
		case "preload":
			if hasEq {
				info.ParseError = "preload must not have a value"
				return info
			}
			info.Preload = true
		}
	}

	if !hasMaxAge {
		info.ParseError = "missing required max-age directive"
		return info
	}
	info.ValidSyntax = true
	return info
}

// ParseHPKPHeaders parses legacy Public-Key-Pins or Public-Key-Pins-Report-Only headers (RFC 7469).
func ParseHPKPHeaders(enforced, reportOnly []string) model.HPKPInfo {
	var raw string
	isRO := false
	if len(enforced) > 0 {
		raw = strings.TrimSpace(enforced[0])
	} else if len(reportOnly) > 0 {
		raw = strings.TrimSpace(reportOnly[0])
		isRO = true
	} else {
		return model.HPKPInfo{Present: false}
	}

	info := model.HPKPInfo{
		Present:    true,
		ReportOnly: isRO,
		RawHeader:  raw,
	}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if eq := strings.IndexByte(part, '='); eq != -1 {
			k := strings.ToLower(strings.TrimSpace(part[:eq]))
			v := strings.Trim(strings.TrimSpace(part[eq+1:]), `"`)
			switch k {
			case "max-age":
				if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
					info.MaxAge = sec
				}
			case "pin-sha256":
				if v != "" {
					info.PinsSHA256 = append(info.PinsSHA256, v)
				}
			}
		} else if strings.EqualFold(part, "includesubdomains") {
			info.IncludeSubDomains = true
		}
	}
	return info
}

// ParseAltSvcHTTP3 checks an Alt-Svc header for HTTP/3 ("h3") and returns (advertised, udpPortOrZero).
func ParseAltSvcHTTP3(altSvc string) (bool, int) {
	if altSvc == "" {
		return false, 0
	}
	for _, entry := range strings.Split(altSvc, ",") {
		entry = strings.TrimSpace(entry)
		// Strip parameters (; ma=86400)
		if semi := strings.IndexByte(entry, ';'); semi != -1 {
			entry = strings.TrimSpace(entry[:semi])
		}
		eq := strings.IndexByte(entry, '=')
		if eq == -1 {
			continue
		}
		proto := strings.TrimSpace(entry[:eq])
		authority := strings.Trim(strings.TrimSpace(entry[eq+1:]), `"`)
		if proto == "h3" || strings.HasPrefix(proto, "h3-") {
			if colon := strings.LastIndexByte(authority, ':'); colon != -1 {
				if port, err := strconv.Atoi(authority[colon+1:]); err == nil && port > 0 && port <= 65535 {
					return true, port
				}
			}
			return true, 0
		}
	}
	return false, 0
}
