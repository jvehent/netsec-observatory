package refsync

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

func hexKey(b []byte) string {
	return hex.EncodeToString(b)
}

// ParseChromeRootStore parses Chromium's root_store.textproto and root_store.certs PEM bundle into bundle.
func ParseChromeRootStore(textproto, certsPEM []byte, bundle *Bundle) error {
	// 1. Index all PEM certificates in root_store.certs by lowercase SHA-256 hex
	certBySHA256 := make(map[string][]byte)
	rest := certsPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		sum := sha256.Sum256(blk.Bytes)
		certBySHA256[hex.EncodeToString(sum[:])] = blk.Bytes
	}

	// 2. Line-by-line state machine over root_store.textproto
	sc := bufio.NewScanner(bytes.NewReader(textproto))
	inAnchor := false
	inConstraint := false
	var curAnchor ChromeRootAnchor
	var curConstraint ChromeConstraint

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}

		if !inAnchor {
			if strings.HasPrefix(line, "version_major:") {
				vStr := strings.TrimSpace(strings.TrimPrefix(line, "version_major:"))
				if v, err := strconv.Atoi(vStr); err == nil {
					bundle.ChromeVersionMajor = v
				}
			} else if strings.HasPrefix(line, "trust_anchors") && strings.HasSuffix(line, "{") {
				inAnchor = true
				curAnchor = ChromeRootAnchor{}
			}
			continue
		}

		if !inConstraint {
			if strings.HasPrefix(line, "constraints") && strings.HasSuffix(line, "{") {
				inConstraint = true
				curConstraint = ChromeConstraint{}
				continue
			}
			if line == "}" {
				inAnchor = false
				if curAnchor.SHA256Hex != "" {
					if der, ok := certBySHA256[curAnchor.SHA256Hex]; ok {
						curAnchor.CertDER = der
						if c, err := x509.ParseCertificate(der); err == nil {
							curAnchor.Cert = c
							curAnchor.SubjectDN = c.Subject.String()
							subjHex := hexKey(c.RawSubject)
							bundle.ChromeBySubject[subjHex] = append(bundle.ChromeBySubject[subjHex], curAnchor.SHA256Hex)
							if len(c.SubjectKeyId) > 0 {
								skiHex := hexKey(c.SubjectKeyId)
								bundle.ChromeBySubjKeyID[skiHex] = append(bundle.ChromeBySubjKeyID[skiHex], curAnchor.SHA256Hex)
							}
						}
					}
					bundle.ChromeRoots[curAnchor.SHA256Hex] = curAnchor
				}
				continue
			}

			k, v, ok := splitProtoKV(line)
			if !ok {
				continue
			}
			switch k {
			case "sha256_hex":
				curAnchor.SHA256Hex = strings.ToLower(unquote(v))
			case "crs_root_id":
				curAnchor.CRSRootID, _ = strconv.Atoi(v)
			case "ev_policy_oids":
				curAnchor.EVPolicyOIDs = append(curAnchor.EVPolicyOIDs, unquote(v))
			case "trust_anchor_id":
				curAnchor.TrustAnchorID = unquote(v)
			case "tls_trust_anchor":
				curAnchor.TLSTrustAnchor = (v == "true")
			case "enforce_anchor_expiry":
				curAnchor.EnforceAnchorExpiry = (v == "true")
			case "enforce_anchor_constraints":
				curAnchor.EnforceAnchorConstraints = (v == "true")
			}
			continue
		}

		// Inside constraints { ... }
		if line == "}" {
			inConstraint = false
			curAnchor.Constraints = append(curAnchor.Constraints, curConstraint)
			continue
		}
		k, v, ok := splitProtoKV(line)
		if !ok {
			continue
		}
		switch k {
		case "sct_not_after_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
				t := time.Unix(sec, 0).UTC()
				curConstraint.SCTNotAfter = &t
			}
		case "sct_all_after_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
				t := time.Unix(sec, 0).UTC()
				curConstraint.SCTAllAfter = &t
			}
		case "permitted_dns_names":
			curConstraint.PermittedDNSNames = append(curConstraint.PermittedDNSNames, unquote(v))
		case "min_version":
			curConstraint.MinChromeVersion = unquote(v)
		case "max_version_exclusive":
			curConstraint.MaxVersionExclusive = unquote(v)
		}
	}
	return sc.Err()
}

// ParseMozillaCertdata parses Mozilla NSS certdata.txt, pairing CKO_CERTIFICATE objects with CKO_NSS_TRUST
// objects via SHA-1 hash and decoding CKA_TRUST_SERVER_AUTH and CKA_NSS_SERVER_DISTRUST_AFTER.
func ParseMozillaCertdata(data []byte, bundle *Bundle) error {
	type rawCertObj struct {
		label         string
		der           []byte
		sha1Hex       string
		distrustAfter *time.Time
	}
	type rawTrustObj struct {
		sha1Hex       string
		serverTrust   string
		distrustAfter *time.Time
	}

	var certs []rawCertObj
	trustBySHA1 := make(map[string]rawTrustObj)

	sc := bufio.NewScanner(bytes.NewReader(data))
	// Increase buffer for long lines if any
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	curClass := ""
	var curCert rawCertObj
	var curTrust rawTrustObj

	flushObject := func() {
		switch curClass {
		case "CKO_CERTIFICATE":
			if len(curCert.der) > 0 {
				s1 := sha1.Sum(curCert.der)
				curCert.sha1Hex = hex.EncodeToString(s1[:])
				certs = append(certs, curCert)
			}
		case "CKO_NSS_TRUST":
			if curTrust.sha1Hex != "" {
				trustBySHA1[curTrust.sha1Hex] = curTrust
			}
		}
		curClass = ""
		curCert = rawCertObj{}
		curTrust = rawTrustObj{}
	}

	readMultilineOctal := func() []byte {
		var buf bytes.Buffer
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l == "END" {
				break
			}
			for i := 0; i < len(l); {
				if l[i] == '\\' && i+4 <= len(l) {
					if v, err := strconv.ParseUint(l[i+1:i+4], 8, 8); err == nil {
						buf.WriteByte(byte(v))
						i += 4
						continue
					}
				}
				i++
			}
		}
		return buf.Bytes()
	}

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "CKA_CLASS ") {
			flushObject()
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				curClass = fields[2]
			}
			continue
		}

		switch curClass {
		case "CKO_CERTIFICATE":
			if strings.HasPrefix(line, "CKA_LABEL UTF8 ") {
				curCert.label = unquote(strings.TrimPrefix(line, "CKA_LABEL UTF8 "))
			} else if line == "CKA_VALUE MULTILINE_OCTAL" {
				curCert.der = readMultilineOctal()
			} else if line == "CKA_NSS_SERVER_DISTRUST_AFTER MULTILINE_OCTAL" {
				oct := readMultilineOctal()
				if ts, ok := parseNSSDistrustTimestamp(oct); ok {
					curCert.distrustAfter = &ts
				}
			}
		case "CKO_NSS_TRUST":
			if line == "CKA_CERT_SHA1_HASH MULTILINE_OCTAL" {
				curTrust.sha1Hex = hex.EncodeToString(readMultilineOctal())
			} else if strings.HasPrefix(line, "CKA_TRUST_SERVER_AUTH CK_TRUST ") {
				curTrust.serverTrust = strings.TrimSpace(strings.TrimPrefix(line, "CKA_TRUST_SERVER_AUTH CK_TRUST "))
			} else if line == "CKA_NSS_SERVER_DISTRUST_AFTER MULTILINE_OCTAL" {
				oct := readMultilineOctal()
				if ts, ok := parseNSSDistrustTimestamp(oct); ok {
					curTrust.distrustAfter = &ts
				}
			}
		}
	}
	flushObject()

	for _, rc := range certs {
		tr := trustBySHA1[rc.sha1Hex]
		s256 := sha256.Sum256(rc.der)
		s256Hex := hex.EncodeToString(s256[:])
		distrust := rc.distrustAfter
		if distrust == nil {
			distrust = tr.distrustAfter
		}
		anchor := FirefoxRootAnchor{
			SHA256Hex:           s256Hex,
			SHA1Hex:             rc.sha1Hex,
			Label:               rc.label,
			CertDER:             rc.der,
			ServerAuthTrust:     tr.serverTrust,
			ServerDistrustAfter: distrust,
		}
		if parsed, err := x509.ParseCertificate(rc.der); err == nil {
			anchor.Cert = parsed
			anchor.SubjectDN = parsed.Subject.String()
			if anchor.IsTrustedForTLS() || anchor.ServerAuthTrust == "CKT_NSS_NOT_TRUSTED" {
				subjHex := hexKey(parsed.RawSubject)
				bundle.FirefoxBySubject[subjHex] = append(bundle.FirefoxBySubject[subjHex], s256Hex)
				if len(parsed.SubjectKeyId) > 0 {
					skiHex := hexKey(parsed.SubjectKeyId)
					bundle.FirefoxBySubjKeyID[skiHex] = append(bundle.FirefoxBySubjKeyID[skiHex], s256Hex)
				}
			}
		}
		bundle.FirefoxRoots[s256Hex] = anchor
	}
	return sc.Err()
}

func parseNSSDistrustTimestamp(raw []byte) (time.Time, bool) {
	s := strings.TrimSpace(string(raw))
	// NSS stores YYMMDDHHMMSSZ (13 chars) or YYYYMMDDHHMMSSZ (15 chars)
	if len(s) == 13 && strings.HasSuffix(s, "Z") {
		if t, err := time.Parse("060102150405Z", s); err == nil {
			return t.UTC(), true
		}
	}
	if len(s) == 15 && strings.HasSuffix(s, "Z") {
		if t, err := time.Parse("20060102150405Z", s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ParseCTLogListV3 parses Google Chrome's v3 log_list.json (including both RFC 6962 `logs` and RFC 9162 `tiled_logs`).
func ParseCTLogListV3(jsonBytes []byte, bundle *Bundle) error {
	type stateEntry struct {
		Timestamp time.Time `json:"timestamp"`
	}
	type logStateMap struct {
		Usable    *stateEntry `json:"usable"`
		Qualified *stateEntry `json:"qualified"`
		Readonly  *stateEntry `json:"readonly"`
		Retired   *stateEntry `json:"retired"`
		Rejected  *stateEntry `json:"rejected"`
		Pending   *stateEntry `json:"pending"`
	}
	type rawLog struct {
		Name          string      `json:"name"`
		Description   string      `json:"description"`
		LogID         string      `json:"log_id"`
		Key           string      `json:"key"`
		URL           string      `json:"url"`
		SubmissionURL string      `json:"submission_url"`
		State         logStateMap `json:"state"`
	}
	type rawDoc struct {
		Version          string    `json:"version"`
		LogListTimestamp time.Time `json:"log_list_timestamp"`
		Operators        []struct {
			Name      string   `json:"name"`
			Logs      []rawLog `json:"logs"`
			TiledLogs []rawLog `json:"tiled_logs"`
		} `json:"operators"`
	}

	var doc rawDoc
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
		return err
	}
	bundle.CTLogListVersion = doc.Version
	bundle.CTLogListTimestamp = doc.LogListTimestamp

	ingest := func(opName string, rl rawLog, isTiled bool) {
		keyDER, err := base64.StdEncoding.DecodeString(rl.Key)
		if err != nil || len(keyDER) == 0 {
			return
		}
		pub, err := x509.ParsePKIXPublicKey(keyDER)
		if err != nil {
			return
		}
		// Compute canonical 32-byte LogID = SHA256(SPKI DER)
		logIDSum := sha256.Sum256(keyDER)
		if rl.LogID != "" {
			if decoded, dErr := base64.StdEncoding.DecodeString(rl.LogID); dErr == nil && len(decoded) == 32 {
				copy(logIDSum[:], decoded)
			}
		}
		stateName := "unknown"
		var stateTS time.Time
		switch {
		case rl.State.Usable != nil:
			stateName, stateTS = "usable", rl.State.Usable.Timestamp
		case rl.State.Qualified != nil:
			stateName, stateTS = "qualified", rl.State.Qualified.Timestamp
		case rl.State.Readonly != nil:
			stateName, stateTS = "readonly", rl.State.Readonly.Timestamp
		case rl.State.Retired != nil:
			stateName, stateTS = "retired", rl.State.Retired.Timestamp
		case rl.State.Rejected != nil:
			stateName, stateTS = "rejected", rl.State.Rejected.Timestamp
		case rl.State.Pending != nil:
			stateName, stateTS = "pending", rl.State.Pending.Timestamp
		}
		u := rl.URL
		if u == "" {
			u = rl.SubmissionURL
		}
		hexID := hex.EncodeToString(logIDSum[:])
		bundle.CTLogsByHex[hexID] = CTLogInfo{
			LogIDRaw:       logIDSum,
			LogIDHex:       hexID,
			LogIDBase64:    base64.StdEncoding.EncodeToString(logIDSum[:]),
			Name:           rl.Name,
			Description:    rl.Description,
			Operator:       opName,
			URL:            u,
			IsTiled:        isTiled,
			PublicKeyDER:   keyDER,
			PublicKey:      pub,
			State:          stateName,
			StateTimestamp: stateTS,
		}
	}

	for _, op := range doc.Operators {
		for _, l := range op.Logs {
			ingest(op.Name, l, false)
		}
		for _, tl := range op.TiledLogs {
			ingest(op.Name, tl, true)
		}
	}
	return nil
}

// ParseOneCRLJSON parses Mozilla Remote Settings OneCRL JSON (`{"data": [...]}`).
func ParseOneCRLJSON(jsonBytes []byte, bundle *Bundle) error {
	var doc struct {
		Data []struct {
			Enabled      *bool  `json:"enabled"`
			IssuerName   string `json:"issuerName"`
			SerialNumber string `json:"serialNumber"`
			PubKeyHash   string `json:"pubKeyHash"`
		} `json:"data"`
	}
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
		return err
	}
	for _, rec := range doc.Data {
		if rec.Enabled != nil && !*rec.Enabled {
			continue
		}
		if rec.PubKeyHash != "" {
			bundle.OneCRLByPubKeyHash[rec.PubKeyHash] = true
		}
		if rec.IssuerName != "" && rec.SerialNumber != "" {
			issBytes, e1 := base64.StdEncoding.DecodeString(rec.IssuerName)
			serBytes, e2 := base64.StdEncoding.DecodeString(rec.SerialNumber)
			if e1 == nil && e2 == nil {
				// Normalize serial by stripping leading zero if ASN.1 padded
				var serInt asn1.RawValue
				if _, uErr := asn1.Unmarshal(serBytes, &serInt); uErr == nil && len(serInt.Bytes) > 0 {
					serBytes = serInt.Bytes
				}
				key := hexKey(issBytes) + ":" + strings.TrimLeft(hexKey(serBytes), "0")
				bundle.OneCRLByIssuerSer[key] = true
			}
		}
	}
	return nil
}

// ParseCCADBIntermediatesCSV parses CCADB's PublicAllIntermediateCertsWithPEMCSV feed,
// indexing non-revoked intermediate CA PEM certificates for Firefox preload resolution.
func ParseCCADBIntermediatesCSV(csvBytes []byte, bundle *Bundle) error {
	r := csv.NewReader(bytes.NewReader(csvBytes))
	headers, err := r.Read()
	if err != nil {
		return err
	}
	pemCol := -1
	revokedCol := -1
	for i, h := range headers {
		hl := strings.ToLower(strings.TrimSpace(h))
		if hl == "pem info" || hl == "x.509 certificate (pem)" || strings.Contains(hl, "pem") {
			if pemCol == -1 {
				pemCol = i
			}
		}
		if strings.Contains(hl, "revocation status") {
			revokedCol = i
		}
	}
	if pemCol == -1 {
		return fmt.Errorf("refsync: could not find PEM column in CCADB CSV")
	}
	for {
		row, rErr := r.Read()
		if rErr == io.EOF {
			break
		}
		if rErr != nil || pemCol >= len(row) {
			continue
		}
		if revokedCol >= 0 && revokedCol < len(row) {
			st := strings.ToLower(row[revokedCol])
			if strings.Contains(st, "revoked") {
				continue
			}
		}
		pemStr := strings.Trim(row[pemCol], "'\"")
		blk, _ := pem.Decode([]byte(pemStr))
		if blk != nil && blk.Type == "CERTIFICATE" {
			_ = bundle.RegisterCCADBIntermediate(blk.Bytes)
		}
	}
	return nil
}

func splitProtoKV(line string) (string, string, bool) {
	idx := strings.IndexByte(line, ':')
	if idx == -1 {
		return "", "", false
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:]), true
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
