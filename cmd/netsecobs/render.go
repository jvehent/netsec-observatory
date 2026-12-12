package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/jvehent/netsec-observatory/internal/model"
	"github.com/jvehent/netsec-observatory/internal/netguard"
)

func st(s string) string {
	return netguard.SanitizeTerminal(s)
}

func stSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = netguard.SanitizeTerminal(s)
	}
	return out
}

type palette struct {
	bold   string
	green  string
	yellow string
	red    string
	cyan   string
	reset  string
}

func makePalette(enabled bool) palette {
	if !enabled {
		return palette{}
	}
	return palette{
		bold:   "\033[1m",
		green:  "\033[0;32m",
		yellow: "\033[0;33m",
		red:    "\033[0;31m",
		cyan:   "\033[0;36m",
		reset:  "\033[0m",
	}
}

func renderScanObservation(w io.Writer, obs *model.RawScanObservation, savedChainFiles []string, color bool) {
	pal := makePalette(color)

	fmt.Fprintf(w, "%sTarget:%s %s (hostname=%s port=%d duration=%dms)\n",
		pal.bold, pal.reset, st(obs.Target), st(obs.Hostname), obs.Port, obs.DurationMs)

	if d := obs.DNS; d != nil {
		fmt.Fprintf(w, "\n%s--- DNS Security ---%s\n", pal.bold, pal.reset)
		if len(d.CNAMEChain) > 0 {
			fmt.Fprintf(w, "CNAME        %s\n", strings.Join(stSlice(d.CNAMEChain), " -> "))
		}
		if len(d.IPv4) > 0 {
			fmt.Fprintf(w, "A (IPv4)     %s\n", strings.Join(stSlice(d.IPv4), ", "))
		}
		if len(d.IPv6) > 0 {
			fmt.Fprintf(w, "AAAA (IPv6)  %s\n", strings.Join(stSlice(d.IPv6), ", "))
		}
		if len(d.CAA) > 0 {
			var tags []string
			for _, c := range d.CAA {
				tags = append(tags, fmt.Sprintf("%s=%q (flag=%d)", st(c.Tag), st(c.Value), c.Flag))
			}
			fmt.Fprintf(w, "CAA (%s)  %s\n", st(d.CAAMatchedDomain), strings.Join(tags, ", "))
		} else {
			fmt.Fprintf(w, "CAA          none\n")
		}
		if len(d.HTTPS) > 0 {
			for _, h := range d.HTTPS {
				echLabel := "no"
				if h.ECHConfigPresent {
					echLabel = pal.green + "yes" + pal.reset
					if len(h.ECHConfigs) > 0 && h.ECHConfigs[0].PublicName != "" {
						echLabel += fmt.Sprintf(" (public_name=%s kem=0x%04x)", st(h.ECHConfigs[0].PublicName), h.ECHConfigs[0].KEMID)
					}
				}
				fmt.Fprintf(w, "HTTPS RR     prio=%d target=%q alpn=[%s] ech=%s\n",
					h.Priority, st(h.TargetName), strings.Join(stSlice(h.ALPNs), ","), echLabel)
			}
		}
		if len(d.TLSA) > 0 {
			fmt.Fprintf(w, "TLSA (DANE)  %d record(s)\n", len(d.TLSA))
		}
	}

	for _, ep := range obs.Endpoints {
		fmt.Fprintf(w, "\n%s=== Endpoint %s:%d (IPv%d) ===%s\n",
			pal.cyan, ep.IP, ep.Port, ep.IPVersion, pal.reset)

		if wp := ep.WireProbe; wp != nil {
			if !wp.HasTLS {
				fmt.Fprintf(w, "%sNo SSL/TLS listener detected on %s:%d%s\n", pal.red, ep.IP, ep.Port, pal.reset)
			} else {
				var vers []string
				for _, v := range wp.SupportedVersions {
					if v >= model.VersionTLS12 {
						vers = append(vers, pal.green+v.String()+pal.reset)
					} else {
						vers = append(vers, pal.red+v.String()+pal.reset)
					}
				}
				fmt.Fprintf(w, "Protocols        %s\n", strings.Join(vers, ", "))
				fmt.Fprintf(w, "Cipher Ordering  %s\n", colorizeOrdering(pal, wp.CipherOrdering))
				if wp.ALPNSelected != "" {
					fmt.Fprintf(w, "ALPN Selected    %s\n", st(wp.ALPNSelected))
				}

				fmt.Fprintf(w, "\n%s--- Ciphersuites ---%s\n", pal.bold, pal.reset)
				tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "prio\tciphersuite\tprotocols\tpfs\tgroup/dh\tsigalg")
				for _, c := range wp.Ciphers {
					name := c.OpenSSLName
					if name == "" || c.Protocols[len(c.Protocols)-1] == model.VersionTLS13 {
						name = c.IANAName
					}
					var pNames []string
					for _, p := range c.Protocols {
						pNames = append(pNames, p.String())
					}
					grp := c.NegotiatedGroup
					if grp == "" && c.DHE != nil {
						grp = fmt.Sprintf("dh-%d", c.DHE.PrimeBits)
						if c.DHE.KnownGroup != "" {
							grp = c.DHE.KnownGroup
						}
					}
					if grp == "" {
						grp = "-"
					}
					sig := c.ServerSigAlg
					if sig == "" {
						sig = "-"
					}
					fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n",
						c.Priority, name, strings.Join(pNames, ","), c.PFSDescription, grp, sig)
				}
				_ = tw.Flush()

				if len(wp.SupportedGroups) > 0 {
					fmt.Fprintf(w, "\n%s--- Key Exchange Groups & Post-Quantum KEMs (ordering=%s) ---%s\n",
						pal.bold, wp.GroupOrdering, pal.reset)
					gtw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
					fmt.Fprintln(gtw, "prio\tgroup\tcategory\tproto\thrr")
					for _, g := range wp.SupportedGroups {
						label := g.Name
						switch {
						case g.IsPQC && g.Category != "pqc_draft":
							label = pal.green + g.Name + pal.reset
						case g.Category == "pqc_draft":
							label = pal.yellow + g.Name + pal.reset
						}
						fmt.Fprintf(gtw, "%d\t%s\t%s\t%s\t%v\n",
							g.Priority, label, g.Category, g.Protocol.String(), g.HelloRetryNeeded)
					}
					_ = gtw.Flush()
				}

				fmt.Fprintf(w, "\n%s--- Protocol Features & Intolerance ---%s\n", pal.bold, pal.reset)
				fmt.Fprintf(w, "OCSP Stapling: %v | SCT TLS Ext: %v | Secure Renegotiation: %v | Compression: %v\n",
					wp.OCSPStapling, wp.SCTExtensionPresent, wp.Intolerance.SecureRenegotiation, wp.Intolerance.CompressionSupported)
				fmt.Fprintf(w, "Fallback SCSV: %v | >512B ClientHello Intolerant: %v | TLS 1.4 Intolerant: %v | PQC KeyShare Intolerant: %v\n",
					wp.Intolerance.FallbackSCSVSupported,
					wp.Intolerance.LargeClientHello512Intolerant,
					wp.Intolerance.VersionIntolerantTLS14,
					wp.Intolerance.PQKeyShareIntolerant)
			}
		}

		if len(ep.PersonaHandshakes) > 0 {
			fmt.Fprintf(w, "\n%s--- Multi-Persona Handshakes & Certificates ---%s\n", pal.bold, pal.reset)
			for _, ph := range ep.PersonaHandshakes {
				if !ph.Succeeded {
					fmt.Fprintf(w, "[%-10s] skipped/unsupported (%s)\n", ph.Persona, truncateErr(ph.Error))
					continue
				}
				chainShort := ph.ChainSHA256
				if len(chainShort) > 12 {
					chainShort = chainShort[:12]
				}
				leafDesc := ""
				if ls := ph.LeafSummary; ls != nil {
					keyInfo := ls.KeyAlgorithm
					if ls.KeyBits > 0 {
						keyInfo = fmt.Sprintf("%s-%d", ls.KeyAlgorithm, ls.KeyBits)
					}
					cn := ls.SubjectCN
					if cn == "" && len(ls.SANs) > 0 {
						cn = ls.SANs[0]
					}
					leafDesc = fmt.Sprintf("cn=%q issuer=%q key=%s sig=%s valid=%dd",
						st(cn), st(ls.IssuerCN), st(keyInfo), st(ls.SignatureAlg), ls.ValidityDays)
				}
				echNote := ""
				if ph.Persona == "ech" {
					echNote = fmt.Sprintf(" ech_accepted=%v", ph.ECHAccepted)
				}
				fmt.Fprintf(w, "[%-10s] %s %s group=%s alpn=%q chain=%s (%d certs)%s %s\n",
					st(ph.Persona), ph.Version.String(), st(ph.CipherSuiteName), st(ph.NegotiatedGroupName),
					st(ph.ALPN), st(chainShort), ph.ChainLength, echNote, leafDesc)
			}
		}

		if q := ep.QUIC; q != nil && q.Attempted {
			fmt.Fprintf(w, "\n%s--- QUIC / HTTP/3 (UDP:%d) ---%s\n", pal.bold, q.Port, pal.reset)
			if q.Supported {
				fmt.Fprintf(w, "%sSupported:%s version=%s cipher=%s group=%s alpn=%q http3_status=%d\n",
					pal.green, pal.reset, st(q.QUICVersion), st(q.CipherSuiteName), st(q.NegotiatedGroupName), st(q.ALPN), q.HTTP3Status)
			} else {
				fmt.Fprintf(w, "Not supported (%s)\n", truncateErr(q.Error))
			}
		}

		if h := ep.HTTP; h != nil {
			fmt.Fprintf(w, "\n%s--- HTTP & HSTS ---%s\n", pal.bold, pal.reset)
			if h.Port80Attempted {
				if h.Port80Open {
					fmt.Fprintf(w, "HTTP:80      open -> redirects_to_https=%v (first_hop_same_host_https=%v, final=%s)\n",
						h.Port80RedirectsToHTTPS, h.Port80FirstHopSameHostHTTPS, st(h.Port80FinalURL))
				} else {
					fmt.Fprintf(w, "HTTP:80      closed/unreachable\n")
				}
			}
			if h.HTTPSReachable {
				fmt.Fprintf(w, "HTTPS:%-5d  %s status=%d server=%q alt-svc=%q\n",
					ep.Port, st(h.HTTPSProtocol), h.HTTPSStatusCode, st(h.ServerHeader), st(h.AltSvc))
				if h.HSTS.Present {
					fmt.Fprintf(w, "HSTS         %svalid=%v max-age=%d includeSubDomains=%v preload=%v%s (%q)\n",
						pal.green, h.HSTS.ValidSyntax, h.HSTS.MaxAge, h.HSTS.IncludeSubDomains, h.HSTS.Preload, pal.reset, st(h.HSTS.RawHeader))
				} else {
					fmt.Fprintf(w, "HSTS         %snot present%s\n", pal.yellow, pal.reset)
				}
				if h.HPKP.Present {
					fmt.Fprintf(w, "HPKP         %spresent (deprecated)%s report_only=%v pins=%d\n",
						pal.yellow, pal.reset, h.HPKP.ReportOnly, len(h.HPKP.PinsSHA256))
				}
			}
		}
	}

	fmt.Fprintf(w, "\n%sObserved Verbatim Raw Certificate Chains:%s %d unique chain(s)\n",
		pal.bold, pal.reset, len(obs.ObservedRawChains))
	for i, ch := range obs.ObservedRawChains {
		fmt.Fprintf(w, "  #%d sha256=%s source=%s/%s certs=%d wire_bytes=%d pem_bytes=%d\n",
			i+1, ch.ChainSHA256, ch.SourceProtocol.String(), ch.Persona,
			len(ch.CertsDER), len(ch.RawWireCertMsg), len(ch.RawChainPEM))
	}
	if len(obs.ChainAnalyses) > 0 {
		renderChainAnalyses(w, obs.ChainAnalyses, pal)
	}
	if obs.Analysis != nil {
		renderAnalysisBundle(w, obs.Analysis, pal)
	}
	if len(savedChainFiles) > 0 {
		fmt.Fprintf(w, "\nSaved %d raw chain artifact(s) to disk:\n", len(savedChainFiles))
		for _, f := range savedChainFiles {
			fmt.Fprintf(w, "  - %s\n", f)
		}
	}
}

func renderChainAnalyses(w io.Writer, analyses []model.ChainAnalysis, pal palette) {
	for idx, ca := range analyses {
		shortHash := ca.ChainSHA256
		if len(shortHash) > 16 {
			shortHash = shortHash[:16]
		}
		fmt.Fprintf(w, "\n%s--- WebPKI & Browser Trust Analysis (Chain #%d %s) ---%s\n",
			pal.bold, idx+1, shortHash, pal.reset)

		if len(ca.Certificates) > 0 {
			leaf := ca.Certificates[0]
			fmt.Fprintf(w, "Leaf Subject : %s\n", st(leaf.SubjectDN))
			fmt.Fprintf(w, "Leaf Issuer  : %s\n", st(leaf.IssuerDN))
			if len(leaf.SANDNSNames) > 0 {
				sans := leaf.SANDNSNames
				suffix := ""
				if len(sans) > 8 {
					suffix = fmt.Sprintf(" (+%d more)", len(sans)-8)
					sans = sans[:8]
				}
				fmt.Fprintf(w, "SANs         : %s%s\n", strings.Join(stSlice(sans), ", "), suffix)
			}
			fmt.Fprintf(w, "Validity     : %s -> %s (%d days, type=%s)\n",
				leaf.NotBefore.Format("2006-01-02"), leaf.NotAfter.Format("2006-01-02"), leaf.ValidityDays, st(leaf.ValidationType))
			fmt.Fprintf(w, "Key & Sig    : %s (%d bits %s) / %s | pin-sha256=%s\n",
				st(leaf.KeyAlgorithm), leaf.KeyBits, st(leaf.CurveOrParam), st(leaf.SignatureAlgorithm), st(leaf.PinSHA256))
			if leaf.ZLint != nil {
				fmt.Fprintf(w, "ZLint (Leaf) : errors=%d warnings=%d notices=%d\n",
					leaf.ZLint.ErrorsCount, leaf.ZLint.WarningsCount, leaf.ZLint.NoticesCount)
				for _, f := range leaf.ZLint.Findings {
					if f.Status == "error" || f.Status == "fatal" || f.Status == "warn" {
						fmt.Fprintf(w, "  - [%s] %s (%s): %s\n", st(f.Status), st(f.Name), st(f.Source), st(f.Details))
					}
				}
			}
		}

		fmt.Fprintf(w, "Wire Chain   : %d certificate(s)\n", len(ca.Certificates))
		for _, c := range ca.Certificates {
			role := "Leaf"
			if c.PositionInChain > 0 {
				if c.IsSelfSigned {
					role = "Root"
				} else {
					role = "Intermediate"
				}
			}
			fpShort := c.SHA256Fingerprint
			if len(fpShort) > 12 {
				fpShort = fpShort[:12]
			}
			fmt.Fprintf(w, "  [%d] %-12s CN=%q -> Issuer=%q (%s %db, sha256=%s...)\n",
				c.PositionInChain, role, st(c.SubjectCN), st(c.IssuerCN), st(c.KeyAlgorithm), c.KeyBits, st(fpShort))
		}
		for _, anom := range ca.WireOrderAnomalies {
			fmt.Fprintf(w, "  %s! Wire Anomaly:%s %s\n", pal.yellow, pal.reset, st(anom))
		}

		if len(ca.AllSCTs) > 0 {
			fmt.Fprintf(w, "SCTs (%d)     :\n", len(ca.AllSCTs))
			for _, sct := range ca.AllSCTs {
				sigTag := pal.red + "INVALID" + pal.reset
				if sct.SignatureValid {
					sigTag = pal.green + "VALID" + pal.reset
				}
				fmt.Fprintf(w, "  - [%s] %s (%s, state=%s, source=%s, ts=%s)\n",
					sigTag, st(sct.LogDescription), st(sct.LogOperator), st(sct.LogStatus), st(sct.Source), sct.Timestamp.Format("2006-01-02T15:04:05Z"))
			}
		} else {
			fmt.Fprintf(w, "SCTs         : none\n")
		}

		renderVerdictLine(w, "Chrome ", ca.Chrome, pal)
		renderVerdictLine(w, "Firefox", ca.Firefox, pal)
	}
}

func renderVerdictLine(w io.Writer, label string, v model.BrowserTrustVerdict, pal palette) {
	badge := pal.red + "✗ " + string(v.Status) + pal.reset
	if v.Trusted {
		badge = pal.green + "✓ " + string(v.Status) + pal.reset
	}
	extra := fmt.Sprintf("root=%q scts=%d/%d ops=%v sc081_max=%dd",
		st(v.RootSubject), v.ValidSCTCount, v.RequiredSCTCount, stSlice(v.DistinctCTOperators), v.SC081MaxAllowedDays)
	if v.BrowserErrorCode != "" {
		extra += " err=" + st(v.BrowserErrorCode)
	}
	fmt.Fprintf(w, "Trust %-7s: %s (%s)\n", label, badge, extra)
	for _, r := range v.Reasons {
		fmt.Fprintf(w, "  - reason : %s\n", st(r))
	}
	for _, wn := range v.Warnings {
		fmt.Fprintf(w, "  - warning: %s\n", st(wn))
	}
}

func colorizeOrdering(pal palette, ord model.OrderingPreference) string {
	switch ord {
	case model.OrderingServer, model.OrderingConditionalChaCha:
		return pal.green + string(ord) + pal.reset
	case model.OrderingClient:
		return pal.yellow + string(ord) + pal.reset
	default:
		return string(ord)
	}
}

func truncateErr(s string) string {
	clean := st(s)
	if len(clean) > 90 {
		return clean[:87] + "..."
	}
	return clean
}

func renderAnalysisBundle(w io.Writer, b *model.AnalysisBundle, pal palette) {
	gradeColor := pal.green
	switch b.OverallGrade {
	case "B", "C":
		gradeColor = pal.yellow
	case "D", "F", "T", "M":
		gradeColor = pal.red
	}

	fmt.Fprintf(w, "\n%s=== Security & Post-Quantum Readiness Assessment ===%s\n", pal.bold, pal.reset)
	fmt.Fprintf(w, "Overall Grade     : %s%s%s\n", gradeColor, b.OverallGrade, pal.reset)

	pqcBadge := pal.yellow + string(b.PQC.KexStatus) + pal.reset
	if b.PQC.PQCReady {
		pqcBadge = pal.green + string(b.PQC.KexStatus) + pal.reset
	} else if b.PQC.KexStatus == model.PQCKexWeakOrStatic || b.PQC.PQCMiddleboxIntolerant {
		pqcBadge = pal.red + string(b.PQC.KexStatus) + pal.reset
	}
	fmt.Fprintf(w, "PQC KEX Status    : %s (score=%d/100, pp_26_4956=%v, cnsa2=%v, leaf_auth=%s)\n",
		pqcBadge, b.PQC.Score, b.PQC.PP264956Compliant, b.PQC.CNSA2Compliant, b.PQC.AuthStatus)
	if len(b.PQC.SupportedPQCKEMs) > 0 {
		fmt.Fprintf(w, "PQC KEMs          : %s (preferred=%s)\n", strings.Join(b.PQC.SupportedPQCKEMs, ", "), b.PQC.PreferredPQCKEM)
	}

	mozBadge := pal.green + string(b.Mozilla.AchievedLevel) + pal.reset
	if b.Mozilla.AchievedLevel == model.MozillaLevelOld {
		mozBadge = pal.yellow + string(b.Mozilla.AchievedLevel) + pal.reset
	} else if b.Mozilla.AchievedLevel == model.MozillaLevelNonCompliant {
		mozBadge = pal.red + string(b.Mozilla.AchievedLevel) + pal.reset
	}
	fmt.Fprintf(w, "Mozilla TLS Level : %s\n", mozBadge)
	for _, step := range b.Mozilla.OperatorDiff {
		fmt.Fprintf(w, "  -> remediation  : %s\n", step)
	}

	caaNote := "absent"
	if b.HTTPDNS.CAAPresent {
		caaNote = "present"
		if b.HTTPDNS.CAAAuthorizesIssuer != nil {
			caaNote = fmt.Sprintf("present (authorizes %s = %v)", b.HTTPDNS.ObservedIssuerDomain, *b.HTTPDNS.CAAAuthorizesIssuer)
		}
	}
	fmt.Fprintf(w, "Policy Hygiene    : hsts=%s (preload_eligible=%v) | caa=%s | ech=%v/%v | h3=%v\n",
		b.HTTPDNS.HSTSStatus, b.HTTPDNS.HSTSPreloadEligible, caaNote, b.HTTPDNS.ECHAdvertised, b.HTTPDNS.ECHAccepted, b.HTTPDNS.HTTP3Supported)

	if len(b.Findings) > 0 {
		fmt.Fprintf(w, "\n%s--- Findings (%d) ---%s\n", pal.bold, len(b.Findings), pal.reset)
		for _, f := range b.Findings {
			sevCol := pal.cyan
			switch f.Severity {
			case model.SeverityCritical, model.SeverityHigh:
				sevCol = pal.red
			case model.SeverityMedium:
				sevCol = pal.yellow
			case model.SeverityLow:
				sevCol = pal.cyan
			}
			fmt.Fprintf(w, "  [%s%-8s%s] %-32s %s\n", sevCol, strings.ToUpper(string(f.Severity)), pal.reset, f.Code, f.Title)
		}
	}

	if a := b.Assertion; a != nil {
		if a.Passed {
			fmt.Fprintf(w, "\n%sASSERTION [%s]: PASS%s\n", pal.green, a.Profile, pal.reset)
		} else {
			fmt.Fprintf(w, "\n%sASSERTION [%s]: FAIL%s\n", pal.red, a.Profile, pal.reset)
			for _, r := range a.Reasons {
				fmt.Fprintf(w, "  - %s\n", r)
			}
		}
	}
}
