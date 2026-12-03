package analyzer

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jvehent/netsec-observatory/internal/model"
)

const ctAuditorVersion = 1

func runCTAuditor(obs *model.RawScanObservation) (model.CTAuditSummary, []model.AnalysisFinding) {
	var rep model.CTAuditSummary
	var findings []model.AnalysisFinding

	if obs == nil || len(obs.ChainAnalyses) == 0 {
		return rep, findings
	}

	rep.CTCompliantAllChains = true
	channelSet := make(map[string]bool)
	opSet := make(map[string]bool)
	usableOrQualifiedValid := 0

	for _, ca := range obs.ChainAnalyses {
		isNoSNI := ca.Persona == "no-sni" && len(obs.ChainAnalyses) > 1
		if !isNoSNI && !ca.Chrome.CTCompliant {
			rep.CTCompliantAllChains = false
		}
		for _, sct := range ca.AllSCTs {
			rep.TotalSCTCount++
			if sct.Source != "" && !channelSet[sct.Source] {
				channelSet[sct.Source] = true
				rep.DeliveryChannels = append(rep.DeliveryChannels, sct.Source)
			}
			if sct.LogStatus == "unknown_log" {
				rep.UnknownLogCount++
			}
			if sct.SignatureValid {
				rep.ValidSCTCount++
				if sct.LogOperator != "" && !opSet[sct.LogOperator] {
					opSet[sct.LogOperator] = true
					rep.DistinctOperators = append(rep.DistinctOperators, sct.LogOperator)
				}
				if sct.LogStatus == "usable" || sct.LogStatus == "qualified" {
					usableOrQualifiedValid++
				}
			}
		}
	}

	slices.Sort(rep.DeliveryChannels)
	slices.Sort(rep.DistinctOperators)

	if rep.ValidSCTCount > 0 && usableOrQualifiedValid == 0 {
		rep.ReliesOnRetiredOrReadonly = true
	}
	if rep.ValidSCTCount > 0 && len(rep.DistinctOperators) == 1 {
		rep.SingleOperatorRisk = true
	}

	if !rep.CTCompliantAllChains {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "ct_auditor",
			AnalyzerVersion: ctAuditorVersion,
			Severity:        model.SeverityHigh,
			Code:            "CT_POLICY_NON_COMPLIANT",
			Title:           "Certificate Transparency policy failure",
			Summary:         fmt.Sprintf("Valid SCTs=%d across %d distinct CT log operator(s); fails Chrome CT diversity/count policy.", rep.ValidSCTCount, len(rep.DistinctOperators)),
			Remediation:     "Obtain certificates with embedded SCTs from >=2 distinct qualified/usable CT log operators (or deliver supplemental SCTs via OCSP stapling / TLS extension).",
		})
	} else if rep.SingleOperatorRisk {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "ct_auditor",
			AnalyzerVersion: ctAuditorVersion,
			Severity:        model.SeverityMedium,
			Code:            "CT_SINGLE_OPERATOR_CONCENTRATION",
			Title:           "All verified SCTs originate from a single CT log operator",
			Summary:         fmt.Sprintf("Verified SCTs rely solely on operator %s.", strings.Join(rep.DistinctOperators, ", ")),
			Remediation:     "Ensure the CA embeds SCTs from at least two independent CT log operators.",
		})
	}

	if rep.ReliesOnRetiredOrReadonly {
		findings = append(findings, model.AnalysisFinding{
			Analyzer:        "ct_auditor",
			AnalyzerVersion: ctAuditorVersion,
			Severity:        model.SeverityMedium,
			Code:            "CT_RETIRED_LOG_DEPENDENCY",
			Title:           "All verified SCTs come from retired or read-only CT logs",
			Summary:         "No SCT from a currently usable/qualified CT log was observed.",
			Remediation:     "Renew subscriber certificate to embed SCTs from active RFC 6962 / Static CT logs.",
		})
	}

	return rep, findings
}
