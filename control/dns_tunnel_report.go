// STATUS: DIAMANT VGT SUPREME
package main

import (
	"fmt"
	"strings"
	"time"
)

func (e *XDREngine) reportDnsOverflow(dropped uint64, now time.Time) {
	if e == nil || e.dnsTunnel == nil || e.state == nil {
		return
	}
	if !e.dnsTunnel.ClaimOverflow(now) {
		return
	}
	e.state.AddEvent(Event{Time: now, Severity: "warning", Kind: "xdr.dns_capture_overflow", Source: "kernel",
		Message: fmt.Sprintf("DNS capture dropped %d query observation(s) in the kernel ring; DNS tunnelling visibility is reduced (a drop is a blindspot, not evidence of absence)", dropped)})
}

func (e *XDREngine) recordDnsTunnelIncident(trigger dnsTunnelTrigger, now time.Time) {
	if e == nil || e.state == nil {
		return
	}
	sig := trigger.Signals()
	signalsText := strings.Join(sig.Names(), ",")
	if signalsText == "" {
		return
	}
	domain := trigger.Domain()
	sampleText := dnsBoundedText(strings.Join(trigger.SampleSubs(), ","), 120)
	summary := fmt.Sprintf(
		"DNS tunnelling multi-signal detection for domain %s: %d/%d signals fired [%s] over a 5-minute window (%d queries, %d distinct subdomains, subdomain entropy %.2f bits/char, Zipf distinct ratio %.2f, %d distinct subdomains/hour, TXT/NULL share %.1f%%, long FQDN=%t)",
		domain, sig.Count(), len(dnsSignalNames), signalsText,
		trigger.Queries(), sig.Distinct(), sig.Entropy(),
		sig.ZipfRatio(), sig.HourlyDistinct(),
		sig.TXTShare()*100, sig.FQDNLong())
	summary = dnsBoundedText(summary, dnsEventTextBytes)
	evidenceErr := e.state.RecordEvidence(EvidenceRecord{
		Severity: "high", Kind: "xdr.dns_tunnel", Source: "kernel",
		Message: "DNS tunnelling multi-signal evidence recorded before any response: " + summary,
		Target:  "domain:" + dnsBoundedText(domain, 96), Time: now,
	})
	outcome := "observed only; DNS tunnelling analytics are observe-only and no active response was derived"
	if evidenceErr != nil {
		outcome = "observed only; mandatory evidence commit failed, incident recorded without response: " + evidenceErr.Error()
	}
	node := AttackStoryNode{
		NodeID:     fmt.Sprintf("dnstunnel-%s-%d", dnsBoundedText(domain, 64), now.UnixNano()),
		Timestamp:  now,
		Sensor:     "dns-tunnel",
		Category:   "network",
		EventType:  "DNS_TUNNEL",
		EntityID:   "domain:" + dnsBoundedText(domain, 96),
		Actor:      fmt.Sprintf("pid:%d", trigger.FirstPID()),
		Severity:   "high",
		Confidence: 85,
		CausalEdge: EdgeEgressAttempted,
		EventUUID:  randomID(),
		Metadata: map[string]string{
			"observe_only":        "true",
			"signals":             dnsBoundedText(signalsText, 120),
			"signal_count":        fmt.Sprintf("%d", sig.Count()),
			"query_count":         fmt.Sprintf("%d", trigger.Queries()),
			"distinct_subdomains": fmt.Sprintf("%d", sig.Distinct()),
			"entropy_bits":        fmt.Sprintf("%.4f", sig.Entropy()),
			"zipf_ratio":          fmt.Sprintf("%.4f", sig.ZipfRatio()),
			"subdomains_hour":     fmt.Sprintf("%d", sig.HourlyDistinct()),
			"txt_null_share":      fmt.Sprintf("%.4f", sig.TXTShare()),
			"fqdn_long":           fmt.Sprintf("%t", sig.FQDNLong()),
			"sample_subdomains":   sampleText,
			"process_comm":        dnsBoundedText(trigger.FirstComm(), 16),
			"window_seconds":      fmt.Sprintf("%d", int64(dnsWindowBucketCount*dnsWindowBucketWidth/time.Second)),
			"domain_heuristic":    "last-two-labels",
		},
	}
	node.Digest = node.ComputeNodeDigest()
	incident := XDRIncident{
		ID: randomID(), Time: now, Severity: "high", Score: 100,
		PID: trigger.FirstPID(), UID: trigger.FirstUID(), Process: dnsBoundedText(trigger.FirstComm(), 16),
		RuleIDs: []string{"XDR.DNS_TUNNEL"}, Categories: []string{"network", "c2"},
		Summary: summary, Decision: "alert", Action: "none", Outcome: outcome,
		ExecutionChainID: node.NodeID, AttackStory: []AttackStoryNode{node},
		EvidenceRoot: node.Digest,
	}
	e.appendIncident(incident)
	e.dnsTunnel.RecordIncident()
	e.state.AddEvent(Event{Time: now, Severity: "high", Kind: "xdr.dns_tunnel", Source: "kernel",
		Message: summary + "; " + outcome, Target: "domain:" + dnsBoundedText(domain, 96)})
}

func (e *XDREngine) dnsReportLockedProjection() DNSReport {
	if e == nil || e.dnsTunnel == nil {
		return DNSReport{
			Version:     "v6.3.0-ap6",
			State:       "unavailable",
			Capability:  "missing",
			Observation: "unavailable",
		}
	}
	return e.dnsTunnel.Report()
}
