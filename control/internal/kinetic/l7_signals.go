// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package kinetic

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// IngestTLSFindings correlates L7/TLS findings with recent ingress state and
// live threat intelligence. TLS findings may suggest network containment, but
// they can never authorize host-process termination.
func (e *KineticEngine) IngestTLSFindings(clientIP string, summary TLSHelloSummary, findings []SignalFinding, now time.Time) []KineticEvent {
	if e == nil || len(findings) == 0 {
		return nil
	}
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return nil
	}
	clientIP = ip.String()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	allowlisted := e.isAllowlistedLocked(ip)
	_, subnet, _ := SubnetKeys(ip)
	bucket := e.ipBuckets[clientIP]
	recentIngress := bucket != nil && now.Sub(bucket.LastSeen) <= time.Minute && bucket.Score >= 65
	feedBlock := e.threatBlock != nil && e.threatBlock.ContainsString(clientIP)
	feedCorrelate := e.threatCorrelate != nil && e.threatCorrelate.ContainsString(clientIP)

	generated := make([]KineticEvent, 0, len(findings))
	for _, finding := range findings {
		def, known := e.rules.Get(finding.RuleID)
		if !known || def.Layer != LayerApplicationL7 {
			continue
		}
		score := finding.Score
		if score <= 0 {
			score = def.DefaultScore
		}
		metadata := map[string]interface{}{
			"l7_finding":  true,
			"l7_location": finding.Location,
		}
		if finding.EvidenceSHA256 != "" {
			metadata["evidence_sha256"] = finding.EvidenceSHA256
		}
		if finding.FingerprintType != "" && finding.Fingerprint != "" {
			metadata["fingerprint_type"] = finding.FingerprintType
			metadata["fingerprint"] = finding.Fingerprint
		}
		if recentIngress {
			score += 15
			metadata["recent_ingress_correlation"] = true
		}
		if feedCorrelate {
			score += 10
			metadata["feed_correlate_match"] = true
		}
		if feedBlock {
			score += 20
			metadata["feed_block_match"] = true
		}
		if score > 180 {
			score = 180
		}
		action := e.resolveAction(finding.RuleID)
		if allowlisted {
			action = "warn"
			metadata["suppressed_by_management_allowlist"] = true
		}
		confidence := float64(finding.Confidence) / 100.0
		if confidence <= 0 || confidence > 1 {
			confidence = 0.8
		}
		if (recentIngress || feedBlock || feedCorrelate) && confidence < 0.99 {
			confidence += 0.04
			if confidence > 0.99 {
				confidence = 0.99
			}
		}

		event := KineticEvent{
			ID:             GenerateEventID(),
			Time:           now,
			Layer:          LayerApplicationL7,
			Sensor:         "l7_tls_parser",
			RuleID:         finding.RuleID,
			Category:       def.Category,
			Severity:       def.Severity,
			Score:          score,
			Confidence:     confidence,
			SourceIP:       clientIP,
			Protocol:       "tls",
			Domain:         summary.SNI,
			JA3Fingerprint: summary.JA3Hash,
			Subnet:         subnet,
			Action:         action,
			Decision:       finding.Summary,
			Metadata:       metadata,
		}
		event.ComputeFingerprint()
		e.eventQueue.Push(event)
		e.l7StrikesTotal++
		generated = append(generated, event)
		if e.state != nil {
			e.state.AddEvent(state.Event{
				ID: event.ID, Time: event.Time, Severity: event.Severity, Kind: "kinetic.l7_signal",
				Source: event.Sensor, Message: fmt.Sprintf("[%s] %s (IP: %s)", event.RuleID, event.Decision, event.SourceIP), Target: event.SourceIP,
			})
		}
	}
	e.syncTelemetryStateLocked()
	return generated
}

const (
	l7HTTPBlockWindow            = 5 * time.Minute
	l7HTTPRepeatedBlockThreshold = 5
	l7HTTPBlockMaxWindowSamples  = 32
)

// IngestL7HTTPBlock correlates enforced HTTP L7 WAF blocks with Kinetic
// telemetry and escalates repeat offenders across the bounded sliding window
// (BUG-02 / v6.4.5). Management allowlist entries remain strictly immune.
func (e *KineticEngine) IngestL7HTTPBlock(clientIP, method, path string, score int, findings []SignalFinding, now time.Time) []KineticEvent {
	if e == nil || !e.cfg.Enabled {
		return nil
	}
	ip := net.ParseIP(strings.TrimSpace(clientIP))
	if ip == nil {
		return nil
	}
	clientIP = ip.String()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.l7BlockWindows == nil {
		e.l7BlockWindows = make(map[string][]time.Time)
	}
	existing := e.l7BlockWindows[clientIP]
	kept := make([]time.Time, 0, len(existing)+1)
	for _, ts := range existing {
		if now.Sub(ts) <= l7HTTPBlockWindow {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	if len(kept) > l7HTTPBlockMaxWindowSamples {
		kept = kept[len(kept)-l7HTTPBlockMaxWindowSamples:]
	}
	if _, alreadyTracked := e.l7BlockWindows[clientIP]; !alreadyTracked && len(e.l7BlockWindows) >= e.cfg.MaxTrackingIPs {
		for k, stamps := range e.l7BlockWindows {
			if len(stamps) == 0 || now.Sub(stamps[len(stamps)-1]) > l7HTTPBlockWindow {
				delete(e.l7BlockWindows, k)
				break
			}
		}
		if len(e.l7BlockWindows) >= e.cfg.MaxTrackingIPs {
			for k := range e.l7BlockWindows {
				delete(e.l7BlockWindows, k)
				break
			}
		}
	}
	e.l7BlockWindows[clientIP] = kept
	recentCount := len(kept)

	ruleID := "L7.HTTP.WAF_BLOCK"
	if recentCount >= l7HTTPRepeatedBlockThreshold {
		ruleID = "L7.HTTP.REPEATED_BLOCK"
	}
	def, known := e.rules.Get(ruleID)
	if !known {
		return nil
	}

	allowlisted := e.isAllowlistedLocked(ip)
	_, subnet, _ := SubnetKeys(ip)
	bucket := e.ipBuckets[clientIP]
	recentIngress := bucket != nil && now.Sub(bucket.LastSeen) <= time.Minute && bucket.Score >= 65
	feedBlock := e.threatBlock != nil && e.threatBlock.ContainsString(clientIP)
	feedCorrelate := e.threatCorrelate != nil && e.threatCorrelate.ContainsString(clientIP)

	effScore := score
	if effScore < def.DefaultScore {
		effScore = def.DefaultScore
	}
	if recentIngress {
		effScore += 15
	}
	if feedCorrelate {
		effScore += 10
	}
	if feedBlock {
		effScore += 20
	}
	if effScore > 180 {
		effScore = 180
	}

	action := e.resolveAction(ruleID)
	metadata := map[string]interface{}{
		"l7_http_block":       true,
		"l7_recent_blocks_5m": recentCount,
		"http_method":         method,
		"http_path":           truncateL7Path(path, 160),
	}
	if len(findings) > 0 {
		metadata["l7_primary_rule"] = findings[0].RuleID
		metadata["l7_findings_count"] = len(findings)
	}
	if recentIngress {
		metadata["recent_ingress_correlation"] = true
	}
	if feedCorrelate {
		metadata["feed_correlate_match"] = true
	}
	if feedBlock {
		metadata["feed_block_match"] = true
	}
	if allowlisted {
		action = "warn"
		metadata["suppressed_by_management_allowlist"] = true
	}

	decisionText := fmt.Sprintf("HTTP L7 WAF blocked %s %s (%d block(s) in 5m)", method, truncateL7Path(path, 80), recentCount)
	event := KineticEvent{
		ID:         GenerateEventID(),
		Time:       now,
		Layer:      LayerApplicationL7,
		Sensor:     "l7_http_waf",
		RuleID:     ruleID,
		Category:   def.Category,
		Severity:   def.Severity,
		Score:      effScore,
		Confidence: 0.95,
		SourceIP:   clientIP,
		Protocol:   "http",
		Subnet:     subnet,
		Action:     action,
		Decision:   decisionText,
		Metadata:   metadata,
	}
	event.ComputeFingerprint()
	e.eventQueue.Push(event)
	e.l7StrikesTotal++
	if e.state != nil {
		e.state.AddEvent(state.Event{
			ID: event.ID, Time: event.Time, Severity: event.Severity, Kind: "kinetic.l7_signal",
			Source: event.Sensor, Message: fmt.Sprintf("[%s] %s (IP: %s)", event.RuleID, event.Decision, event.SourceIP), Target: event.SourceIP,
		})
	}
	e.syncTelemetryStateLocked()
	return []KineticEvent{event}
}

func truncateL7Path(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
