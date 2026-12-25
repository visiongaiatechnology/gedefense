// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func (e *TLSSecurityEngine) InspectHandshakeDetailed(clientIP string, payload []byte, now time.Time) (TLSClientHelloSummary, []L7Finding) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	summary, err := ParseClientHello(payload)
	if err != nil {
		return summary, []L7Finding{{
			RuleID: "TLS.CLIENTHELLO.MALFORMED", Category: "protocol_anomaly", Severity: "medium",
			Score: 45, Confidence: 95, Location: "tls.client_hello", Summary: "Malformed or truncated TLS ClientHello: " + err.Error(),
		}}
	}
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return summary, []L7Finding{{
			RuleID: "TLS.CLIENT_IP.INVALID", Category: "telemetry_integrity", Severity: "medium",
			Score: 40, Confidence: 100, Location: "tls.client_ip", Summary: "TLS telemetry supplied an invalid client IP",
		}}
	}
	clientIP = ip.String()

	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.ensureBehaviorLocked(clientIP, now)
	if now.Sub(state.LastReset) > tlsBehaviorWindow {
		state.Handshakes = 0
		state.Requests = 0
		state.LastReset = now
	}
	state.Handshakes++
	state.LastTLS = now
	state.LastSNI = summary.SNI
	state.LastJA3 = summary.JA3Hash

	findings := make([]L7Finding, 0, 5)
	if sig, ok := e.maliciousJA3[summary.JA3Hash]; ok {
		summary.MaliciousThreat = sig.Name
		severity := sig.Severity
		if severity == "" {
			severity = "critical"
		}
		findings = append(findings, L7Finding{
			RuleID: "TLS.JA3.MALICIOUS", Category: "threat_signature", Severity: severity,
			Score: 150, Confidence: 100, Location: "tls.client_hello.ja3", FingerprintType: "ja3", Fingerprint: summary.JA3Hash,
			Summary: fmt.Sprintf("Local TLS fingerprint set matched %s (%s)", sig.Name, summary.JA3Hash),
		})
	}
	if e.antiSpoof {
		if profile, ok := e.profiles[summary.JA3Hash]; ok {
			missingALPN := profile.RequireALPN && !summary.HasALPN
			missingGREASE := profile.RequireGREASE && !summary.HasGREASE
			if missingALPN || missingGREASE {
				summary.StructuralSpoof = true
				findings = append(findings, L7Finding{
					RuleID: "TLS.JA3.STRUCTURAL_SPOOF", Category: "evasion_detection", Severity: "high",
					Score: 90, Confidence: 90, Location: "tls.client_hello.extensions", FingerprintType: "ja3", Fingerprint: summary.JA3Hash,
					Summary: fmt.Sprintf("TLS fingerprint profile %s is structurally inconsistent with its required extensions", profile.Name),
				})
			}
		}
	}
	sniViolation := false
	if summary.SNI == "" {
		sniViolation = true
		findings = append(findings, L7Finding{
			RuleID: "TLS.SNI.MISSING", Category: "protocol_anomaly", Severity: "low",
			Score: 25, Confidence: 100, Location: "tls.client_hello.sni", Summary: "TLS ClientHello did not contain SNI",
		})
	} else if summary.DirectIPInSNI {
		sniViolation = true
		findings = append(findings, L7Finding{
			RuleID: "TLS.SNI.INVALID", Category: "protocol_anomaly", Severity: "medium",
			Score: 60, Confidence: 95, Location: "tls.client_hello.sni", Summary: fmt.Sprintf("IP literal presented in TLS SNI: %s", summary.SNI),
		})
	} else if len(e.allowedDomains) == 0 {
		// No server scope is configured: naming the SNI foreign would be as wrong
		// as silently allowing it. The explicit degraded finding makes the missing
		// policy visible without escalating a default installation into findings
		// that can authorise blocks (FIND-022).
		findings = append(findings, L7Finding{
			RuleID: "TLS.SNI.ALLOWLIST_UNCONFIGURED", Category: "configuration", Severity: "low",
			Score: 20, Confidence: 100, Location: "tls.client_hello.sni",
			Summary: "TLS SNI allowlist is " + tlsPolicyUnconfiguredState +
				": the requested domain cannot be validated against a configured server scope",
		})
	} else if !allowedTLSHostname(e.allowedDomains, summary.SNI) {
		sniViolation = true
		findings = append(findings, L7Finding{
			RuleID: "TLS.SNI.FOREIGN", Category: "domain_spoofing", Severity: "high",
			Score: 85, Confidence: 95, Location: "tls.client_hello.sni", Summary: fmt.Sprintf("SNI requested domain outside configured server scope: %s", summary.SNI),
		})
	}
	if now.Sub(state.SNIWindowStart) > tlsSNIStrikeWindow {
		state.SNIViolations = 0
		state.SNIWindowStart = now
	}
	if sniViolation {
		state.SNIViolations++
		if state.SNIViolations >= e.sniStrikeThreshold && (state.LastSNIStrikeAt.IsZero() || now.Sub(state.LastSNIStrikeAt) >= tlsSNIStrikeWindow) {
			state.LastSNIStrikeAt = now
			findings = append(findings, L7Finding{
				RuleID: "TLS.SNI.REPEATED_INVALID", Category: "protocol_anomaly", Severity: "high",
				Score: 100, Confidence: 95, Location: "tls.client_hello.sni",
				Summary: fmt.Sprintf("Client generated %d invalid, missing, or out-of-scope SNI values within %s", state.SNIViolations, tlsSNIStrikeWindow),
			})
		}
	}
	handshakeFlood := state.Handshakes > e.floodThreshold && (state.Requests == 0 || state.Handshakes > (state.Requests*4)+e.floodThreshold)
	if handshakeFlood && (state.LastFloodAt.IsZero() || now.Sub(state.LastFloodAt) >= tlsBehaviorWindow) {
		state.LastFloodAt = now
		findings = append(findings, L7Finding{
			RuleID: "TLS.HANDSHAKE.FLOOD", Category: "resource_exhaustion", Severity: "high",
			Score: 95, Confidence: 90, Location: "tls.handshake_ratio",
			Summary: fmt.Sprintf("Client generated %d TLS handshakes versus %d correlated HTTP requests in %s", state.Handshakes, state.Requests, tlsBehaviorWindow),
		})
	}
	return summary, findings
}

func (e *TLSSecurityEngine) InspectHandshake(clientIP string, payload []byte, now time.Time) []L7Finding {
	_, findings := e.InspectHandshakeDetailed(clientIP, payload, now)
	return findings
}

// RecordHTTPRequest preserves the original Auto-Punisher-style accounting API.
// Rich Host/SNI correlation is performed by RecordHTTPRequestForHost.
func (e *TLSSecurityEngine) RecordHTTPRequest(clientIP string) {
	_ = e.RecordHTTPRequestForHost(clientIP, "", time.Now().UTC())
}

// RecordHTTPRequestForHost correlates application traffic with the most recent
// TLS ClientHello from the same source. It never authorizes process response.
func (e *TLSSecurityEngine) RecordHTTPRequestForHost(clientIP, host string, now time.Time) []L7Finding {
	if e == nil {
		return nil
	}
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return nil
	}
	clientIP = ip.String()
	host = config.NormalizeTLSHostname(host)
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.ensureBehaviorLocked(clientIP, now)
	if now.Sub(state.LastReset) > tlsBehaviorWindow {
		state.Handshakes = 0
		state.Requests = 0
		state.LastReset = now
	}
	state.Requests++
	if host == "" || state.LastSNI == "" || now.Sub(state.LastTLS) > tlsHostCorrelationWindow {
		return nil
	}
	if state.LastSNI == host {
		return nil
	}
	if len(e.allowedDomains) == 0 {
		// A missing server scope is a published degraded policy state, not a
		// license to report (or to suppress silently) a host mismatch. No
		// accusation is derived from a policy that was never configured; the
		// operator sees UNCONFIGURED_DEGRADED in the TLS status beside it.
		return nil
	}
	if allowedTLSHostname(e.allowedDomains, state.LastSNI) && allowedTLSHostname(e.allowedDomains, host) {
		return nil
	}
	return []L7Finding{{
		RuleID: "TLS.HOST_MISMATCH", Category: "domain_spoofing", Severity: "medium",
		Score: 60, Confidence: 80, Location: "http.host", FingerprintType: "ja3", Fingerprint: state.LastJA3,
		Summary: fmt.Sprintf("HTTP Host %s did not match recent TLS SNI %s for the same source", host, state.LastSNI),
	}}
}

// SnapshotBehavior returns a bounded diagnostic view sorted by recent activity.
func (e *TLSSecurityEngine) SnapshotBehavior(limit int) []TLSBehaviorState {
	if e == nil {
		return nil
	}
	if limit <= 0 || limit > 256 {
		limit = 64
	}
	e.mu.RLock()
	out := make([]TLSBehaviorState, 0, MinInt(limit, len(e.behavior)))
	for _, state := range e.behavior {
		out = append(out, *state)
	}
	e.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// l7SelfTestEvidenceWindow bounds how long a passing self-test speaks for the path.
//
// The measurement is authoritative while it is recent: it drove a real request through
// the listener and confirmed the engine's own counter moved. It must not speak forever,
// or a path that broke an hour after the test would still be reported as verified.
const l7SelfTestEvidenceWindow = 15 * time.Minute

// InlinePathVerifiedBySelfTest reports whether a recent self-test measured this path
// working. It is the second opinion to InlineHealthy, which is only ever inferred from
// events and can therefore be stale in either direction.
func InlinePathVerifiedBySelfTest(status state.L7Status, now time.Time) bool {
	if status.SelfTestOutcome != "PASS" || status.SelfTestAt == nil {
		return false
	}
	age := now.Sub(*status.SelfTestAt)
	if age < 0 {
		// A clock that moved backwards is not evidence of anything.
		return false
	}
	return age <= l7SelfTestEvidenceWindow
}

// EvaluateL7Coverage distinguishes service health from verified traffic path.
func EvaluateL7Coverage(status state.L7Status, uptimeSeconds int64) string {
	if !status.Enabled {
		return "DISABLED"
	}
	if !status.Healthy {
		return "OFFLINE"
	}
	if status.InlineEnabled && !status.InlineHealthy {
		// The flag is cleared but the path was measured working more recently than the
		// event that cleared it. The measurement wins: it is a direct observation, the
		// flag is an inference, and reporting a verified path as degraded is what made a
		// passing self-test contradict the coverage on the same screen.
		if !InlinePathVerifiedBySelfTest(status, time.Now().UTC()) {
			return "INLINE_DEGRADED"
		}
	}
	httpTraffic := status.RequestsTotal + status.InlineRequestsTotal
	traffic := httpTraffic + status.TLSHandshakesTotal
	// Nothing is wired into the engine: no inline listener, and not one request has
	// ever arrived. That is a deliberate or not-yet-finished deployment, and it is a
	// different fact from "something is attached and silent". Reporting the first as
	// NO_TRAFFIC_WARNING is what made an intentionally idle engine degrade the whole
	// platform.
	if !status.InlineEnabled && httpTraffic == 0 && status.TLSHandshakesTotal == 0 {
		return "READY_NOT_ATTACHED"
	}
	// TLS telemetry is only absent if it was required. Reporting TLS_NOT_IN_PATH for
	// a host that never intended to feed ClientHellos made a deliberate configuration
	// look like a broken path - the same mistake as treating an idle engine as a
	// mandatory sensor. CoverageRequired carries the decision; a host that wants TLS
	// visibility sets it, and only then is silence a finding.
	if status.TLSEnabled && status.CoverageRequired && uptimeSeconds > 300 && httpTraffic > 0 && status.TLSHandshakesTotal == 0 {
		return "TLS_NOT_IN_PATH"
	}
	if traffic == 0 && uptimeSeconds > 300 {
		return "NO_TRAFFIC_WARNING"
	}
	if traffic > 0 {
		return "TRAFFIC_ACTIVE"
	}
	return "HEALTHY_AWAITING_TRAFFIC"
}
