// STATUS: DIAMANT VGT SUPREME
package main

import (
	"fmt"
	"time"
)

func (e *XDREngine) recordLowSlowHit(hit lowSlowHit, now time.Time) {
	if e == nil || e.state == nil || hit.PID <= 0 {
		return
	}
	summary := fmt.Sprintf(
		"Low-and-slow credential/honey read pattern: pid=%d uid=%d comm=%s opens=%d patterns=%d small_loopback_beacons=%d",
		hit.PID, hit.UID, hit.Comm, hit.Opens, hit.Patterns, hit.Flows,
	)
	outcome := "repeated staged credential/honey opens observed; kernel low-slow egress taint armed (120s)"
	if hit.Flows > 0 {
		outcome = "repeated staged credential/honey opens followed by small loopback beacons; kernel low-slow egress taint armed (120s)"
	}
	node := AttackStoryNode{
		NodeID:     fmt.Sprintf("low-slow-%d-%d", hit.PID, now.UnixNano()),
		Timestamp:  now,
		Sensor:     "kernel-probe",
		Category:   "credential",
		EventType:  "LOW_SLOW_BEACON",
		EntityID:   fmt.Sprintf("pid:%d", hit.PID),
		Actor:      fmt.Sprintf("uid:%d", hit.UID),
		Severity:   "critical",
		Confidence: 90,
		CausalEdge: EdgePrivilegeEscalated,
		EventUUID:  randomID(),
		Metadata: map[string]string{
			"comm":     hit.Comm,
			"opens":    fmt.Sprintf("%d", hit.Opens),
			"patterns": fmt.Sprintf("%d", hit.Patterns),
			"flows":    fmt.Sprintf("%d", hit.Flows),
		},
	}
	node.Digest = node.ComputeNodeDigest()
	_ = e.state.RecordEvidence(EvidenceRecord{
		Severity: "critical", Kind: lowSlowEventKind, Source: "kernel",
		Message: summary, Target: fmt.Sprintf("pid:%d", hit.PID), Time: now,
	})
	e.appendIncident(XDRIncident{
		ID: randomID(), Time: now, Severity: "critical", Score: 150,
		PID: hit.PID, UID: hit.UID, Process: hit.Comm,
		RuleIDs: []string{lowSlowRuleID}, Categories: []string{"credential", "network", "exfiltration"},
		Summary: summary, Decision: "alert", Action: "egress-drop", Outcome: outcome,
		ExecutionChainID: node.NodeID, AttackStory: []AttackStoryNode{node}, EvidenceRoot: node.Digest,
	})
	e.state.AddEvent(Event{
		Time: now, Severity: "critical", Kind: lowSlowEventKind, Source: "kernel",
		Message: summary + "; " + outcome, Target: fmt.Sprintf("pid:%d", hit.PID),
	})
}
