// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K3a pins: the XDR context is a no-op with a nil sink or an unknown
// rule, aggregates the batch projection with the historical 8-rule/8-target cap
// and keeps the five-minute per-rule-fingerprint dedupe.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

type recordingXDRSink struct {
	ingestCalls int
	incidents   []state.XDRIncident
	events      []state.Event
}

func (s *recordingXDRSink) IngestKineticAttackNode(_ time.Time, _, _, _ string, node state.AttackStoryNode) ([]state.AttackStoryNode, string, string, bool) {
	s.ingestCalls++
	return []state.AttackStoryNode{node}, "evidence-root", "chain-id", true
}

func (s *recordingXDRSink) AppendXDRIncident(incident state.XDRIncident) {
	s.incidents = append(s.incidents, incident)
}

func (s *recordingXDRSink) AddXDRKineticEvent(event state.Event) {
	s.events = append(s.events, event)
}

func TestXDRContextNilSinkAndUnknownRuleAreNoops(t *testing.T) {
	var nilContext *XDRContext
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	nilContext.RecordBlockContext(KineticEvent{RuleID: "NET.INGRESS.PORT_SCAN"}, contracts.PolicyBlock{Target: "203.0.113.7"}, now)
	nilContext.RecordBlockBatchContext([]XDRBatchBlock{{RuleID: "NET.INGRESS.PORT_SCAN", Target: "203.0.113.7"}}, now)

	ctx := NewXDRContext(nil)
	ctx.RecordBlockContext(KineticEvent{RuleID: "NET.INGRESS.PORT_SCAN"}, contracts.PolicyBlock{Target: "203.0.113.7"}, now)
	ctx.RecordBlockBatchContext([]XDRBatchBlock{{RuleID: "NET.INGRESS.PORT_SCAN", Target: "203.0.113.7"}}, now)

	sink := &recordingXDRSink{}
	known := NewXDRContext(sink)
	// An unmapped rule must return before touching the socket tables or the sink.
	known.RecordBlockContext(KineticEvent{RuleID: "NET.INGRESS.UNMAPPED"}, contracts.PolicyBlock{Target: "203.0.113.7"}, now)
	if sink.ingestCalls != 0 || len(sink.incidents) != 0 || len(sink.events) != 0 {
		t.Fatalf("unknown rule reached the sink: ingest=%d incidents=%d events=%d", sink.ingestCalls, len(sink.incidents), len(sink.events))
	}
}

func TestXDRContextBatchAggregatesCapsAndDedupes(t *testing.T) {
	sink := &recordingXDRSink{}
	ctx := NewXDRContext(sink)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	blocks := []XDRBatchBlock{
		{RuleID: "NET.INGRESS.SYN_FLOOD", Target: "203.0.113.10"},
		{RuleID: "NET.INGRESS.SYN_FLOOD", Target: "203.0.113.10"},
		{RuleID: "NET.INGRESS.PORT_SCAN", Target: "203.0.113.11"},
	}
	ctx.RecordBlockBatchContext(blocks, now)
	if len(sink.incidents) != 1 || len(sink.events) != 1 {
		t.Fatalf("batch produced incidents=%d events=%d, want 1/1", len(sink.incidents), len(sink.events))
	}
	incident := sink.incidents[0]
	if incident.ID == "" || incident.Severity != "high" || incident.Score != 85 ||
		incident.Decision != "block" || incident.Action != "contain" {
		t.Fatalf("unexpected batch incident: %+v", incident)
	}
	if strings.Join(incident.RuleIDs, ",") != "NET.INGRESS.PORT_SCAN,NET.INGRESS.SYN_FLOOD" {
		t.Fatalf("batch rule set = %v, want sorted unique rules", incident.RuleIDs)
	}
	if !strings.Contains(incident.Summary, "count=3") || !strings.Contains(incident.Summary, "targets=203.0.113.10,203.0.113.11") {
		t.Fatalf("batch summary missing scope: %q", incident.Summary)
	}
	if !strings.Contains(incident.Summary, "T1499.002/TA0040") {
		t.Fatalf("batch summary missing first known MITRE mapping: %q", incident.Summary)
	}
	if sink.events[0].Kind != "xdr.kinetic_block" || sink.events[0].Target != "batch" || sink.events[0].Source != "kinetic" {
		t.Fatalf("unexpected batch event: %+v", sink.events[0])
	}

	// Same rule set inside the five-minute window is deduped.
	ctx.RecordBlockBatchContext(blocks, now.Add(time.Minute))
	if len(sink.incidents) != 1 || len(sink.events) != 1 {
		t.Fatalf("dedupe failed: incidents=%d events=%d", len(sink.incidents), len(sink.events))
	}
	// After the window a fresh aggregated incident is allowed again.
	ctx.RecordBlockBatchContext(blocks, now.Add(6*time.Minute))
	if len(sink.incidents) != 2 || len(sink.events) != 2 {
		t.Fatalf("post-window batch not recorded: incidents=%d events=%d", len(sink.incidents), len(sink.events))
	}

	// The projection is bounded to eight rules and eight targets.
	many := make([]XDRBatchBlock, 0, 12)
	for i := 0; i < 12; i++ {
		many = append(many, XDRBatchBlock{RuleID: "NET.INGRESS.PORT_SCAN", Target: fmt.Sprintf("198.51.100.%d", i+1)})
	}
	sink2 := &recordingXDRSink{}
	ctx2 := NewXDRContext(sink2)
	ctx2.RecordBlockBatchContext(many, now)
	if len(sink2.incidents) != 1 {
		t.Fatalf("bounded batch produced %d incidents, want 1", len(sink2.incidents))
	}
	summary := sink2.incidents[0].Summary
	if !strings.Contains(summary, "count=12") {
		t.Fatalf("bounded batch lost the total count: %q", summary)
	}
	if got := strings.Count(strings.Split(strings.Split(summary, "targets=")[1], ";")[0], ",") + 1; got != 8 {
		t.Fatalf("bounded batch named %d targets, want 8: %q", got, summary)
	}
}
