// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K3a: kinetic-to-XDR context correlator moved 1:1 from
// control/kinetic_xdr_context.go (:231-399).
//
// M5.2: An XDP ingress block was only an event: [IP, rule, action]. The defender
// could not see *what local service* the blocked source was probing, and the
// incident story had no lineage, no MITRE mapping and no chain node - the
// benchmark context score for these detections stayed at 1/3.
//
// This file resolves the local destination port(s) and service(s) of the blocked
// source from /proc/net/tcp* (and the UDP twins), maps the kinetic rule to a
// MITRE ATT&CK technique and records a bounded AttackStoryNode inside the
// existing XDR correlator. It never changes enforcement: the kernel block
// already happened. The XDR correlator, incident append and state event ring
// stay in the root behind XDRContextSink.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// xdrEdgeRootCause mirrors the root xdr_dag.go EdgeRootCause constant; the
// value is part of the existing incident metadata contract and must not drift.
const xdrEdgeRootCause = "ROOT_CAUSE"

// XDRContext correlates applied Kinetic blocks to bounded XDR attack-story
// nodes and incidents. mu/seen only guard the per-rule dedupe map and are never
// held across /proc/net reads or XDR sink calls.
type XDRContext struct {
	mu   sync.Mutex
	seen map[string]time.Time
	sink XDRContextSink
}

// NewXDRContext constructs the read-only XDR context correlator. A nil sink is
// accepted and makes every record call a no-op (the root only wires it when an
// XDREngine exists and never stores a typed nil in the interface).
func NewXDRContext(sink XDRContextSink) *XDRContext {
	return &XDRContext{sink: sink}
}

// RecordBlockContext records the XDR incident + attack-story node for one
// applied kinetic block. It is deliberately an observation path: no new
// enforcement, no response.
func (c *XDRContext) RecordBlockContext(event KineticEvent, entry contracts.PolicyBlock, now time.Time) {
	if c == nil || c.sink == nil {
		return
	}
	technique, tactic, techniqueName, known := kineticBlockedRuleTTP(event.RuleID)
	if !known {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Bounded correlation window: one incident/story node per rule+target. A
	// sustained scan keeps producing block events; they must not become an
	// incident flood, and the pattern is already captured once.
	fingerprint := "kinetic-xdr:" + event.RuleID + ":" + entry.Target
	c.mu.Lock()
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
	}
	if until, exists := c.seen[fingerprint]; exists && now.Before(until) {
		c.mu.Unlock()
		return
	}
	c.seen[fingerprint] = now.Add(5 * time.Minute)
	if len(c.seen) > 4096 {
		for key, until := range c.seen {
			if !until.After(now) {
				delete(c.seen, key)
			}
		}
		for key := range c.seen {
			if len(c.seen) <= 4096 {
				break
			}
			delete(c.seen, key)
		}
	}
	c.mu.Unlock()
	ports, services, source := kineticResolveBlockedService(entry.Target)
	portText := make([]string, 0, len(ports))
	for _, port := range ports {
		portText = append(portText, strconv.Itoa(int(port)))
	}
	metadata := map[string]string{
		"mitre_technique":      technique,
		"mitre_tactic":         tactic,
		"mitre_technique_name": techniqueName,
		"has_lineage_or_chain": "true",
		"enforcement":          "kernel-xdp",
		"action":               "block",
		"rule_id":              event.RuleID,
		"blocked_target":       entry.Target,
		"local_ports":          strings.Join(portText, ","),
		"local_services":       strings.Join(services, ","),
		"context_source":       source,
	}
	node := state.AttackStoryNode{
		NodeID:     fmt.Sprintf("kinetic-%s-%d", event.RuleID, now.UnixNano()),
		Timestamp:  now,
		Sensor:     "kinetic",
		Category:   "network",
		EventType:  "KINETIC_BLOCK_APPLIED",
		EntityID:   "ip:" + entry.Target,
		Actor:      "kinetic_response_engine",
		Severity:   "high",
		Confidence: 90,
		CausalEdge: xdrEdgeRootCause,
		EventUUID:  event.ID,
		Metadata:   metadata,
	}
	node.Digest = node.ComputeNodeDigest()
	storyNodes := []state.AttackStoryNode{node}
	evidenceRoot := node.Digest
	chainID := node.NodeID
	if nodes, root, chain, ok := c.sink.IngestKineticAttackNode(now, "kinetic:"+entry.Target, "kinetic-ingress", "NETWORK", node); ok {
		storyNodes = nodes
		evidenceRoot = root
		chainID = chain
	}
	serviceText := strings.Join(services, ",")
	if serviceText == "" {
		serviceText = "unknown local service"
	}
	incident := state.XDRIncident{
		ID: event.ID, Time: now, Severity: "high", Score: maxInt(event.Score, 85),
		PID: event.PID, Process: event.Process, Remote: entry.Target,
		RuleIDs: []string{event.RuleID}, Categories: []string{"network", "kinetic"},
		Summary: fmt.Sprintf("Kinetic ingress block applied: %s from %s; local target service %s; MITRE %s (%s)",
			event.RuleID, entry.Target, serviceText, technique, techniqueName),
		Decision: "block", Action: "contain",
		Outcome:          "kernel XDP block is enforced; destination context resolved from " + source,
		ExecutionChainID: chainID, AttackStory: storyNodes, EvidenceRoot: evidenceRoot,
	}
	c.sink.AppendXDRIncident(incident)
	c.sink.AddXDRKineticEvent(state.Event{
		Time: now, Severity: "high", Kind: "xdr.kinetic_block", Source: "kinetic",
		Message: incident.Summary, Target: entry.Target,
	})
}

// RecordBlockBatchContext records one aggregated XDR observation for all kinetic
// blocks applied in the same tick. It replaces N per-target incidents/events, which were a
// dominant share of the live ledger growth, while keeping the bounded per-rule dedupe.
func (c *XDRContext) RecordBlockBatchContext(blocks []XDRBatchBlock, now time.Time) {
	if c == nil || c.sink == nil || len(blocks) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ruleSet := make([]string, 0, 8)
	ruleSeen := make(map[string]struct{}, len(blocks))
	targets := make([]string, 0, 8)
	targetSeen := make(map[string]struct{}, len(blocks))
	technique, tactic, techniqueName := "", "", ""
	for _, block := range blocks {
		if len(ruleSet) < 8 {
			if _, exists := ruleSeen[block.RuleID]; !exists {
				ruleSeen[block.RuleID] = struct{}{}
				ruleSet = append(ruleSet, block.RuleID)
				if technique == "" {
					technique, tactic, techniqueName, _ = kineticBlockedRuleTTP(block.RuleID)
				}
			}
		}
		if len(targets) < 8 {
			if _, exists := targetSeen[block.Target]; !exists {
				targetSeen[block.Target] = struct{}{}
				targets = append(targets, block.Target)
			}
		}
	}
	if len(ruleSet) == 0 {
		return
	}
	sort.Strings(ruleSet)
	fingerprint := "kinetic-xdr-batch:" + strings.Join(ruleSet, ",")
	c.mu.Lock()
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
	}
	if until, exists := c.seen[fingerprint]; exists && now.Before(until) {
		c.mu.Unlock()
		return
	}
	c.seen[fingerprint] = now.Add(5 * time.Minute)
	if len(c.seen) > 4096 {
		for key, until := range c.seen {
			if !until.After(now) {
				delete(c.seen, key)
			}
		}
	}
	c.mu.Unlock()
	summary := fmt.Sprintf("Kinetic ingress block batch applied: count=%d rules=%s targets=%s; MITRE %s/%s (%s)", len(blocks), strings.Join(ruleSet, ","), strings.Join(targets, ","), technique, tactic, techniqueName)
	incident := state.XDRIncident{
		ID: state.RandomID(), Time: now, Severity: "high", Score: 85,
		RuleIDs: ruleSet, Categories: []string{"network", "kinetic"},
		Summary: summary, Decision: "block", Action: "contain",
		Outcome: "kernel XDP blocks are enforced; batch context aggregated to keep O(1) evidence cost",
	}
	c.sink.AppendXDRIncident(incident)
	c.sink.AddXDRKineticEvent(state.Event{Time: now, Severity: "high", Kind: "xdr.kinetic_block", Source: "kinetic", Message: summary, Target: "batch"})
}
