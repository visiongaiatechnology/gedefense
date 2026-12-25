// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// isSystemOrScannerAccessor determines whether an accessor is a system identity or known maintenance scanner.
func isSystemOrScannerAccessor(uid uint32, comm string) bool {
	if uid == 0 {
		return true
	}
	trimmed := strings.TrimSpace(comm)
	if fields := strings.Fields(trimmed); len(fields) > 0 {
		trimmed = fields[0]
	}
	base := strings.ToLower(filepath.Base(trimmed))
	base = strings.TrimSuffix(base, ".exe")
	if base == "updatedb" || strings.HasPrefix(base, "updatedb.") ||
		base == "find" || strings.Contains(base, "backup") ||
		base == "locate" || base == "plocate" || base == "mlocate" ||
		base == "rsync" || base == "tar" || base == "borg" || base == "restic" ||
		base == "aide" || base == "aide.wrapper" || base == "tripwire" ||
		base == "samhain" || base == "rkhunter" || base == "chkrootkit" ||
		base == "clamscan" || base == "clamd" || base == "freshclam" ||
		base == "osqueryd" {
		return true
	}
	return false
}

// HandleCanaryAccess processes an intercepted canary access, calibrating confidence based on accessor context and mitigating the threat.
func (d *Engine) HandleCanaryAccess(
	ctx context.Context,
	event AccessEvent,
) (*state.XDRIncident, *policy.ResponseRecord, error) {
	d.mu.RLock()
	normPath := filepath.Clean(event.CanaryPath)
	token, registered := d.canaries[normPath]
	d.mu.RUnlock()

	if !registered {
		return nil, nil, NewValidationException("accessed path is not an enrolled canary token", nil)
	}

	now := event.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	actor := fmt.Sprintf("UID:%d|%s", event.AccessorUID, event.AccessorComm)
	incidentID := fmt.Sprintf("INC-NEMESIS-%s-%d", token.ID[:8], now.Unix())

	accessPolicy := d.policySnapshot()
	if !accessPolicy.enabled {
		return nil, nil, NewValidationException("deception grid is disabled by policy", nil)
	}

	severity := "critical"
	confidence := 98
	reason := "CANARY_UNAUTHORIZED_PROBE"
	score := accessPolicy.unauthorizedScore

	if isSystemOrScannerAccessor(event.AccessorUID, event.AccessorComm) {
		severity = "high"
		confidence = 85
		reason = "CANARY_SUSPICIOUS_SYSTEM_ACCESS"
		score = accessPolicy.systemAccessorScore
	}

	// Construct Attack Story Node
	storyNode := state.AttackStoryNode{
		NodeID:     fmt.Sprintf("node-nemesis-%s", token.ID[:12]),
		Timestamp:  now,
		Sensor:     "DECEPTION_GHOST_TRAP",
		Category:   "CREDENTIAL_ACCESS",
		EventType:  "CANARY_HIT",
		EntityID:   normPath,
		Actor:      actor,
		Severity:   severity,
		Confidence: confidence,
		CausalEdge: EdgeCanaryTriggered,
		EventUUID:  incidentID,
		Metadata: map[string]string{
			"canary_type":    string(token.Type),
			"accessor_pid":   strconv.Itoa(event.AccessorPID),
			"accessor_comm":  event.AccessorComm,
			"target_path":    normPath,
			"trigger_reason": reason,
			"confidence":     strconv.Itoa(confidence),
		},
	}

	// Correlate into TRINITY DAG
	var evidenceRoot string
	var storyNodes []state.AttackStoryNode
	if d.correlator != nil {
		correlation, err := d.correlator.Correlate(now, actor, "HONEYTOKEN", "DECEPTION", storyNode)
		if err == nil {
			evidenceRoot = correlation.EvidenceRoot
			storyNodes = correlation.Nodes
		}
	}
	if len(storyNodes) == 0 {
		storyNodes = []state.AttackStoryNode{storyNode}
		evidenceRoot = storyNode.ComputeNodeDigest()
	}

	incident := state.XDRIncident{
		ID:               incidentID,
		Time:             now,
		Severity:         severity,
		Score:            score,
		ResponseScore:    score,
		KillSignals:      1,
		PID:              event.AccessorPID,
		UID:              event.AccessorUID,
		Process:          event.AccessorComm,
		CommandPreview:   fmt.Sprintf("[CANARY ACCESS] %s accessed decoy %s (%s)", event.AccessorComm, normPath, reason),
		RuleIDs:          []string{"KD.LINUX.CANARY_ACCESS", fmt.Sprintf("NEMESIS.%s", token.Type)},
		Categories:       []string{"credential", "deception"},
		Summary:          fmt.Sprintf("Honeypot token triggered: %s access to %s by PID %d (%s) [%s]", strings.ToLower(severity), normPath, event.AccessorPID, event.AccessorComm, reason),
		Decision:         "CONTAIN",
		Action:           "FREEZE_EXECUTION",
		Outcome:          "SUSPENDED",
		Acknowledged:     false,
		ExecutionChainID: storyNode.NodeID,
		AttackStory:      storyNodes,
		EvidenceRoot:     evidenceRoot,
	}

	// Notify sink
	if d.incidentSink != nil {
		_ = d.incidentSink(incident)
	}

	// Immediate Reversible Response: freeze the offending process through the
	// ResponseEngine. The administrable containment level decides whether any
	// response is applied at all, and whether a captured remote IP is contained
	// alongside the process.
	var responseRec *policy.ResponseRecord
	responsePolicy := d.policySnapshot()
	if responsePolicy.containment != settings.DeceptionContainmentObserve && d.responses != nil && event.AccessorPID > 0 {
		targetID := strconv.Itoa(event.AccessorPID)
		if event.AccessorStartTicks > 0 {
			targetID = fmt.Sprintf("%d:%d", event.AccessorPID, event.AccessorStartTicks)
		}
		rec, err := d.responses.ApplyResponse(
			ctx,
			now,
			incidentID,
			policy.ActionFreezeExecution,
			"PID",
			targetID,
			confidence,
			reason,
			evidenceRoot,
		)
		if err == nil {
			responseRec = rec
		}
	}

	// Optional IP containment if a remote IP was captured and policy allows it.
	if responsePolicy.containment == settings.DeceptionContainmentContainAndBlock && responsePolicy.correlateRemoteIP && d.responses != nil && event.RemoteIP != "" {
		_, _ = d.responses.ApplyResponse(
			ctx,
			now,
			incidentID,
			policy.ActionContainIP,
			"IP",
			event.RemoteIP,
			confidence,
			reason,
			evidenceRoot,
		)
	}

	return &incident, responseRec, nil
}
