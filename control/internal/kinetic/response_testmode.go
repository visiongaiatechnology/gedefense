// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K2: (*KineticResponseEngine).recordTestModeSuppression moved 1:1
// from control/test_mode.go. The method has to live in the receiver's package;
// it still records the would-be ban without touching the block table or kernel
// containment map and returns through the caller's ErrSuppressedByTestMode
// sentinel.

import (
	"fmt"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

// recordTestModeSuppression records a kinetic would-be ban without touching the
// block table or the kernel containment map. The caller still returns the
// ErrSuppressedByTestMode sentinel so handleKineticDecisions classifies it as
// expected suppression, not as a failure or rollback trigger.
func (r *KineticResponseEngine) recordTestModeSuppression(decision NetworkDecision, target string, ttl time.Duration, why string, now time.Time) {
	if r == nil || r.state == nil {
		return
	}
	rules := append([]string(nil), decision.RuleIDs...)
	ruleID := strings.Join(rules, ",")
	ttlSeconds := int64(ttl.Seconds())
	if ttlSeconds < 0 {
		ttlSeconds = 0
	}
	r.state.NoteKineticTestModeSuppression(target, "kinetic", ruleID, now)
	incident := state.XDRIncident{
		ID: state.RandomID(), Time: now.UTC(), Severity: "high", Score: decision.Score,
		Remote: target, RuleIDs: rules, Categories: []string{"network", "kinetic", "test_mode"},
		Summary:  fmt.Sprintf("Kinetic response suppressed by test mode (block_without_ban): %s for %s would have been blocked for %ds (%s)", ruleID, target, ttlSeconds, why),
		Decision: "block", Action: testmode.ActionKinetic,
		Outcome: "no persistent IP ban written (test mode); detection, incident and evidence remain active",
	}
	r.state.AddIncident(incident)
	r.state.RecordKineticTestModeAudit(testmode.EventSuppressed, "high", incident.Summary, target, ruleID, testmode.ActionKinetic, ttlSeconds, now)
}
