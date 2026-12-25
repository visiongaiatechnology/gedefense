// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package lockdown

// POINT 5 / P5-T3 phase aggregation test (moved in S4f): applied steps are
// adopted from the core, absent adapters stay honestly unavailable and the
// bounded summary remains readable.

import (
	"strings"
	"testing"
)

func TestLockdownPhasesReportPartialAndHonestUnavailable(t *testing.T) {
	t.Parallel()
	fixture := newLockdownFixture(t, true, nil)
	view, err := fixture.trigger(lockdownTriggerCandidate{Source: lockdownSourcePolicy, Reason: lockdownReasonTamper})
	if err != nil {
		t.Fatal(err)
	}
	if lockdownPhaseStatus(view.Phases, lockdownPhaseNameNet) != lockdownPhaseApplied {
		t.Fatalf("net was not adopted: %+v", view.Phases)
	}
	// sessions/dm/kernel lockdown are unsupported facts, never fake applies.
	for _, name := range []string{lockdownPhaseNameSessions, lockdownPhaseNameDM, lockdownPhaseNameKernelLockdown} {
		if lockdownPhaseStatus(view.Phases, name) != lockdownPhaseUnsupported {
			t.Fatalf("%s must be honestly unsupported: %+v", name, view.Phases)
		}
	}
	// No cells runtime attached: the cell phase is unavailable, not applied.
	if lockdownPhaseStatus(view.Phases, lockdownPhaseNameCells) != lockdownPhaseUnavailable {
		t.Fatalf("cells overclaimed: %+v", view.Phases)
	}
	if lockdownPhaseStatus(view.Phases, lockdownPhaseNameParserCells) != lockdownPhaseUnavailable {
		t.Fatalf("parser cells overclaimed: %+v", view.Phases)
	}
	if !strings.Contains(lockdownPhaseSummary(view.Phases), "applied=") {
		t.Fatal("the phase summary is not bounded and readable")
	}
}
