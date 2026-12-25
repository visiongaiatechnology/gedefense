package main

import (
	"strings"
	"testing"
	"time"
)

// TestTestModeXDRRespondHandlesSuppressionSentinel verifies that the XDR
// responder treats the test-mode sentinel as an expected suppression: it emits
// no xdr.quarantine_failed warning and its outcome names the withheld IP
// containment instead of claiming a successful network quarantine.
func TestTestModeXDRRespondHandlesSuppressionSentinel(t *testing.T) {
	now := time.Now().UTC()
	tm := testModeFixtureSettings(now, []string{"198.51.100.77/32"}, false, true, time.Hour)
	cfg := defaultConfig()
	store, updated := testModeStoreSeed(t, cfg, tm)
	state := NewState("6.4.5-test", cfg)
	state.SetAllowlistReady(true)
	state.SetModes("enforce", "contain")
	state.SetSettings(updated)
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	engine := &XDREngine{
		cfg: cfg, state: state, settings: store, core: &CoreClient{}, selfPID: -1,
		protected: map[string]protectedObject{}, degradeCauses: map[string]string{}, tamperSeen: map[string]string{},
	}
	_, outcome := engine.respond(XDRIncident{
		ID: randomID(), Time: now, Severity: "high", Score: 90, PID: 0,
		Remote: "198.51.100.77", RuleIDs: []string{"XDR.THREAT_INTEL_C2"}, Decision: "contain",
	})
	if !strings.Contains(outcome, "suppressed by test mode") {
		t.Fatalf("respond outcome does not name the suppressed IP containment: %q", outcome)
	}
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == "xdr.quarantine_failed" {
			t.Fatalf("test-mode suppression was reported as an XDR quarantine failure: %+v", ev)
		}
	}
	if len(state.BlocksSnapshot()) != 0 {
		t.Fatal("respond path wrote a block despite test mode")
	}
}
