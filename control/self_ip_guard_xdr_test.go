package main

// GF-004 (Welle 7) XDR / ResponseEngine integration tests for the hard host
// self-IP guard.
//
// Shared helpers and fixtures live in self_ip_guard_test.go. Like those tests,
// every test here runs sequentially (no t.Parallel()) because the host address
// source is process-wide.

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// xdrSelfGuardFixture builds a minimal XDR engine whose core socket does not
// exist: any (buggy) attempt to reach the kernel containment path would surface
// as a core error instead of the guard sentinel, so the test proves the guard
// runs before the kernel mutation in enforce mode.
func xdrSelfGuardFixture(t *testing.T, xdrMode string) (*XDREngine, *State, *EvidenceLedger) {
	t.Helper()
	cfg := defaultConfig()
	cfg.Release.EmergencyStopFile = filepath.Join(t.TempDir(), "EMERGENCY_STOP")
	state := NewState("6.4.5-test", cfg)
	state.SetAllowlistReady(true)
	state.SetModes("enforce", xdrMode)
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	engine := &XDREngine{
		cfg: cfg, state: state, selfPID: -1,
		core:          coreipc.NewClient(filepath.Join(t.TempDir(), "missing-core.sock"), nil, time.Second),
		protected:     map[string]protectedObject{},
		degradeCauses: map[string]string{},
		tamperSeen:    map[string]string{},
	}
	return engine, state, ledger
}

func TestXDRSelfIPGuardPreventsQuarantineAndRecordsAudit(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{
		selfTestAddr("203.0.113.240"),
		selfTestAddr("2001:db8:77::240"),
		selfTestAddr("192.168.77.7"),
	}, nil)
	engine, state, ledger := xdrSelfGuardFixture(t, "enforce")
	start := time.Now().UTC()
	cases := []struct {
		target     string
		wantTarget string
	}{
		{"203.0.113.240", "203.0.113.240/32"},
		{"2001:db8:77::240", "2001:db8:77::240/128"},
		{"127.0.0.1", "127.0.0.1/32"},
		{"192.168.77.7", "192.168.77.7/32"},
	}
	for _, tc := range cases {
		err := engine.quarantineRemote(tc.target, XDRIncident{RuleIDs: []string{"XDR.THREAT_INTEL_C2"}})
		if !errors.Is(err, ErrSelfBanPrevented) {
			t.Fatalf("quarantineRemote(%s): expected ErrSelfBanPrevented, got %v", tc.target, err)
		}
		events := selfGuardEventsFor(state, tc.wantTarget)
		if len(events) != 1 {
			t.Fatalf("XDR self target %s: expected 1 audit event, got %d", tc.wantTarget, len(events))
		}
		ev := events[0]
		if ev.Source != selfBanSourceXDR || ev.Time.Before(start) || ev.Time.After(time.Now().UTC()) {
			t.Fatalf("XDR audit event has wrong source/time: %+v", ev)
		}
		if !strings.Contains(ev.Message, "XDR.THREAT_INTEL_C2") {
			t.Fatalf("XDR audit event lacks rule ID: %q", ev.Message)
		}
		records := selfGuardEvidenceFor(ledger, tc.wantTarget)
		if len(records) != 1 || records[0].RuleID != "XDR.THREAT_INTEL_C2" || records[0].Source != selfBanSourceXDR {
			t.Fatalf("XDR self target %s: evidence wrong/missing: %+v", tc.wantTarget, records)
		}
	}
	if len(state.BlocksSnapshot()) != 0 {
		t.Fatalf("XDR self-IP quarantine wrote blocks: %+v", state.BlocksSnapshot())
	}
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == "xdr.network_quarantine" {
			t.Fatalf("XDR self-IP quarantine claimed success: %+v", ev)
		}
	}

	// Counter-case: a public non-local target is still quarantined normally.
	state.SetModes("observe", "observe")
	if err := engine.quarantineRemote("203.0.113.9", XDRIncident{RuleIDs: []string{"XDR.THREAT_INTEL_C2"}}); err != nil {
		t.Fatalf("public XDR quarantine was refused: %v", err)
	}
	blocks := state.BlocksSnapshot()
	if len(blocks) != 1 || blocks[0].Target != "203.0.113.9/32" || blocks[0].Source != "xdr" {
		t.Fatalf("public XDR quarantine not recorded as before: %+v", blocks)
	}
	if len(selfGuardEventsFor(state, "203.0.113.9/32")) != 0 {
		t.Fatal("public XDR quarantine produced a self-ban-prevented event")
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("evidence ledger invalid: %v", err)
	}
}

func TestXDRSelfIPGuardFailsClosedWhenAddressesUnavailable(t *testing.T) {
	withSelfIPAddrsForTest(t, nil, errors.New("netlink unavailable"))
	engine, state, ledger := xdrSelfGuardFixture(t, "enforce")
	start := time.Now().UTC()
	err := engine.quarantineRemote("203.0.113.9", XDRIncident{RuleIDs: []string{"XDR.THREAT_INTEL_C2"}})
	if !errors.Is(err, ErrSelfBanPrevented) {
		t.Fatalf("expected fail-closed ErrSelfBanPrevented, got %v", err)
	}
	if len(state.BlocksSnapshot()) != 0 {
		t.Fatalf("fail-closed XDR guard still wrote a block: %+v", state.BlocksSnapshot())
	}
	events := selfGuardEventsFor(state, "203.0.113.9/32")
	if len(events) != 1 {
		t.Fatalf("expected 1 XDR fail-closed audit event, got %d", len(events))
	}
	ev := events[0]
	if ev.Source != selfBanSourceXDR || ev.Time.Before(start) || !strings.Contains(ev.Message, "fail-closed") {
		t.Fatalf("unexpected XDR fail-closed audit event: %+v", ev)
	}
	records := selfGuardEvidenceFor(ledger, "203.0.113.9/32")
	if len(records) != 1 || records[0].RuleID != "XDR.THREAT_INTEL_C2" {
		t.Fatalf("XDR fail-closed evidence wrong/missing: %+v", records)
	}
}

func TestXDRSelfIPGuardRespondOutcomeIsNotAQuarantineFailure(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfTestAddr("203.0.113.240")}, nil)
	engine, state, _ := xdrSelfGuardFixture(t, "contain")
	now := time.Now().UTC()
	_, outcome := engine.respond(XDRIncident{
		ID: randomID(), Time: now, Severity: "high", Score: 90, PID: 0,
		Remote: "203.0.113.240", RuleIDs: []string{"XDR.THREAT_INTEL_C2"}, Decision: "contain",
	})
	if !strings.Contains(outcome, "host self-IP guard") {
		t.Fatalf("respond outcome does not name the host self-IP guard: %q", outcome)
	}
	if len(state.BlocksSnapshot()) != 0 {
		t.Fatalf("respond path wrote a block despite the self-IP guard: %+v", state.BlocksSnapshot())
	}
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == "xdr.quarantine_failed" {
			t.Fatalf("self-IP guard refusal was misreported as an XDR quarantine failure: %+v", ev)
		}
	}
	if len(selfGuardEventsFor(state, "203.0.113.240/32")) != 1 {
		t.Fatal("dedicated self-ban audit event missing after respond")
	}
}

func TestXDRSelfIPGuardPreventsResponseEngineIPContainment(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{
		selfTestAddr("203.0.113.240"),
		selfTestAddr("2001:db8:77::241"),
		selfTestAddr("192.168.77.7"),
	}, nil)
	state := NewState("6.4.5-test", defaultConfig())
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	dispatcher := newMockDispatcher()
	engine := NewResponseEngine(DefaultResponseConfig(), dispatcher, nil)
	engine.selfIPAudit = func(target, ruleID, detail string, now time.Time) {
		state.recordSelfBanPrevented(target, ruleID, selfBanSourceXDR, detail, now)
	}
	ctx := context.Background()
	now := time.Now().UTC()

	selfTargets := []struct{ target, wantTarget string }{
		{"203.0.113.240", "203.0.113.240/32"},
		{"2001:db8:77::241", "2001:db8:77::241/128"},
		{"127.0.0.1", "127.0.0.1/32"},
	}
	for _, tc := range selfTargets {
		rec, err := engine.ApplyResponse(ctx, now, "inc-self", ActionContainIP, "IP", tc.target, 95, "STYX.DROP_EXPLICIT_POLICY", "ev-self")
		if !errors.Is(err, ErrSelfBanPrevented) {
			t.Fatalf("ApplyResponse(%s): expected ErrSelfBanPrevented, got %v", tc.target, err)
		}
		if rec != nil {
			t.Fatalf("ApplyResponse(%s) returned a record for a refused containment: %+v", tc.target, rec)
		}
		if len(dispatcher.blockedIPs) != 0 {
			t.Fatalf("ApplyResponse(%s) reached dispatcher.BlockIP: %+v", tc.target, dispatcher.blockedIPs)
		}
		events := selfGuardEventsFor(state, tc.wantTarget)
		if len(events) != 1 || events[0].Source != selfBanSourceXDR || !strings.Contains(events[0].Message, "STYX.DROP_EXPLICIT_POLICY") {
			t.Fatalf("ApplyResponse(%s): audit event missing/wrong: %+v", tc.target, events)
		}
		records := selfGuardEvidenceFor(ledger, tc.wantTarget)
		if len(records) != 1 || records[0].RuleID != "STYX.DROP_EXPLICIT_POLICY" {
			t.Fatalf("ApplyResponse(%s): evidence wrong/missing: %+v", tc.target, records)
		}
	}
	if len(engine.ActiveResponses()) != 0 {
		t.Fatalf("refused containments left active response records: %+v", engine.ActiveResponses())
	}

	// Public control: IP containment still reaches the dispatcher.
	rec, err := engine.ApplyResponse(ctx, now, "inc-public", ActionContainIP, "IP", "203.0.113.10", 95, "STYX.DROP_EXPLICIT_POLICY", "ev-public")
	if err != nil {
		t.Fatalf("public IP containment was refused: %v", err)
	}
	if rec == nil || rec.Status != StatusApplied || !dispatcher.blockedIPs["203.0.113.10"] {
		t.Fatalf("public IP containment not applied: rec=%+v blocked=%+v", rec, dispatcher.blockedIPs)
	}

	// Fail closed: an address-enumeration error blocks a public target too and
	// records the refusal instead of reaching the dispatcher.
	withSelfIPAddrsForTest(t, nil, errors.New("netlink unavailable"))
	rec, err = engine.ApplyResponse(ctx, now, "inc-failclosed", ActionContainIP, "IP", "203.0.113.11", 95, "STYX.DROP_EXPLICIT_POLICY", "ev-failclosed")
	if !errors.Is(err, ErrSelfBanPrevented) || rec != nil {
		t.Fatalf("fail-closed ApplyResponse: expected ErrSelfBanPrevented and nil record, got rec=%+v err=%v", rec, err)
	}
	if dispatcher.blockedIPs["203.0.113.11"] {
		t.Fatal("fail-closed guard still reached dispatcher.BlockIP")
	}
	events := selfGuardEventsFor(state, "203.0.113.11/32")
	if len(events) != 1 || !strings.Contains(events[0].Message, "fail-closed") {
		t.Fatalf("fail-closed audit event missing/wrong: %+v", events)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("evidence ledger invalid: %v", err)
	}
}
