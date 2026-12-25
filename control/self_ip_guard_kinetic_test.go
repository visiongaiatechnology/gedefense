package main

// GF-004 (Welle 7) Kinetic integration tests for the hard host self-IP guard.
//
// Shared helpers and fixtures (withSelfIPAddrsForTest, selfTestAddrs, event and
// evidence lookups) live in self_ip_guard_test.go. Like those tests, every test
// here runs sequentially (no t.Parallel()) because the host address source is
// process-wide.

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestKineticSelfIPGuardPreventsLoopbackAndInterfaceBans(t *testing.T) {
	withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
	resp, state, core, ledger := newSelfGuardKineticFixture(t)

	cases := []struct {
		target     string
		rule       string
		wantTarget string
		wantMatch  string
	}{
		{"127.0.0.1", "NET.INGRESS.PORT_SCAN", "127.0.0.1/32", "127.0.0.0/8"},
		{"127.77.0.9", "L7.HTTP.REPEATED_BLOCK", "127.77.0.9/32", "127.0.0.0/8"},
		{"::1", "NET.INGRESS.PORT_SCAN", "::1/128", "::1/128"},
		{"192.168.77.7", "NET.INGRESS.PORT_SCAN", "192.168.77.7/32", "192.168.77.7"},
		{"fd00:77::7", "L7.HTTP.REPEATED_BLOCK", "fd00:77::7/128", "fd00:77::7"},
		{"172.17.0.1", "NET.INGRESS.PORT_SCAN", "172.17.0.1/32", "172.17.0.1"},
	}
	tokensBefore := resp.TokensForTest()
	base := time.Now().UTC()
	for i, tc := range cases {
		ts := base.Add(time.Duration(i) * time.Second)
		decision := NetworkDecision{
			Target: tc.target, RuleIDs: []string{tc.rule}, Score: 100, Confidence: 1,
			SuggestedAction: "block", BaseTTL: time.Hour,
			Reason: "GF-004 self-ban regression", Timestamp: ts,
		}
		entry, err := resp.ExecuteDecision(decision)
		if !errors.Is(err, ErrSelfBanPrevented) {
			t.Fatalf("target %s: expected ErrSelfBanPrevented, got %v", tc.target, err)
		}
		if entry.Target != "" {
			t.Fatalf("target %s: refused decision returned a block entry: %+v", tc.target, entry)
		}

		events := selfGuardEventsFor(state, tc.wantTarget)
		if len(events) != 1 {
			t.Fatalf("target %s: expected 1 audit event, got %d", tc.wantTarget, len(events))
		}
		ev := events[0]
		if ev.Source != selfBanSourceKinetic || !ev.Time.Equal(ts) {
			t.Fatalf("target %s: audit event has wrong source/time: %+v", tc.target, ev)
		}
		if !strings.Contains(ev.Message, tc.rule) || !strings.Contains(ev.Message, tc.wantMatch) {
			t.Fatalf("target %s: audit message lacks rule or matched address: %q", tc.target, ev.Message)
		}

		records := selfGuardEvidenceFor(ledger, tc.wantTarget)
		if len(records) != 1 {
			t.Fatalf("target %s: expected 1 evidence record, got %d", tc.wantTarget, len(records))
		}
		rec := records[0]
		if rec.RuleID != tc.rule || rec.Source != selfBanSourceKinetic || !rec.Time.Equal(ts) || rec.Action != selfBanPreventedAction {
			t.Fatalf("target %s: evidence record fields wrong: %+v", tc.target, rec)
		}
	}
	if blocks := state.BlocksSnapshot(); len(blocks) != 0 {
		t.Fatalf("self-IP decisions mutated block state: %+v", blocks)
	}
	if len(core.blocked) != 0 {
		t.Fatalf("self-IP decisions reached coreAddContainment: %+v", core.blocked)
	}
	if got := resp.TokensForTest(); got != tokensBefore {
		t.Fatalf("self-IP guard consumed rate-limit tokens: before=%d after=%d", tokensBefore, got)
	}
	if got := resp.ReputationLenForTest(); got != 0 {
		t.Fatalf("self-IP guard advanced target reputation: %d entries", got)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("evidence ledger invalid after audit events: %v", err)
	}
}

func TestKineticSelfIPGuardRejectsCIDRContainingOwnAddress(t *testing.T) {
	withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
	resp, state, core, ledger := newSelfGuardKineticFixture(t)
	now := time.Now().UTC()

	selfCases := []struct {
		target    string
		wantMatch string
		score     int
		conf      float64
		sources   int
	}{
		{"192.168.77.0/24", "192.168.77.7", 100, 0.95, 4},
		{"fd00:77::/64", "fd00:77::7", 100, 0.95, 4},
		// The guard is a hard invariant and runs before the subnet evidence
		// gate: even a weak-evidence self CIDR must never be banned.
		{"192.168.76.0/23", "192.168.77.7", 60, 0.65, 1},
	}
	for i, tc := range selfCases {
		entry, err := resp.ExecuteDecision(NetworkDecision{
			Target: tc.target, RuleIDs: []string{"NET.INGRESS.SUBNET_V4"}, Score: tc.score,
			Confidence: tc.conf, ContributorCount: tc.sources, SuggestedAction: "block",
			BaseTTL: time.Hour, Reason: "GF-004 self CIDR regression", Timestamp: now.Add(time.Duration(i) * time.Second),
		})
		if !errors.Is(err, ErrSelfBanPrevented) {
			t.Fatalf("self CIDR %s: expected ErrSelfBanPrevented, got %v", tc.target, err)
		}
		if entry.Target != "" {
			t.Fatalf("self CIDR %s returned a block entry: %+v", tc.target, entry)
		}
		events := selfGuardEventsFor(state, tc.target)
		if len(events) != 1 || !strings.Contains(events[0].Message, tc.wantMatch) {
			t.Fatalf("self CIDR %s: audit event missing/wrong: %+v", tc.target, events)
		}
	}
	if len(state.BlocksSnapshot()) != 0 || len(core.blocked) != 0 {
		t.Fatalf("self CIDRs mutated blocks/core: blocks=%+v core=%+v", state.BlocksSnapshot(), core.blocked)
	}

	// Counter-case: a public /24 that does not contain any self address must
	// still pass every existing gate and be enforced normally.
	entry, err := resp.ExecuteDecision(NetworkDecision{
		Target: "203.0.113.0/24", RuleIDs: []string{"NET.INGRESS.SUBNET_V4"}, Score: 100,
		Confidence: 0.95, ContributorCount: 4, SuggestedAction: "block",
		BaseTTL: time.Hour, Reason: "public subnet control", Timestamp: now.Add(10 * time.Second),
	})
	if err != nil {
		t.Fatalf("public CIDR was rejected by the self-IP guard: %v", err)
	}
	if entry.Target != "203.0.113.0/24" || !entry.Enforced || !core.blocked["203.0.113.0/24"] {
		t.Fatalf("public CIDR containment not applied as before: entry=%+v core=%+v", entry, core.blocked)
	}
	if len(selfGuardEventsFor(state, "203.0.113.0/24")) != 0 {
		t.Fatal("public CIDR incorrectly produced a self-ban-prevented event")
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("evidence ledger invalid: %v", err)
	}
}

func TestKineticSelfIPGuardFailsClosedWhenAddressesUnavailable(t *testing.T) {
	withSelfIPAddrsForTest(t, nil, errors.New("netlink unavailable"))
	resp, state, core, ledger := newSelfGuardKineticFixture(t)
	ts := time.Now().UTC()
	decision := NetworkDecision{
		Target: "203.0.113.10", RuleIDs: []string{"NET.INGRESS.PORT_SCAN"}, Score: 100,
		Confidence: 1, SuggestedAction: "block", BaseTTL: time.Hour,
		Reason: "GF-004 guard failure regression", Timestamp: ts,
	}
	if _, err := resp.ExecuteDecision(decision); !errors.Is(err, ErrSelfBanPrevented) {
		t.Fatalf("expected fail-closed ErrSelfBanPrevented, got %v", err)
	}
	if len(state.BlocksSnapshot()) != 0 || len(core.blocked) != 0 {
		t.Fatalf("fail-closed guard still mutated blocks/kernel: blocks=%+v core=%+v", state.BlocksSnapshot(), core.blocked)
	}
	events := selfGuardEventsFor(state, "203.0.113.10/32")
	if len(events) != 1 {
		t.Fatalf("expected 1 fail-closed audit event, got %d", len(events))
	}
	ev := events[0]
	if ev.Source != selfBanSourceKinetic || !ev.Time.Equal(ts) ||
		!strings.Contains(ev.Message, "NET.INGRESS.PORT_SCAN") || !strings.Contains(ev.Message, "fail-closed") {
		t.Fatalf("unexpected fail-closed audit event: %+v", ev)
	}
	records := selfGuardEvidenceFor(ledger, "203.0.113.10/32")
	if len(records) != 1 || records[0].RuleID != "NET.INGRESS.PORT_SCAN" {
		t.Fatalf("fail-closed evidence missing or wrong: %+v", records)
	}
}

func TestKineticSelfIPGuardStillBansPublicTestIP(t *testing.T) {
	withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
	resp, state, core, ledger := newSelfGuardKineticFixture(t)
	now := time.Now().UTC()
	decision := NetworkDecision{
		Target: "203.0.113.10", RuleIDs: []string{"NET.INGRESS.PORT_SCAN"}, Score: 100,
		Confidence: 1, SuggestedAction: "block", BaseTTL: time.Hour,
		Reason: "public test target control", Timestamp: now,
	}
	entry, err := resp.ExecuteDecision(decision)
	if err != nil {
		t.Fatalf("public test IP was unexpectedly refused: %v", err)
	}
	if entry.Target != "203.0.113.10/32" || !entry.Enforced {
		t.Fatalf("unexpected public containment entry: %+v", entry)
	}
	if !core.blocked["203.0.113.10/32"] || len(state.BlocksSnapshot()) != 1 {
		t.Fatalf("public test IP not banned in state/kernel: blocks=%+v core=%+v", state.BlocksSnapshot(), core.blocked)
	}
	if err := resp.CommitApplied(decision, entry); err != nil {
		t.Fatalf("commit applied: %v", err)
	}
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == selfBanPreventedKind {
			t.Fatalf("public test IP produced a self-ban-prevented event: %+v", ev)
		}
	}
	foundContainment := false
	for _, rec := range ledger.Recent(64) {
		if rec.Kind == "kinetic_containment" && rec.Target == "203.0.113.10/32" {
			foundContainment = true
		}
	}
	if !foundContainment {
		t.Fatal("public containment was not committed to the evidence ledger")
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("evidence ledger invalid: %v", err)
	}
}

func TestSelfIPGuardLeavesManualOperatorBlocksUntouched(t *testing.T) {
	withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
	_, state, _, _ := newSelfGuardKineticFixture(t)
	now := time.Now().UTC()
	// Manual operator blocks do not pass through the automatic containment
	// paths (POST /api/v1/blocks writes State.AddBlock with source "manual").
	// The self-IP guard must not alter that deliberate operator action.
	entry, err := state.AddBlockAt("192.168.77.7/32", "operator manual maintenance block", "manual", time.Hour, false, 1024, now)
	if err != nil {
		t.Fatalf("manual operator block was blocked by the self-IP guard: %v", err)
	}
	if entry.Source != "manual" || entry.Target != "192.168.77.7/32" {
		t.Fatalf("unexpected manual block entry: %+v", entry)
	}
	blocks := state.BlocksSnapshot()
	if len(blocks) != 1 || blocks[0].Target != "192.168.77.7/32" {
		t.Fatalf("manual operator block missing: %+v", blocks)
	}
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == selfBanPreventedKind {
			t.Fatalf("manual operator block produced a self-ban-prevented event: %+v", ev)
		}
	}
}

func TestKineticSelfIPGuardLeavesExistingGatesIntact(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfTestAddr("10.255.0.1"), selfTestAddr("192.168.77.7")}, nil)
	resp, state, _, _ := newSelfGuardKineticFixture(t)
	now := time.Now().UTC()

	// Allowlist gate still wins for a non-local allowlisted target.
	if _, err := resp.ExecuteDecision(NetworkDecision{
		Target: "192.0.2.50", RuleIDs: []string{"NET.INGRESS.PORT_SCAN"}, Score: 100,
		Confidence: 1, SuggestedAction: "block", BaseTTL: time.Hour, Reason: "allowlist order", Timestamp: now,
	}); !errors.Is(err, ErrAllowlistProtected) {
		t.Fatalf("allowlist gate changed: %v", err)
	}

	// Broad-sector gate still wins for a broad CIDR that contains a self IP
	// (the guard must not steal this verdict; existing broad-sector tests rely on it).
	if _, err := resp.ExecuteDecision(NetworkDecision{
		Target: "10.0.0.0/8", RuleIDs: []string{"NET.INGRESS.WIDE_V4"}, Score: 150,
		Confidence: 1, SuggestedAction: "block", BaseTTL: time.Hour, Reason: "broad-sector order", Timestamp: now,
	}); !errors.Is(err, ErrBroadSectorProtected) {
		t.Fatalf("broad-sector gate changed: %v", err)
	}

	// Subnet evidence gate still rejects a public /24 with a single source.
	if _, err := resp.ExecuteDecision(NetworkDecision{
		Target: "203.0.113.0/24", RuleIDs: []string{"NET.INGRESS.SUBNET_V4"}, Score: 100,
		Confidence: 0.95, ContributorCount: 1, SuggestedAction: "block", BaseTTL: time.Hour,
		Reason: "subnet evidence order", Timestamp: now,
	}); !errors.Is(err, ErrSubnetEvidenceLow) {
		t.Fatalf("subnet evidence gate changed: %v", err)
	}

	if len(state.BlocksSnapshot()) != 0 {
		t.Fatalf("rejected gates mutated block state: %+v", state.BlocksSnapshot())
	}
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == selfBanPreventedKind && ev.Target != "10.0.0.0/8" {
			t.Fatalf("unexpected self-ban audit event for a non-self target: %+v", ev)
		}
	}
	// The broad-sector rejection happens before the guard, so no self-ban event
	// may be recorded for it either.
	if events := selfGuardEventsFor(state, "10.0.0.0/8"); len(events) != 0 {
		t.Fatalf("broad-sector target unexpectedly reached the self-IP guard: %+v", events)
	}
}

func TestHandleKineticDecisionsClassifiesSelfBanAsSuppressed(t *testing.T) {
	withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
	resp, state, core, _ := newSelfGuardKineticFixture(t)
	server := &APIServer{cfg: resp.ConfigForTest(), state: state, kineticResponse: resp}
	now := time.Now().UTC()
	server.handleKineticDecisions([]KineticEvent{{
		ID: "self-ban-event", Time: now, RuleID: "NET.INGRESS.PORT_SCAN",
		Score: 95, Confidence: 0.95, SourceIP: "192.168.77.7", Action: "block",
		Decision: "portscan against own interface",
	}})
	if len(state.BlocksSnapshot()) != 0 || len(core.blocked) != 0 {
		t.Fatalf("handleKineticDecisions banned a self IP: blocks=%+v core=%+v", state.BlocksSnapshot(), core.blocked)
	}
	if len(selfGuardEventsFor(state, "192.168.77.7/32")) != 1 {
		t.Fatal("dedicated self-ban audit event missing after handleKineticDecisions")
	}
	snap := state.Snapshot()
	if snap.Kinetic.ResponseSuppressedTotal != 1 || snap.Kinetic.ResponseFailedTotal != 0 || snap.Kinetic.BansEnforcedTotal != 0 {
		t.Fatalf("self-ban was not classified as expected suppression: %+v", snap.Kinetic)
	}
	for _, ev := range snap.Events {
		if ev.Kind == "kinetic.response_failed" {
			t.Fatalf("self-ban was classified as a failed response: %+v", ev)
		}
	}
}
