// STATUS: PLATIN
package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestBUG01DeleteBlockResetsKineticTrackingAndReputation verifies that removing
// a Kinetic block via DELETE /api/v1/blocks/{id} clears both the Kinetic
// sliding window and backoff reputation, so a single benign follow-up packet
// does not trigger an immediate re-ban, while fresh hostile scanning after the
// unban is still caught and enforced normally.
func TestBUG01DeleteBlockResetsKineticTrackingAndReputation(t *testing.T) {
	t.Parallel()
	cfg, state, policy, _, release := startupSecurityFixture(t)
	cfg.Defense.Allowlist = []string{"10.0.2.2/32"}
	cfg.Kinetic.Enabled = true
	cfg.Kinetic.EnforcementMode = "block"
	cfg.Kinetic.PortscanThreshold = 3
	cfg.Kinetic.BanTTLSeconds = 3600

	state.UpdateKineticTelemetry(func(kt *KineticTelemetry) {
		kt.Coverage.OverallStatus = CoverageOnline
		kt.Coverage.Nominal = true
		if kt.Layers == nil {
			kt.Layers = make(map[DefenseLayer]DefenseLayerState)
		}
		kt.Layers[LayerIngressNetwork] = DefenseLayerState{
			Layer: LayerIngressNetwork, DetectionEnabled: true, DetectionHealthy: true,
			EnforcementMode: EnforcementBlock, EnforcementHealthy: true, Coverage: CoverageOnline,
		}
	})

	server := NewAPIServer(cfg, state, nil, nil, policy, nil, release, nil, fabricTestToken)
	kinetic := NewKineticEngine(cfg.Kinetic, state, NewKineticRuleRegistry(), cfg.Defense.Allowlist)
	resp, _ := newTestResponseEngine(t)
	resp = NewKineticResponseEngine(resp.ConfigForTest(), state, &mockNetworkBlockCore{blocked: make(map[string]bool)})
	server.kinetic = kinetic
	server.kineticResponse = resp

	now := time.Now().UTC()
	attacker := net.ParseIP("198.51.100.42")
	var events []KineticEvent
	for _, port := range []uint16{22, 80, 443, 9843} {
		evts := kinetic.IngestPacket(IngressPacket{
			Family: 4, Protocol: 6, SrcIP: attacker, DstIP: net.ParseIP("192.168.56.50"),
			DstPort: port, TCPFlags: 0x02, Bytes: 60, Timestamp: now,
		})
		events = append(events, evts...)
	}
	if len(events) == 0 {
		t.Fatal("expected portscan event to fire")
	}

	// Simulate an active Kinetic block + strike reputation (non-kernel so nil core works in API fixture).
	target := "198.51.100.42/32"
	entry, err := state.AddBlockAt(target, "Portscan detected", "kinetic", time.Hour, false, 1024, now)
	if err != nil {
		t.Fatalf("AddBlockAt: %v", err)
	}
	resp.SetTargetReputationForTest(target, TargetReputation{StrikeCount: 3, LastStrikeAt: now})

	// Operator removes the block via DELETE /api/v1/blocks/{id}.
	body := `{"confirmation":"REMOVE BLOCK ` + target + `","reason":"operator clears verified false positive"}`
	rec := authenticatedRequest(t, server, http.MethodDelete, "/api/v1/blocks/"+entry.ID, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("deleteBlock status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Benign follow-up: 1 single packet on port 80 must NOT immediately re-ban.
	followUp := kinetic.IngestPacket(IngressPacket{
		Family: 4, Protocol: 6, SrcIP: attacker, DstIP: net.ParseIP("192.168.56.50"),
		DstPort: 80, TCPFlags: 0x02, Bytes: 60, Timestamp: now.Add(2 * time.Second),
	})
	if len(followUp) != 0 {
		t.Fatalf("expected 0 kinetic events on single benign packet after unban, got %+v", followUp)
	}

	// Reputation must also have been cleared so a future offense starts at base TTL.
	_, stillHasRep := resp.TargetReputationForTest(target)
	if stillHasRep {
		t.Fatal("expected target reputation to be cleared on operator unban")
	}

	// Security control: fresh scanning after unban MUST still trigger detection again.
	var reScan []KineticEvent
	for _, port := range []uint16{22, 443, 8443, 9843} {
		reScan = append(reScan, kinetic.IngestPacket(IngressPacket{
			Family: 4, Protocol: 6, SrcIP: attacker, DstIP: net.ParseIP("192.168.56.50"),
			DstPort: port, TCPFlags: 0x02, Bytes: 60, Timestamp: now.Add(5 * time.Second),
		})...)
	}
	if len(reScan) == 0 {
		t.Fatal("expected fresh post-unban portscan to trigger detection again")
	}
}

// TestBUG02L7HTTPBlocksIncrementKineticStrikesAndEscalate verifies that
// enforced HTTP L7 WAF blocks increment l7_strikes_total, escalate on repeat
// offenses (>=5 in 5m), and never escalate allowlisted management IPs.
func TestBUG02L7HTTPBlocksIncrementKineticStrikesAndEscalate(t *testing.T) {
	t.Parallel()
	cfg := defaultConfig()
	cfg.Defense.Allowlist = []string{"10.0.2.2/32"}
	cfg.Kinetic.Enabled = true
	cfg.Kinetic.EnforcementMode = "block"
	cfg.L7.Enabled = true
	cfg.L7.Mode = "block"
	cfg.L7.AlertScore = 30
	cfg.L7.BlockScore = 70

	state := NewState("6.4.5-test", cfg)
	kinetic := NewKineticEngine(cfg.Kinetic, state, NewKineticRuleRegistry(), cfg.Defense.Allowlist)

	l7Engine, err := NewL7Engine(cfg.L7, nil, nil)
	if err != nil {
		t.Fatalf("NewL7Engine: %v", err)
	}
	l7Engine.SetCanBlockForTest(func() bool { return true })

	var captured []KineticEvent
	l7Engine.SetHTTPBlockSink(func(clientIP, method, path string, score int, findings []L7Finding, now time.Time) {
		evts := kinetic.IngestL7HTTPBlock(clientIP, method, path, score, kineticSignalFindings(findings), now)
		captured = append(captured, evts...)
	})

	// Send 5 blocked probes from an external attacker IP via L7Engine.Inspect.
	for i := 0; i < 5; i++ {
		resp, err := l7Engine.Inspect(context.Background(), L7InspectionRequest{
			Version: 1, Method: "GET", Scheme: "https", Host: "lab.example",
			URI: "/.env", RemoteIP: "203.0.113.77",
		})
		if err != nil {
			t.Fatalf("inspect #%d failed: %v", i+1, err)
		}
		if resp.Decision != "block" || !resp.Enforced {
			t.Fatalf("expected enforced block for /.env on attempt #%d, got %+v", i+1, resp)
		}
	}

	if snap := kinetic.SnapshotTelemetry(); snap.L7StrikesTotal != 5 {
		t.Fatalf("expected l7_strikes_total=5, got %d", snap.L7StrikesTotal)
	}
	if len(captured) != 5 {
		t.Fatalf("expected 5 kinetic L7 events, got %d", len(captured))
	}
	if captured[0].RuleID != "L7.HTTP.WAF_BLOCK" || captured[0].Action == "block" {
		t.Fatalf("first single L7 block must record L7.HTTP.WAF_BLOCK without immediate XDP ban, got rule=%s action=%s", captured[0].RuleID, captured[0].Action)
	}
	if captured[4].RuleID != "L7.HTTP.REPEATED_BLOCK" || captured[4].Action != "block" {
		t.Fatalf("5th L7 block must escalate to L7.HTTP.REPEATED_BLOCK with action=block, got rule=%s action=%s", captured[4].RuleID, captured[4].Action)
	}

	// Security control: management allowlist IP increments telemetry but stays warn-only.
	now := time.Now().UTC()
	for i := 0; i < 6; i++ {
		evts := kinetic.IngestL7HTTPBlock("10.0.2.2", "GET", "/.env", 95, nil, now.Add(time.Duration(i)*time.Second))
		if len(evts) != 1 || evts[0].Action != "warn" {
			t.Fatalf("allowlisted IP must stay warn-only on attempt #%d, got %+v", i+1, evts)
		}
	}
}

// TestOBS01KineticResponseDeduplicatesAlreadyEnforcedTarget ensures that a
// target already enforced in the kernel at maxTTL is not re-applied and
// re-persisted on every subsequent tick.
func TestOBS01KineticResponseDeduplicatesAlreadyEnforcedTarget(t *testing.T) {
	t.Parallel()
	resp, state := newTestResponseEngine(t)
	now := time.Now().UTC()
	maxTTL := time.Duration(resp.ConfigForTest().Defense.MaxTTLSeconds) * time.Second

	d1 := NetworkDecision{
		Target: "203.0.113.99/32", RuleIDs: []string{"NET.INGRESS.PORT_SCAN"},
		Score: 95, Confidence: 0.95, SuggestedAction: "block",
		BaseTTL: maxTTL, Reason: "Portscan", Timestamp: now,
	}
	b1, err := resp.ExecuteDecision(d1)
	if err != nil {
		t.Fatalf("initial block failed: %v", err)
	}
	if err := resp.CommitApplied(d1, b1); err != nil {
		t.Fatalf("initial commit failed: %v", err)
	}

	// 3 seconds later, same target already enforced at maxTTL -> ErrAlreadyEnforced.
	d2 := d1
	d2.Timestamp = now.Add(3 * time.Second)
	_, err2 := resp.ExecuteDecision(d2)
	if !errors.Is(err2, ErrAlreadyEnforced) {
		t.Fatalf("expected ErrAlreadyEnforced on redundant tick, got %v", err2)
	}
	if got := state.Snapshot().Kinetic.BansEnforcedTotal; got != 1 {
		t.Fatalf("expected bans_enforced_total to remain 1, got %d", got)
	}
}

// TestBUG05PutSettingsUnknownFieldGivesModuleHint verifies that sending a
// module field (e.g. l7) to PUT /api/v1/settings returns a clear, allowlisted
// operator message pointing to PUT /api/v1/settings/{module}.
func TestBUG05PutSettingsUnknownFieldGivesModuleHint(t *testing.T) {
	t.Parallel()
	server, _, _ := settingsAPIFixture(t)
	rec := putSettings(t, server, `{"l7":{"mode":"block"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "PUT /api/v1/settings/{module}") {
		t.Fatalf("expected module endpoint hint in error body, got %s", rec.Body.String())
	}
}
