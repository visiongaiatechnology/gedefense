// STATUS: V6.4.0 AP 6
package main

// V6.4.0 POINT 3 regression tests: the dashboard self-guard projection must be
// honest across pin recovery and degradation, the additive core PING map-pins
// suffix must be parsed strictly/robustly, and a recovered status must never
// delete the historical XDR.SELF_TAMPER evidence/incidents.

import (
	"strings"
	"testing"
	"time"
)

func pollSelfGuardOnce(t *testing.T, engine *XDREngine, fake *fakeSelfGuardCore, at time.Time) {
	t.Helper()
	engine.pollSelfGuard(RuntimeSettings{XDREnabled: true}, at, time.Time{})
}

func TestSelfGuardStatusProjectionRecoveryAndDegradation(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		status         CoreSelfGuardStatus
		wantState      string
		wantBPFFSOK    bool
		wantPinsOK     bool
		wantReasonPart string
	}{
		"recovered active": {
			status:      enabledSelfGuardStatus(),
			wantState:   "active",
			wantBPFFSOK: true,
			wantPinsOK:  true,
		},
		"pins unavailable": {
			status: func() CoreSelfGuardStatus {
				status := enabledSelfGuardStatus()
				status.PinsAvailable = false
				status.PinsExpected = 0
				return status
			}(),
			wantState:      "degraded",
			wantBPFFSOK:    false,
			wantPinsOK:     false,
			wantReasonPart: "degradation",
		},
		"missing pins": {
			status: func() CoreSelfGuardStatus {
				status := enabledSelfGuardStatus()
				status.Events = 2
				status.PinsMissing = 2
				return status
			}(),
			wantState:      "degraded",
			wantBPFFSOK:    true,
			wantPinsOK:     false,
			wantReasonPart: "degradation",
		},
		"replaced pins": {
			status: func() CoreSelfGuardStatus {
				status := enabledSelfGuardStatus()
				status.Events = 1
				status.PinsReplaced = 1
				return status
			}(),
			wantState:      "degraded",
			wantBPFFSOK:    true,
			wantPinsOK:     false,
			wantReasonPart: "degradation",
		},
		"disarmed": {
			status: func() CoreSelfGuardStatus {
				status := enabledSelfGuardStatus()
				status.Enabled = false
				status.Armed = false
				return status
			}(),
			wantState:   "disarmed",
			wantBPFFSOK: true,
			wantPinsOK:  true,
		},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeSelfGuardCore{status: testCase.status}
			engine := newSelfGuardTestEngine(fake)
			pollSelfGuardOnce(t, engine, fake, time.Now().UTC())
			report := engine.SelfGuardReport()
			if report.State != testCase.wantState {
				t.Fatalf("state = %q, want %q (reason=%q)", report.State, testCase.wantState, report.Reason)
			}
			if report.BPFFSOK != testCase.wantBPFFSOK || report.PinsOK != testCase.wantPinsOK {
				t.Fatalf("bpffs_ok/pins_ok = %v/%v, want %v/%v", report.BPFFSOK, report.PinsOK, testCase.wantBPFFSOK, testCase.wantPinsOK)
			}
			if testCase.wantReasonPart != "" && !strings.Contains(report.Reason, testCase.wantReasonPart) {
				t.Fatalf("reason %q does not contain %q", report.Reason, testCase.wantReasonPart)
			}
		})
	}
}

func TestCoreModeMapPinsParserRobustness(t *testing.T) {
	t.Parallel()
	valid := "VLINUX+VGT4+titan-exec:strict+map-pins:map_pins=adopted,map_pin_fresh=0,map_pin_adopt_ok=12,map_pin_adopt_fail=0"
	projection := parseCoreModeMapPins(valid)
	if !projection.Present || projection.Malformed || !projection.StateKnown || projection.State != "adopted" ||
		projection.AdoptOK != 12 || projection.Fresh != 0 || projection.AdoptFail != 0 {
		t.Fatalf("valid suffix mis-parsed: %+v", projection)
	}
	// Additive future fields are ignored; other capability suffixes stay untouched.
	extended := strings.Replace(valid, "map_pin_adopt_fail=0", "map_pin_adopt_fail=0,map_pin_future=7", 1)
	if got := parseCoreModeMapPins(extended); got.Malformed || !got.Present || got.State != "adopted" {
		t.Fatalf("forward-compatible field broke the parser: %+v", got)
	}
	// An unknown state token is exposed but never trusted as known.
	unknown := parseCoreModeMapPins("VGT4+map-pins:map_pins=restored,map_pin_fresh=1,map_pin_adopt_ok=0,map_pin_adopt_fail=0")
	if !unknown.Present || unknown.Malformed || unknown.StateKnown || unknown.State != "restored" {
		t.Fatalf("unknown state token mis-handled: %+v", unknown)
	}
	for name, coreMode := range map[string]string{
		"duplicate segment": "VGT4+map-pins:map_pins=fresh,map_pin_fresh=1,map_pin_adopt_ok=0,map_pin_adopt_fail=0+map-pins:map_pins=fresh",
		"duplicate field":   "VGT4+map-pins:map_pins=fresh,map_pins=adopted",
		"missing equals":    "VGT4+map-pins:map_pins=fresh,map_pin_fresh",
		"empty field":       "VGT4+map-pins:map_pins=fresh,,map_pin_fresh=1",
		"bad counter":       "VGT4+map-pins:map_pins=fresh,map_pin_fresh=01x",
		"missing state":     "VGT4+map-pins:map_pin_fresh=1",
		"empty segment":     "VGT4+map-pins:",
		"oversized segment": "VGT4+map-pins:" + strings.Repeat("a", 300),
	} {
		t.Run(name, func(t *testing.T) {
			if got := parseCoreModeMapPins(coreMode); !got.Malformed {
				t.Fatalf("malformed suffix not rejected: %+v", got)
			}
		})
	}
	for name, coreMode := range map[string]string{
		"offline": "offline",
		"empty":   "",
		"plain":   "VLINUX+VGT4+titan-exec:strict",
	} {
		t.Run(name, func(t *testing.T) {
			if got := parseCoreModeMapPins(coreMode); got.Present || got.Malformed {
				t.Fatalf("suffix invented from %q: %+v", coreMode, got)
			}
		})
	}
}

func TestSelfGuardCoreModeProjectionIsDefensiveOnly(t *testing.T) {
	t.Parallel()
	fake := &fakeSelfGuardCore{status: enabledSelfGuardStatus()}
	engine := newSelfGuardTestEngine(fake)
	pollSelfGuardOnce(t, engine, fake, time.Now().UTC())

	active := engine.SelfGuardReportWithCoreMode("VLINUX+VGT4+map-pins:map_pins=adopted,map_pin_fresh=0,map_pin_adopt_ok=12,map_pin_adopt_fail=0")
	if active.State != "active" || !active.BPFFSOK || !active.PinsOK || active.MapPins != "adopted" || active.MapPinAdoptOK != 12 {
		t.Fatalf("recovered projection is not honest: %+v", active)
	}
	// Unknown additive state tokens must not invent a degradation and must not
	// claim active either: the status projection decides.
	unknown := engine.SelfGuardReportWithCoreMode("VGT4+map-pins:map_pins=future_state,map_pin_fresh=1,map_pin_adopt_ok=0,map_pin_adopt_fail=0")
	if unknown.State != "active" || unknown.MapPins != "future_state" {
		t.Fatalf("unknown additive state changed the status: %+v", unknown)
	}
	// Explicit unavailable/degraded and malformed suffixes may only downgrade.
	for name, coreMode := range map[string]string{
		"unavailable": "VGT4+map-pins:map_pins=unavailable,map_pin_fresh=0,map_pin_adopt_ok=0,map_pin_adopt_fail=12",
		"degraded":    "VGT4+map-pins:map_pins=degraded,map_pin_fresh=0,map_pin_adopt_ok=6,map_pin_adopt_fail=6",
		"malformed":   "VGT4+map-pins:map_pins=",
	} {
		t.Run(name, func(t *testing.T) {
			report := engine.SelfGuardReportWithCoreMode(coreMode)
			if report.State != "degraded" || report.PinsOK {
				t.Fatalf("suffix %q did not downgrade: %+v", name, report)
			}
		})
	}
	unavailable := engine.SelfGuardReportWithCoreMode("VGT4+map-pins:map_pins=unavailable,map_pin_fresh=0,map_pin_adopt_ok=0,map_pin_adopt_fail=12")
	if unavailable.BPFFSOK {
		t.Fatal("unavailable suffix claimed bpffs_ok")
	}
}

func TestSelfGuardRecoveryKeepsHistoricalEvidence(t *testing.T) {
	t.Parallel()
	fake := &fakeSelfGuardCore{status: enabledSelfGuardStatus()}
	engine := newSelfGuardTestEngine(fake)
	now := time.Now().UTC()
	fake.enqueue(CoreSelfTamperEvent{TsMS: 1_700_000_000_000, Kind: SelfGuardKindPinMissing, DetailCode: 1, Detail: "EXEC_EVENTS"})
	pollSelfGuardOnce(t, engine, fake, now)
	incidents := selfGuardIncidents(engine)
	if len(incidents) != 1 {
		t.Fatalf("expected one self-tamper incident, got %d", len(incidents))
	}
	historical := incidents[0]
	if historical.ExecutionChainID == "" || historical.EvidenceRoot == "" {
		t.Fatalf("historical incident has no evidence root: %+v", historical)
	}
	historicalEvents := 0
	for _, event := range engine.state.Snapshot().Events {
		if event.Kind == "xdr.self_tamper" {
			historicalEvents++
		}
	}
	if historicalEvents == 0 {
		t.Fatal("historical self-tamper event missing before recovery")
	}

	// Self-healing: the same pin is restored later (KIND_PIN_RESTORED = 5).
	fake.enqueue(CoreSelfTamperEvent{TsMS: 1_700_000_005_000, Kind: SelfGuardKindPinRestored, DetailCode: 0, Detail: "EXEC_EVENTS"})
	pollSelfGuardOnce(t, engine, fake, now.Add(2*time.Second))
	after := engine.state.Snapshot()
	foundHistorical := false
	for _, incident := range after.Incidents {
		if incident.ExecutionChainID == historical.ExecutionChainID && incident.EvidenceRoot == historical.EvidenceRoot {
			foundHistorical = true
		}
	}
	if !foundHistorical {
		t.Fatal("recovery deleted or rewrote the historical self-tamper incident")
	}
	foundHistoricalEvent := false
	for _, event := range after.Events {
		if event.Kind == "xdr.self_tamper" {
			foundHistoricalEvent = true
		}
	}
	if !foundHistoricalEvent {
		t.Fatal("recovery deleted the historical self-tamper event")
	}

	// The status may heal to active, but only after the strict status is clean.
	fake.status = enabledSelfGuardStatus()
	pollSelfGuardOnce(t, engine, fake, now.Add(20*time.Second))
	recovered := engine.SelfGuardReportWithCoreMode("VGT4+map-pins:map_pins=adopted,map_pin_fresh=0,map_pin_adopt_ok=12,map_pin_adopt_fail=0")
	if recovered.State != "active" || !recovered.PinsOK || !recovered.BPFFSOK {
		t.Fatalf("recovered report is not active: %+v", recovered)
	}
	if len(selfGuardIncidents(engine)) == 0 {
		t.Fatal("historical incidents vanished after the status healed")
	}
}

func TestSelfGuardPinRestoredKindMapping(t *testing.T) {
	t.Parallel()
	label, edge := selfTamperKindMapping(SelfGuardKindPinRestored)
	if label != "pin_restored" || edge != EdgeRootCause {
		t.Fatalf("pin_restored mapping = %q/%q", label, edge)
	}
	// Every wire kind stays mapped to a non-empty distinct label.
	seen := map[string]struct{}{}
	for kind := SelfGuardKindPinMissing; kind <= SelfGuardKindCanaryRecovered; kind++ {
		kindLabel, _ := selfTamperKindMapping(kind)
		if kindLabel == "" || kindLabel == "unknown_tamper" {
			t.Fatalf("wire kind %d is not mapped", kind)
		}
		if _, duplicate := seen[kindLabel]; duplicate {
			t.Fatalf("duplicate kind label %q", kindLabel)
		}
		seen[kindLabel] = struct{}{}
	}
}
