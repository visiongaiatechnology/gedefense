// STATUS: DIAMANT VGT SUPREME
package main

// POINT 3 / P3-T2: root fixtures for the StyX beacon integration tests.
//
// Welle 4 / S1: the 16 pure detector tests moved to
// control/internal/styx/{helpers_test.go, beacon_test.go, beacon_rate_test.go}
// (and the 8 exfil tests to beacon_exfil_test.go). The helpers below stay in
// the root because the XDR, API, flow-metrics and settings tests still build
// synthetic kernel flows, and the three projection / allowlist / local-host
// tests below need *XDREngine wiring that deliberately stays in the
// composition root.

import (
	"net"
	"sync"
	"testing"
	"time"
)

type beaconTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *beaconTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *beaconTestClock) Advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(delta)
}

func newBeaconTestClock() *beaconTestClock {
	return &beaconTestClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

// activeBeaconConfig models a fully instrumented sensor: flow telemetry plus
// observed rx bytes, so the ratio branch of signal 2 is admissible. Production
// projection (applyStyxBeaconSettings) keeps the Phase-1 capabilities false;
// the honesty tests override RxObservationAvailable instead of weakening this.
func activeBeaconConfig() StyxBeaconConfig {
	return StyxBeaconConfig{Enabled: true, Mode: StyxModeMonitor, FlowCapabilityKnown: true, RxObservationAvailable: true}
}

func beaconEvent(cgroup uint64, pid int, tsNS, tx, rx uint64, packets uint32, dst string, port uint16, family, proto uint8) CoreStyxFlowEvent {
	ip := net.ParseIP(dst)
	if family == 4 && ip != nil {
		ip = ip.To4()
	}
	return CoreStyxFlowEvent{
		CgroupID: cgroup, TimestampNS: tsNS, TxBytes: tx, RxBytes: rx, PID: pid, UID: 1000,
		DstIP: ip, DstPort: port, SrcPort: 40000, Packets: packets,
		Family: family, Proto: proto, Direction: 1, Comm: "curl",
	}
}

func periodicBeaconEvents(interval time.Duration, count int, tx, rx uint64) []CoreStyxFlowEvent {
	events := make([]CoreStyxFlowEvent, 0, count)
	for i := 0; i < count; i++ {
		events = append(events, beaconEvent(1, 10, 1_000_000_000+uint64(interval)*uint64(i), tx, rx, 1, "203.0.113.77", 443, 4, 6))
	}
	return events
}

func beaconRuleIDsContain(incident XDRIncident, want string) bool {
	for _, ruleID := range incident.RuleIDs {
		if ruleID == want {
			return true
		}
	}
	return false
}

// The operator projection is the only place the detector learns about settings;
// it must keep the Phase-1 capabilities false so signal 2 never claims a ratio.
func TestStyxBeaconProductionSettingsKeepPhase1CapabilitiesOff(t *testing.T) {
	t.Parallel()
	engine := &XDREngine{styxBeacon: NewStyxBeaconEngine(activeBeaconConfig(), styxStoryIngestor{NewIncidentCorrelator(0)}, nil)}
	engine.setStyxBeaconCapability(true)
	runtime := defaultRuntimeSettings(defaultConfig())
	monitor := StyxFabricSettings{Enabled: true, Mode: StyxModeMonitor, LogFlows: true}
	runtime.Styx = &monitor
	engine.applyStyxBeaconSettings(runtime)
	cfg := engine.styxBeacon.ConfigForTest()
	rxAvailable := cfg.RxObservationAvailable
	dnsAvailable := cfg.DNSObservationAvailable
	if rxAvailable || dnsAvailable {
		t.Fatalf("phase-1 projection claims telemetry it does not have: rx=%t dns=%t", rxAvailable, dnsAvailable)
	}
	// The integrated path therefore keeps a volume-only flow "unknown".
	engine.recordStyxFlowBatch(periodicBeaconEvents(time.Second, 13, 120*1024, 0), 0, time.Now().UTC())
	if got := engine.styxBeacon.Snapshot().Incidents; got != 0 {
		t.Fatalf("phase-1 volume-only flow produced %d incidents", got)
	}
}

// The operator projection ignores allowlisted management and defense peers: the
// allowlist is parsed by internal/styx and projected onto the detector.
func TestStyxBeaconIgnoresManagementAndDefenseAllowlistFlows(t *testing.T) {
	t.Parallel()
	engine := &XDREngine{
		cfg:        Config{Defense: DefenseConfig{Allowlist: []string{"198.51.100.42"}}},
		styxBeacon: NewStyxBeaconEngine(activeBeaconConfig(), styxStoryIngestor{NewIncidentCorrelator(0)}, nil),
	}
	engine.setStyxBeaconCapability(true)
	runtime := defaultRuntimeSettings(engine.cfg)
	runtime.ManagementAllowlist = []string{"10.0.2.2/32"}
	monitor := StyxFabricSettings{Enabled: true, Mode: StyxModeMonitor, LogFlows: true}
	runtime.Styx = &monitor
	engine.applyStyxBeaconSettings(runtime)
	engine.styxBeacon.SetDNSObservationAvailable(true)

	for _, ip := range []string{"10.0.2.2", "198.51.100.42"} {
		for i := 0; i < 15; i++ {
			ev := beaconEvent(1, 797, 1_000_000_000+uint64(30*time.Second)*uint64(i), 1024, 0, 1, ip, 64723, 4, 6)
			ev.Comm = "gedefense-contr"
			if inc := engine.styxBeacon.RecordFlows([]CoreStyxFlowEvent{ev}); len(inc) != 0 {
				t.Fatalf("allowlisted peer %s emitted unexpected beacon incident: %+v", ip, inc[0])
			}
		}
	}
	snap := engine.styxBeacon.Snapshot()
	if snap.Flows != 0 || snap.Incidents != 0 {
		t.Fatalf("expected allowlisted flows to be ignored, got %+v", snap)
	}
}

func TestLocalHostInterfacePrefixesProduceHostOnlyMasks(t *testing.T) {
	t.Parallel()
	prefixes := localHostInterfacePrefixes()
	for _, prefix := range prefixes {
		if !prefix.IsValid() || !prefix.IsSingleIP() {
			t.Fatalf("local interface prefix must be a single-host mask, got %s", prefix)
		}
		if prefix.Addr().IsLoopback() || prefix.Addr().IsUnspecified() {
			t.Fatalf("unexpected loopback/unspecified address in local prefixes: %s", prefix)
		}
	}
}
