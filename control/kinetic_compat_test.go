// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / W4-K1 compatibility pins for control/internal/kinetic.
//
// Test-only: this file proves that the pure root facade keeps every historical
// package-main name as a true alias / thin delegation, that *State satisfies
// kinetic.StatePort without an adapter, that *ThreatIndex satisfies
// kinetic.ThreatMatcher, that the L7 signal mapping carries every field Kinetic
// reads, and that the evaluator/queue/window wrappers stay behaviour-identical
// to the moved Layer-3 implementations.

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/kinetic"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	kineticInternalPkgPath = "github.com/visiongaiatechnology/gedefense/control/internal/kinetic"
	kineticStatePkgPath    = "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time adapter pins: no root adapter is needed for the two ports.
var (
	_ kinetic.StatePort      = (*State)(nil)
	_ kinetic.ThreatMatcher  = (*ThreatIndex)(nil)
	_ kinetic.ResponseHost   = (*State)(nil)
	_ kinetic.BlockCore      = (*CoreClient)(nil)
	_ kinetic.BlockCore      = (*mockNetworkBlockCore)(nil)
	_ kinetic.XDRContextSink = (*XDREngine)(nil)
)

// Compile-time alias pins: each historical root type is the moved type itself,
// not a similarly shaped root copy (a defined copy would not be assignable).
var (
	_ KineticEvent           = kinetic.KineticEvent{}
	_ BoundedEventQueue      = kinetic.BoundedEventQueue{}
	_ KineticRuleDefinition  = kinetic.KineticRuleDefinition{}
	_ KineticRuleRegistry    = kinetic.KineticRuleRegistry{}
	_ KineticStrikeCache     = kinetic.KineticStrikeCache{}
	_ KineticStrikeSummary   = kinetic.KineticStrikeSummary{}
	_ IngressPacket          = kinetic.IngressPacket{}
	_ IPTrackingBucket       = kinetic.IPTrackingBucket{}
	_ SubnetV4Bucket         = kinetic.SubnetV4Bucket{}
	_ WideV4Bucket           = kinetic.WideV4Bucket{}
	_ SubnetV6Bucket         = kinetic.SubnetV6Bucket{}
	_ KineticEngine          = kinetic.KineticEngine{}
	_ KineticSourceSnapshot  = kinetic.KineticSourceSnapshot{}
	_ KineticPortActivity    = kinetic.KineticPortActivity{}
	_ KineticTrafficWindow   = kinetic.KineticTrafficWindow{}
	_ KineticWindowSpec      = kinetic.KineticWindowSpec{}
	_ KineticSubnetAggregate = kinetic.KineticSubnetAggregate{}
	_ KineticTopRule         = kinetic.KineticTopRule{}
	_ KineticTopPort         = kinetic.KineticTopPort{}
	_ KineticTrafficBucket   = kinetic.KineticTrafficBucket{}
	_ NetworkDecision        = kinetic.NetworkDecision{}
	_ KineticResponseEngine  = kinetic.KineticResponseEngine{}
	_ TargetReputation       = kinetic.TargetReputation{}
)

// Compile-time alias pins for the seven state DTOs (alias anchor A).
var (
	_ DefenseLayer                   = statecore.DefenseLayer("")
	_ statecore.DefenseLayer         = DefenseLayer("")
	_ EnforcementMode                = statecore.EnforcementMode("")
	_ statecore.EnforcementMode      = EnforcementMode("")
	_ SensorCoverageStatus           = statecore.SensorCoverageStatus("")
	_ statecore.SensorCoverageStatus = SensorCoverageStatus("")
	_ SensorCoverage                 = statecore.SensorCoverage{}
	_ statecore.SensorCoverage       = SensorCoverage{}
	_ SystemCoverage                 = statecore.SystemCoverage{}
	_ statecore.SystemCoverage       = SystemCoverage{}
	_ DefenseLayerState              = statecore.DefenseLayerState{}
	_ statecore.DefenseLayerState    = DefenseLayerState{}
	_ KineticTelemetry               = statecore.KineticTelemetry{}
	_ statecore.KineticTelemetry     = KineticTelemetry{}
)

func TestKineticCompatAliasesAndPorts(t *testing.T) {
	t.Parallel()

	moved := []struct {
		name       string
		root, want any
	}{
		{"KineticEvent", KineticEvent{}, kinetic.KineticEvent{}},
		{"BoundedEventQueue", BoundedEventQueue{}, kinetic.BoundedEventQueue{}},
		{"KineticRuleDefinition", KineticRuleDefinition{}, kinetic.KineticRuleDefinition{}},
		{"KineticRuleRegistry", KineticRuleRegistry{}, kinetic.KineticRuleRegistry{}},
		{"KineticStrikeCache", KineticStrikeCache{}, kinetic.KineticStrikeCache{}},
		{"KineticStrikeSummary", KineticStrikeSummary{}, kinetic.KineticStrikeSummary{}},
		{"IngressPacket", IngressPacket{}, kinetic.IngressPacket{}},
		{"IPTrackingBucket", IPTrackingBucket{}, kinetic.IPTrackingBucket{}},
		{"SubnetV4Bucket", SubnetV4Bucket{}, kinetic.SubnetV4Bucket{}},
		{"WideV4Bucket", WideV4Bucket{}, kinetic.WideV4Bucket{}},
		{"SubnetV6Bucket", SubnetV6Bucket{}, kinetic.SubnetV6Bucket{}},
		{"KineticEngine", KineticEngine{}, kinetic.KineticEngine{}},
		{"KineticSourceSnapshot", KineticSourceSnapshot{}, kinetic.KineticSourceSnapshot{}},
		{"KineticPortActivity", KineticPortActivity{}, kinetic.KineticPortActivity{}},
		{"KineticTrafficWindow", KineticTrafficWindow{}, kinetic.KineticTrafficWindow{}},
		{"KineticWindowSpec", KineticWindowSpec{}, kinetic.KineticWindowSpec{}},
		{"KineticSubnetAggregate", KineticSubnetAggregate{}, kinetic.KineticSubnetAggregate{}},
		{"KineticTopRule", KineticTopRule{}, kinetic.KineticTopRule{}},
		{"KineticTopPort", KineticTopPort{}, kinetic.KineticTopPort{}},
		{"KineticTrafficBucket", KineticTrafficBucket{}, kinetic.KineticTrafficBucket{}},
		{"NetworkDecision", NetworkDecision{}, kinetic.NetworkDecision{}},
		{"KineticResponseEngine", KineticResponseEngine{}, kinetic.KineticResponseEngine{}},
		{"TargetReputation", TargetReputation{}, kinetic.TargetReputation{}},
	}
	for _, pair := range moved {
		rootType, movedType := reflect.TypeOf(pair.root), reflect.TypeOf(pair.want)
		if rootType != movedType {
			t.Errorf("%s root type = %v, want alias of %v", pair.name, rootType, movedType)
			continue
		}
		if rootType.PkgPath() != kineticInternalPkgPath {
			t.Errorf("%s pkg path = %q, want %q", pair.name, rootType.PkgPath(), kineticInternalPkgPath)
		}
	}

	dto := []struct {
		name       string
		root, want any
	}{
		{"DefenseLayer", DefenseLayer(""), statecore.DefenseLayer("")},
		{"EnforcementMode", EnforcementMode(""), statecore.EnforcementMode("")},
		{"SensorCoverageStatus", SensorCoverageStatus(""), statecore.SensorCoverageStatus("")},
		{"SensorCoverage", SensorCoverage{}, statecore.SensorCoverage{}},
		{"SystemCoverage", SystemCoverage{}, statecore.SystemCoverage{}},
		{"DefenseLayerState", DefenseLayerState{}, statecore.DefenseLayerState{}},
		{"KineticTelemetry", KineticTelemetry{}, statecore.KineticTelemetry{}},
	}
	for _, pair := range dto {
		rootType, stateType := reflect.TypeOf(pair.root), reflect.TypeOf(pair.want)
		if rootType != stateType {
			t.Errorf("%s root type = %v, want alias of %v", pair.name, rootType, stateType)
			continue
		}
		if rootType.PkgPath() != kineticStatePkgPath {
			t.Errorf("%s pkg path = %q, want %q", pair.name, rootType.PkgPath(), kineticStatePkgPath)
		}
	}

	// *State is directly assignable to kinetic.StatePort; a root *State pointer
	// passes through the facade constructor without an adapter.
	cfg := defaultConfig()
	st := NewState("kinetic-compat", cfg)
	var port kinetic.StatePort = st
	if port == nil {
		t.Fatal("*State did not satisfy kinetic.StatePort")
	}
	if _, ok := any(port).(*State); !ok {
		t.Fatalf("StatePort holds %T, want *State", port)
	}
	engine := NewKineticEngine(cfg.Kinetic, st, NewKineticRuleRegistry(), nil)
	if engine == nil {
		t.Fatal("NewKineticEngine with *State returned nil")
	}
	// The constructor keeps accepting an untyped nil StatePort (no typed nil).
	nilEngine := NewKineticEngine(cfg.Kinetic, nil, NewKineticRuleRegistry(), nil)
	if nilEngine == nil {
		t.Fatal("NewKineticEngine with nil state returned nil")
	}
	if got := nilEngine.SnapshotTelemetry(); got.TrackingCapacity != 65536 {
		t.Fatalf("nil-state SnapshotTelemetry capacity=%d, want 65536", got.TrackingCapacity)
	}
	// *ThreatIndex is directly assignable to kinetic.ThreatMatcher.
	var matcher kinetic.ThreatMatcher = NewThreatIndex()
	if matcher == nil {
		t.Fatal("*ThreatIndex did not satisfy kinetic.ThreatMatcher")
	}
}

// TestKineticCompatResponseAndXRDPins proves the K2/K3a facade stays a true
// alias/error-identity delegation: the response sentinels are the same values
// as the internal ones, the self-IP sentinel is one instance across the root
// guard and the migrated engine, the constructor accepts *State/nil, and the
// XDR root sink is the concrete XDREngine.
func TestKineticCompatResponseAndXRDPins(t *testing.T) {
	t.Parallel()

	sentinels := []struct {
		name       string
		root, want error
	}{
		{"ErrAllowlistProtected", ErrAllowlistProtected, kinetic.ErrAllowlistProtected},
		{"ErrBroadSectorProtected", ErrBroadSectorProtected, kinetic.ErrBroadSectorProtected},
		{"ErrRateLimitThrottled", ErrRateLimitThrottled, kinetic.ErrRateLimitThrottled},
		{"ErrSubnetEvidenceLow", ErrSubnetEvidenceLow, kinetic.ErrSubnetEvidenceLow},
		{"ErrEmergencyStopActive", ErrEmergencyStopActive, kinetic.ErrEmergencyStopActive},
		{"ErrResponseNotReady", ErrResponseNotReady, kinetic.ErrResponseNotReady},
		{"ErrAutoContainDisabled", ErrAutoContainDisabled, kinetic.ErrAutoContainDisabled},
		{"ErrKernelStateDivergent", ErrKernelStateDivergent, kinetic.ErrKernelStateDivergent},
		{"ErrAlreadyEnforced", ErrAlreadyEnforced, kinetic.ErrAlreadyEnforced},
		{"ErrSelfBanPrevented", ErrSelfBanPrevented, kinetic.ErrSelfBanPrevented},
	}
	for _, pair := range sentinels {
		if pair.root != pair.want {
			t.Errorf("%s is a different error instance than the internal sentinel", pair.name)
		}
		if !errors.Is(pair.root, pair.want) || !errors.Is(pair.want, pair.root) {
			t.Errorf("%s errors.Is identity is not symmetric", pair.name)
		}
	}
	if selfBanSourceKinetic != kinetic.SelfBanSourceKinetic {
		t.Fatalf("selfBanSourceKinetic=%q, want internal %q", selfBanSourceKinetic, kinetic.SelfBanSourceKinetic)
	}

	cfg := defaultConfig()
	st := NewState("kinetic-compat-response", cfg)
	resp := NewKineticResponseEngine(cfg, st, nil)
	if resp == nil {
		t.Fatal("NewKineticResponseEngine with *State returned nil")
	}
	if _, ok := any(resp).(*kinetic.KineticResponseEngine); !ok {
		t.Fatalf("response engine holds %T, want *kinetic.KineticResponseEngine", resp)
	}
	if got := resp.TokensForTest(); got != cfg.Kinetic.MaxStrikesPerSec {
		t.Fatalf("initial response tokens=%d, want %d", got, cfg.Kinetic.MaxStrikesPerSec)
	}
	if got := resp.ConfigForTest().Kinetic.MaxStrikesPerSec; got != cfg.Kinetic.MaxStrikesPerSec {
		t.Fatalf("ConfigForTest max strikes=%d, want %d", got, cfg.Kinetic.MaxStrikesPerSec)
	}
	// The constructor keeps accepting an untyped nil ResponseHost (no typed nil).
	if nilHost := NewKineticResponseEngine(cfg, nil, nil); nilHost == nil {
		t.Fatal("NewKineticResponseEngine with nil host returned nil")
	}
	// XDRContext accepts the concrete root engine through the compile-pinned sink.
	engine := &XDREngine{
		state: st, correlator: NewIncidentCorrelator(0),
		dedupe: map[string]time.Time{}, degradeCauses: map[string]string{}, forensicFailures: map[string]int{},
	}
	ctx := kinetic.NewXDRContext(engine)
	if ctx == nil {
		t.Fatal("NewXDRContext with XDREngine returned nil")
	}
	ctx.RecordBlockBatchContext(nil, time.Now().UTC())
}

func TestKineticCompatEvaluatorParity(t *testing.T) {
	t.Parallel()

	sensors := map[string]SensorCoverage{
		"zeta":     {Name: "zeta", Layer: LayerIngressNetwork, Status: CoverageOffline, Required: true},
		"alpha":    {Name: "alpha", Layer: LayerHostXDR, Status: CoverageDegraded, Required: true},
		"optional": {Name: "optional_l7", Layer: LayerApplicationL7, Status: CoverageOffline, Required: false},
	}
	rootCoverage := EvaluateCoverage(sensors)
	movedCoverage := kinetic.EvaluateCoverage(sensors)
	if !reflect.DeepEqual(rootCoverage, movedCoverage) {
		t.Fatalf("EvaluateCoverage parity drift:\nroot=%+v\nmoved=%+v", rootCoverage, movedCoverage)
	}
	if rootCoverage.OverallStatus != CoverageOffline || rootCoverage.Nominal ||
		rootCoverage.Summary != "Critical mandatory sensors offline: zeta" {
		t.Fatalf("unexpected coverage result: %+v", rootCoverage)
	}
	rootJSON, err := json.Marshal(rootCoverage)
	if err != nil {
		t.Fatalf("marshal root coverage: %v", err)
	}
	movedJSON, err := json.Marshal(movedCoverage)
	if err != nil {
		t.Fatalf("marshal moved coverage: %v", err)
	}
	if !bytes.Equal(rootJSON, movedJSON) {
		t.Fatalf("EvaluateCoverage JSON drift:\nroot=%s\nmoved=%s", rootJSON, movedJSON)
	}

	rootDefault := DefaultKineticTelemetry()
	movedDefault := kinetic.DefaultKineticTelemetry()
	if !reflect.DeepEqual(rootDefault, movedDefault) {
		t.Fatalf("DefaultKineticTelemetry parity drift:\nroot=%+v\nmoved=%+v", rootDefault, movedDefault)
	}
	if rootDefault.TrackingCapacity != 65536 || len(rootDefault.Layers) != 8 || len(rootDefault.Coverage.Sensors) != 1 {
		t.Fatalf("DefaultKineticTelemetry shape drift: %+v", rootDefault)
	}
	rootDefaultJSON, err := json.Marshal(rootDefault)
	if err != nil {
		t.Fatalf("marshal root default telemetry: %v", err)
	}
	movedDefaultJSON, err := json.Marshal(movedDefault)
	if err != nil {
		t.Fatalf("marshal moved default telemetry: %v", err)
	}
	if !bytes.Equal(rootDefaultJSON, movedDefaultJSON) {
		t.Fatalf("DefaultKineticTelemetry JSON drift:\nroot=%s\nmoved=%s", rootDefaultJSON, movedDefaultJSON)
	}
}

func TestKineticCompatWrappersAndConstants(t *testing.T) {
	t.Parallel()

	// Enum constants keep the exact internal/kinetic values.
	layers := []struct {
		name      string
		root, kin any
	}{
		{"LayerIngressNetwork", LayerIngressNetwork, kinetic.LayerIngressNetwork},
		{"LayerHostXDR", LayerHostXDR, kinetic.LayerHostXDR},
		{"LayerEgress", LayerEgress, kinetic.LayerEgress},
		{"LayerApplicationL7", LayerApplicationL7, kinetic.LayerApplicationL7},
		{"LayerThreatIntel", LayerThreatIntel, kinetic.LayerThreatIntel},
		{"LayerFIM", LayerFIM, kinetic.LayerFIM},
		{"LayerBootTrust", LayerBootTrust, kinetic.LayerBootTrust},
		{"LayerPolicyTrust", LayerPolicyTrust, kinetic.LayerPolicyTrust},
		{"EnforcementObserve", EnforcementObserve, kinetic.EnforcementObserve},
		{"EnforcementContain", EnforcementContain, kinetic.EnforcementContain},
		{"EnforcementBlock", EnforcementBlock, kinetic.EnforcementBlock},
		{"CoverageOnline", CoverageOnline, kinetic.CoverageOnline},
		{"CoverageDegraded", CoverageDegraded, kinetic.CoverageDegraded},
		{"CoverageOffline", CoverageOffline, kinetic.CoverageOffline},
		{"CoverageDisabled", CoverageDisabled, kinetic.CoverageDisabled},
		{"CoverageNotApplicable", CoverageNotApplicable, kinetic.CoverageNotApplicable},
	}
	for _, c := range layers {
		if c.root != c.kin {
			t.Errorf("%s root=%v internal=%v", c.name, c.root, c.kin)
		}
	}
	if kineticSourceRetention != time.Hour {
		t.Fatalf("kineticSourceRetention=%s, want 1h", kineticSourceRetention)
	}

	// parseKineticWindow wrapper: canonical names + rejection.
	windows := []struct {
		raw      string
		wantName string
		wantDur  time.Duration
	}{
		{"", "live", time.Minute},
		{"live", "live", time.Minute},
		{"1m", "1m", time.Minute},
		{"5m", "5m", 5 * time.Minute},
		{"15m", "15m", 15 * time.Minute},
		{"1h", "1h", time.Hour},
		{"24h", "24h", 24 * time.Hour},
	}
	for _, w := range windows {
		spec, ok := parseKineticWindow(w.raw)
		if !ok || spec.Name != w.wantName || spec.Duration != w.wantDur {
			t.Errorf("parseKineticWindow(%q)=%+v,%v want %s/%s", w.raw, spec, ok, w.wantName, w.wantDur)
		}
	}
	for _, raw := range []string{"2h", "48h", "forever"} {
		if _, ok := parseKineticWindow(raw); ok {
			t.Errorf("parseKineticWindow(%q) accepted an unknown window", raw)
		}
	}

	// kineticConfigFromRuntime wrapper: every runtime scalar overlays the base,
	// and the service-port lists are cloned rather than aliased.
	base := config.DefaultConfig().Kinetic
	runtime := settings.DefaultRuntimeSettings(defaultConfig()).Kinetic
	runtime.Enabled = true
	runtime.EnforcementMode = "block"
	runtime.IPThreshold = 41
	runtime.VelocityLimit = 17
	runtime.MaxTrackingIPs = 2048
	runtime.ServicePortsWeb = []uint16{8080, 8443}
	got := kineticConfigFromRuntime(base, runtime)
	if !got.Enabled || got.EnforcementMode != "block" || got.IPThreshold != 41 ||
		got.VelocityLimit != 17 || got.MaxTrackingIPs != 2048 {
		t.Fatalf("kineticConfigFromRuntime did not overlay runtime settings: %+v", got)
	}
	if !reflect.DeepEqual(got.ServicePortsWeb, []uint16{8080, 8443}) {
		t.Fatalf("ServicePortsWeb=%v, want [8080 8443]", got.ServicePortsWeb)
	}
	runtime.ServicePortsWeb[0] = 1
	if got.ServicePortsWeb[0] != 8080 {
		t.Fatal("kineticConfigFromRuntime aliased the runtime service-port list")
	}

	// Rule registry wrapper: 22 standard rules (10 ingress, 1 threat-intel, 11 L7).
	registry := NewKineticRuleRegistry()
	if n := len(registry.List()); n != 22 {
		t.Fatalf("registry has %d rules, want 22", n)
	}
	if n := registry.CountLayer(LayerIngressNetwork); n != 10 {
		t.Fatalf("ingress rule count=%d, want 10", n)
	}
	if n := registry.CountLayer(LayerApplicationL7); n != 11 {
		t.Fatalf("L7 rule count=%d, want 11", n)
	}
	if n := registry.CountLayer(LayerThreatIntel); n != 1 {
		t.Fatalf("threat-intel rule count=%d, want 1", n)
	}
	if def, ok := registry.Get("NET.INGRESS.WIDE_V4"); !ok || def.BlockEligible || def.ContainEligible {
		t.Fatalf("wide /16 rule lookup failed: ok=%v def=%+v", ok, def)
	}

	// Bounded queue wrapper: fixed capacity, oldest dropped, old name preserved.
	queue := NewBoundedEventQueue(2)
	for i := 0; i < 3; i++ {
		queue.Push(KineticEvent{ID: "q", Hits: i})
	}
	queued, drops := queue.Snapshot()
	if len(queued) != 2 || drops != 1 || queue.Capacity() != 2 || queued[0].Hits != 1 {
		t.Fatalf("queue snapshot=%d drops=%d capacity=%d first=%d, want 2/1/2/1", len(queued), drops, queue.Capacity(), queued[0].Hits)
	}

	// Aggregation + decision wrappers delegate to the moved implementations.
	events := []KineticEvent{
		{RuleID: "RULE.A", Port: 443, Action: "block", Time: time.Unix(10, 0)},
		{RuleID: "RULE.A", Port: 22, Action: "warn", Time: time.Unix(20, 0)},
		{RuleID: "RULE.B", Port: 443, Action: "contain", Time: time.Unix(30, 0)},
	}
	if rules := aggregateKineticRules(events, 10); len(rules) != 2 || rules[0].RuleID != "RULE.A" || rules[0].Count != 2 {
		t.Fatalf("aggregateKineticRules=%+v", rules)
	}
	if ports := aggregateKineticPorts(events, 10); len(ports) != 2 || ports[0].Port != 443 || ports[0].Count != 2 {
		t.Fatalf("aggregateKineticPorts=%+v", ports)
	}
	if decisions := kineticDecisions(events, 10); len(decisions) != 2 || decisions[0].Action != "block" || decisions[1].Action != "contain" {
		t.Fatalf("kineticDecisions=%+v", decisions)
	}
	sources := []KineticSourceSnapshot{
		{Subnet: "203.0.113.0/24", Family: 4, WindowHits: 2, WindowAttempts: 3, Score: 80},
		{Subnet: "203.0.113.0/24", Family: 4, WindowHits: 1, WindowAttempts: 2, Score: 60, Blocked: true},
	}
	if subnets := aggregateKineticSubnets(sources, 10); len(subnets) != 1 || subnets[0].Sources != 2 ||
		subnets[0].WindowHits != 3 || subnets[0].WindowAttempts != 5 || subnets[0].Blocked != 1 || subnets[0].MaxScore != 80 {
		t.Fatalf("aggregateKineticSubnets=%+v", subnets)
	}

	id := generateEventID()
	if !strings.HasPrefix(id, "kin-") || len(id) <= len("kin-") {
		t.Fatalf("generateEventID=%q, want kin-<hex>", id)
	}
	if generateEventID() == generateEventID() {
		t.Fatal("generateEventID returned the same identifier twice")
	}
}

func TestKineticCompatL7SignalMappingAndSeams(t *testing.T) {
	t.Parallel()

	// The root mapping carries only the fields Kinetic reads; every other L7
	// field is deliberately dropped at the boundary.
	rootHello := TLSClientHelloSummary{
		SNI: "example.com", JA3Hash: "ja3-hash", RawJA3String: "ignored", HasALPN: true,
		Malformed: true, DirectIPInSNI: true, StructuralSpoof: true, MaliciousThreat: "ignored",
	}
	hello := kineticTLSHello(rootHello)
	if hello.SNI != "example.com" || hello.JA3Hash != "ja3-hash" {
		t.Fatalf("kineticTLSHello=%+v", hello)
	}
	rootFindings := []L7Finding{{
		RuleID: "TLS.JA3.MALICIOUS", Category: "ignored", Severity: "ignored", Score: 150, Confidence: 100,
		Location: "tls-clienthello", EvidenceSHA256: "digest", FingerprintType: "ja3", Fingerprint: "ja3-hash",
		Summary: "malicious JA3 fixture",
	}}
	mapped := kineticSignalFindings(rootFindings)
	if len(mapped) != 1 {
		t.Fatalf("kineticSignalFindings len=%d, want 1", len(mapped))
	}
	want := kinetic.SignalFinding{
		RuleID: "TLS.JA3.MALICIOUS", Score: 150, Confidence: 100, Location: "tls-clienthello",
		EvidenceSHA256: "digest", FingerprintType: "ja3", Fingerprint: "ja3-hash", Summary: "malicious JA3 fixture",
	}
	if mapped[0] != want {
		t.Fatalf("kineticSignalFindings=%+v, want %+v", mapped[0], want)
	}
	if nilMapped := kineticSignalFindings(nil); nilMapped != nil {
		t.Fatalf("kineticSignalFindings(nil)=%#v, want nil", nilMapped)
	}

	// The mapped DTOs drive IngestTLSFindings exactly like the root L7Finding
	// did: category/severity come from the rule registry, score/confidence and
	// fingerprint fields are carried 1:1, and block enforcement is returned.
	cfg := defaultConfig()
	cfg.Kinetic.EnforcementMode = "block"
	eng := NewKineticEngine(cfg.Kinetic, nil, NewKineticRuleRegistry(), nil)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	events := eng.IngestTLSFindings("203.0.113.57", hello, mapped, now)
	if len(events) != 1 {
		t.Fatalf("IngestTLSFindings emitted %d events, want 1", len(events))
	}
	event := events[0]
	if event.RuleID != "TLS.JA3.MALICIOUS" || event.Action != "block" || event.Score != 150 ||
		event.Confidence != 1.0 || event.Category != "threat_signature" || event.Severity != "critical" {
		t.Fatalf("unexpected TLS event: %+v", event)
	}
	if event.Domain != "example.com" || event.JA3Fingerprint != "ja3-hash" || event.Decision != "malicious JA3 fixture" {
		t.Fatalf("TLS metadata not carried 1:1: %+v", event)
	}
	if event.Metadata["l7_finding"] != true || event.Metadata["l7_location"] != "tls-clienthello" ||
		event.Metadata["evidence_sha256"] != "digest" || event.Metadata["fingerprint_type"] != "ja3" ||
		event.Metadata["fingerprint"] != "ja3-hash" {
		t.Fatalf("TLS evidence metadata not carried 1:1: %+v", event.Metadata)
	}

	// Explicit test/accessor seams stay reachable through the alias. Use a
	// fresh engine so the queued TLS event above cannot mask the queue bound.
	seams := NewKineticEngine(defaultConfig().Kinetic, nil, NewKineticRuleRegistry(), nil)
	if got := seams.EventCapacity(); got != 250 {
		t.Fatalf("EventCapacity()=%d, want 250", got)
	}
	seams.PushEventForTest(KineticEvent{ID: generateEventID(), Time: now, RuleID: "NET.INGRESS.TEST", Port: 443, Action: "warn"})
	if queued, _ := seams.RecentEvents(); len(queued) != 1 {
		t.Fatalf("PushEventForTest left %d queued events, want 1", len(queued))
	}
	if got := seams.TrackedL7BlockWindows(); got != 0 {
		t.Fatalf("fresh engine tracks %d L7 windows, want 0", got)
	}
	// SourceBlockedWithFeeds is the exported spelling of the former unexported
	// helper; a nil engine threat index must stay false.
	if seams.SourceBlockedWithFeeds(net.ParseIP("203.0.113.57"), map[string]bool{}, nil) {
		t.Fatal("nil ThreatMatcher reported a blocked source")
	}
}
