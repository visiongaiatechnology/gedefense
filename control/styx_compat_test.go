// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / W4-S1+S2+S3 compatibility pins for control/internal/styx.
//
// Test-only: this file proves that the pure root facade keeps every historical
// package-main name as a true alias / thin delegation, that *ThreatIndex
// satisfies styx.ThreatMatcher and styxStoryIngestor satisfies
// styx.StoryIngestor without an adapter, that the shared egress classifier,
// allowlist parser, constants and JSON contracts are identical, that the new
// beacon runtime hooks are atomic and nil-safe, that the root wiring guards
// (nil threat index, nil correlator, nil core) keep their behaviour, and that
// the S3 syncer/cgroup aliases, sentinels, bounded text, hooks and sync-status
// JSON contract stay identical to the moved Layer-3 types.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	"github.com/visiongaiatechnology/gedefense/control/internal/styx"
)

const styxCompatInternalPkgPath = "github.com/visiongaiatechnology/gedefense/control/internal/styx"

// styxPhase2RulePCRExfil is the test-only root spelling for the phase-2 PCR rule
// id. The production bridge only needs the sensor name; the constant is pinned
// against internal/styx and the root evidence test asserts the emitted RuleIDs.
const styxPhase2RulePCRExfil = styx.Phase2RulePCRExfil

// W4-S3 test-only spellings: the root identity tests keep their historical
// constant/sentinel names, bound to the exported values in internal/styx so
// errors.Is identity and the drifted/inactive state strings cannot drift.
const (
	styxIdentityResolved   = styx.IdentityResolved
	styxIdentityDrifted    = styx.IdentityDrifted
	styxIdentityUnresolved = styx.IdentityUnresolved
	styxIdentityInactive   = styx.IdentityInactive
	styxIdentityLegacy     = styx.IdentityLegacy
)

var (
	errStyxCgroupPathMissing   = styx.ErrCgroupPathMissing
	errStyxCgroupV2Unavailable = styx.ErrCgroupV2Unavailable
)

// Compile-time pins: the moved ports are satisfied directly by the root types.
var (
	_ styx.ThreatMatcher = (*ThreatIndex)(nil)
	_ styx.StoryIngestor = styxStoryIngestor{}
	_ styx.StoryIngestor = styxStoryPort(nil)
	_ styx.PolicyCore    = (*CoreClient)(nil)
	_ state.EventSink    = (*State)(nil)
)

// TestStyxCompatAliasesAndPorts pins the true aliases (same reflect.Type and
// internal PkgPath, not just same-shaped copies) and the two adapter ports.
func TestStyxCompatAliasesAndPorts(t *testing.T) {
	t.Parallel()

	aliases := []struct {
		name       string
		root, want reflect.Type
	}{
		{"EgressPolicyMode", reflect.TypeOf(EgressPolicyMode("")), reflect.TypeOf(styx.EgressPolicyMode(""))},
		{"EgressRule", reflect.TypeOf(EgressRule{}), reflect.TypeOf(styx.EgressRule{})},
		{"StyxEngine", reflect.TypeOf((*StyxEngine)(nil)).Elem(), reflect.TypeOf((*styx.StyxEngine)(nil)).Elem()},
		{"StyxException", reflect.TypeOf(StyxException{}), reflect.TypeOf(styx.StyxException{})},
		{"StyxValidationException", reflect.TypeOf(StyxValidationException{}), reflect.TypeOf(styx.StyxValidationException{})},
		{"StyxSecurityException", reflect.TypeOf(StyxSecurityException{}), reflect.TypeOf(styx.StyxSecurityException{})},
		{"StyxBeaconConfig", reflect.TypeOf(StyxBeaconConfig{}), reflect.TypeOf(styx.StyxBeaconConfig{})},
		{"StyxBeaconEngine", reflect.TypeOf((*StyxBeaconEngine)(nil)).Elem(), reflect.TypeOf((*styx.StyxBeaconEngine)(nil)).Elem()},
		{"StyxBeaconFlowSnapshot", reflect.TypeOf(StyxBeaconFlowSnapshot{}), reflect.TypeOf(styx.StyxBeaconFlowSnapshot{})},
		{"StyxBeaconSnapshot", reflect.TypeOf(StyxBeaconSnapshot{}), reflect.TypeOf(styx.StyxBeaconSnapshot{})},
		{"StyxPhase2Engine", reflect.TypeOf((*StyxPhase2Engine)(nil)).Elem(), reflect.TypeOf((*styx.StyxPhase2Engine)(nil)).Elem()},
		{"StyxPhase2Report", reflect.TypeOf(StyxPhase2Report{}), reflect.TypeOf(styx.StyxPhase2Report{})},
		{"StyxPhase2EntityReport", reflect.TypeOf(StyxPhase2EntityReport{}), reflect.TypeOf(styx.StyxPhase2EntityReport{})},
		{"StyxSessionSummary", reflect.TypeOf(StyxSessionSummary{}), reflect.TypeOf(styx.StyxSessionSummary{})},
		{"StyxSyncStatus", reflect.TypeOf(StyxSyncStatus{}), reflect.TypeOf(styx.StyxSyncStatus{})},
		{"StyxIdentityState", reflect.TypeOf(StyxIdentityState{}), reflect.TypeOf(styx.IdentityState{})},
	}
	for _, alias := range aliases {
		if alias.root != alias.want {
			t.Errorf("%s root type = %v, want alias of %v", alias.name, alias.root, alias.want)
			continue
		}
		if alias.root.PkgPath() != styxCompatInternalPkgPath {
			t.Errorf("%s pkg path = %q, want %q", alias.name, alias.root.PkgPath(), styxCompatInternalPkgPath)
		}
	}

	// *ThreatIndex satisfies ThreatMatcher directly and keeps live replacement
	// semantics: the engine observes a revision without a new generation cache.
	index := NewThreatIndex()
	index.Replace([]string{"203.0.113.50/32"})
	var matcher styx.ThreatMatcher = index
	if matcher == nil {
		t.Fatal("*ThreatIndex did not satisfy styx.ThreatMatcher")
	}
	if !matcher.ContainsString("203.0.113.50") {
		t.Fatal("live ThreatIndex matcher does not contain the configured C2 address")
	}
	engine := NewStyxEngine(EgressModeMonitored, nil, nil)
	engine.SetThreatIndex(index)
	if got := engine.ThreatIndex(); got == nil || !got.ContainsString("203.0.113.50") {
		t.Fatalf("ThreatIndex() = %v, want live matcher", got)
	}
	allowed, reason, err := engine.EvaluateEgress(context.Background(), "GLOBAL", "*", "203.0.113.50", 443, "TCP", 7, "c2")
	if err != nil || allowed || reason != "DROP_THREAT_INTEL" {
		t.Fatalf("monitored engine with live threat index: allowed=%t reason=%q err=%v", allowed, reason, err)
	}

	// styxStoryIngestor satisfies StoryIngestor and preserves the correlator's
	// single-node digest / evidence-root contract; the zero adapter is honest
	// about a missing correlator instead of panicking on a typed nil.
	now := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	node := AttackStoryNode{
		NodeID: "node-compat", Timestamp: now, Sensor: "STYX_BEACON", Category: "COMMAND_AND_CONTROL",
		EventType: "BEACON_PERIODICITY", EntityID: "203.0.113.9:443", Actor: "PID:10|curl",
		Severity: "high", Confidence: 90, CausalEdge: EdgeEgressAttempted, EventUUID: "evt-compat",
	}
	story := styxStoryIngestor{NewIncidentCorrelator(0)}
	nodes, evidenceRoot, ok := story.IngestStory(now, "PID:10|curl", "STYX_BEACON", "COMMAND_AND_CONTROL", node)
	if !ok || len(nodes) != 1 || evidenceRoot == "" || nodes[0].Digest == "" {
		t.Fatalf("story adapter result: ok=%t nodes=%d root=%q digest=%q", ok, len(nodes), evidenceRoot, nodes[0].Digest)
	}
	if nodes[0].Digest != node.ComputeNodeDigest() {
		t.Fatal("story adapter did not preserve the canonical node digest")
	}
	var missingCorrelator styxStoryIngestor
	if _, _, ok := missingCorrelator.IngestStory(now, "a", "f", "c", node); ok {
		t.Fatal("zero styxStoryIngestor claimed an ingested story")
	}
	var nilStory styxStoryPort
	if nilStory != nil {
		t.Fatal("untyped nil story port is not nil")
	}
}

// TestStyxCompatClassificationAndAllowlistParity pins the shared SSRF/metadata
// predicate, the wrapper constants and the moved allowlist parser.
func TestStyxCompatClassificationAndAllowlistParity(t *testing.T) {
	t.Parallel()

	classify := []struct {
		ip          string
		wantAllowed bool
		wantReason  string
	}{
		// 169.254.169.254 is link-local, so the global-unicast gate reports first;
		// IsCloudMetadataDestination (pinned below) still classifies it as SSRF.
		{"169.254.169.254", false, "destination is not globally routable unicast"},
		{"100.100.100.200", false, "destination is a cloud metadata endpoint"},
		{"168.63.129.16", false, "destination is a cloud metadata endpoint"},
		{"192.0.0.192", false, "destination is a cloud metadata endpoint"},
		{"fd00:ec2::254", false, "destination is a cloud metadata endpoint"},
		{"8.8.8.8", true, ""},
		{"2001:4860:4860::8888", true, ""},
		{"10.0.0.1", false, "destination is a special-use address"},
		{"203.0.113.5", false, "destination is a special-use address"},
		{"::ffff:8.8.8.8", true, ""},
		{"::1", false, "destination is not globally routable unicast"},
	}
	for _, tc := range classify {
		ip := net.ParseIP(tc.ip)
		allowed, reason := ClassifyEgressDestination(ip)
		wantAllowed, wantReason := styx.ClassifyEgressDestination(ip)
		if allowed != wantAllowed || reason != wantReason {
			t.Errorf("ClassifyEgressDestination(%s) = (%t,%q), moved = (%t,%q)", tc.ip, allowed, reason, wantAllowed, wantReason)
		}
		if allowed != tc.wantAllowed || reason != tc.wantReason {
			t.Errorf("ClassifyEgressDestination(%s) = (%t,%q), want (%t,%q)", tc.ip, allowed, reason, tc.wantAllowed, tc.wantReason)
		}
		if IsForbiddenEgressIP(ip) == tc.wantAllowed {
			t.Errorf("IsForbiddenEgressIP(%s) = %t, want %t", tc.ip, !tc.wantAllowed, !tc.wantAllowed)
		}
		if IsCloudMetadataDestination(ip) != styx.IsCloudMetadataDestination(ip) {
			t.Errorf("IsCloudMetadataDestination(%s) differs from moved predicate", tc.ip)
		}
	}
	if allowed, reason := ClassifyEgressDestination(nil); allowed || reason != "invalid destination address" {
		t.Fatalf("nil destination: allowed=%t reason=%q", allowed, reason)
	}
	if !IsCloudMetadataDestination(net.ParseIP("169.254.169.254")) || IsCloudMetadataDestination(net.ParseIP("8.8.8.8")) {
		t.Fatal("IsCloudMetadataDestination lost its historical SSRF contract")
	}

	// Wrapper constants keep the exact internal values.
	constants := []struct {
		name      string
		root, sty any
	}{
		{"EgressModeDefaultDeny", EgressModeDefaultDeny, styx.EgressModeDefaultDeny},
		{"EgressModeWhitelistOnly", EgressModeWhitelistOnly, styx.EgressModeWhitelistOnly},
		{"EgressModeMonitored", EgressModeMonitored, styx.EgressModeMonitored},
		{"MaxTrackedBeaconFlows", MaxTrackedBeaconFlows, styx.MaxTrackedBeaconFlows},
		{"MaxFlowsPerCgroup", MaxFlowsPerCgroup, styx.MaxFlowsPerCgroup},
		{"FlowTTLSeconds", FlowTTLSeconds, styx.FlowTTLSeconds},
		{"MaxIncidentsPerMinute", MaxIncidentsPerMinute, styx.MaxIncidentsPerMinute},
		{"DedupeSeconds", DedupeSeconds, styx.DedupeSeconds},
		{"StyxBeaconEventPeriodicity", StyxBeaconEventPeriodicity, styx.StyxBeaconEventPeriodicity},
		{"StyxBeaconEventAsymmetry", StyxBeaconEventAsymmetry, styx.StyxBeaconEventAsymmetry},
		{"StyxBeaconEventDirectIP", StyxBeaconEventDirectIP, styx.StyxBeaconEventDirectIP},
		{"StyxBeaconRulePeriodicity", StyxBeaconRulePeriodicity, styx.StyxBeaconRulePeriodicity},
		{"StyxBeaconRuleAsymmetry", StyxBeaconRuleAsymmetry, styx.StyxBeaconRuleAsymmetry},
		{"StyxBeaconRuleDirectIP", StyxBeaconRuleDirectIP, styx.StyxBeaconRuleDirectIP},
		{"EdgeEgressAttempted", EdgeEgressAttempted, styx.EdgeEgressAttempted},
		{"Phase2RulePCRExfil", styxPhase2RulePCRExfil, styx.Phase2RulePCRExfil},
		{"Phase2SensorName", styxPhase2SensorName, styx.Phase2SensorName},
		{"Phase2PollInterval", styxPhase2PollInterval, styx.Phase2PollInterval},
		{"Phase2RetryInterval", styxPhase2RetryInterval, styx.Phase2RetryInterval},
		{"IdentityResolved", styxIdentityResolved, styx.IdentityResolved},
		{"IdentityDrifted", styxIdentityDrifted, styx.IdentityDrifted},
		{"IdentityUnresolved", styxIdentityUnresolved, styx.IdentityUnresolved},
		{"IdentityInactive", styxIdentityInactive, styx.IdentityInactive},
		{"IdentityLegacy", styxIdentityLegacy, styx.IdentityLegacy},
	}
	for _, c := range constants {
		if c.root != c.sty {
			t.Errorf("%s root=%v internal=%v", c.name, c.root, c.sty)
		}
	}
	if EdgeEgressAttempted != "EGRESS_ATTEMPTED" {
		t.Fatalf("EdgeEgressAttempted=%q, want EGRESS_ATTEMPTED", EdgeEgressAttempted)
	}

	// parseAllowlistPrefixes wrapper: same masked/host-prefix semantics.
	entries := []string{"", "  10.1.2.3/8 ", "203.0.113.5", "::ffff:192.0.2.4", "not-an-ip", "2001:db8::1/64"}
	got := parseAllowlistPrefixes(entries)
	want := styx.ParseAllowlistPrefixes(entries)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseAllowlistPrefixes parity drift: root=%v moved=%v", got, want)
	}
	wantStrings := []string{"10.0.0.0/8", "203.0.113.5/32", "192.0.2.4/32", "2001:db8::/64"}
	if len(got) != len(wantStrings) {
		t.Fatalf("parseAllowlistPrefixes returned %d prefixes, want %d: %v", len(got), len(wantStrings), got)
	}
	for i, prefix := range got {
		if prefix.String() != wantStrings[i] {
			t.Errorf("parseAllowlistPrefixes[%d] = %s, want %s", i, prefix, wantStrings[i])
		}
	}

}

// TestStyxCompatBeaconRuntimeHooks pins the new beacon API used by the root
// bridge: atomic config projection, capability/DNS setters, config getter and
// the preserved lifecycle-owned fields.
func TestStyxCompatBeaconRuntimeHooks(t *testing.T) {
	t.Parallel()

	clock := newBeaconTestClock()
	engine := NewStyxBeaconEngine(StyxBeaconConfig{
		Enabled: false, Mode: StyxModeOff, FlowCapabilityKnown: true,
		RxObservationCapability: true, Now: clock.Now, PruneInterval: 7 * time.Second,
	}, nil, nil)
	if got := engine.ConfigForTest(); got.PruneInterval != 7*time.Second || got.Now == nil {
		t.Fatalf("constructor defaults lost: %+v", got)
	}
	if engine.FlowPollEnabled() {
		t.Fatal("disabled detector reports flow polling enabled")
	}
	if !engine.FlowCapabilityKnown() {
		t.Fatal("constructor capability fact lost")
	}
	if before := engine.SetFlowCapabilityKnown(false); !before {
		t.Fatal("SetFlowCapabilityKnown(false) did not report the previous true value")
	}
	if engine.FlowCapabilityKnown() {
		t.Fatal("capability remained known after SetFlowCapabilityKnown(false)")
	}
	if before := engine.SetFlowCapabilityKnown(true); before {
		t.Fatal("SetFlowCapabilityKnown(true) did not report the previous false value")
	}
	engine.SetDNSObservationAvailable(true)
	if !engine.ConfigForTest().DNSObservationAvailable {
		t.Fatal("SetDNSObservationAvailable(true) was not applied")
	}
	engine.SetEnabledMode(false, StyxModeOff)
	if got := engine.ConfigForTest(); got.Enabled || got.Mode != StyxModeOff {
		t.Fatalf("SetEnabledMode(false, off) = %+v", got)
	}

	now := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	local := []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	resolvers := []netip.Prefix{netip.MustParsePrefix("10.0.2.3/32")}
	allow := []netip.Prefix{netip.MustParsePrefix("10.0.2.2/32")}
	engine.ApplyRuntimeConfig(StyxBeaconConfig{
		Enabled: true, Mode: StyxModeMonitor,
		ResolverPrefixes: resolvers, AllowPrefixes: allow,
		LocalPrefixSource:       func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")} },
		KernelSoftirqCheck:      func(pid int) bool { return pid == 44 },
		DNSObservationAvailable: true, RxObservationAvailable: false,
	}, local, now)
	got := engine.ConfigForTest()
	if !got.Enabled || got.Mode != StyxModeMonitor || !got.DNSObservationAvailable || got.RxObservationAvailable {
		t.Fatalf("ApplyRuntimeConfig projected fields wrong: %+v", got)
	}
	if !reflect.DeepEqual(got.ResolverPrefixes, resolvers) || !reflect.DeepEqual(got.AllowPrefixes, allow) {
		t.Fatalf("ApplyRuntimeConfig prefix projection wrong: resolvers=%v allow=%v", got.ResolverPrefixes, got.AllowPrefixes)
	}
	if got.LocalPrefixSource == nil || got.KernelSoftirqCheck == nil {
		t.Fatal("ApplyRuntimeConfig dropped the host callbacks")
	}
	// Lifecycle-owned fields survive the policy projection.
	if !got.FlowCapabilityKnown || !got.RxObservationCapability {
		t.Fatalf("ApplyRuntimeConfig clobbered capability facts: %+v", got)
	}
	if got.PruneInterval != 7*time.Second || got.Now == nil {
		t.Fatalf("ApplyRuntimeConfig clobbered lifecycle fields: %+v", got)
	}
	if state := engine.SensorState(); state != "active" {
		t.Fatalf("projected monitor sensor state = %q, want active", state)
	}
	if !engine.FlowPollEnabled() {
		t.Fatal("projected monitor detector reports flow polling disabled")
	}

	// Nil receivers stay safe through every new hook.
	var nilEngine *StyxBeaconEngine
	nilEngine.SetEnabledMode(true, StyxModeMonitor)
	nilEngine.SetDNSObservationAvailable(true)
	if before := nilEngine.SetFlowCapabilityKnown(true); before {
		t.Fatal("nil detector reported a previous capability")
	}
	if nilEngine.FlowPollEnabled() || nilEngine.FlowCapabilityKnown() {
		t.Fatal("nil detector reported polling/capability")
	}
	if got := nilEngine.ConfigForTest(); got.Enabled || got.Mode != "" {
		t.Fatalf("nil detector ConfigForTest = %+v", got)
	}
	nilEngine.ApplyRuntimeConfig(StyxBeaconConfig{Enabled: true}, local, now)
}

// TestStyxCompatJSONErrorAndTypedNilPins pins JSON tags/field order, the typed
// error hierarchy and the nil-safe root wiring guards.
func TestStyxCompatJSONErrorAndTypedNilPins(t *testing.T) {
	t.Parallel()

	// EgressRule JSON: tags, order and content are identical to the moved type.
	rule := EgressRule{
		ID: "RULE-1", ScopeType: "CELL", ScopeID: "gaiacom", Destination: "203.0.113.0/24",
		Port: 443, Protocol: "TCP", Action: "ALLOW", Description: "compat pin",
	}
	rootRuleJSON, err := json.Marshal(rule)
	if err != nil {
		t.Fatalf("marshal root EgressRule: %v", err)
	}
	movedRule := styx.EgressRule(rule)
	movedRuleJSON, err := json.Marshal(movedRule)
	if err != nil {
		t.Fatalf("marshal moved EgressRule: %v", err)
	}
	if !bytes.Equal(rootRuleJSON, movedRuleJSON) {
		t.Fatalf("EgressRule JSON drift:\nroot =%s\nmoved=%s", rootRuleJSON, movedRuleJSON)
	}
	wantRuleJSON := `{"id":"RULE-1","scope_type":"CELL","scope_id":"gaiacom","destination":"203.0.113.0/24","port":443,"protocol":"TCP","action":"ALLOW","description":"compat pin"}`
	if string(rootRuleJSON) != wantRuleJSON {
		t.Fatalf("EgressRule JSON = %s, want %s", rootRuleJSON, wantRuleJSON)
	}

	// StyxBeaconFlowSnapshot JSON: keep tags, omitempty and field order.
	flow := StyxBeaconFlowSnapshot{
		CgroupID: 1, PID: 2, Remote: "203.0.113.9:443", TxBytes: 3, RxBytes: 4, Score: 5,
		Signals: []string{StyxBeaconEventAsymmetry}, Comm: "curl",
	}
	rootFlowJSON, err := json.Marshal(flow)
	if err != nil {
		t.Fatalf("marshal root StyxBeaconFlowSnapshot: %v", err)
	}
	movedFlowJSON, err := json.Marshal(styx.StyxBeaconFlowSnapshot(flow))
	if err != nil {
		t.Fatalf("marshal moved StyxBeaconFlowSnapshot: %v", err)
	}
	if !bytes.Equal(rootFlowJSON, movedFlowJSON) {
		t.Fatalf("StyxBeaconFlowSnapshot JSON drift:\nroot =%s\nmoved=%s", rootFlowJSON, movedFlowJSON)
	}
	wantFlowJSON := `{"cgroup_id":1,"pid":2,"remote":"203.0.113.9:443","tx_bytes":3,"rx_bytes":4,"score":5,"signals":["EXFIL_ASYMMETRY"],"comm":"curl"}`
	if string(rootFlowJSON) != wantFlowJSON {
		t.Fatalf("StyxBeaconFlowSnapshot JSON = %s, want %s", rootFlowJSON, wantFlowJSON)
	}
	emptyJSON, err := json.Marshal(StyxBeaconFlowSnapshot{})
	if err != nil || string(emptyJSON) != `{"cgroup_id":0,"pid":0,"remote":"","tx_bytes":0,"rx_bytes":0,"score":0}` {
		t.Fatalf("empty StyxBeaconFlowSnapshot JSON = %s, err=%v", emptyJSON, err)
	}

	// Typed error hierarchy keeps errors.Is/As and the exact messages.
	cause := errors.New("cause")
	validation := NewStyxValidationException("invalid destination CIDR format", cause)
	if validation.Error() != "invalid destination CIDR format: cause" {
		t.Fatalf("validation error text = %q", validation.Error())
	}
	if !errors.Is(validation, cause) {
		t.Fatal("validation exception does not unwrap its cause")
	}
	var movedValidation *styx.StyxValidationException
	if !errors.As(validation, &movedValidation) || movedValidation != (*styx.StyxValidationException)(validation) {
		t.Fatal("validation exception is not the moved type")
	}
	security := NewStyxSecurityException("blocked", nil)
	if security.Error() != "blocked" {
		t.Fatalf("security error text = %q", security.Error())
	}
	var movedSecurity *styx.StyxSecurityException
	if !errors.As(security, &movedSecurity) {
		t.Fatal("security exception is not the moved *StyxSecurityException type")
	}
	if security.StyxException.Message != "blocked" {
		t.Fatalf("security exception embedded message = %q", security.StyxException.Message)
	}
	if err := NewStyxEngine(EgressModeDefaultDeny, nil, nil).AddRule(EgressRule{}); err == nil {
		t.Fatal("empty egress rule destination accepted")
	} else {
		var typed *StyxValidationException
		if !errors.As(err, &typed) {
			t.Fatalf("AddRule error type = %T, want *StyxValidationException", err)
		}
	}

	// Typed-nil guards: an untyped nil story/sink/index is safe, SetThreatIndex(nil)
	// clears the matcher, and a metadata drop without a story/sink does not panic.
	engine := NewStyxEngine(EgressModeDefaultDeny, nil, nil)
	engine.SetThreatIndex(nil)
	if got := engine.ThreatIndex(); got != nil {
		t.Fatalf("SetThreatIndex(nil) left %v installed", got)
	}
	allowed, reason, err := engine.EvaluateEgress(context.Background(), "GLOBAL", "*", "203.0.113.50", 443, "TCP", 7, "c2")
	if err != nil || allowed || reason != "DROP_DEFAULT_DENY" {
		t.Fatalf("default-deny without threat index: allowed=%t reason=%q err=%v", allowed, reason, err)
	}
	allowed, reason, err = engine.EvaluateEgress(context.Background(), "CELL", "c", "169.254.169.254", 80, "TCP", 7, "curl")
	if err != nil || allowed || reason != "DROP_CLOUD_METADATA_SSRF" {
		t.Fatalf("metadata drop without story/sink: allowed=%t reason=%q err=%v", allowed, reason, err)
	}

	// The detector accepts nil StoryIngestor/sink; nil protocol receivers are safe.
	beacon := NewStyxBeaconEngine(activeBeaconConfig(), nil, nil)
	if state := beacon.SensorState(); state != "active" {
		t.Fatalf("nil-story beacon sensor state = %q, want active", state)
	}
	if incidents := beacon.RecordFlows([]CoreStyxFlowEvent{beaconEvent(1, 10, 1_000_000_000, 1<<20, 65536, 64, "198.51.100.31", 443, 4, 6)}); len(incidents) != 1 {
		t.Fatalf("nil-story beacon emitted %d incidents, want 1", len(incidents))
	}
	var nilBeacon *StyxBeaconEngine
	if nilBeacon.SensorState() != "unavailable" || nilBeacon.Snapshot().SensorState != "unavailable" {
		t.Fatal("nil beacon receiver does not report unavailable")
	}
	if nilBeacon.RecordFlows([]CoreStyxFlowEvent{{Family: 4}}) != nil {
		t.Fatal("nil beacon receiver emitted an incident")
	}
	nilBeacon.RecordFlowPoll(1)
	nilBeacon.Prune(time.Now())

	// The root wiring hands an untyped nil PolicyCore to the syncer when core == nil;
	// the syncer then reports capability-missing instead of dereferencing a nil client.
	runtime := defaultRuntimeSettings(defaultConfig())
	syncer := NewStyxPolicySyncer(nil, nil, runtime)
	if syncer == nil {
		t.Fatal("NewStyxPolicySyncer(nil, ...) returned nil")
	}
	if status := syncer.Sync(context.Background()); status.State != StyxSyncStateCapabilityMissing {
		t.Fatalf("nil-core syncer state = %q, want %q", status.State, StyxSyncStateCapabilityMissing)
	}
}

// TestStyxCompatSyncerCgroupPins pins the S3 root boundary: the syncer/cgroup
// aliases are the moved types, the cgroup sentinels keep their exact identity
// and text, boundedStyxText delegates to BoundedText with the shared 240-byte
// cap, the two test hooks are nil-safe, and StyxSyncStatus/StyxIdentityState
// keep their JSON tags and field order byte-for-byte.
func TestStyxCompatSyncerCgroupPins(t *testing.T) {
	t.Parallel()

	// Compile-time alias pins: the historical root spellings denote the moved
	// Layer-3 types/ports, not root copies or wrappers.
	var (
		_ *styx.PolicySyncer  = (*styxPolicySyncer)(nil)
		_ styx.PolicyCore     = styxPolicyCore(nil)
		_ styx.CgroupResolver = styxCgroupResolver(nil)
	)
	if reflect.TypeOf((*styxPolicySyncer)(nil)) != reflect.TypeOf((*styx.PolicySyncer)(nil)) {
		t.Fatal("styxPolicySyncer is not the moved *styx.PolicySyncer type")
	}

	// Cgroup sentinels keep their identity (errors.Is works across the root
	// alias and the internal resolver) and their exact operator-visible text.
	if errStyxCgroupPathMissing != styx.ErrCgroupPathMissing ||
		!errors.Is(errStyxCgroupPathMissing, styx.ErrCgroupPathMissing) {
		t.Fatal("errStyxCgroupPathMissing is not the identity of styx.ErrCgroupPathMissing")
	}
	if errStyxCgroupV2Unavailable != styx.ErrCgroupV2Unavailable ||
		!errors.Is(errStyxCgroupV2Unavailable, styx.ErrCgroupV2Unavailable) {
		t.Fatal("errStyxCgroupV2Unavailable is not the identity of styx.ErrCgroupV2Unavailable")
	}
	if got, want := errStyxCgroupPathMissing.Error(), "cgroup path is not present in the unified hierarchy"; got != want {
		t.Fatalf("ErrCgroupPathMissing text = %q, want %q", got, want)
	}
	if got, want := errStyxCgroupV2Unavailable.Error(), "cgroup v2 unified hierarchy is not mounted; a cgroup path cannot be resolved"; got != want {
		t.Fatalf("ErrCgroupV2Unavailable text = %q, want %q", got, want)
	}

	// boundedStyxText: the 16 root consumers keep the collapsed, trimmed and
	// 240-byte-bounded status line produced by the single internal helper.
	if got := boundedStyxText(nil); got != "" {
		t.Fatalf("boundedStyxText(nil) = %q, want empty", got)
	}
	if got, want := boundedStyxText(errors.New("  first\nsecond\t third  ")), "first second third"; got != want {
		t.Fatalf("boundedStyxText collapse = %q, want %q", got, want)
	}
	longErr := errors.New(strings.Repeat("x", styxStatusErrorMaxBytes+50))
	if got := boundedStyxText(longErr); len(got) != styxStatusErrorMaxBytes {
		t.Fatalf("boundedStyxText length = %d, want %d", len(got), styxStatusErrorMaxBytes)
	}
	if got, want := boundedStyxText(longErr), styx.BoundedText(longErr); got != want {
		t.Fatal("boundedStyxText drifted from styx.BoundedText")
	}

	// The S3 test hooks are nil-safe on a nil receiver and leave a fresh syncer
	// in its honest pending state when installed with nil defaults.
	var nilSyncer *styxPolicySyncer
	nilSyncer.SetResolverForTest(nil)
	nilSyncer.SetNowForTest(nil)
	runtime := defaultRuntimeSettings(defaultConfig())
	syncer := NewStyxPolicySyncer(nil, nil, runtime)
	syncer.SetResolverForTest(nil)
	syncer.SetNowForTest(nil)
	if got := syncer.Snapshot(); got.State != StyxSyncStatePending {
		t.Fatalf("fresh syncer state = %q, want %q", got.State, StyxSyncStatePending)
	}
	if status := syncer.Sync(context.Background()); status.State != StyxSyncStateCapabilityMissing {
		t.Fatalf("nil-core syncer after nil hooks = %q, want %q", status.State, StyxSyncStateCapabilityMissing)
	}

	// StyxIdentityState JSON: tags, omitempty and field order unchanged.
	identity := StyxIdentityState{
		Path: "/system.slice/php8.3-fpm.service", CgroupID: 3149,
		State: styxIdentityDrifted, Reason: "cgroup id changed from 3148 to 3149",
	}
	identityJSON, err := json.Marshal(identity)
	if err != nil {
		t.Fatalf("marshal StyxIdentityState: %v", err)
	}
	wantIdentityJSON := `{"path":"/system.slice/php8.3-fpm.service","cgroup_id":3149,"state":"drifted","reason":"cgroup id changed from 3148 to 3149"}`
	if string(identityJSON) != wantIdentityJSON {
		t.Fatalf("StyxIdentityState JSON = %s, want %s", identityJSON, wantIdentityJSON)
	}
	if empty, err := json.Marshal(StyxIdentityState{}); err != nil || string(empty) != `{"path":"","state":""}` {
		t.Fatalf("empty StyxIdentityState JSON = %s, err=%v", empty, err)
	}

	// StyxSyncStatus JSON: tags, omitempty and field order unchanged; the moved
	// type marshals byte-identically for the same value.
	at := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	status := StyxSyncStatus{
		State: StyxSyncStateApplied, Capability: styxWireVersion, Version: "styx-v1", Epoch: "epoch-1",
		Enabled: true, Mode: StyxModeMonitor, LogFlows: true, Cells: 2, AllowRules: 3, Resolvers: 1,
		PathsResolved: 4, PathsUnresolved: 1, PathsInactive: 1, LegacyIDs: 1, CgroupDriftTotal: 7,
		Degraded: true, DegradedReason: "cgroup_path identity degraded", Identities: []StyxIdentityState{identity},
		LastError: "bounded failure text", LastAttemptAt: &at, LastAppliedAt: &at, RetryInSeconds: 10,
	}
	rootStatusJSON, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal StyxSyncStatus: %v", err)
	}
	movedStatusJSON, err := json.Marshal(styx.StyxSyncStatus(status))
	if err != nil {
		t.Fatalf("marshal moved StyxSyncStatus: %v", err)
	}
	if !bytes.Equal(rootStatusJSON, movedStatusJSON) {
		t.Fatalf("StyxSyncStatus JSON drift:\nroot =%s\nmoved=%s", rootStatusJSON, movedStatusJSON)
	}
	wantStatusJSON := `{"state":"applied","capability":"styx-v1","version":"styx-v1","epoch":"epoch-1","enabled":true,"mode":"monitor","log_flows":true,"cells":2,"allow_rules":3,"dns_resolvers":1,"paths_resolved":4,"paths_unresolved":1,"paths_inactive":1,"legacy_ids":1,"cgroup_drift_total":7,"degraded":true,"degraded_reason":"cgroup_path identity degraded","identities":[{"path":"/system.slice/php8.3-fpm.service","cgroup_id":3149,"state":"drifted","reason":"cgroup id changed from 3148 to 3149"}],"last_error":"bounded failure text","last_attempt_at":"2026-12-24T20:00:00Z","last_applied_at":"2026-12-24T20:00:00Z","retry_in_seconds":10}`
	if string(rootStatusJSON) != wantStatusJSON {
		t.Fatalf("StyxSyncStatus JSON = %s, want %s", rootStatusJSON, wantStatusJSON)
	}
}
