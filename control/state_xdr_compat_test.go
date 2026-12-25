// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3 / State-Hub S2 compatibility contract: the ten XDR contracts and
// AttackStoryNode.ComputeNodeDigest moved to internal/state keep their
// historical package-main names as type aliases in state_compat.go. A root
// alias must be the *same defined type* - not a copy, wrapper or converted
// struct: reflect identity, byte-identical JSON, the same method set and
// assignment in both directions prove that. FindingExplainability stays the
// existing policy alias in explainability.go. State, Snapshot, AttackStoryGraph
// and the engines remain root-owned and are covered unchanged by their
// existing suites.

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time proof that every historical root name is an alias, not a defined
// copy: plain assignment without conversion must compile in both directions.
var (
	_ XDRStatus           = statecore.XDRStatus{}
	_ statecore.XDRStatus = XDRStatus{}

	_ BehaviorSummary           = statecore.BehaviorSummary{}
	_ statecore.BehaviorSummary = BehaviorSummary{}

	_ RansomSensorStatus           = statecore.RansomSensorStatus{}
	_ statecore.RansomSensorStatus = RansomSensorStatus{}

	_ CredentialGuardStatus           = statecore.CredentialGuardStatus{}
	_ statecore.CredentialGuardStatus = CredentialGuardStatus{}

	_ XDRIncident           = statecore.XDRIncident{}
	_ statecore.XDRIncident = XDRIncident{}

	_ AttackStoryNode           = statecore.AttackStoryNode{}
	_ statecore.AttackStoryNode = AttackStoryNode{}

	_ GIEFEnvelope           = statecore.GIEFEnvelope{}
	_ statecore.GIEFEnvelope = GIEFEnvelope{}

	_ GIEFCapability           = statecore.GIEFCapability{}
	_ statecore.GIEFCapability = GIEFCapability{}

	_ SBCContext           = statecore.SBCContext{}
	_ statecore.SBCContext = SBCContext{}

	_ PermitDecision           = statecore.PermitDecision{}
	_ statecore.PermitDecision = PermitDecision{}

	_ *FindingExplainability           = (*statecore.FindingExplainability)(nil)
	_ *statecore.FindingExplainability = (*FindingExplainability)(nil)
	_ *FindingExplainability           = (*policy.FindingExplainability)(nil)
	_ *policy.FindingExplainability    = (*FindingExplainability)(nil)
)

func stateXDRFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func stateXDRStatusFull(at, earlier time.Time) XDRStatus {
	return XDRStatus{
		Enabled: true, Mode: "enforce", Degraded: true,
		DegradedReason: "lsm hook detached", Processes: 42, OpenConnections: 17,
		IncidentsTotal: 9, ActionsTotal: 5, LastScan: &at, Sensor: "bpf-xdr",
		ProtectedObjects: 128, QueueDepth: 3, QueueCapacity: 256,
		EvaluationDrops: 2, EvaluationsTotal: 1000, AnomaliesTotal: 4,
		Behavior: BehaviorSummary{
			Profiles: 4, WarmProfiles: 3, MaxProfiles: 8, Saturated: true,
			DroppedObservations: 7, LastSaved: &earlier, IntegrityOK: true,
			Error: "profile store degraded",
		},
		RansomSensor: RansomSensorStatus{
			State: "active", Capability: "bpf-lsm", Armed: true, Attached: true,
			Emitted: 12, Drops: 2, StopsOK: 5, StopsFailed: 1, StopsSkipped: 3,
			TrackFailures: 4, Reason: "rename storm observed", SampledAt: &at,
		},
		CredentialGuard: CredentialGuardStatus{
			State: "active", Capability: "bpf-lsm", Active: true, Attached: true,
			Armed: true, Files: 14, Dirs: 3, Emitted: 8, Drops: 1, Denied: 2,
			ReadFailures: 6, Reason: "watching /etc/shadow", SampledAt: &at,
		},
	}
}

func stateXDRInnerStatusFull(at, earlier time.Time) statecore.XDRStatus {
	return statecore.XDRStatus{
		Enabled: true, Mode: "enforce", Degraded: true,
		DegradedReason: "lsm hook detached", Processes: 42, OpenConnections: 17,
		IncidentsTotal: 9, ActionsTotal: 5, LastScan: &at, Sensor: "bpf-xdr",
		ProtectedObjects: 128, QueueDepth: 3, QueueCapacity: 256,
		EvaluationDrops: 2, EvaluationsTotal: 1000, AnomaliesTotal: 4,
		Behavior: statecore.BehaviorSummary{
			Profiles: 4, WarmProfiles: 3, MaxProfiles: 8, Saturated: true,
			DroppedObservations: 7, LastSaved: &earlier, IntegrityOK: true,
			Error: "profile store degraded",
		},
		RansomSensor: statecore.RansomSensorStatus{
			State: "active", Capability: "bpf-lsm", Armed: true, Attached: true,
			Emitted: 12, Drops: 2, StopsOK: 5, StopsFailed: 1, StopsSkipped: 3,
			TrackFailures: 4, Reason: "rename storm observed", SampledAt: &at,
		},
		CredentialGuard: statecore.CredentialGuardStatus{
			State: "active", Capability: "bpf-lsm", Active: true, Attached: true,
			Armed: true, Files: 14, Dirs: 3, Emitted: 8, Drops: 1, Denied: 2,
			ReadFailures: 6, Reason: "watching /etc/shadow", SampledAt: &at,
		},
	}
}

func stateXDRIncidentFull(at time.Time) XDRIncident {
	sbc := SBCContext{
		Families: []string{"SBC-CRED-04", "SBC-EXEC-02"}, DecayedScore: 1.25,
		HalfLifeMinutes: 30, Corroborations: 2,
	}
	return XDRIncident{
		ID: "incident-1", Time: at, Severity: "HIGH", Score: 80,
		ResponseScore: 70, KillSignals: 2, PID: 1001, PPID: 1000,
		StartTicks: 123456, UID: 1000, CellCgroupID: 42, SocketFamily: 2,
		Process: "curl", Executable: "/usr/bin/curl", Parent: "/usr/bin/bash",
		Remote: "203.0.113.10:443", CommandPreview: "curl https://example.invalid/x",
		CommandSHA256: "sha256:abc", RequestID: "req-1", HTTPMethod: "POST",
		HTTPHost: "example.invalid", HTTPPath: "/api/x", BodySHA256: "sha256:def",
		RuleIDs:    []string{"XDR.RULE_A", "XDR.RULE_B"},
		Categories: []string{"EXECUTION", "CREDENTIAL"},
		Summary:    "credential read after exec", Decision: "block", Action: "kill",
		Outcome: "killed", Acknowledged: true, EvidenceRoot: "evroot-1",
		RecordHash: "rechash-1", ExecutionChainID: "chain-1",
		AttackStory: []AttackStoryNode{{
			NodeID: "node-1", Timestamp: at, Sensor: "EXEC", Category: "EXECUTION",
			EventType: "PROC_EXEC", EntityID: "PID:1001", Actor: "UID:1000",
			Severity: "HIGH", Confidence: 90, CausalEdge: "ROOT_CAUSE",
			CausalParentID: "node-0", EventUUID: "uuid-1",
			Metadata: map[string]string{"b": "2", "a": "1"}, Digest: "digest-1",
		}},
		GIEF: &GIEFEnvelope{
			Version: "gief/v1.0", CorrelationQuality: "OBSERVED", SBCFamily: "SBC-CRED-04",
			Capability: GIEFCapability{
				Level: "partial", Visibility: "OBSERVED", Degraded: true,
				Reason: "bpf lsm inactive",
			},
			Stages: []string{"observe", "correlate"}, EvidenceHashes: []string{"sha256:aaa", "sha256:bbb"},
			Explanations: []string{"credential access after exec"},
			Blindspots:   []string{"no kernel proof"}, SBC: &sbc,
		},
		Explainability: &FindingExplainability{
			Stages: []string{"observe", "correlate"}, Rules: []string{"XDR.TEST_RULE"},
			EvidenceHashes: []string{"sha256:aaa"}, CapabilityStatus: "partial",
			ExoneratingEvidenceHint: "signed permit matched",
			Blindspots:              []string{"no kernel proof"},
		},
		Permit: &PermitDecision{
			PermitID: "permit-1", TrustLevel: "TOLERATED",
			Scope: "exec:/usr/local/bin/devtool", Reason: "developer toolchain",
		},
	}
}

func stateXDRInnerIncidentFull(at time.Time) statecore.XDRIncident {
	sbc := statecore.SBCContext{
		Families: []string{"SBC-CRED-04", "SBC-EXEC-02"}, DecayedScore: 1.25,
		HalfLifeMinutes: 30, Corroborations: 2,
	}
	return statecore.XDRIncident{
		ID: "incident-1", Time: at, Severity: "HIGH", Score: 80,
		ResponseScore: 70, KillSignals: 2, PID: 1001, PPID: 1000,
		StartTicks: 123456, UID: 1000, CellCgroupID: 42, SocketFamily: 2,
		Process: "curl", Executable: "/usr/bin/curl", Parent: "/usr/bin/bash",
		Remote: "203.0.113.10:443", CommandPreview: "curl https://example.invalid/x",
		CommandSHA256: "sha256:abc", RequestID: "req-1", HTTPMethod: "POST",
		HTTPHost: "example.invalid", HTTPPath: "/api/x", BodySHA256: "sha256:def",
		RuleIDs:    []string{"XDR.RULE_A", "XDR.RULE_B"},
		Categories: []string{"EXECUTION", "CREDENTIAL"},
		Summary:    "credential read after exec", Decision: "block", Action: "kill",
		Outcome: "killed", Acknowledged: true, EvidenceRoot: "evroot-1",
		RecordHash: "rechash-1", ExecutionChainID: "chain-1",
		AttackStory: []statecore.AttackStoryNode{{
			NodeID: "node-1", Timestamp: at, Sensor: "EXEC", Category: "EXECUTION",
			EventType: "PROC_EXEC", EntityID: "PID:1001", Actor: "UID:1000",
			Severity: "HIGH", Confidence: 90, CausalEdge: "ROOT_CAUSE",
			CausalParentID: "node-0", EventUUID: "uuid-1",
			Metadata: map[string]string{"b": "2", "a": "1"}, Digest: "digest-1",
		}},
		GIEF: &statecore.GIEFEnvelope{
			Version: "gief/v1.0", CorrelationQuality: "OBSERVED", SBCFamily: "SBC-CRED-04",
			Capability: statecore.GIEFCapability{
				Level: "partial", Visibility: "OBSERVED", Degraded: true,
				Reason: "bpf lsm inactive",
			},
			Stages: []string{"observe", "correlate"}, EvidenceHashes: []string{"sha256:aaa", "sha256:bbb"},
			Explanations: []string{"credential access after exec"},
			Blindspots:   []string{"no kernel proof"}, SBC: &sbc,
		},
		Explainability: &statecore.FindingExplainability{
			Stages: []string{"observe", "correlate"}, Rules: []string{"XDR.TEST_RULE"},
			EvidenceHashes: []string{"sha256:aaa"}, CapabilityStatus: "partial",
			ExoneratingEvidenceHint: "signed permit matched",
			Blindspots:              []string{"no kernel proof"},
		},
		Permit: &statecore.PermitDecision{
			PermitID: "permit-1", TrustLevel: "TOLERATED",
			Scope: "exec:/usr/local/bin/devtool", Reason: "developer toolchain",
		},
	}
}

// TestStateXDRRootAliases locks the S2 facade: all ten root names are the
// internal/state defined types, serialise byte-identically in zero and fully
// populated form (every nested type included), round-trip through the opposite
// spelling and keep the pointer-receiver ComputeNodeDigest method.
func TestStateXDRRootAliases(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)

	// Zero values: the root spelling and the internal spelling must resolve to
	// the exact same reflect.Type whose package path is internal/state.
	typePairs := []struct {
		name  string
		root  any
		inner any
	}{
		{"XDRStatus", XDRStatus{}, statecore.XDRStatus{}},
		{"BehaviorSummary", BehaviorSummary{}, statecore.BehaviorSummary{}},
		{"RansomSensorStatus", RansomSensorStatus{}, statecore.RansomSensorStatus{}},
		{"CredentialGuardStatus", CredentialGuardStatus{}, statecore.CredentialGuardStatus{}},
		{"XDRIncident", XDRIncident{}, statecore.XDRIncident{}},
		{"AttackStoryNode", AttackStoryNode{}, statecore.AttackStoryNode{}},
		{"GIEFEnvelope", GIEFEnvelope{}, statecore.GIEFEnvelope{}},
		{"GIEFCapability", GIEFCapability{}, statecore.GIEFCapability{}},
		{"SBCContext", SBCContext{}, statecore.SBCContext{}},
		{"PermitDecision", PermitDecision{}, statecore.PermitDecision{}},
	}
	internalPkgPath := reflect.TypeOf(statecore.XDRStatus{}).PkgPath()
	for _, pair := range typePairs {
		rootType, innerType := reflect.TypeOf(pair.root), reflect.TypeOf(pair.inner)
		if rootType != innerType {
			t.Errorf("%s root type = %v, want alias of internal %v", pair.name, rootType, innerType)
			continue
		}
		if rootType.Name() != pair.name {
			t.Errorf("%s root type name = %q, want %q", pair.name, rootType.Name(), pair.name)
		}
		if rootType.PkgPath() != internalPkgPath {
			t.Errorf("%s root type package = %q, want the internal/state type %q", pair.name, rootType.PkgPath(), internalPkgPath)
		}
		if rootType.Kind() != reflect.Struct {
			t.Errorf("%s kind = %v, want struct", pair.name, rootType.Kind())
		}
		if !rootType.AssignableTo(innerType) || !innerType.AssignableTo(rootType) {
			t.Errorf("%s is not assignable in both directions: root=%v inner=%v", pair.name, rootType, innerType)
		}
		rootZero, err := json.Marshal(pair.root)
		if err != nil {
			t.Fatalf("%s zero root JSON: %v", pair.name, err)
		}
		innerZero, err := json.Marshal(pair.inner)
		if err != nil {
			t.Fatalf("%s zero internal JSON: %v", pair.name, err)
		}
		if string(rootZero) != string(innerZero) {
			t.Errorf("%s zero JSON drift:\nroot=%s\ninternal=%s", pair.name, rootZero, innerZero)
		}
	}

	// Nested field types must be the internal types as well: an alias must not
	// hide a root-side shadow struct behind a nested field.
	nestedTypes := []struct {
		name string
		got  reflect.Type
		want reflect.Type
	}{
		{"XDRStatus.Behavior", stateXDRFieldType(t, reflect.TypeOf(XDRStatus{}), "Behavior"), reflect.TypeOf(statecore.BehaviorSummary{})},
		{"XDRStatus.RansomSensor", stateXDRFieldType(t, reflect.TypeOf(XDRStatus{}), "RansomSensor"), reflect.TypeOf(statecore.RansomSensorStatus{})},
		{"XDRStatus.CredentialGuard", stateXDRFieldType(t, reflect.TypeOf(XDRStatus{}), "CredentialGuard"), reflect.TypeOf(statecore.CredentialGuardStatus{})},
		{"XDRIncident.AttackStory", stateXDRFieldType(t, reflect.TypeOf(XDRIncident{}), "AttackStory"), reflect.TypeOf([]statecore.AttackStoryNode(nil))},
		{"XDRIncident.GIEF", stateXDRFieldType(t, reflect.TypeOf(XDRIncident{}), "GIEF"), reflect.TypeOf((*statecore.GIEFEnvelope)(nil))},
		{"XDRIncident.Permit", stateXDRFieldType(t, reflect.TypeOf(XDRIncident{}), "Permit"), reflect.TypeOf((*statecore.PermitDecision)(nil))},
		{"AttackStoryNode.Metadata", stateXDRFieldType(t, reflect.TypeOf(AttackStoryNode{}), "Metadata"), reflect.TypeOf(map[string]string(nil))},
		{"GIEFEnvelope.Capability", stateXDRFieldType(t, reflect.TypeOf(GIEFEnvelope{}), "Capability"), reflect.TypeOf(statecore.GIEFCapability{})},
		{"GIEFEnvelope.SBC", stateXDRFieldType(t, reflect.TypeOf(GIEFEnvelope{}), "SBC"), reflect.TypeOf((*statecore.SBCContext)(nil))},
		{"SBCContext.Families", stateXDRFieldType(t, reflect.TypeOf(SBCContext{}), "Families"), reflect.TypeOf([]string(nil))},
	}
	for _, nested := range nestedTypes {
		if nested.got != nested.want {
			t.Errorf("%s type = %v, want the internal/state alias target %v", nested.name, nested.got, nested.want)
		}
	}

	// Fully populated values: each root alias value and its independently built
	// internal value must serialise byte-for-byte identically, and the root JSON
	// must decode into the internal value.
	rootStatus, innerStatus := stateXDRStatusFull(at, earlier), stateXDRInnerStatusFull(at, earlier)
	rootIncident, innerIncident := stateXDRIncidentFull(at), stateXDRInnerIncidentFull(at)
	fullPairs := []struct {
		name  string
		root  any
		inner any
	}{
		{"XDRStatus", rootStatus, innerStatus},
		{"BehaviorSummary", rootStatus.Behavior, innerStatus.Behavior},
		{"RansomSensorStatus", rootStatus.RansomSensor, innerStatus.RansomSensor},
		{"CredentialGuardStatus", rootStatus.CredentialGuard, innerStatus.CredentialGuard},
		{"XDRIncident", rootIncident, innerIncident},
		{"AttackStoryNode", rootIncident.AttackStory[0], innerIncident.AttackStory[0]},
		{"GIEFEnvelope", *rootIncident.GIEF, *innerIncident.GIEF},
		{"GIEFCapability", rootIncident.GIEF.Capability, innerIncident.GIEF.Capability},
		{"SBCContext", *rootIncident.GIEF.SBC, *innerIncident.GIEF.SBC},
		{"PermitDecision", *rootIncident.Permit, *innerIncident.Permit},
		{"FindingExplainability", *rootIncident.Explainability, *innerIncident.Explainability},
	}
	for _, pair := range fullPairs {
		rootJSON, err := json.Marshal(pair.root)
		if err != nil {
			t.Fatalf("%s full root JSON: %v", pair.name, err)
		}
		innerJSON, err := json.Marshal(pair.inner)
		if err != nil {
			t.Fatalf("%s full internal JSON: %v", pair.name, err)
		}
		if string(rootJSON) != string(innerJSON) {
			t.Errorf("%s full JSON drift:\nroot=%s\ninternal=%s", pair.name, rootJSON, innerJSON)
		}
		decoded := reflect.New(reflect.TypeOf(pair.inner))
		if err := json.Unmarshal(rootJSON, decoded.Interface()); err != nil {
			t.Fatalf("%s root JSON does not decode into the internal type: %v", pair.name, err)
		}
		again, err := json.Marshal(decoded.Interface())
		if err != nil {
			t.Fatalf("%s re-marshal internal decode: %v", pair.name, err)
		}
		if string(again) != string(rootJSON) {
			t.Errorf("%s cross-spelling round-trip drift:\n got=%s\nwant=%s", pair.name, again, rootJSON)
		}
	}

	// ComputeNodeDigest stays in the alias method set (pointer receiver only) and
	// returns the same known vector through the root and the internal spelling.
	for _, pointerType := range []reflect.Type{
		reflect.TypeOf((*AttackStoryNode)(nil)),
		reflect.TypeOf((*statecore.AttackStoryNode)(nil)),
	} {
		method, ok := pointerType.MethodByName("ComputeNodeDigest")
		if !ok {
			t.Fatalf("%v lost ComputeNodeDigest", pointerType)
		}
		if method.Type.NumIn() != 1 || method.Type.In(0) != pointerType {
			t.Errorf("%v.ComputeNodeDigest receiver signature = %v", pointerType, method.Type)
		}
		if method.Type.NumOut() != 1 || method.Type.Out(0) != reflect.TypeOf("") {
			t.Errorf("%v.ComputeNodeDigest result signature = %v, want string", pointerType, method.Type)
		}
	}
	if _, ok := reflect.TypeOf(AttackStoryNode{}).MethodByName("ComputeNodeDigest"); ok {
		t.Error("ComputeNodeDigest must keep its pointer receiver (value type has no such method)")
	}
	rootDigestNode := AttackStoryNode{
		NodeID: "node-1", Timestamp: time.Unix(1700000000, 123000000).UTC(),
		Sensor: "EXEC", Category: "EXECUTION", EventType: "PROC_EXEC",
		EntityID: "PID:1001", Actor: "UID:1000", Severity: "HIGH",
		Confidence: 90, CausalEdge: "ROOT_CAUSE", CausalParentID: "node-0",
		EventUUID: "uuid-1", Metadata: map[string]string{"b": "2", "a": "1"},
	}
	innerDigestNode := statecore.AttackStoryNode{
		NodeID: "node-1", Timestamp: time.Unix(1700000000, 123000000).UTC(),
		Sensor: "EXEC", Category: "EXECUTION", EventType: "PROC_EXEC",
		EntityID: "PID:1001", Actor: "UID:1000", Severity: "HIGH",
		Confidence: 90, CausalEdge: "ROOT_CAUSE", CausalParentID: "node-0",
		EventUUID: "uuid-1", Metadata: map[string]string{"b": "2", "a": "1"},
	}
	const wantDigest = "561c1fb842e7e03e678b1eb8043e2727767ca59a9bbf22ceebeeb256e773b12e"
	if got := rootDigestNode.ComputeNodeDigest(); got != wantDigest {
		t.Errorf("root AttackStoryNode digest = %s, want %s", got, wantDigest)
	}
	if got := innerDigestNode.ComputeNodeDigest(); got != wantDigest {
		t.Errorf("internal AttackStoryNode digest = %s, want %s", got, wantDigest)
	}
	if rootDigestNode.ComputeNodeDigest() != innerDigestNode.ComputeNodeDigest() {
		t.Error("root and internal AttackStoryNode digests differ")
	}
}

// TestStateXDRExplainabilityAliasIdentity locks the unchanged root alias: the
// root, internal/state and internal/policy spellings are the same defined type,
// XDRIncident.Explainability has exactly that pointer field type, and the JSON
// block is byte-identical and round-trips across all three spellings.
func TestStateXDRExplainabilityAliasIdentity(t *testing.T) {
	t.Parallel()
	rootType := reflect.TypeOf(FindingExplainability{})
	stateType := reflect.TypeOf(statecore.FindingExplainability{})
	policyType := reflect.TypeOf(policy.FindingExplainability{})
	if rootType != stateType || rootType != policyType {
		t.Fatalf("explainability types differ: root=%v state=%v policy=%v", rootType, stateType, policyType)
	}
	if rootType.PkgPath() != "github.com/visiongaiatechnology/gedefense/control/internal/policy" {
		t.Errorf("FindingExplainability package = %q, want internal/policy (alias remains policy-owned)", rootType.PkgPath())
	}
	field := stateXDRFieldType(t, reflect.TypeOf(XDRIncident{}), "Explainability")
	if want := reflect.TypeOf((*policy.FindingExplainability)(nil)); field != want {
		t.Errorf("XDRIncident.Explainability = %v, want *policy.FindingExplainability", field)
	}
	if want := reflect.TypeOf((*statecore.FindingExplainability)(nil)); field != want {
		t.Errorf("XDRIncident.Explainability = %v, want *statecore.FindingExplainability", field)
	}

	// &FindingExplainability{...} is assignable to both the state and policy
	// spellings without a conversion.
	rootValue := &FindingExplainability{
		Stages: []string{"observe", "correlate"}, Rules: []string{"XDR.TEST_RULE"},
		EvidenceHashes: []string{"sha256:aaa"}, CapabilityStatus: "partial",
		ExoneratingEvidenceHint: "signed permit matched",
		Blindspots:              []string{"no kernel proof"},
	}
	var stateAlias *statecore.FindingExplainability = rootValue
	var policyAlias *policy.FindingExplainability = rootValue
	if stateAlias != rootValue || policyAlias != rootValue {
		t.Fatal("root FindingExplainability is not the same pointer through the state/policy aliases")
	}

	// Byte-identical JSON through the root, state and policy spellings.
	const want = `{"stages":["observe","correlate"],"rules":["XDR.TEST_RULE"],"evidence_hashes":["sha256:aaa"],"capability_status":"partial","exonerating_evidence_hint":"signed permit matched","blindspots":["no kernel proof"]}`
	rootJSON, err := json.Marshal(rootValue)
	if err != nil {
		t.Fatalf("marshal root explainability: %v", err)
	}
	stateJSON, err := json.Marshal(stateAlias)
	if err != nil {
		t.Fatalf("marshal state explainability: %v", err)
	}
	policyJSON, err := json.Marshal(policyAlias)
	if err != nil {
		t.Fatalf("marshal policy explainability: %v", err)
	}
	if string(rootJSON) != want || string(stateJSON) != want || string(policyJSON) != want {
		t.Errorf("explainability JSON drift:\n root=%s\nstate=%s\npolicy=%s\n want=%s", rootJSON, stateJSON, policyJSON, want)
	}
	if zero, err := json.Marshal(FindingExplainability{}); err != nil || string(zero) != `{}` {
		t.Errorf("FindingExplainability zero JSON = %s (err %v), want {}", zero, err)
	}

	// An incident with the explainability block set keeps the field through the
	// root -> internal round-trip; a nil block is omitted, not emitted as null.
	incident := XDRIncident{
		ID: "incident-explain", Time: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		RuleIDs: []string{"XDR.RULE_A"}, Categories: []string{"EXECUTION"},
		Summary: "explainability alias", Decision: "allow", Action: "none",
		Outcome: "observed", Explainability: rootValue,
	}
	raw, err := json.Marshal(incident)
	if err != nil {
		t.Fatalf("marshal incident with explainability: %v", err)
	}
	if !reflect.DeepEqual(incident.Explainability, policyAlias) {
		t.Fatal("incident explainability field is not the policy value")
	}
	var decoded statecore.XDRIncident
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal incident into internal type: %v", err)
	}
	if !reflect.DeepEqual(decoded.Explainability, policyAlias) {
		t.Errorf("decoded explainability = %+v, want %+v", decoded.Explainability, policyAlias)
	}
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("re-marshal internal incident: %v", err)
	}
	if string(again) != string(raw) {
		t.Errorf("root -> internal explainability round-trip drift:\n got=%s\nwant=%s", again, raw)
	}
	zeroIncident, err := json.Marshal(XDRIncident{})
	if err != nil {
		t.Fatalf("marshal zero incident: %v", err)
	}
	if string(zeroIncident) != `{"id":"","time":"0001-01-01T00:00:00Z","severity":"","score":0,"rule_ids":null,"categories":null,"summary":"","decision":"","action":"","outcome":"","acknowledged":false}` {
		t.Errorf("zero incident with nil explainability drifted: %s", zeroIncident)
	}
}
