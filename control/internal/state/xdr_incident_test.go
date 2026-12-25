package state

// Internal tests for the six XDR incident DTOs moved in Wave 3 / State-Hub S2
// (xdr_incident.go): the exact incident wire contract, the nested DTO contracts
// and the FindingExplainability alias identity.
//
// The goldens below were captured from the pre-move baseline (S1 HEAD 2d2bfb6,
// before the declarations left the root composition). They pin field names,
// JSON tags, field order, omitempty, nil-vs-empty slices and the nested shapes.
// The root compatibility facade is covered separately by
// control/state_xdr_compat_test.go; these tests never touch State, Snapshot, a
// lock or an engine.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

func xdrIncidentNodeFull(at time.Time) AttackStoryNode {
	return AttackStoryNode{
		NodeID: "node-1", Timestamp: at, Sensor: "EXEC", Category: "EXECUTION",
		EventType: "PROC_EXEC", EntityID: "PID:1001", Actor: "UID:1000",
		Severity: "HIGH", Confidence: 90, CausalEdge: "ROOT_CAUSE",
		CausalParentID: "node-0", EventUUID: "uuid-1",
		Metadata: map[string]string{"b": "2", "a": "1"}, Digest: "digest-1",
	}
}

func xdrIncidentCapabilityFull() GIEFCapability {
	return GIEFCapability{
		Level: "partial", Visibility: "OBSERVED", Degraded: true,
		Reason: "bpf lsm inactive",
	}
}

func xdrIncidentSBCFull() SBCContext {
	return SBCContext{
		Families: []string{"SBC-CRED-04", "SBC-EXEC-02"}, DecayedScore: 1.25,
		HalfLifeMinutes: 30, Corroborations: 2,
	}
}

func xdrIncidentGIEFull() GIEFEnvelope {
	sbc := xdrIncidentSBCFull()
	return GIEFEnvelope{
		Version: "gief/v1.0", Capability: xdrIncidentCapabilityFull(),
		CorrelationQuality: "OBSERVED", SBCFamily: "SBC-CRED-04",
		Stages:         []string{"observe", "correlate"},
		EvidenceHashes: []string{"sha256:aaa", "sha256:bbb"},
		Explanations:   []string{"credential access after exec"},
		Blindspots:     []string{"no kernel proof"}, SBC: &sbc,
	}
}

func xdrIncidentPermitFull() PermitDecision {
	return PermitDecision{
		PermitID: "permit-1", TrustLevel: "TOLERATED",
		Scope: "exec:/usr/local/bin/devtool", Reason: "developer toolchain",
	}
}

func xdrIncidentExplainFull() FindingExplainability {
	return FindingExplainability{
		Stages: []string{"observe", "correlate"}, Rules: []string{"XDR.TEST_RULE"},
		EvidenceHashes: []string{"sha256:aaa"}, CapabilityStatus: "partial",
		ExoneratingEvidenceHint: "signed permit matched",
		Blindspots:              []string{"no kernel proof"},
	}
}

func xdrIncidentFull(at time.Time) XDRIncident {
	node := xdrIncidentNodeFull(at)
	gief := xdrIncidentGIEFull()
	explain := xdrIncidentExplainFull()
	permit := xdrIncidentPermitFull()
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
		AttackStory: []AttackStoryNode{node}, GIEF: &gief,
		Explainability: &explain, Permit: &permit,
	}
}

// xdrIncidentMandatoryKeys are the 11 fields without omitempty: they are always
// present in the wire form, even for the zero incident (rule_ids/categories null).
func xdrIncidentMandatoryKeys() []string {
	return []string{
		"id", "time", "severity", "score", "rule_ids", "categories",
		"summary", "decision", "action", "outcome", "acknowledged",
	}
}

// xdrIncidentAllKeys are all 37 fields in declaration (and therefore JSON) order.
func xdrIncidentAllKeys() []string {
	all := []string{"id", "time", "severity", "score"}
	all = append(all, "response_score", "kill_signals", "pid", "ppid", "start_ticks", "uid",
		"cell_cgroup_id", "socket_family", "process", "executable", "parent", "remote",
		"command_preview", "command_sha256", "request_id", "http_method", "http_host",
		"http_path", "body_sha256")
	all = append(all, xdrIncidentMandatoryKeys()[4:]...)
	all = append(all, "evidence_root", "record_hash", "execution_chain_id",
		"attack_story", "gief", "explainability", "permit")
	return all
}

func xdrIncidentJSONKeys(t *testing.T, raw []byte) map[string]json.RawMessage {
	t.Helper()
	keys := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("decode object keys: %v", err)
	}
	return keys
}

func TestXDRIncidentJSONContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	full := xdrIncidentFull(at)

	zeroGolden := `{"id":"","time":"0001-01-01T00:00:00Z","severity":"","score":0,"rule_ids":null,"categories":null,"summary":"","decision":"","action":"","outcome":"","acknowledged":false}`
	fullGolden := `{"id":"incident-1","time":"2026-12-24T10:00:00.123456789Z","severity":"HIGH","score":80,"response_score":70,"kill_signals":2,"pid":1001,"ppid":1000,"start_ticks":123456,"uid":1000,"cell_cgroup_id":42,"socket_family":2,"process":"curl","executable":"/usr/bin/curl","parent":"/usr/bin/bash","remote":"203.0.113.10:443","command_preview":"curl https://example.invalid/x","command_sha256":"sha256:abc","request_id":"req-1","http_method":"POST","http_host":"example.invalid","http_path":"/api/x","body_sha256":"sha256:def","rule_ids":["XDR.RULE_A","XDR.RULE_B"],"categories":["EXECUTION","CREDENTIAL"],"summary":"credential read after exec","decision":"block","action":"kill","outcome":"killed","acknowledged":true,"evidence_root":"evroot-1","record_hash":"rechash-1","execution_chain_id":"chain-1","attack_story":[{"node_id":"node-1","timestamp":"2026-12-24T10:00:00.123456789Z","sensor":"EXEC","category":"EXECUTION","event_type":"PROC_EXEC","entity_id":"PID:1001","actor":"UID:1000","severity":"HIGH","confidence":90,"causal_edge":"ROOT_CAUSE","causal_parent_id":"node-0","event_uuid":"uuid-1","metadata":{"a":"1","b":"2"},"digest":"digest-1"}],"gief":{"version":"gief/v1.0","capability":{"level":"partial","visibility":"OBSERVED","degraded":true,"reason":"bpf lsm inactive"},"correlation_quality":"OBSERVED","sbc_family":"SBC-CRED-04","stages":["observe","correlate"],"evidence_hashes":["sha256:aaa","sha256:bbb"],"explanations":["credential access after exec"],"blindspots":["no kernel proof"],"sbc":{"families":["SBC-CRED-04","SBC-EXEC-02"],"decayed_score":1.25,"half_life_minutes":30,"corroborations":2}},"explainability":{"stages":["observe","correlate"],"rules":["XDR.TEST_RULE"],"evidence_hashes":["sha256:aaa"],"capability_status":"partial","exonerating_evidence_hint":"signed permit matched","blindspots":["no kernel proof"]},"permit":{"permit_id":"permit-1","trust_level":"TOLERATED","scope":"exec:/usr/local/bin/devtool","reason":"developer toolchain"}}`
	emptySlicesGolden := `{"id":"incident-2","time":"2026-12-24T10:00:00.123456789Z","severity":"LOW","score":1,"rule_ids":[],"categories":[],"summary":"empty slices","decision":"allow","action":"none","outcome":"observed","acknowledged":false}`
	attackStoryOnlyGolden := `{"id":"incident-3","time":"2026-12-24T10:00:00.123456789Z","severity":"LOW","score":10,"rule_ids":["XDR.RULE_A"],"categories":["EXECUTION"],"summary":"attack story only","decision":"allow","action":"none","outcome":"observed","acknowledged":false,"attack_story":[{"node_id":"node-1","timestamp":"2026-12-24T10:00:00.123456789Z","sensor":"EXEC","category":"EXECUTION","event_type":"PROC_EXEC","entity_id":"PID:1001","actor":"UID:1000","severity":"HIGH","confidence":90,"causal_edge":"ROOT_CAUSE","causal_parent_id":"node-0","event_uuid":"uuid-1","metadata":{"a":"1","b":"2"},"digest":"digest-1"}]}`

	cases := []struct {
		name  string
		value XDRIncident
		want  string
	}{
		{"zero", XDRIncident{}, zeroGolden},
		{"full", full, fullGolden},
		{
			"empty slices",
			XDRIncident{
				ID: "incident-2", Time: at, Severity: "LOW", Score: 1,
				RuleIDs: []string{}, Categories: []string{}, Summary: "empty slices",
				Decision: "allow", Action: "none", Outcome: "observed",
			},
			emptySlicesGolden,
		},
		{
			"attack story only",
			XDRIncident{
				ID: "incident-3", Time: at, Severity: "LOW", Score: 10,
				RuleIDs: []string{"XDR.RULE_A"}, Categories: []string{"EXECUTION"},
				Summary: "attack story only", Decision: "allow", Action: "none",
				Outcome: "observed", AttackStory: []AttackStoryNode{xdrIncidentNodeFull(at)},
			},
			attackStoryOnlyGolden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("marshal incident: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("incident JSON drift:\n got: %s\nwant: %s", got, tc.want)
			}
			var decoded XDRIncident
			if err := json.Unmarshal(got, &decoded); err != nil {
				t.Fatalf("unmarshal incident: %v", err)
			}
			again, err := json.Marshal(decoded)
			if err != nil {
				t.Fatalf("re-marshal incident: %v", err)
			}
			if string(again) != tc.want {
				t.Errorf("incident round-trip drift:\n got: %s\nwant: %s", again, tc.want)
			}
		})
	}

	// Exact key sets: zero has only the 11 non-omitempty keys, full has all 37.
	zeroKeys := xdrIncidentJSONKeys(t, []byte(zeroGolden))
	if len(zeroKeys) != len(xdrIncidentMandatoryKeys()) {
		t.Errorf("zero incident key count = %d, want %d", len(zeroKeys), len(xdrIncidentMandatoryKeys()))
	}
	for _, key := range xdrIncidentMandatoryKeys() {
		if _, ok := zeroKeys[key]; !ok {
			t.Errorf("zero incident is missing mandatory key %q", key)
		}
	}
	fullKeys := xdrIncidentJSONKeys(t, []byte(fullGolden))
	if len(fullKeys) != 37 || len(fullKeys) != len(xdrIncidentAllKeys()) {
		t.Errorf("full incident key count = %d, want 37", len(fullKeys))
	}
	for _, key := range xdrIncidentAllKeys() {
		if _, ok := fullKeys[key]; !ok {
			t.Errorf("full incident is missing key %q", key)
		}
	}

	// nil slices marshal as null (zero golden); non-nil empty slices marshal as []
	// and must not be collapsed to null by omitempty.
	if !strings.Contains(zeroGolden, `"rule_ids":null,"categories":null`) {
		t.Fatal("zero incident no longer pins null rule_ids/categories")
	}
	if !strings.Contains(emptySlicesGolden, `"rule_ids":[],"categories":[]`) {
		t.Error("empty incident slices must serialise as [] rather than being omitted or null")
	}
}

func TestXDRIncidentNestedContracts(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	node := xdrIncidentNodeFull(at)
	capability := xdrIncidentCapabilityFull()
	sbc := xdrIncidentSBCFull()
	gief := xdrIncidentGIEFull()
	permit := xdrIncidentPermitFull()
	explain := xdrIncidentExplainFull()

	cases := []struct {
		name  string
		value any
		want  string
		keys  int
	}{
		{"AttackStoryNode zero", AttackStoryNode{}, `{"node_id":"","timestamp":"0001-01-01T00:00:00Z","sensor":"","category":"","event_type":"","entity_id":"","actor":"","severity":"","confidence":0,"causal_edge":"","event_uuid":"","digest":""}`, 12},
		{"AttackStoryNode full", node, `{"node_id":"node-1","timestamp":"2026-12-24T10:00:00.123456789Z","sensor":"EXEC","category":"EXECUTION","event_type":"PROC_EXEC","entity_id":"PID:1001","actor":"UID:1000","severity":"HIGH","confidence":90,"causal_edge":"ROOT_CAUSE","causal_parent_id":"node-0","event_uuid":"uuid-1","metadata":{"a":"1","b":"2"},"digest":"digest-1"}`, 14},
		{"AttackStoryNode causal-parent only", AttackStoryNode{NodeID: "node-2", Timestamp: at, Sensor: "EXEC", Category: "EXECUTION", EventType: "PROC_EXEC", EntityID: "PID:1002", Actor: "UID:1000", Severity: "LOW", Confidence: 10, CausalEdge: "FORKED_FROM", CausalParentID: "node-1", EventUUID: "uuid-2", Digest: "digest-2"}, `{"node_id":"node-2","timestamp":"2026-12-24T10:00:00.123456789Z","sensor":"EXEC","category":"EXECUTION","event_type":"PROC_EXEC","entity_id":"PID:1002","actor":"UID:1000","severity":"LOW","confidence":10,"causal_edge":"FORKED_FROM","causal_parent_id":"node-1","event_uuid":"uuid-2","digest":"digest-2"}`, 13},
		{"AttackStoryNode empty metadata", AttackStoryNode{NodeID: "node-3", Timestamp: at, Sensor: "EXEC", Category: "EXECUTION", EventType: "PROC_EXEC", EntityID: "PID:1003", Actor: "UID:1000", Severity: "LOW", Confidence: 10, CausalEdge: "ROOT_CAUSE", EventUUID: "uuid-3", Metadata: map[string]string{}, Digest: "digest-3"}, `{"node_id":"node-3","timestamp":"2026-12-24T10:00:00.123456789Z","sensor":"EXEC","category":"EXECUTION","event_type":"PROC_EXEC","entity_id":"PID:1003","actor":"UID:1000","severity":"LOW","confidence":10,"causal_edge":"ROOT_CAUSE","event_uuid":"uuid-3","digest":"digest-3"}`, 12},
		{"GIEFEnvelope zero", GIEFEnvelope{}, `{"version":"","capability":{"level":"","visibility":"","degraded":false},"correlation_quality":"","sbc_family":""}`, 4},
		{"GIEFEnvelope full", gief, `{"version":"gief/v1.0","capability":{"level":"partial","visibility":"OBSERVED","degraded":true,"reason":"bpf lsm inactive"},"correlation_quality":"OBSERVED","sbc_family":"SBC-CRED-04","stages":["observe","correlate"],"evidence_hashes":["sha256:aaa","sha256:bbb"],"explanations":["credential access after exec"],"blindspots":["no kernel proof"],"sbc":{"families":["SBC-CRED-04","SBC-EXEC-02"],"decayed_score":1.25,"half_life_minutes":30,"corroborations":2}}`, 9},
		{"GIEFEnvelope empty slices", GIEFEnvelope{Version: "gief/v1.0", Capability: capability, CorrelationQuality: "OBSERVED", SBCFamily: "SBC-CRED-04", Stages: []string{}, EvidenceHashes: []string{}, Explanations: []string{}, Blindspots: []string{}}, `{"version":"gief/v1.0","capability":{"level":"partial","visibility":"OBSERVED","degraded":true,"reason":"bpf lsm inactive"},"correlation_quality":"OBSERVED","sbc_family":"SBC-CRED-04"}`, 4},
		{"GIEFEnvelope sbc without families", GIEFEnvelope{Version: "gief/v1.0", Capability: capability, CorrelationQuality: "OBSERVED", SBCFamily: "SBC-CRED-04", SBC: &SBCContext{DecayedScore: 0.5, HalfLifeMinutes: 30, Corroborations: 0}}, `{"version":"gief/v1.0","capability":{"level":"partial","visibility":"OBSERVED","degraded":true,"reason":"bpf lsm inactive"},"correlation_quality":"OBSERVED","sbc_family":"SBC-CRED-04","sbc":{"decayed_score":0.5,"half_life_minutes":30,"corroborations":0}}`, 5},
		{"GIEFCapability zero", GIEFCapability{}, `{"level":"","visibility":"","degraded":false}`, 3},
		{"GIEFCapability full", capability, `{"level":"partial","visibility":"OBSERVED","degraded":true,"reason":"bpf lsm inactive"}`, 4},
		{"GIEFCapability no reason", GIEFCapability{Level: "full", Visibility: "OBSERVED", Degraded: false}, `{"level":"full","visibility":"OBSERVED","degraded":false}`, 3},
		{"SBCContext zero", SBCContext{}, `{"decayed_score":0,"half_life_minutes":0,"corroborations":0}`, 3},
		{"SBCContext full", sbc, `{"families":["SBC-CRED-04","SBC-EXEC-02"],"decayed_score":1.25,"half_life_minutes":30,"corroborations":2}`, 4},
		{"SBCContext empty families", SBCContext{Families: []string{}, HalfLifeMinutes: 30}, `{"decayed_score":0,"half_life_minutes":30,"corroborations":0}`, 3},
		{"SBCContext nil families", SBCContext{HalfLifeMinutes: 30}, `{"decayed_score":0,"half_life_minutes":30,"corroborations":0}`, 3},
		{"PermitDecision zero", PermitDecision{}, `{"trust_level":""}`, 1},
		{"PermitDecision full", permit, `{"permit_id":"permit-1","trust_level":"TOLERATED","scope":"exec:/usr/local/bin/devtool","reason":"developer toolchain"}`, 4},
		{"PermitDecision trust only", PermitDecision{TrustLevel: "AUTHORIZED"}, `{"trust_level":"AUTHORIZED"}`, 1},
		{"FindingExplainability zero", FindingExplainability{}, `{}`, 0},
		{"FindingExplainability full", explain, `{"stages":["observe","correlate"],"rules":["XDR.TEST_RULE"],"evidence_hashes":["sha256:aaa"],"capability_status":"partial","exonerating_evidence_hint":"signed permit matched","blindspots":["no kernel proof"]}`, 6},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("marshal %s: %v", tc.name, err)
			}
			if string(got) != tc.want {
				t.Errorf("%s JSON drift:\n got: %s\nwant: %s", tc.name, got, tc.want)
			}
			if keys := xdrIncidentJSONKeys(t, got); len(keys) != tc.keys {
				t.Errorf("%s key count = %d, want %d: %s", tc.name, len(keys), tc.keys, got)
			}
			roundTrip := reflect.New(reflect.TypeOf(tc.value))
			if err := json.Unmarshal(got, roundTrip.Interface()); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.name, err)
			}
			again, err := json.Marshal(roundTrip.Interface())
			if err != nil {
				t.Fatalf("re-marshal %s: %v", tc.name, err)
			}
			if string(again) != tc.want {
				t.Errorf("%s round-trip drift:\n got: %s\nwant: %s", tc.name, again, tc.want)
			}
		})
	}

	// Explicit omission checks for the optional nested fields named in the S2
	// scope: none of them may leak as "" / {} / null when unset.
	for _, tc := range []struct {
		name string
		omit string
	}{
		{"AttackStoryNode zero", `"causal_parent_id"`},
		{"AttackStoryNode zero", `"metadata"`},
		{"GIEFEnvelope zero", `"stages"`},
		{"GIEFEnvelope zero", `"evidence_hashes"`},
		{"GIEFEnvelope zero", `"explanations"`},
		{"GIEFEnvelope zero", `"blindspots"`},
		{"GIEFEnvelope zero", `"sbc"`},
		{"GIEFCapability zero", `"reason"`},
		{"SBCContext zero", `"families"`},
		{"PermitDecision zero", `"permit_id"`},
		{"PermitDecision zero", `"scope"`},
		{"PermitDecision zero", `"reason"`},
		{"FindingExplainability zero", `"stages"`},
		{"FindingExplainability zero", `"blindspots"`},
	} {
		var value any
		for _, candidate := range cases {
			if candidate.name == tc.name {
				value = candidate.value
				break
			}
		}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal %s: %v", tc.name, err)
		}
		if strings.Contains(string(raw), tc.omit) {
			t.Errorf("%s unexpectedly emits omitted field %s: %s", tc.name, tc.omit, raw)
		}
	}
	// trust_level is the only required PermitDecision field, even in zero form.
	if got := string(mustXDRIncidentMarshal(t, PermitDecision{})); got != `{"trust_level":""}` {
		t.Errorf("PermitDecision mandatory trust_level drift: %s", got)
	}
}

func mustXDRIncidentMarshal(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %T: %v", value, err)
	}
	return raw
}

// Compile-time proof that the state alias and the policy owner are the same
// type: plain assignment without conversion must compile in both directions.
var (
	_ *FindingExplainability        = (*policy.FindingExplainability)(nil)
	_ *policy.FindingExplainability = (*FindingExplainability)(nil)
)

// TestXDRIncidentExplainabilityAliasIdentity locks option A of the S2 move:
// state.FindingExplainability is an alias of policy.FindingExplainability (the
// struct stays Layer-2b owned), XDRIncident.Explainability has that exact field
// type, both spellings are interchangeable without conversion and the JSON
// block is unchanged.
func TestXDRIncidentExplainabilityAliasIdentity(t *testing.T) {
	t.Parallel()
	aliasType := reflect.TypeOf(FindingExplainability{})
	policyType := reflect.TypeOf(policy.FindingExplainability{})
	if aliasType != policyType {
		t.Fatalf("FindingExplainability = %v, want the policy owner %v", aliasType, policyType)
	}
	if aliasType.PkgPath() != "github.com/visiongaiatechnology/gedefense/control/internal/policy" {
		t.Errorf("FindingExplainability package = %q, want internal/policy", aliasType.PkgPath())
	}
	field, ok := reflect.TypeOf(XDRIncident{}).FieldByName("Explainability")
	if !ok {
		t.Fatal("XDRIncident has no Explainability field")
	}
	fieldType := reflect.TypeOf((*FindingExplainability)(nil))
	policyFieldType := reflect.TypeOf((*policy.FindingExplainability)(nil))
	if field.Type != fieldType || field.Type != policyFieldType {
		t.Errorf("XDRIncident.Explainability type = %v, want *policy.FindingExplainability (%v)", field.Type, policyFieldType)
	}
	if field.Tag.Get("json") != "explainability,omitempty" {
		t.Errorf("XDRIncident.Explainability tag = %q, want explainability,omitempty", field.Tag.Get("json"))
	}

	// Interchangeability without any conversion.
	policyValue := &policy.FindingExplainability{Stages: []string{"observe"}, CapabilityStatus: "partial"}
	var stateAlias *FindingExplainability = policyValue
	var policyBack *policy.FindingExplainability = stateAlias
	if stateAlias != policyValue || policyBack != policyValue {
		t.Fatal("state alias and policy pointer no longer denote the same value")
	}

	explain := xdrIncidentExplainFull()
	got, err := json.Marshal(explain)
	if err != nil {
		t.Fatalf("marshal FindingExplainability: %v", err)
	}
	want := `{"stages":["observe","correlate"],"rules":["XDR.TEST_RULE"],"evidence_hashes":["sha256:aaa"],"capability_status":"partial","exonerating_evidence_hint":"signed permit matched","blindspots":["no kernel proof"]}`
	if string(got) != want {
		t.Errorf("FindingExplainability JSON drift:\n got: %s\nwant: %s", got, want)
	}
	var decodedPolicy policy.FindingExplainability
	if err := json.Unmarshal(got, &decodedPolicy); err != nil {
		t.Fatalf("unmarshal into policy.FindingExplainability: %v", err)
	}
	if !reflect.DeepEqual(decodedPolicy, explain) {
		t.Errorf("policy decode = %+v, want %+v", decodedPolicy, explain)
	}
	again, err := json.Marshal(&decodedPolicy)
	if err != nil {
		t.Fatalf("re-marshal decoded explainability: %v", err)
	}
	if string(again) != want {
		t.Errorf("explainability round-trip drift:\n got: %s\nwant: %s", again, want)
	}

	// An incident built through the policy spelling carries the same wire field
	// and decodes into the state incident contract without a conversion.
	incident := XDRIncident{
		ID: "incident-policy", Time: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		RuleIDs: []string{"XDR.RULE_A"}, Categories: []string{"EXECUTION"},
		Summary: "policy alias", Decision: "allow", Action: "none",
		Outcome: "observed", Explainability: policyValue,
	}
	raw, err := json.Marshal(incident)
	if err != nil {
		t.Fatalf("marshal incident with policy explainability: %v", err)
	}
	if !strings.Contains(string(raw), `"explainability":{"stages":["observe"],"capability_status":"partial"}`) {
		t.Errorf("incident explainability wire form drifted: %s", raw)
	}
	var decodedIncident XDRIncident
	if err := json.Unmarshal(raw, &decodedIncident); err != nil {
		t.Fatalf("unmarshal incident with explainability: %v", err)
	}
	if !reflect.DeepEqual(decodedIncident.Explainability, policyValue) {
		t.Errorf("incident explainability = %+v, want %+v", decodedIncident.Explainability, policyValue)
	}
}
