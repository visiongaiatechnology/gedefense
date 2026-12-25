package state

// Internal tests for the nine leaf status DTOs moved in Wave 3 / State-Hub S1
// (status_views.go): the exact JSON contract and the optional witness nesting.
// The goldens below were captured from HEAD c730be5, whose four source files
// are textually identical to the 6bf0c2f baseline for these type blocks:
// json.Marshal of every zero value and every fully populated value pins field
// names, JSON tags, field order, omitempty and nested shapes. The root
// compatibility facade is covered separately by
// control/state_status_views_compat_test.go; these tests never touch State,
// Snapshot, a lock or an engine.

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// statusViewsGolden pairs a status DTO value with its exact expected wire form.
type statusViewsGolden struct {
	name  string
	value any
	want  string
}

// statusViewsGoldenCases is the complete S1 JSON contract: nine types, each as
// zero value and as fully populated value, plus the explicit nil/empty
// Blockers distinction of ReleaseStatus and a representation of a readiness
// target without a ReadyAt pointer.
func statusViewsGoldenCases(at, earlier, readyAt time.Time) []statusViewsGolden {
	return []statusViewsGolden{
		{
			"ReleaseStatus zero",
			ReleaseStatus{},
			`{"channel":"","phase":"","since":"0001-01-01T00:00:00Z","ready":false,"blockers":null,"core_misses":0,"emergency_stop":false,"fail_safe_verified":false,"kernel_policy_state":"","detail":""}`,
		},
		{
			"ReleaseStatus empty blockers",
			ReleaseStatus{
				Channel: "stable", Phase: "observe", Since: at, Ready: true,
				Blockers: []string{}, CoreMisses: 0, EmergencyStop: false,
				FailSafeVerified: false, KernelPolicyState: "verified-observe",
				Detail: "release gates satisfied",
			},
			`{"channel":"stable","phase":"observe","since":"2026-12-23T22:00:00Z","ready":true,"blockers":[],"core_misses":0,"emergency_stop":false,"fail_safe_verified":false,"kernel_policy_state":"verified-observe","detail":"release gates satisfied"}`,
		},
		{
			"ReleaseStatus full",
			ReleaseStatus{
				Channel:                  "stable",
				Phase:                    "canary",
				Since:                    at,
				Ready:                    false,
				Blockers:                 []string{"kernel policy not verified", "allowlist incomplete"},
				PolicyQuarantined:        true,
				PolicyQuarantineDetail:   "policy signature mismatch",
				PolicyQuarantineEvidence: "policy.json.sig",
				AutoDegradeHeld:          true,
				CoreMisses:               2,
				EmergencyStop:            true,
				FailSafeVerified:         true,
				KernelPolicyState:        "verified-enforce",
				LastTransition:           &earlier,
				Detail:                   "fail-safe latched: kernel policy not verified",
				FailSafeReason:           "kernel policy not verified",
				FailSafeAt:               &earlier,
				NominalSince:             &readyAt,
			},
			`{"channel":"stable","phase":"canary","since":"2026-12-23T22:00:00Z","ready":false,"blockers":["kernel policy not verified","allowlist incomplete"],"policy_quarantined":true,"policy_quarantine_detail":"policy signature mismatch","policy_quarantine_evidence":"policy.json.sig","auto_degrade_held":true,"core_misses":2,"emergency_stop":true,"fail_safe_verified":true,"kernel_policy_state":"verified-enforce","last_transition":"2026-12-23T21:00:00Z","detail":"fail-safe latched: kernel policy not verified","fail_safe_reason":"kernel policy not verified","fail_safe_at":"2026-12-23T21:00:00Z","nominal_since":"2026-12-23T22:30:00Z"}`,
		},
		{
			"ReleaseReadiness zero",
			ReleaseReadiness{},
			`{"target":"","ready":false,"blockers":null,"current_phase":"","soak_remaining_seconds":0,"minimum_soak_seconds":0,"elapsed_soak_seconds":0}`,
		},
		{
			"ReleaseReadiness full",
			ReleaseReadiness{
				Target:               "enforce",
				Ready:                true,
				Blockers:             []string{},
				CurrentPhase:         "canary",
				ReadyAt:              &readyAt,
				SoakRemainingSeconds: 30,
				MinimumSoakSeconds:   300,
				ElapsedSoakSeconds:   270,
			},
			`{"target":"enforce","ready":true,"blockers":[],"current_phase":"canary","ready_at":"2026-12-23T22:30:00Z","soak_remaining_seconds":30,"minimum_soak_seconds":300,"elapsed_soak_seconds":270}`,
		},
		{
			"ReleaseReadinessSet zero",
			ReleaseReadinessSet{},
			`{"canary":{"target":"","ready":false,"blockers":null,"current_phase":"","soak_remaining_seconds":0,"minimum_soak_seconds":0,"elapsed_soak_seconds":0},"enforce":{"target":"","ready":false,"blockers":null,"current_phase":"","soak_remaining_seconds":0,"minimum_soak_seconds":0,"elapsed_soak_seconds":0}}`,
		},
		{
			"ReleaseReadinessSet full",
			ReleaseReadinessSet{
				Canary: ReleaseReadiness{
					Target: "canary", Ready: true, Blockers: []string{},
					CurrentPhase: "observe", ReadyAt: &at,
					SoakRemainingSeconds: 0, MinimumSoakSeconds: 60, ElapsedSoakSeconds: 60,
				},
				Enforce: ReleaseReadiness{
					Target: "enforce", Ready: false,
					Blockers:     []string{"enforce promotion requires canary phase"},
					CurrentPhase: "observe", SoakRemainingSeconds: 300,
					MinimumSoakSeconds: 300, ElapsedSoakSeconds: 0,
				},
			},
			`{"canary":{"target":"canary","ready":true,"blockers":[],"current_phase":"observe","ready_at":"2026-12-23T22:00:00Z","soak_remaining_seconds":0,"minimum_soak_seconds":60,"elapsed_soak_seconds":60},"enforce":{"target":"enforce","ready":false,"blockers":["enforce promotion requires canary phase"],"current_phase":"observe","soak_remaining_seconds":300,"minimum_soak_seconds":300,"elapsed_soak_seconds":0}}`,
		},
		{
			"WitnessCheckpointStatus zero",
			WitnessCheckpointStatus{},
			`{"epoch":0,"sequence":0,"id":"","created_at":""}`,
		},
		{
			"WitnessCheckpointStatus full",
			WitnessCheckpointStatus{
				Epoch: 3, Sequence: 42, HeadHash: "sha256:5f2a9c", ID: "chk-0042",
				CreatedAt: "2026-12-23T22:00:00Z",
			},
			`{"epoch":3,"sequence":42,"head_hash":"sha256:5f2a9c","id":"chk-0042","created_at":"2026-12-23T22:00:00Z"}`,
		},
		{
			"WitnessAckStatus zero",
			WitnessAckStatus{},
			`{"witness_seq":0,"checkpoint_id":"","at":""}`,
		},
		{
			"WitnessAckStatus full",
			WitnessAckStatus{
				WitnessSeq: 7, CheckpointID: "chk-0042", At: "2026-12-23T22:01:00Z",
			},
			`{"witness_seq":7,"checkpoint_id":"chk-0042","at":"2026-12-23T22:01:00Z"}`,
		},
		{
			"WitnessOutboxStatus zero",
			WitnessOutboxStatus{},
			`{"depth":0,"bytes":0,"full":false}`,
		},
		{
			"WitnessOutboxStatus full",
			WitnessOutboxStatus{
				Depth: 4, Bytes: 2048, Full: true, OldestAt: &at,
			},
			`{"depth":4,"bytes":2048,"full":true,"oldest_at":"2026-12-23T22:00:00Z"}`,
		},
		{
			"WitnessStatus zero",
			WitnessStatus{},
			`{"enabled":false,"mode":"","wired":false,"healthy":false,"degraded":false,"outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":false,"quote_kind":"","key_binding":""}`,
		},
		{
			"WitnessStatus full",
			WitnessStatus{
				Enabled: true, Mode: "http", Wired: true, Healthy: false, Degraded: true,
				DegradedReason: "witness transport unavailable",
				LastError:      "push failed: timeout",
				Checkpoint: &WitnessCheckpointStatus{
					Epoch: 3, Sequence: 42, HeadHash: "sha256:5f2a9c", ID: "chk-0042",
					CreatedAt: "2026-12-23T22:00:00Z",
				},
				LastAck: &WitnessAckStatus{
					WitnessSeq: 7, CheckpointID: "chk-0042", At: "2026-12-23T22:01:00Z",
				},
				Outbox: WitnessOutboxStatus{
					Depth: 4, Bytes: 2048, Full: true, OldestAt: &at,
				},
				ChallengePending: true,
				Equivocation:     true,
				EquivocationAt:   &earlier,
				EquivocationKind: "conflicting_checkpoint",
				QuoteKind:        "checkpoint",
				KeyBinding:       "ed25519",
			},
			`{"enabled":true,"mode":"http","wired":true,"healthy":false,"degraded":true,"degraded_reason":"witness transport unavailable","last_error":"push failed: timeout","checkpoint":{"epoch":3,"sequence":42,"head_hash":"sha256:5f2a9c","id":"chk-0042","created_at":"2026-12-23T22:00:00Z"},"last_ack":{"witness_seq":7,"checkpoint_id":"chk-0042","at":"2026-12-23T22:01:00Z"},"outbox":{"depth":4,"bytes":2048,"full":true,"oldest_at":"2026-12-23T22:00:00Z"},"challenge_pending":true,"equivocation":true,"equivocation_at":"2026-12-23T21:00:00Z","equivocation_kind":"conflicting_checkpoint","quote_kind":"checkpoint","key_binding":"ed25519"}`,
		},
		{
			"StartupModuleStatus zero",
			StartupModuleStatus{},
			`{"name":"","state":"","healed":false,"blocking":false}`,
		},
		{
			"StartupModuleStatus full",
			StartupModuleStatus{
				Name: "kernel", State: "failed", Detail: "kernel policy not verified",
				Healed: true, Blocking: true,
			},
			`{"name":"kernel","state":"failed","detail":"kernel policy not verified","healed":true,"blocking":true}`,
		},
		{
			"StartupStatus zero",
			StartupStatus{},
			`{"checked_at":"0001-01-01T00:00:00Z","modules":null,"blocking_issues":0,"healed":0,"re_arm":"","report_age_seconds":0,"stale":false}`,
		},
		{
			"StartupStatus full",
			StartupStatus{
				CheckedAt: at,
				Modules: []StartupModuleStatus{
					{Name: "kernel", State: "failed", Detail: "kernel policy not verified", Healed: true, Blocking: true},
					{Name: "xdr", State: "ok", Healed: false, Blocking: false},
				},
				BlockingIssues: 1, Healed: 2, ReArm: "blocked",
				ReArmReason:  "kernel enforcement not verified",
				Fingerprint:  "release=6.4.5; kernel=7.0.0",
				ReportAgeSec: 12, Stale: false,
			},
			`{"checked_at":"2026-12-23T22:00:00Z","modules":[{"name":"kernel","state":"failed","detail":"kernel policy not verified","healed":true,"blocking":true},{"name":"xdr","state":"ok","healed":false,"blocking":false}],"blocking_issues":1,"healed":2,"re_arm":"blocked","re_arm_reason":"kernel enforcement not verified","fingerprint":"release=6.4.5; kernel=7.0.0","report_age_seconds":12,"stale":false}`,
		},
	}
}

// TestStatusViewsJSONContract pins all nine leaf status DTOs against the exact
// JSON goldens recorded before the move: every key, every omitempty omission,
// field order and nested shape. The round-trip through the same struct proves
// the decoder side is unchanged as well.
func TestStatusViewsJSONContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	earlier := at.Add(-time.Hour)
	readyAt := at.Add(30 * time.Minute)

	cases := statusViewsGoldenCases(at, earlier, readyAt)
	if len(cases) < 18 {
		t.Fatalf("JSON contract has %d cases, want at least 18 (nine types, null + full)", len(cases))
	}
	covered := make(map[string]int, 9)
	for _, tc := range cases {
		tc := tc
		covered[reflect.TypeOf(tc.value).Name()]++
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			encoded, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("marshal %T: %v", tc.value, err)
			}
			if string(encoded) != tc.want {
				t.Fatalf("JSON = %s, want %s", encoded, tc.want)
			}
			decoded := reflect.New(reflect.TypeOf(tc.value))
			if err := json.Unmarshal([]byte(tc.want), decoded.Interface()); err != nil {
				t.Fatalf("unmarshal golden JSON into %T: %v", tc.value, err)
			}
			if got := decoded.Elem().Interface(); !reflect.DeepEqual(got, tc.value) {
				t.Fatalf("round-trip = %+v, want %+v", got, tc.value)
			}
		})
	}

	wantTypes := []string{
		"ReleaseStatus", "ReleaseReadiness", "ReleaseReadinessSet",
		"WitnessCheckpointStatus", "WitnessAckStatus", "WitnessOutboxStatus", "WitnessStatus",
		"StartupModuleStatus", "StartupStatus",
	}
	for _, name := range wantTypes {
		if covered[name] < 2 {
			t.Errorf("type %s has %d golden cases, want at least a zero and a full value", name, covered[name])
		}
	}
	if len(covered) != len(wantTypes) {
		t.Errorf("golden cases cover %d types, want exactly %d: %v", len(covered), len(wantTypes), covered)
	}
}

// TestWitnessStatusOptionalNesting proves the witness projection only carries
// the optional nested objects and strings that are actually set. It is a pure
// struct/JSON test and stays independent of WitnessEngine.
func TestWitnessStatusOptionalNesting(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	earlier := time.Date(2026, 12, 23, 21, 0, 0, 0, time.UTC)

	base := WitnessStatus{
		Enabled: true, Mode: "http", Wired: true, Healthy: true,
		QuoteKind: "checkpoint", KeyBinding: "ed25519",
	}
	checkpoint := &WitnessCheckpointStatus{
		Epoch: 3, Sequence: 42, HeadHash: "sha256:5f2a9c", ID: "chk-0042",
		CreatedAt: "2026-12-23T22:00:00Z",
	}
	ack := &WitnessAckStatus{WitnessSeq: 7, CheckpointID: "chk-0042", At: "2026-12-23T22:01:00Z"}
	outbox := WitnessOutboxStatus{Depth: 4, Bytes: 2048, Full: true, OldestAt: &at}
	optionalKeys := []string{"degraded_reason", "last_error", "checkpoint", "last_ack", "equivocation_at", "equivocation_kind"}

	withCheckpoint := base
	withCheckpoint.Checkpoint = checkpoint
	withCheckpointNoHash := base
	withCheckpointNoHash.Checkpoint = &WitnessCheckpointStatus{
		Epoch: 3, Sequence: 42, ID: "chk-0042", CreatedAt: "2026-12-23T22:00:00Z",
	}
	withAck := base
	withAck.LastAck = ack
	withOutboxOldest := base
	withOutboxOldest.Outbox = outbox
	withDegraded := base
	withDegraded.Healthy = false
	withDegraded.Degraded = true
	withDegraded.DegradedReason = "witness transport unavailable"
	withDegraded.LastError = "push failed: timeout"
	withEquivocation := base
	withEquivocation.Equivocation = true
	withEquivocation.EquivocationAt = &earlier
	withEquivocation.EquivocationKind = "conflicting_checkpoint"
	withAll := WitnessStatus{
		Enabled: true, Mode: "http", Wired: true, Healthy: false, Degraded: true,
		DegradedReason:   "witness transport unavailable",
		LastError:        "push failed: timeout",
		Checkpoint:       checkpoint,
		LastAck:          ack,
		Outbox:           outbox,
		ChallengePending: true,
		Equivocation:     true,
		EquivocationAt:   &earlier,
		EquivocationKind: "conflicting_checkpoint",
		QuoteKind:        "checkpoint",
		KeyBinding:       "ed25519",
	}

	cases := []struct {
		name    string
		value   WitnessStatus
		want    string
		present []string
		absent  []string
	}{
		{
			name:    "nil optional fields are omitted",
			value:   base,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":true,"degraded":false,"outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":false,"quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: []string{"outbox"},
			absent:  optionalKeys,
		},
		{
			name:    "checkpoint nests without dragging other optionals",
			value:   withCheckpoint,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":true,"degraded":false,"checkpoint":{"epoch":3,"sequence":42,"head_hash":"sha256:5f2a9c","id":"chk-0042","created_at":"2026-12-23T22:00:00Z"},"outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":false,"quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: []string{"checkpoint", "outbox"},
			absent:  []string{"degraded_reason", "last_error", "last_ack", "equivocation_at", "equivocation_kind"},
		},
		{
			name:    "checkpoint without head hash omits the nested hash",
			value:   withCheckpointNoHash,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":true,"degraded":false,"checkpoint":{"epoch":3,"sequence":42,"id":"chk-0042","created_at":"2026-12-23T22:00:00Z"},"outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":false,"quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: []string{"checkpoint"},
			absent:  []string{"degraded_reason", "last_error", "last_ack", "equivocation_at", "equivocation_kind"},
		},
		{
			name:    "last ack nests without dragging other optionals",
			value:   withAck,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":true,"degraded":false,"last_ack":{"witness_seq":7,"checkpoint_id":"chk-0042","at":"2026-12-23T22:01:00Z"},"outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":false,"quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: []string{"last_ack"},
			absent:  []string{"degraded_reason", "last_error", "checkpoint", "equivocation_at", "equivocation_kind"},
		},
		{
			name:    "outbox oldest_at is optional inside the value outbox",
			value:   withOutboxOldest,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":true,"degraded":false,"outbox":{"depth":4,"bytes":2048,"full":true,"oldest_at":"2026-12-23T22:00:00Z"},"challenge_pending":false,"equivocation":false,"quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: []string{"outbox"},
			absent:  []string{"degraded_reason", "last_error", "checkpoint", "last_ack", "equivocation_at", "equivocation_kind"},
		},
		{
			name:    "degraded reason and last error appear only when set",
			value:   withDegraded,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":false,"degraded":true,"degraded_reason":"witness transport unavailable","last_error":"push failed: timeout","outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":false,"quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: []string{"degraded_reason", "last_error"},
			absent:  []string{"checkpoint", "last_ack", "equivocation_at", "equivocation_kind"},
		},
		{
			name:    "equivocation fields are optional and nest cleanly",
			value:   withEquivocation,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":true,"degraded":false,"outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":true,"equivocation_at":"2026-12-23T21:00:00Z","equivocation_kind":"conflicting_checkpoint","quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: []string{"equivocation_at", "equivocation_kind"},
			absent:  []string{"degraded_reason", "last_error", "checkpoint", "last_ack"},
		},
		{
			name:    "all optional fields set",
			value:   withAll,
			want:    `{"enabled":true,"mode":"http","wired":true,"healthy":false,"degraded":true,"degraded_reason":"witness transport unavailable","last_error":"push failed: timeout","checkpoint":{"epoch":3,"sequence":42,"head_hash":"sha256:5f2a9c","id":"chk-0042","created_at":"2026-12-23T22:00:00Z"},"last_ack":{"witness_seq":7,"checkpoint_id":"chk-0042","at":"2026-12-23T22:01:00Z"},"outbox":{"depth":4,"bytes":2048,"full":true,"oldest_at":"2026-12-23T22:00:00Z"},"challenge_pending":true,"equivocation":true,"equivocation_at":"2026-12-23T21:00:00Z","equivocation_kind":"conflicting_checkpoint","quote_kind":"checkpoint","key_binding":"ed25519"}`,
			present: optionalKeys,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			encoded := statusViewsMustJSON(t, tc.value)
			if encoded != tc.want {
				t.Fatalf("JSON = %s, want %s", encoded, tc.want)
			}
			statusViewsAssertKeys(t, encoded, tc.present, tc.absent)
			var decoded WitnessStatus
			if err := json.Unmarshal([]byte(encoded), &decoded); err != nil {
				t.Fatalf("unmarshal witness status: %v", err)
			}
			if !reflect.DeepEqual(decoded, tc.value) {
				t.Fatalf("round-trip = %+v, want %+v", decoded, tc.value)
			}
		})
	}

	// The nested checkpoint hash is itself optional and must not leak into the
	// parent key set or appear as an empty string.
	raw := statusViewsMustJSON(t, withCheckpointNoHash)
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		t.Fatalf("unmarshal top level: %v", err)
	}
	var nested map[string]json.RawMessage
	if err := json.Unmarshal(top["checkpoint"], &nested); err != nil {
		t.Fatalf("unmarshal nested checkpoint: %v", err)
	}
	if _, ok := nested["head_hash"]; ok {
		t.Fatalf("checkpoint JSON must omit an empty head_hash: %s", top["checkpoint"])
	}
	// Decoding explicit null nested objects yields nil pointers, matching the
	// omitempty representation of an absent checkpoint/last_ack.
	var nulls WitnessStatus
	if err := json.Unmarshal([]byte(`{"checkpoint":null,"last_ack":null}`), &nulls); err != nil {
		t.Fatalf("unmarshal null nested objects: %v", err)
	}
	if nulls.Checkpoint != nil || nulls.LastAck != nil {
		t.Fatalf("null nested objects decoded to non-nil pointers: %+v", nulls)
	}
}

// statusViewsMustJSON marshals a leaf status value and fails the test on error.
func statusViewsMustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal(%T): %v", value, err)
	}
	return string(raw)
}

// statusViewsAssertKeys checks the top-level JSON key presence/absence. Field
// order is pinned by the exact golden comparison in the calling test.
func statusViewsAssertKeys(t *testing.T, raw string, present, absent []string) {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &object); err != nil {
		t.Fatalf("unmarshal JSON object %s: %v", raw, err)
	}
	for _, key := range present {
		if _, ok := object[key]; !ok {
			t.Errorf("JSON %s is missing key %q", raw, key)
		}
	}
	for _, key := range absent {
		if _, ok := object[key]; ok {
			t.Errorf("JSON %s must omit key %q", raw, key)
		}
	}
}
