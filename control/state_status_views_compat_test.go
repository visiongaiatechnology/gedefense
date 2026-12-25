// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3 / State-Hub S1 compatibility contract: the nine leaf status DTOs
// moved to internal/state keep their historical package-main names as type
// aliases in state_compat.go. A root alias must be the *same defined type* -
// not a copy, wrapper or converted struct: reflect identity, byte-identical
// JSON and assignment in both directions prove that. State, Snapshot,
// cloneReleaseStatus and the engines remain root-owned and are covered
// unchanged by their existing suites.

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time proof that every historical root name is an alias, not a defined
// copy: plain assignment without conversion must compile in both directions.
var (
	_ ReleaseStatus           = statecore.ReleaseStatus{}
	_ statecore.ReleaseStatus = ReleaseStatus{}

	_ ReleaseReadiness           = statecore.ReleaseReadiness{}
	_ statecore.ReleaseReadiness = ReleaseReadiness{}

	_ ReleaseReadinessSet           = statecore.ReleaseReadinessSet{}
	_ statecore.ReleaseReadinessSet = ReleaseReadinessSet{}

	_ WitnessStatus           = statecore.WitnessStatus{}
	_ statecore.WitnessStatus = WitnessStatus{}

	_ WitnessCheckpointStatus           = statecore.WitnessCheckpointStatus{}
	_ statecore.WitnessCheckpointStatus = WitnessCheckpointStatus{}

	_ WitnessAckStatus           = statecore.WitnessAckStatus{}
	_ statecore.WitnessAckStatus = WitnessAckStatus{}

	_ WitnessOutboxStatus           = statecore.WitnessOutboxStatus{}
	_ statecore.WitnessOutboxStatus = WitnessOutboxStatus{}

	_ StartupStatus           = statecore.StartupStatus{}
	_ statecore.StartupStatus = StartupStatus{}

	_ StartupModuleStatus           = statecore.StartupModuleStatus{}
	_ statecore.StartupModuleStatus = StartupModuleStatus{}
)

// TestStateStatusViewsRootAliases locks the S1 facade: all nine root names are
// the internal/state defined types, serialise byte-identically in zero and fully
// populated form, round-trip through the opposite spelling and remain assignable
// in both directions.
func TestStateStatusViewsRootAliases(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	earlier := at.Add(-time.Hour)
	readyAt := at.Add(30 * time.Minute)

	// Zero values: the root spelling and the internal spelling must resolve to
	// the exact same reflect.Type whose package path is internal/state.
	typePairs := []struct {
		name  string
		root  any
		inner any
	}{
		{"ReleaseStatus", ReleaseStatus{}, statecore.ReleaseStatus{}},
		{"ReleaseReadiness", ReleaseReadiness{}, statecore.ReleaseReadiness{}},
		{"ReleaseReadinessSet", ReleaseReadinessSet{}, statecore.ReleaseReadinessSet{}},
		{"WitnessStatus", WitnessStatus{}, statecore.WitnessStatus{}},
		{"WitnessCheckpointStatus", WitnessCheckpointStatus{}, statecore.WitnessCheckpointStatus{}},
		{"WitnessAckStatus", WitnessAckStatus{}, statecore.WitnessAckStatus{}},
		{"WitnessOutboxStatus", WitnessOutboxStatus{}, statecore.WitnessOutboxStatus{}},
		{"StartupStatus", StartupStatus{}, statecore.StartupStatus{}},
		{"StartupModuleStatus", StartupModuleStatus{}, statecore.StartupModuleStatus{}},
	}
	internalPkgPath := reflect.TypeOf(statecore.ReleaseStatus{}).PkgPath()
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
		{"WitnessStatus.Checkpoint", statusViewsFieldType(t, reflect.TypeOf(WitnessStatus{}), "Checkpoint"), reflect.TypeOf((*statecore.WitnessCheckpointStatus)(nil))},
		{"WitnessStatus.LastAck", statusViewsFieldType(t, reflect.TypeOf(WitnessStatus{}), "LastAck"), reflect.TypeOf((*statecore.WitnessAckStatus)(nil))},
		{"WitnessStatus.Outbox", statusViewsFieldType(t, reflect.TypeOf(WitnessStatus{}), "Outbox"), reflect.TypeOf(statecore.WitnessOutboxStatus{})},
		{"ReleaseReadinessSet.Canary", statusViewsFieldType(t, reflect.TypeOf(ReleaseReadinessSet{}), "Canary"), reflect.TypeOf(statecore.ReleaseReadiness{})},
		{"ReleaseReadinessSet.Enforce", statusViewsFieldType(t, reflect.TypeOf(ReleaseReadinessSet{}), "Enforce"), reflect.TypeOf(statecore.ReleaseReadiness{})},
		{"StartupStatus.Modules", statusViewsFieldType(t, reflect.TypeOf(StartupStatus{}), "Modules"), reflect.TypeOf([]statecore.StartupModuleStatus(nil))},
	}
	for _, nested := range nestedTypes {
		if nested.got != nested.want {
			t.Errorf("%s type = %v, want the internal/state alias target %v", nested.name, nested.got, nested.want)
		}
	}

	// Fully populated values: the same facts spelled once as root aliases and
	// once as internal types must serialise byte-for-byte identically, and the
	// root JSON must decode into the internal value.
	jsonPairs := []struct {
		name  string
		root  any
		inner any
	}{
		{
			name: "ReleaseStatus",
			root: ReleaseStatus{
				Channel: "stable", Phase: "canary", Since: at, Ready: false,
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
			inner: statecore.ReleaseStatus{
				Channel: "stable", Phase: "canary", Since: at, Ready: false,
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
		},
		{
			name: "ReleaseReadiness",
			root: ReleaseReadiness{
				Target: "enforce", Ready: true, Blockers: []string{},
				CurrentPhase: "canary", ReadyAt: &readyAt,
				SoakRemainingSeconds: 30, MinimumSoakSeconds: 300, ElapsedSoakSeconds: 270,
			},
			inner: statecore.ReleaseReadiness{
				Target: "enforce", Ready: true, Blockers: []string{},
				CurrentPhase: "canary", ReadyAt: &readyAt,
				SoakRemainingSeconds: 30, MinimumSoakSeconds: 300, ElapsedSoakSeconds: 270,
			},
		},
		{
			name: "ReleaseReadinessSet",
			root: ReleaseReadinessSet{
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
			inner: statecore.ReleaseReadinessSet{
				Canary: statecore.ReleaseReadiness{
					Target: "canary", Ready: true, Blockers: []string{},
					CurrentPhase: "observe", ReadyAt: &at,
					SoakRemainingSeconds: 0, MinimumSoakSeconds: 60, ElapsedSoakSeconds: 60,
				},
				Enforce: statecore.ReleaseReadiness{
					Target: "enforce", Ready: false,
					Blockers:     []string{"enforce promotion requires canary phase"},
					CurrentPhase: "observe", SoakRemainingSeconds: 300,
					MinimumSoakSeconds: 300, ElapsedSoakSeconds: 0,
				},
			},
		},
		{
			name: "WitnessStatus",
			root: WitnessStatus{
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
			inner: statecore.WitnessStatus{
				Enabled: true, Mode: "http", Wired: true, Healthy: false, Degraded: true,
				DegradedReason: "witness transport unavailable",
				LastError:      "push failed: timeout",
				Checkpoint: &statecore.WitnessCheckpointStatus{
					Epoch: 3, Sequence: 42, HeadHash: "sha256:5f2a9c", ID: "chk-0042",
					CreatedAt: "2026-12-23T22:00:00Z",
				},
				LastAck: &statecore.WitnessAckStatus{
					WitnessSeq: 7, CheckpointID: "chk-0042", At: "2026-12-23T22:01:00Z",
				},
				Outbox: statecore.WitnessOutboxStatus{
					Depth: 4, Bytes: 2048, Full: true, OldestAt: &at,
				},
				ChallengePending: true,
				Equivocation:     true,
				EquivocationAt:   &earlier,
				EquivocationKind: "conflicting_checkpoint",
				QuoteKind:        "checkpoint",
				KeyBinding:       "ed25519",
			},
		},
		{
			name:  "WitnessCheckpointStatus",
			root:  WitnessCheckpointStatus{Epoch: 3, Sequence: 42, HeadHash: "sha256:5f2a9c", ID: "chk-0042", CreatedAt: "2026-12-23T22:00:00Z"},
			inner: statecore.WitnessCheckpointStatus{Epoch: 3, Sequence: 42, HeadHash: "sha256:5f2a9c", ID: "chk-0042", CreatedAt: "2026-12-23T22:00:00Z"},
		},
		{
			name:  "WitnessAckStatus",
			root:  WitnessAckStatus{WitnessSeq: 7, CheckpointID: "chk-0042", At: "2026-12-23T22:01:00Z"},
			inner: statecore.WitnessAckStatus{WitnessSeq: 7, CheckpointID: "chk-0042", At: "2026-12-23T22:01:00Z"},
		},
		{
			name:  "WitnessOutboxStatus",
			root:  WitnessOutboxStatus{Depth: 4, Bytes: 2048, Full: true, OldestAt: &at},
			inner: statecore.WitnessOutboxStatus{Depth: 4, Bytes: 2048, Full: true, OldestAt: &at},
		},
		{
			name:  "StartupModuleStatus",
			root:  StartupModuleStatus{Name: "kernel", State: "failed", Detail: "kernel policy not verified", Healed: true, Blocking: true},
			inner: statecore.StartupModuleStatus{Name: "kernel", State: "failed", Detail: "kernel policy not verified", Healed: true, Blocking: true},
		},
		{
			name: "StartupStatus",
			root: StartupStatus{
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
			inner: statecore.StartupStatus{
				CheckedAt: at,
				Modules: []statecore.StartupModuleStatus{
					{Name: "kernel", State: "failed", Detail: "kernel policy not verified", Healed: true, Blocking: true},
					{Name: "xdr", State: "ok", Healed: false, Blocking: false},
				},
				BlockingIssues: 1, Healed: 2, ReArm: "blocked",
				ReArmReason:  "kernel enforcement not verified",
				Fingerprint:  "release=6.4.5; kernel=7.0.0",
				ReportAgeSec: 12, Stale: false,
			},
		},
	}
	for _, pair := range jsonPairs {
		rootJSON, err := json.Marshal(pair.root)
		if err != nil {
			t.Fatalf("%s root JSON: %v", pair.name, err)
		}
		innerJSON, err := json.Marshal(pair.inner)
		if err != nil {
			t.Fatalf("%s internal JSON: %v", pair.name, err)
		}
		if string(rootJSON) != string(innerJSON) {
			t.Errorf("%s JSON drift:\nroot=%s\ninternal=%s", pair.name, rootJSON, innerJSON)
		}
		decoded := reflect.New(reflect.TypeOf(pair.inner))
		if err := json.Unmarshal(rootJSON, decoded.Interface()); err != nil {
			t.Fatalf("%s root JSON does not decode into internal %T: %v", pair.name, pair.inner, err)
		}
		if got := decoded.Elem().Interface(); !reflect.DeepEqual(got, pair.inner) {
			t.Errorf("%s decoded root JSON = %+v, want internal %+v", pair.name, got, pair.inner)
		}
	}

	// Runtime assignment in both directions, complementing the compile-time
	// checks above: an alias accepts the internal value and vice versa.
	var rootFromInner ReleaseStatus = statecore.ReleaseStatus{Channel: "stable", Phase: "observe", Since: at}
	var innerFromRoot statecore.ReleaseStatus = ReleaseStatus{Channel: "stable", Phase: "observe", Since: at}
	if !reflect.DeepEqual(rootFromInner, innerFromRoot) {
		t.Fatalf("bidirectional assignment produced different values: root=%+v inner=%+v", rootFromInner, innerFromRoot)
	}
}

// statusViewsFieldType resolves one struct field and fails fast if the field
// was renamed or removed.
func statusViewsFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}
