package state

// Internal tests for the nine leaf status DTOs moved in Wave 3 / State-Hub S1
// (status_views.go): release pointer/nil-empty readiness shapes and the startup
// fresh/stale shapes. The exact JSON goldens and the optional witness nesting
// live in status_views_json_test.go; the root compatibility facade is covered
// by control/state_status_views_compat_test.go. These tests use only the pure
// structs and never touch State, Snapshot, a lock or an engine.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestReleaseReadinessAndStatusPointers pins the pointer fields of the release
// status view, the nil-vs-empty Blockers distinction in both readiness-related
// types and the ready/soak values of ReleaseReadiness and ReleaseReadinessSet.
func TestReleaseReadinessAndStatusPointers(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	earlier := time.Date(2026, 12, 23, 21, 0, 0, 0, time.UTC)
	readyAt := time.Date(2026, 12, 23, 22, 30, 0, 0, time.UTC)

	t.Run("release status omits nil pointers", func(t *testing.T) {
		t.Parallel()
		raw := statusViewsMustJSON(t, ReleaseStatus{
			Channel: "stable", Phase: "observe", Since: at, Ready: true,
			Blockers: []string{}, CoreMisses: 0, EmergencyStop: false,
			FailSafeVerified: false, KernelPolicyState: "verified-observe",
			Detail: "release gates satisfied",
		})
		want := `{"channel":"stable","phase":"observe","since":"2026-12-23T22:00:00Z","ready":true,"blockers":[],"core_misses":0,"emergency_stop":false,"fail_safe_verified":false,"kernel_policy_state":"verified-observe","detail":"release gates satisfied"}`
		if raw != want {
			t.Fatalf("JSON = %s, want %s", raw, want)
		}
		statusViewsAssertKeys(t, raw, nil, []string{
			"last_transition", "fail_safe_at", "nominal_since",
			"policy_quarantined", "policy_quarantine_detail", "policy_quarantine_evidence",
			"auto_degrade_held", "fail_safe_reason",
		})
	})

	t.Run("each release status pointer maps to its own key", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			key  string
			set  func(*ReleaseStatus, *time.Time)
			get  func(*ReleaseStatus) *time.Time
		}{
			{"last_transition", "last_transition", func(s *ReleaseStatus, ts *time.Time) { s.LastTransition = ts }, func(s *ReleaseStatus) *time.Time { return s.LastTransition }},
			{"fail_safe_at", "fail_safe_at", func(s *ReleaseStatus, ts *time.Time) { s.FailSafeAt = ts }, func(s *ReleaseStatus) *time.Time { return s.FailSafeAt }},
			{"nominal_since", "nominal_since", func(s *ReleaseStatus, ts *time.Time) { s.NominalSince = ts }, func(s *ReleaseStatus) *time.Time { return s.NominalSince }},
		}
		allKeys := []string{"last_transition", "fail_safe_at", "nominal_since"}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var status ReleaseStatus
				tc.set(&status, &earlier)
				raw := statusViewsMustJSON(t, status)
				var object map[string]json.RawMessage
				if err := json.Unmarshal([]byte(raw), &object); err != nil {
					t.Fatalf("unmarshal release status: %v", err)
				}
				gotRaw, ok := object[tc.key]
				if !ok {
					t.Fatalf("JSON %s is missing key %q", raw, tc.key)
				}
				if string(gotRaw) != `"2026-12-23T21:00:00Z"` {
					t.Fatalf("%s = %s, want the earlier timestamp", tc.key, gotRaw)
				}
				for _, key := range allKeys {
					if key == tc.key {
						continue
					}
					if _, ok := object[key]; ok {
						t.Fatalf("setting %s must not populate %s: %s", tc.key, key, raw)
					}
				}
				var decoded ReleaseStatus
				if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
					t.Fatalf("unmarshal release status: %v", err)
				}
				if got := tc.get(&decoded); got == nil || !got.Equal(earlier) {
					t.Fatalf("%s did not round-trip: got %v, want %v", tc.key, got, earlier)
				}
				if !reflect.DeepEqual(decoded, status) {
					t.Fatalf("round-trip = %+v, want %+v", decoded, status)
				}
			})
		}
	})

	t.Run("blockers distinguish nil from empty and populated", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name  string
			value []string
			want  string
		}{
			{"nil", nil, "null"},
			{"empty", []string{}, "[]"},
			{"populated", []string{"kernel policy not verified", "allowlist incomplete"}, `["kernel policy not verified","allowlist incomplete"]`},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				releaseRaw := statusViewsMustJSON(t, ReleaseStatus{Blockers: tc.value})
				var releaseObject map[string]json.RawMessage
				if err := json.Unmarshal([]byte(releaseRaw), &releaseObject); err != nil {
					t.Fatalf("unmarshal release status: %v", err)
				}
				if got := string(releaseObject["blockers"]); got != tc.want {
					t.Fatalf("ReleaseStatus blockers = %s, want %s", got, tc.want)
				}
				readinessRaw := statusViewsMustJSON(t, ReleaseReadiness{Blockers: tc.value})
				var readinessObject map[string]json.RawMessage
				if err := json.Unmarshal([]byte(readinessRaw), &readinessObject); err != nil {
					t.Fatalf("unmarshal release readiness: %v", err)
				}
				if got := string(readinessObject["blockers"]); got != tc.want {
					t.Fatalf("ReleaseReadiness blockers = %s, want %s", got, tc.want)
				}

				var releaseDecoded ReleaseStatus
				if err := json.Unmarshal([]byte(releaseRaw), &releaseDecoded); err != nil {
					t.Fatalf("unmarshal release status: %v", err)
				}
				var readinessDecoded ReleaseReadiness
				if err := json.Unmarshal([]byte(readinessRaw), &readinessDecoded); err != nil {
					t.Fatalf("unmarshal release readiness: %v", err)
				}
				if (releaseDecoded.Blockers == nil) != (tc.value == nil) || !reflect.DeepEqual(releaseDecoded.Blockers, tc.value) {
					t.Fatalf("ReleaseStatus blockers round-trip = %#v, want %#v", releaseDecoded.Blockers, tc.value)
				}
				if (readinessDecoded.Blockers == nil) != (tc.value == nil) || !reflect.DeepEqual(readinessDecoded.Blockers, tc.value) {
					t.Fatalf("ReleaseReadiness blockers round-trip = %#v, want %#v", readinessDecoded.Blockers, tc.value)
				}
			})
		}
	})

	t.Run("release readiness keeps ready and soak values and its ready_at pointer", func(t *testing.T) {
		t.Parallel()
		full := ReleaseReadiness{
			Target:               "enforce",
			Ready:                true,
			Blockers:             []string{},
			CurrentPhase:         "canary",
			ReadyAt:              &readyAt,
			SoakRemainingSeconds: 30,
			MinimumSoakSeconds:   300,
			ElapsedSoakSeconds:   270,
		}
		raw := statusViewsMustJSON(t, full)
		want := `{"target":"enforce","ready":true,"blockers":[],"current_phase":"canary","ready_at":"2026-12-23T22:30:00Z","soak_remaining_seconds":30,"minimum_soak_seconds":300,"elapsed_soak_seconds":270}`
		if raw != want {
			t.Fatalf("JSON = %s, want %s", raw, want)
		}
		var decoded ReleaseReadiness
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("unmarshal release readiness: %v", err)
		}
		if !reflect.DeepEqual(decoded, full) {
			t.Fatalf("round-trip = %+v, want %+v", decoded, full)
		}
		if !decoded.Ready || decoded.Target != "enforce" || decoded.CurrentPhase != "canary" {
			t.Fatalf("ready/target/phase changed: %+v", decoded)
		}
		if decoded.ReadyAt == nil || !decoded.ReadyAt.Equal(readyAt) {
			t.Fatalf("ready_at = %v, want %v", decoded.ReadyAt, readyAt)
		}
		if decoded.SoakRemainingSeconds != 30 || decoded.MinimumSoakSeconds != 300 || decoded.ElapsedSoakSeconds != 270 {
			t.Fatalf("soak values changed: %+v", decoded)
		}

		// A blocked, not-yet-ready target without a soak anchor omits ready_at
		// and keeps ready=false and its soak numbers unchanged.
		notReady := ReleaseReadiness{
			Target: "canary", Ready: false,
			Blockers:     []string{"kernel policy not verified"},
			CurrentPhase: "observe", SoakRemainingSeconds: 42,
			MinimumSoakSeconds: 60, ElapsedSoakSeconds: 18,
		}
		notReadyRaw := statusViewsMustJSON(t, notReady)
		wantNotReady := `{"target":"canary","ready":false,"blockers":["kernel policy not verified"],"current_phase":"observe","soak_remaining_seconds":42,"minimum_soak_seconds":60,"elapsed_soak_seconds":18}`
		if notReadyRaw != wantNotReady {
			t.Fatalf("JSON = %s, want %s", notReadyRaw, wantNotReady)
		}
		statusViewsAssertKeys(t, notReadyRaw, []string{"target", "ready", "blockers", "current_phase", "soak_remaining_seconds", "minimum_soak_seconds", "elapsed_soak_seconds"}, []string{"ready_at"})
		var notReadyDecoded ReleaseReadiness
		if err := json.Unmarshal([]byte(notReadyRaw), &notReadyDecoded); err != nil {
			t.Fatalf("unmarshal not-ready readiness: %v", err)
		}
		if notReadyDecoded.Ready || notReadyDecoded.ReadyAt != nil {
			t.Fatalf("not-ready target changed: %+v", notReadyDecoded)
		}
		if notReadyDecoded.SoakRemainingSeconds != 42 || notReadyDecoded.MinimumSoakSeconds != 60 || notReadyDecoded.ElapsedSoakSeconds != 18 {
			t.Fatalf("not-ready soak values changed: %+v", notReadyDecoded)
		}
		if !reflect.DeepEqual(notReadyDecoded, notReady) {
			t.Fatalf("not-ready round-trip = %+v, want %+v", notReadyDecoded, notReady)
		}
	})

	t.Run("release readiness set round-trips both targets in canary-enforce order", func(t *testing.T) {
		t.Parallel()
		set := ReleaseReadinessSet{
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
		}
		raw := statusViewsMustJSON(t, set)
		want := `{"canary":{"target":"canary","ready":true,"blockers":[],"current_phase":"observe","ready_at":"2026-12-23T22:00:00Z","soak_remaining_seconds":0,"minimum_soak_seconds":60,"elapsed_soak_seconds":60},"enforce":{"target":"enforce","ready":false,"blockers":["enforce promotion requires canary phase"],"current_phase":"observe","soak_remaining_seconds":300,"minimum_soak_seconds":300,"elapsed_soak_seconds":0}}`
		if raw != want {
			t.Fatalf("JSON = %s, want %s", raw, want)
		}
		if canaryAt, enforceAt := strings.Index(raw, `"canary":`), strings.Index(raw, `"enforce":`); canaryAt < 0 || enforceAt < 0 || canaryAt >= enforceAt {
			t.Fatalf("readiness set order drifted (canary=%d enforce=%d): %s", canaryAt, enforceAt, raw)
		}
		var decoded ReleaseReadinessSet
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("unmarshal readiness set: %v", err)
		}
		if !reflect.DeepEqual(decoded, set) {
			t.Fatalf("round-trip = %+v, want %+v", decoded, set)
		}
		if !decoded.Canary.Ready || decoded.Enforce.Ready {
			t.Fatalf("per-target ready values changed: canary=%v enforce=%v", decoded.Canary.Ready, decoded.Enforce.Ready)
		}
		if decoded.Canary.Target != "canary" || decoded.Enforce.Target != "enforce" {
			t.Fatalf("per-target identities changed: %q, %q", decoded.Canary.Target, decoded.Enforce.Target)
		}
		if decoded.Canary.ReadyAt == nil || !decoded.Canary.ReadyAt.Equal(at) || decoded.Enforce.ReadyAt != nil {
			t.Fatalf("per-target ready_at pointers changed: canary=%v enforce=%v", decoded.Canary.ReadyAt, decoded.Enforce.ReadyAt)
		}
		if decoded.Canary.SoakRemainingSeconds != 0 || decoded.Canary.MinimumSoakSeconds != 60 || decoded.Canary.ElapsedSoakSeconds != 60 ||
			decoded.Enforce.SoakRemainingSeconds != 300 || decoded.Enforce.MinimumSoakSeconds != 300 || decoded.Enforce.ElapsedSoakSeconds != 0 {
			t.Fatalf("per-target soak values changed: %+v", decoded)
		}
	})
}

// TestStartupStatusFreshAndStaleShapes pins the startup-supervisor view: a
// fresh report with modules and optional fingerprint, a stale report, the
// nil/empty/loaded Modules distinction, Healed/Blocking/Stale flags and the
// omitempty behaviour of module details and top-level optional strings.
func TestStartupStatusFreshAndStaleShapes(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)

	t.Run("fresh report keeps modules, counts, fingerprint and flags", func(t *testing.T) {
		t.Parallel()
		fresh := StartupStatus{
			CheckedAt: at,
			Modules: []StartupModuleStatus{
				{Name: "kernel", State: "failed", Detail: "kernel policy not verified", Healed: true, Blocking: true},
				{Name: "xdr", State: "ok", Healed: false, Blocking: false},
			},
			BlockingIssues: 1, Healed: 2, ReArm: "blocked",
			ReArmReason:  "kernel enforcement not verified",
			Fingerprint:  "release=6.4.5; kernel=7.0.0",
			ReportAgeSec: 12, Stale: false,
		}
		raw := statusViewsMustJSON(t, fresh)
		want := `{"checked_at":"2026-12-23T22:00:00Z","modules":[{"name":"kernel","state":"failed","detail":"kernel policy not verified","healed":true,"blocking":true},{"name":"xdr","state":"ok","healed":false,"blocking":false}],"blocking_issues":1,"healed":2,"re_arm":"blocked","re_arm_reason":"kernel enforcement not verified","fingerprint":"release=6.4.5; kernel=7.0.0","report_age_seconds":12,"stale":false}`
		if raw != want {
			t.Fatalf("JSON = %s, want %s", raw, want)
		}
		statusViewsAssertKeys(t, raw, []string{"modules", "re_arm_reason", "fingerprint"}, nil)
		var decoded StartupStatus
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("unmarshal startup status: %v", err)
		}
		if !reflect.DeepEqual(decoded, fresh) {
			t.Fatalf("round-trip = %+v, want %+v", decoded, fresh)
		}
		if decoded.Stale || decoded.ReportAgeSec != 12 {
			t.Fatalf("freshness verdict changed: %+v", decoded)
		}
		if decoded.Healed != 2 || decoded.BlockingIssues != 1 {
			t.Fatalf("counts changed: %+v", decoded)
		}
		if len(decoded.Modules) != 2 || decoded.Modules[0].Name != "kernel" || decoded.Modules[1].Name != "xdr" {
			t.Fatalf("module list changed: %+v", decoded.Modules)
		}
		if !decoded.Modules[0].Healed || !decoded.Modules[0].Blocking || decoded.Modules[0].Detail != "kernel policy not verified" {
			t.Fatalf("blocking module flags changed: %+v", decoded.Modules[0])
		}
		if decoded.Modules[1].Healed || decoded.Modules[1].Blocking || decoded.Modules[1].Detail != "" {
			t.Fatalf("healthy module flags changed: %+v", decoded.Modules[1])
		}
	})

	t.Run("stale report keeps stale, report_age_seconds and blocking flags", func(t *testing.T) {
		t.Parallel()
		stale := StartupStatus{
			CheckedAt: at,
			Modules: []StartupModuleStatus{
				{Name: "xdr", State: "ok", Healed: false, Blocking: false},
				{Name: "kernel", State: "degraded", Detail: "kernel enforcement not verified", Healed: true, Blocking: true},
			},
			BlockingIssues: 1, Healed: 1, ReArm: "observe",
			ReportAgeSec: 1800, Stale: true,
		}
		raw := statusViewsMustJSON(t, stale)
		want := `{"checked_at":"2026-12-23T22:00:00Z","modules":[{"name":"xdr","state":"ok","healed":false,"blocking":false},{"name":"kernel","state":"degraded","detail":"kernel enforcement not verified","healed":true,"blocking":true}],"blocking_issues":1,"healed":1,"re_arm":"observe","report_age_seconds":1800,"stale":true}`
		if raw != want {
			t.Fatalf("JSON = %s, want %s", raw, want)
		}
		statusViewsAssertKeys(t, raw, []string{"stale", "report_age_seconds", "blocking_issues", "healed", "modules"}, []string{"re_arm_reason", "fingerprint"})
		var decoded StartupStatus
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("unmarshal stale startup status: %v", err)
		}
		if !reflect.DeepEqual(decoded, stale) {
			t.Fatalf("round-trip = %+v, want %+v", decoded, stale)
		}
		if !decoded.Stale || decoded.ReportAgeSec != 1800 {
			t.Fatalf("stale freshness verdict changed: %+v", decoded)
		}
		if decoded.BlockingIssues != 1 || decoded.Healed != 1 || decoded.ReArm != "observe" {
			t.Fatalf("stale counts/re-arm changed: %+v", decoded)
		}
		if len(decoded.Modules) != 2 {
			t.Fatalf("stale modules changed: %+v", decoded.Modules)
		}
		if decoded.Modules[0].Healed || decoded.Modules[0].Blocking || !decoded.Modules[1].Healed || !decoded.Modules[1].Blocking {
			t.Fatalf("stale module flags changed: %+v", decoded.Modules)
		}
	})

	t.Run("nil empty and loaded modules stay distinguishable", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			modules   []StartupModuleStatus
			wantJSON  string
			wantIsNil bool
		}{
			{
				name:      "nil modules",
				modules:   nil,
				wantJSON:  `{"checked_at":"2026-12-23T22:00:00Z","modules":null,"blocking_issues":0,"healed":0,"re_arm":"","report_age_seconds":0,"stale":false}`,
				wantIsNil: true,
			},
			{
				name:      "empty modules",
				modules:   []StartupModuleStatus{},
				wantJSON:  `{"checked_at":"2026-12-23T22:00:00Z","modules":[],"blocking_issues":0,"healed":0,"re_arm":"","report_age_seconds":0,"stale":false}`,
				wantIsNil: false,
			},
			{
				name:      "loaded modules",
				modules:   []StartupModuleStatus{{Name: "core_ipc", State: "ok"}},
				wantJSON:  `{"checked_at":"2026-12-23T22:00:00Z","modules":[{"name":"core_ipc","state":"ok","healed":false,"blocking":false}],"blocking_issues":0,"healed":0,"re_arm":"","report_age_seconds":0,"stale":false}`,
				wantIsNil: false,
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				value := StartupStatus{CheckedAt: at, Modules: tc.modules}
				raw := statusViewsMustJSON(t, value)
				if raw != tc.wantJSON {
					t.Fatalf("JSON = %s, want %s", raw, tc.wantJSON)
				}
				var decoded StartupStatus
				if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
					t.Fatalf("unmarshal startup status: %v", err)
				}
				if (decoded.Modules == nil) != tc.wantIsNil {
					t.Fatalf("modules nil=%v, want %v (JSON %s)", decoded.Modules == nil, tc.wantIsNil, raw)
				}
				if !reflect.DeepEqual(decoded.Modules, tc.modules) {
					t.Fatalf("modules round-trip = %#v, want %#v", decoded.Modules, tc.modules)
				}
				if !reflect.DeepEqual(decoded, value) {
					t.Fatalf("round-trip = %+v, want %+v", decoded, value)
				}
			})
		}
	})

	t.Run("module detail and optional top-level strings follow omitempty", func(t *testing.T) {
		t.Parallel()
		moduleCases := []struct {
			name   string
			module StartupModuleStatus
			want   string
		}{
			{
				name:   "detail omitted when empty",
				module: StartupModuleStatus{Name: "xdr", State: "ok", Healed: false, Blocking: false},
				want:   `{"name":"xdr","state":"ok","healed":false,"blocking":false}`,
			},
			{
				name:   "detail present and heal/block flags kept",
				module: StartupModuleStatus{Name: "kernel", State: "failed", Detail: "kernel policy not verified", Healed: true, Blocking: true},
				want:   `{"name":"kernel","state":"failed","detail":"kernel policy not verified","healed":true,"blocking":true}`,
			},
			{
				name:   "healed without blocking",
				module: StartupModuleStatus{Name: "fim", State: "ok", Healed: true, Blocking: false},
				want:   `{"name":"fim","state":"ok","healed":true,"blocking":false}`,
			},
		}
		for _, tc := range moduleCases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				raw := statusViewsMustJSON(t, tc.module)
				if raw != tc.want {
					t.Fatalf("JSON = %s, want %s", raw, tc.want)
				}
				var decoded StartupModuleStatus
				if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
					t.Fatalf("unmarshal startup module: %v", err)
				}
				if !reflect.DeepEqual(decoded, tc.module) {
					t.Fatalf("round-trip = %+v, want %+v", decoded, tc.module)
				}
			})
		}

		withOptional := StartupStatus{
			CheckedAt: at, Modules: []StartupModuleStatus{}, ReArm: "armed",
			ReArmReason: "all modules verified", Fingerprint: "release=6.4.5",
		}
		raw := statusViewsMustJSON(t, withOptional)
		want := `{"checked_at":"2026-12-23T22:00:00Z","modules":[],"blocking_issues":0,"healed":0,"re_arm":"armed","re_arm_reason":"all modules verified","fingerprint":"release=6.4.5","report_age_seconds":0,"stale":false}`
		if raw != want {
			t.Fatalf("JSON = %s, want %s", raw, want)
		}
		statusViewsAssertKeys(t, raw, []string{"re_arm_reason", "fingerprint"}, nil)
		var decoded StartupStatus
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("unmarshal startup status: %v", err)
		}
		if decoded.ReArmReason != "all modules verified" || decoded.Fingerprint != "release=6.4.5" {
			t.Fatalf("optional startup strings changed: %+v", decoded)
		}
		if !reflect.DeepEqual(decoded, withOptional) {
			t.Fatalf("round-trip = %+v, want %+v", decoded, withOptional)
		}
	})
}
