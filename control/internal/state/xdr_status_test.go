package state

// Internal tests for the four XDR status DTOs moved in Wave 3 / State-Hub S2
// (xdr_status.go): the exact JSON contract and the optional nesting.
//
// The goldens below were captured from the pre-move baseline (S1 HEAD 2d2bfb6,
// before the declarations left the root composition): json.Marshal of every
// zero value, every fully populated value and the optional-field variants pins
// field names, JSON tags, field order, omitempty, pointer time semantics and
// nested shapes. The root compatibility facade is covered separately by
// control/state_xdr_compat_test.go; these tests never touch State, Snapshot, a
// lock or an engine.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

type xdrStatusGolden struct {
	name  string
	value any
	want  string
}

func xdrStatusBehaviorFull(earlier time.Time) BehaviorSummary {
	return BehaviorSummary{
		Profiles: 4, WarmProfiles: 3, MaxProfiles: 8, Saturated: true,
		DroppedObservations: 7, LastSaved: &earlier, IntegrityOK: true,
		Error: "profile store degraded",
	}
}

func xdrStatusRansomFull(at time.Time) RansomSensorStatus {
	return RansomSensorStatus{
		State: "active", Capability: "bpf-lsm", Armed: true, Attached: true,
		Emitted: 12, Drops: 2, StopsOK: 5, StopsFailed: 1, StopsSkipped: 3,
		TrackFailures: 4, Reason: "rename storm observed", SampledAt: &at,
	}
}

func xdrStatusCredentialFull(at time.Time) CredentialGuardStatus {
	return CredentialGuardStatus{
		State: "active", Capability: "bpf-lsm", Active: true, Attached: true,
		Armed: true, Files: 14, Dirs: 3, Emitted: 8, Drops: 1, Denied: 2,
		ReadFailures: 6, Reason: "watching /etc/shadow", SampledAt: &at,
	}
}

func xdrStatusFull(at, earlier time.Time) XDRStatus {
	return XDRStatus{
		Enabled: true, Mode: "enforce", Degraded: true,
		DegradedReason: "lsm hook detached", Processes: 42, OpenConnections: 17,
		IncidentsTotal: 9, ActionsTotal: 5, LastScan: &at, Sensor: "bpf-xdr",
		ProtectedObjects: 128, QueueDepth: 3, QueueCapacity: 256,
		EvaluationDrops: 2, EvaluationsTotal: 1000, AnomaliesTotal: 4,
		Behavior:        xdrStatusBehaviorFull(earlier),
		RansomSensor:    xdrStatusRansomFull(at),
		CredentialGuard: xdrStatusCredentialFull(at),
	}
}

func TestXDRStatusClusterJSONContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	behavior := xdrStatusBehaviorFull(earlier)
	ransom := xdrStatusRansomFull(at)
	credential := xdrStatusCredentialFull(at)
	status := xdrStatusFull(at, earlier)

	cases := []xdrStatusGolden{
		{
			"XDRStatus zero",
			XDRStatus{},
			`{"enabled":false,"mode":"","degraded":false,"processes":0,"open_connections":0,"incidents_total":0,"actions_total":0,"sensor":"","protected_objects":0,"queue_depth":0,"queue_capacity":0,"evaluation_drops":0,"evaluations_total":0,"anomalies_total":0,"behavior":{"profiles":0,"warm_profiles":0,"max_profiles":0,"saturated":false,"dropped_observations":0,"integrity_ok":false},"ransom_sensor":{"state":"","capability":"","armed":false,"attached":false,"emitted":0,"drops":0,"stops_ok":0,"stops_failed":0,"stops_skipped":0,"track_failures":0},"credential_guard":{"state":"","capability":"","active":false,"attached":false,"armed":false,"files":0,"dirs":0,"emitted":0,"drops":0,"denied":0,"read_failures":0}}`,
		},
		{
			"XDRStatus full",
			status,
			`{"enabled":true,"mode":"enforce","degraded":true,"degraded_reason":"lsm hook detached","processes":42,"open_connections":17,"incidents_total":9,"actions_total":5,"last_scan":"2026-12-24T10:00:00.123456789Z","sensor":"bpf-xdr","protected_objects":128,"queue_depth":3,"queue_capacity":256,"evaluation_drops":2,"evaluations_total":1000,"anomalies_total":4,"behavior":{"profiles":4,"warm_profiles":3,"max_profiles":8,"saturated":true,"dropped_observations":7,"last_saved":"2026-12-24T09:30:00Z","integrity_ok":true,"error":"profile store degraded"},"ransom_sensor":{"state":"active","capability":"bpf-lsm","armed":true,"attached":true,"emitted":12,"drops":2,"stops_ok":5,"stops_failed":1,"stops_skipped":3,"track_failures":4,"reason":"rename storm observed","sampled_at":"2026-12-24T10:00:00.123456789Z"},"credential_guard":{"state":"active","capability":"bpf-lsm","active":true,"attached":true,"armed":true,"files":14,"dirs":3,"emitted":8,"drops":1,"denied":2,"read_failures":6,"reason":"watching /etc/shadow","sampled_at":"2026-12-24T10:00:00.123456789Z"}}`,
		},
		{
			"BehaviorSummary zero",
			BehaviorSummary{},
			`{"profiles":0,"warm_profiles":0,"max_profiles":0,"saturated":false,"dropped_observations":0,"integrity_ok":false}`,
		},
		{
			"BehaviorSummary full",
			behavior,
			`{"profiles":4,"warm_profiles":3,"max_profiles":8,"saturated":true,"dropped_observations":7,"last_saved":"2026-12-24T09:30:00Z","integrity_ok":true,"error":"profile store degraded"}`,
		},
		{
			"RansomSensorStatus zero",
			RansomSensorStatus{},
			`{"state":"","capability":"","armed":false,"attached":false,"emitted":0,"drops":0,"stops_ok":0,"stops_failed":0,"stops_skipped":0,"track_failures":0}`,
		},
		{
			"RansomSensorStatus full",
			ransom,
			`{"state":"active","capability":"bpf-lsm","armed":true,"attached":true,"emitted":12,"drops":2,"stops_ok":5,"stops_failed":1,"stops_skipped":3,"track_failures":4,"reason":"rename storm observed","sampled_at":"2026-12-24T10:00:00.123456789Z"}`,
		},
		{
			"CredentialGuardStatus zero",
			CredentialGuardStatus{},
			`{"state":"","capability":"","active":false,"attached":false,"armed":false,"files":0,"dirs":0,"emitted":0,"drops":0,"denied":0,"read_failures":0}`,
		},
		{
			"CredentialGuardStatus full",
			credential,
			`{"state":"active","capability":"bpf-lsm","active":true,"attached":true,"armed":true,"files":14,"dirs":3,"emitted":8,"drops":1,"denied":2,"read_failures":6,"reason":"watching /etc/shadow","sampled_at":"2026-12-24T10:00:00.123456789Z"}`,
		},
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
			// Decode the wire form into a fresh value of the same named type and
			// re-encode it: the round-trip must be byte-identical.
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

	// The nested structs are mandatory fields of XDRStatus: even the zero value
	// must spell behavior, ransom_sensor and credential_guard.
	zero, err := json.Marshal(XDRStatus{})
	if err != nil {
		t.Fatalf("marshal zero XDRStatus: %v", err)
	}
	for _, key := range []string{`"behavior":{`, `"ransom_sensor":{`, `"credential_guard":{`} {
		if !strings.Contains(string(zero), key) {
			t.Errorf("zero XDRStatus is missing the mandatory nested key %s: %s", key, zero)
		}
	}
	// Non-nil *time.Time is RFC3339Nano with nanoseconds, not a numeric epoch.
	full, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal full XDRStatus: %v", err)
	}
	for _, stamp := range []string{
		`"last_scan":"2026-12-24T10:00:00.123456789Z"`,
		`"last_saved":"2026-12-24T09:30:00Z"`,
		`"sampled_at":"2026-12-24T10:00:00.123456789Z"`,
	} {
		if !strings.Contains(string(full), stamp) {
			t.Errorf("full XDRStatus is missing the pointer-time form %s: %s", stamp, full)
		}
	}
}

func TestXDRStatusOptionalNesting(t *testing.T) {
	t.Parallel()
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	var zeroTime time.Time

	cases := []xdrStatusGolden{
		{
			"XDRStatus optional fields cleared",
			XDRStatus{
				Enabled: true, Mode: "observe",
				Behavior:        BehaviorSummary{Profiles: 1},
				RansomSensor:    RansomSensorStatus{State: "disarmed"},
				CredentialGuard: CredentialGuardStatus{State: "unavailable"},
			},
			`{"enabled":true,"mode":"observe","degraded":false,"processes":0,"open_connections":0,"incidents_total":0,"actions_total":0,"sensor":"","protected_objects":0,"queue_depth":0,"queue_capacity":0,"evaluation_drops":0,"evaluations_total":0,"anomalies_total":0,"behavior":{"profiles":1,"warm_profiles":0,"max_profiles":0,"saturated":false,"dropped_observations":0,"integrity_ok":false},"ransom_sensor":{"state":"disarmed","capability":"","armed":false,"attached":false,"emitted":0,"drops":0,"stops_ok":0,"stops_failed":0,"stops_skipped":0,"track_failures":0},"credential_guard":{"state":"unavailable","capability":"","active":false,"attached":false,"armed":false,"files":0,"dirs":0,"emitted":0,"drops":0,"denied":0,"read_failures":0}}`,
		},
		{
			"XDRStatus zero-time pointers",
			XDRStatus{
				Enabled: true, Mode: "observe", LastScan: &zeroTime,
				Behavior:        BehaviorSummary{LastSaved: &zeroTime},
				RansomSensor:    RansomSensorStatus{State: "active", SampledAt: &zeroTime},
				CredentialGuard: CredentialGuardStatus{State: "active", SampledAt: &zeroTime},
			},
			`{"enabled":true,"mode":"observe","degraded":false,"processes":0,"open_connections":0,"incidents_total":0,"actions_total":0,"last_scan":"0001-01-01T00:00:00Z","sensor":"","protected_objects":0,"queue_depth":0,"queue_capacity":0,"evaluation_drops":0,"evaluations_total":0,"anomalies_total":0,"behavior":{"profiles":0,"warm_profiles":0,"max_profiles":0,"saturated":false,"dropped_observations":0,"last_saved":"0001-01-01T00:00:00Z","integrity_ok":false},"ransom_sensor":{"state":"active","capability":"","armed":false,"attached":false,"emitted":0,"drops":0,"stops_ok":0,"stops_failed":0,"stops_skipped":0,"track_failures":0,"sampled_at":"0001-01-01T00:00:00Z"},"credential_guard":{"state":"active","capability":"","active":false,"attached":false,"armed":false,"files":0,"dirs":0,"emitted":0,"drops":0,"denied":0,"read_failures":0,"sampled_at":"0001-01-01T00:00:00Z"}}`,
		},
		{
			"BehaviorSummary last_saved only",
			BehaviorSummary{LastSaved: &earlier},
			`{"profiles":0,"warm_profiles":0,"max_profiles":0,"saturated":false,"dropped_observations":0,"last_saved":"2026-12-24T09:30:00Z","integrity_ok":false}`,
		},
		{
			"RansomSensorStatus reason only",
			RansomSensorStatus{State: "active", Reason: "armed"},
			`{"state":"active","capability":"","armed":false,"attached":false,"emitted":0,"drops":0,"stops_ok":0,"stops_failed":0,"stops_skipped":0,"track_failures":0,"reason":"armed"}`,
		},
		{
			"CredentialGuardStatus reason only",
			CredentialGuardStatus{State: "active", Reason: "armed"},
			`{"state":"active","capability":"","active":false,"attached":false,"armed":false,"files":0,"dirs":0,"emitted":0,"drops":0,"denied":0,"read_failures":0,"reason":"armed"}`,
		},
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

	// Explicit omission check for every omitempty field in the cluster: an empty
	// reason / error / timestamp pointer (nil) must not appear at all.
	cleared, err := json.Marshal(XDRStatus{
		Enabled: true, Mode: "observe",
		Behavior:        BehaviorSummary{Profiles: 1},
		RansomSensor:    RansomSensorStatus{State: "disarmed"},
		CredentialGuard: CredentialGuardStatus{State: "unavailable"},
	})
	if err != nil {
		t.Fatalf("marshal cleared XDRStatus: %v", err)
	}
	for _, absent := range []string{
		`"degraded_reason"`, `"last_scan"`, `"last_saved"`, `"error"`,
		`"reason"`, `"sampled_at"`,
	} {
		if strings.Contains(string(cleared), absent) {
			t.Errorf("cleared XDRStatus unexpectedly contains %s: %s", absent, cleared)
		}
	}

	// A non-nil pointer to the zero time is still a value: omitempty drops only a
	// nil pointer, so the zero timestamp is serialised and survives a round-trip.
	zeroPointers, err := json.Marshal(XDRStatus{
		Enabled: true, Mode: "observe", LastScan: &zeroTime,
		Behavior:        BehaviorSummary{LastSaved: &zeroTime},
		RansomSensor:    RansomSensorStatus{State: "active", SampledAt: &zeroTime},
		CredentialGuard: CredentialGuardStatus{State: "active", SampledAt: &zeroTime},
	})
	if err != nil {
		t.Fatalf("marshal zero-pointer XDRStatus: %v", err)
	}
	if strings.Count(string(zeroPointers), `"0001-01-01T00:00:00Z"`) != 4 {
		t.Errorf("zero-time pointers should serialise four times: %s", zeroPointers)
	}
}
