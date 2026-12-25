package state

// Internal tests for the seven Kinetic/Coverage status DTOs moved in Wave 3 /
// State-Hub S3c (kinetic_coverage.go): exact JSON contract, declaration order,
// omitempty, enum/map field types, nil-vs-empty map semantics, pointer time
// semantics, round-trip and the method-free shape.
//
// All goldens below were captured from the pre-move baseline (S3b HEAD 4c338dc,
// before the declarations left the root composition) with json.Marshal of the
// actual root types. The root compatibility facade is covered separately by
// control/state_s3c_compat_test.go; these tests never touch State, Snapshot, a
// lock, EvaluateCoverage or DefaultKineticTelemetry (both stay root-owned).

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

type s3cGolden struct {
	name  string
	value any
	want  string
}

const (
	s3cLayerIngress       = DefenseLayer("ingress_network")
	s3cLayerHostXDR       = DefenseLayer("host_xdr")
	s3cEnforcementContain = EnforcementMode("contain")
	s3cEnforcementObserve = EnforcementMode("observe")
	s3cCoverageOnline     = SensorCoverageStatus("online")
	s3cCoverageDegraded   = SensorCoverageStatus("degraded")
	s3cCoverageOffline    = SensorCoverageStatus("offline")
	s3cCoverageNotApplic  = SensorCoverageStatus("not_applicable")
)

func s3cTimes() (time.Time, time.Time) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	return at, earlier
}

func s3cMarshal(t *testing.T, name string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return string(raw)
}

func s3cAssertKeyOrder(t *testing.T, name, raw string, keys []string) {
	t.Helper()
	prev := -1
	for _, key := range keys {
		token := `"` + key + `":`
		idx := strings.Index(raw, token)
		if idx < 0 {
			t.Errorf("%s full JSON is missing key %q: %s", name, key, raw)
			continue
		}
		if idx <= prev {
			t.Errorf("%s key %q appears out of declaration order at byte %d (previous %d): %s", name, key, idx, prev, raw)
		}
		prev = idx
	}
}

func s3cFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func s3cSensorFull(earlier time.Time) SensorCoverage {
	return SensorCoverage{
		Name: "xdp_ingress", Layer: s3cLayerIngress, Status: s3cCoverageDegraded, Required: true,
		LastOK: &earlier, LastError: "ring buffer read stall", SelfTest: "pass",
		CoverageReason: "probe completed with retries",
	}
}

func s3cSensorOnline() SensorCoverage {
	return SensorCoverage{Name: "xdp_ingress", Layer: s3cLayerIngress, Status: s3cCoverageOnline, Required: true}
}

func s3cSensorHost() SensorCoverage {
	return SensorCoverage{
		Name: "host_exec", Layer: s3cLayerHostXDR, Status: s3cCoverageOffline, Required: true,
		LastError: "sensor disconnected", SelfTest: "fail",
	}
}

func s3cSystemFull(earlier time.Time) SystemCoverage {
	return SystemCoverage{
		OverallStatus: s3cCoverageDegraded, Nominal: false,
		Sensors: map[string]SensorCoverage{"xdp_ingress": s3cSensorFull(earlier), "host_exec": s3cSensorHost()},
		Summary: "Mandatory sensors degraded: xdp_ingress",
	}
}

func s3cSystemEmpty() SystemCoverage {
	return SystemCoverage{
		OverallStatus: s3cCoverageOnline, Nominal: true,
		Sensors: map[string]SensorCoverage{}, Summary: "All mandatory sensors operational",
	}
}

func s3cLayerFull() DefenseLayerState {
	return DefenseLayerState{
		Layer: s3cLayerIngress, DetectionEnabled: true, DetectionHealthy: true,
		EnforcementMode: s3cEnforcementContain, EnforcementHealthy: true,
		ModeReason: "operator approved contain", Coverage: s3cCoverageOnline,
	}
}

func s3cLayerCleared() DefenseLayerState {
	return DefenseLayerState{
		Layer: s3cLayerHostXDR, DetectionEnabled: false, DetectionHealthy: true,
		EnforcementMode: s3cEnforcementObserve, EnforcementHealthy: true,
		Coverage: s3cCoverageDegraded,
	}
}

func s3cTelemetryFull(at, earlier time.Time) KineticTelemetry {
	return KineticTelemetry{
		HitsTotal: 1200, VelocityBurstsTotal: 4, PortscansTotal: 9, SubnetStrikesTotal: 3,
		L7StrikesTotal: 11, BansEnforcedTotal: 5, BansExpiredTotal: 2,
		ResponseAppliedTotal: 6, ResponseSuppressedTotal: 1, ResponseRollbackTotal: 2,
		ResponseFailedTotal: 1, ActiveTrackingIPs: 17, ActiveSubnetsV4: 2, ActiveSubnetsV6: 1,
		ActiveWideV4: 0, TrackingCapacity: 65536, TrackingDropsTotal: 7,
		TrackingEvictionsTotal: 3, AggregateEvictionsTotal: 2, KernelEventsEmitted: 98765,
		KernelRingDrops: 4, KernelTrackInsertFailures: 1,
		IngressMode: "NATIVE_XDP", LastStrikeAt: &at,
		Layers: map[DefenseLayer]DefenseLayerState{
			s3cLayerIngress: s3cLayerFull(),
			s3cLayerHostXDR: s3cLayerCleared(),
		},
		Coverage: s3cSystemFull(earlier),
	}
}

func s3cTelemetryMinimal() KineticTelemetry {
	return KineticTelemetry{TrackingCapacity: 65536, Layers: map[DefenseLayer]DefenseLayerState{}, Coverage: s3cSystemEmpty()}
}

func s3cTelemetryNoIngress(at time.Time) KineticTelemetry {
	return KineticTelemetry{
		HitsTotal: 11, TrackingCapacity: 65536, LastStrikeAt: &at,
		Layers: map[DefenseLayer]DefenseLayerState{s3cLayerHostXDR: s3cLayerCleared()},
		Coverage: SystemCoverage{
			OverallStatus: s3cCoverageNotApplic, Nominal: true,
			Sensors: map[string]SensorCoverage{"host_exec": s3cSensorHost()},
			Summary: "No mandatory sensors configured",
		},
	}
}

func TestKineticCoverageClusterJSONContract(t *testing.T) {
	t.Parallel()
	at, earlier := s3cTimes()
	cases := []s3cGolden{
		{"SensorCoverage zero", SensorCoverage{}, `{"name":"","layer":"","status":"","required":false}`},
		{
			"SensorCoverage full", s3cSensorFull(earlier),
			`{"name":"xdp_ingress","layer":"ingress_network","status":"degraded","required":true,"last_ok":"2026-12-24T09:30:00Z","last_error":"ring buffer read stall","self_test":"pass","coverage_reason":"probe completed with retries"}`,
		},
		{
			"SensorCoverage cleared", s3cSensorOnline(),
			`{"name":"xdp_ingress","layer":"ingress_network","status":"online","required":true}`,
		},
		{"SystemCoverage zero", SystemCoverage{}, `{"overall_status":"","nominal":false,"sensors":null,"summary":""}`},
		{
			"SystemCoverage full", s3cSystemFull(earlier),
			`{"overall_status":"degraded","nominal":false,"sensors":{"host_exec":{"name":"host_exec","layer":"host_xdr","status":"offline","required":true,"last_error":"sensor disconnected","self_test":"fail"},"xdp_ingress":{"name":"xdp_ingress","layer":"ingress_network","status":"degraded","required":true,"last_ok":"2026-12-24T09:30:00Z","last_error":"ring buffer read stall","self_test":"pass","coverage_reason":"probe completed with retries"}},"summary":"Mandatory sensors degraded: xdp_ingress"}`,
		},
		{
			"SystemCoverage empty", s3cSystemEmpty(),
			`{"overall_status":"online","nominal":true,"sensors":{},"summary":"All mandatory sensors operational"}`,
		},
		{
			"DefenseLayerState zero", DefenseLayerState{},
			`{"layer":"","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"","enforcement_healthy":false,"coverage":""}`,
		},
		{
			"DefenseLayerState full", s3cLayerFull(),
			`{"layer":"ingress_network","detection_enabled":true,"detection_healthy":true,"enforcement_mode":"contain","enforcement_healthy":true,"mode_reason":"operator approved contain","coverage":"online"}`,
		},
		{
			"DefenseLayerState cleared", s3cLayerCleared(),
			`{"layer":"host_xdr","detection_enabled":false,"detection_healthy":true,"enforcement_mode":"observe","enforcement_healthy":true,"coverage":"degraded"}`,
		},
		{
			"KineticTelemetry zero", KineticTelemetry{},
			`{"hits_total":0,"velocity_bursts_total":0,"portscans_total":0,"subnet_strikes_total":0,"l7_strikes_total":0,"bans_enforced_total":0,"bans_expired_total":0,"response_applied_total":0,"response_suppressed_total":0,"response_rollback_total":0,"response_failed_total":0,"active_tracking_ips":0,"active_subnets_v4":0,"active_subnets_v6":0,"active_wide_v4":0,"tracking_capacity":0,"tracking_drops_total":0,"tracking_evictions_total":0,"aggregate_evictions_total":0,"kernel_events_emitted":0,"kernel_ring_drops":0,"kernel_track_insert_failures":0,"layers":null,"coverage":{"overall_status":"","nominal":false,"sensors":null,"summary":""}}`,
		},
		{
			"KineticTelemetry full", s3cTelemetryFull(at, earlier),
			`{"hits_total":1200,"velocity_bursts_total":4,"portscans_total":9,"subnet_strikes_total":3,"l7_strikes_total":11,"bans_enforced_total":5,"bans_expired_total":2,"response_applied_total":6,"response_suppressed_total":1,"response_rollback_total":2,"response_failed_total":1,"active_tracking_ips":17,"active_subnets_v4":2,"active_subnets_v6":1,"active_wide_v4":0,"tracking_capacity":65536,"tracking_drops_total":7,"tracking_evictions_total":3,"aggregate_evictions_total":2,"kernel_events_emitted":98765,"kernel_ring_drops":4,"kernel_track_insert_failures":1,"ingress_mode":"NATIVE_XDP","last_strike_at":"2026-12-24T10:00:00.123456789Z","layers":{"host_xdr":{"layer":"host_xdr","detection_enabled":false,"detection_healthy":true,"enforcement_mode":"observe","enforcement_healthy":true,"coverage":"degraded"},"ingress_network":{"layer":"ingress_network","detection_enabled":true,"detection_healthy":true,"enforcement_mode":"contain","enforcement_healthy":true,"mode_reason":"operator approved contain","coverage":"online"}},"coverage":{"overall_status":"degraded","nominal":false,"sensors":{"host_exec":{"name":"host_exec","layer":"host_xdr","status":"offline","required":true,"last_error":"sensor disconnected","self_test":"fail"},"xdp_ingress":{"name":"xdp_ingress","layer":"ingress_network","status":"degraded","required":true,"last_ok":"2026-12-24T09:30:00Z","last_error":"ring buffer read stall","self_test":"pass","coverage_reason":"probe completed with retries"}},"summary":"Mandatory sensors degraded: xdp_ingress"}}`,
		},
		{
			"KineticTelemetry minimal", s3cTelemetryMinimal(),
			`{"hits_total":0,"velocity_bursts_total":0,"portscans_total":0,"subnet_strikes_total":0,"l7_strikes_total":0,"bans_enforced_total":0,"bans_expired_total":0,"response_applied_total":0,"response_suppressed_total":0,"response_rollback_total":0,"response_failed_total":0,"active_tracking_ips":0,"active_subnets_v4":0,"active_subnets_v6":0,"active_wide_v4":0,"tracking_capacity":65536,"tracking_drops_total":0,"tracking_evictions_total":0,"aggregate_evictions_total":0,"kernel_events_emitted":0,"kernel_ring_drops":0,"kernel_track_insert_failures":0,"layers":{},"coverage":{"overall_status":"online","nominal":true,"sensors":{},"summary":"All mandatory sensors operational"}}`,
		},
		{
			"KineticTelemetry no ingress", s3cTelemetryNoIngress(at),
			`{"hits_total":11,"velocity_bursts_total":0,"portscans_total":0,"subnet_strikes_total":0,"l7_strikes_total":0,"bans_enforced_total":0,"bans_expired_total":0,"response_applied_total":0,"response_suppressed_total":0,"response_rollback_total":0,"response_failed_total":0,"active_tracking_ips":0,"active_subnets_v4":0,"active_subnets_v6":0,"active_wide_v4":0,"tracking_capacity":65536,"tracking_drops_total":0,"tracking_evictions_total":0,"aggregate_evictions_total":0,"kernel_events_emitted":0,"kernel_ring_drops":0,"kernel_track_insert_failures":0,"last_strike_at":"2026-12-24T10:00:00.123456789Z","layers":{"host_xdr":{"layer":"host_xdr","detection_enabled":false,"detection_healthy":true,"enforcement_mode":"observe","enforcement_healthy":true,"coverage":"degraded"}},"coverage":{"overall_status":"not_applicable","nominal":true,"sensors":{"host_exec":{"name":"host_exec","layer":"host_xdr","status":"offline","required":true,"last_error":"sensor disconnected","self_test":"fail"}},"summary":"No mandatory sensors configured"}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s3cMarshal(t, tc.name, tc.value)
			if got != tc.want {
				t.Errorf("%s JSON drift:\n got: %s\nwant: %s", tc.name, got, tc.want)
			}
			roundTrip := reflect.New(reflect.TypeOf(tc.value))
			if err := json.Unmarshal([]byte(got), roundTrip.Interface()); err != nil {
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
}

func TestKineticCoverageFieldOrderAndOptionalFields(t *testing.T) {
	t.Parallel()
	at, earlier := s3cTimes()

	s3cAssertKeyOrder(t, "SensorCoverage", s3cMarshal(t, "SensorCoverage", s3cSensorFull(earlier)),
		[]string{"name", "layer", "status", "required", "last_ok", "last_error", "self_test", "coverage_reason"})
	s3cAssertKeyOrder(t, "SystemCoverage", s3cMarshal(t, "SystemCoverage", s3cSystemFull(earlier)),
		[]string{"overall_status", "nominal", "sensors", "summary"})
	s3cAssertKeyOrder(t, "DefenseLayerState", s3cMarshal(t, "DefenseLayerState", s3cLayerFull()),
		[]string{"layer", "detection_enabled", "detection_healthy", "enforcement_mode", "enforcement_healthy", "mode_reason", "coverage"})
	s3cAssertKeyOrder(t, "KineticTelemetry", s3cMarshal(t, "KineticTelemetry", s3cTelemetryFull(at, earlier)),
		[]string{"hits_total", "velocity_bursts_total", "portscans_total", "subnet_strikes_total", "l7_strikes_total",
			"bans_enforced_total", "bans_expired_total", "response_applied_total", "response_suppressed_total",
			"response_rollback_total", "response_failed_total", "active_tracking_ips", "active_subnets_v4",
			"active_subnets_v6", "active_wide_v4", "tracking_capacity", "tracking_drops_total", "tracking_evictions_total",
			"aggregate_evictions_total", "kernel_events_emitted", "kernel_ring_drops", "kernel_track_insert_failures",
			"ingress_mode", "last_strike_at", "layers", "coverage"})

	zeroSensor := s3cMarshal(t, "zero SensorCoverage", SensorCoverage{})
	for _, key := range []string{`"last_ok"`, `"last_error"`, `"self_test"`, `"coverage_reason"`} {
		if strings.Contains(zeroSensor, key) {
			t.Errorf("zero SensorCoverage must omit %s, got %s", key, zeroSensor)
		}
	}
	fullSensor := s3cSensorFull(earlier)
	if fullSensor.LastOK == nil || !fullSensor.LastOK.Equal(earlier) {
		t.Errorf("full SensorCoverage.LastOK = %v, want %v", fullSensor.LastOK, earlier)
	}
	fullSensorJSON := s3cMarshal(t, "full SensorCoverage", fullSensor)
	for _, key := range []string{
		`"last_ok":"2026-12-24T09:30:00Z"`, `"last_error":"ring buffer read stall"`,
		`"self_test":"pass"`, `"coverage_reason":"probe completed with retries"`,
	} {
		if !strings.Contains(fullSensorJSON, key) {
			t.Errorf("full SensorCoverage lost optional field %s: %s", key, fullSensorJSON)
		}
	}
	// LastOK is a pointer: a non-nil zero time is still emitted, not omitted.
	zeroAt := time.Time{}
	zeroTimeJSON := s3cMarshal(t, "SensorCoverage zero LastOK", SensorCoverage{LastOK: &zeroAt})
	if !strings.Contains(zeroTimeJSON, `"last_ok":"0001-01-01T00:00:00Z"`) {
		t.Errorf("non-nil zero LastOK must serialise, got %s", zeroTimeJSON)
	}

	// SystemCoverage.Sensors: nil map -> null, empty map -> {}, populated map -> object.
	if s3cSystemFull(earlier).Sensors == nil || s3cSystemEmpty().Sensors == nil {
		t.Error("fixture invariant: full and empty SystemCoverage.Sensors must be non-nil")
	}
	var zeroSystem SystemCoverage
	if zeroSystem.Sensors != nil {
		t.Errorf("zero SystemCoverage.Sensors must be nil, got %+v", zeroSystem.Sensors)
	}
	if got := s3cMarshal(t, "zero SystemCoverage", zeroSystem); !strings.Contains(got, `"sensors":null`) {
		t.Errorf("nil SystemCoverage.Sensors must serialise as null, got %s", got)
	}
	if got := s3cMarshal(t, "empty SystemCoverage", s3cSystemEmpty()); !strings.Contains(got, `"sensors":{}`) {
		t.Errorf("empty SystemCoverage.Sensors must serialise as {}, got %s", got)
	}
	fullSystemJSON := s3cMarshal(t, "full SystemCoverage", s3cSystemFull(earlier))
	for _, key := range []string{`"host_exec":{`, `"xdp_ingress":{`, `"last_ok":"2026-12-24T09:30:00Z"`} {
		if !strings.Contains(fullSystemJSON, key) {
			t.Errorf("full SystemCoverage missing %s: %s", key, fullSystemJSON)
		}
	}

	// DefenseLayerState.ModeReason: omitempty, omitted for zero and cleared.
	for name, value := range map[string]DefenseLayerState{"zero": {}, "cleared": s3cLayerCleared()} {
		if got := s3cMarshal(t, name+" DefenseLayerState", value); strings.Contains(got, `"mode_reason"`) {
			t.Errorf("%s DefenseLayerState must omit empty mode_reason, got %s", name, got)
		}
	}
	if got := s3cMarshal(t, "full DefenseLayerState", s3cLayerFull()); !strings.Contains(got, `"mode_reason":"operator approved contain"`) {
		t.Errorf("full DefenseLayerState lost mode_reason: %s", got)
	}

	// KineticTelemetry: Layers nil -> null, empty -> {}, populated -> object keyed
	// by the DefenseLayer string value; Coverage.Sensors follows the same rule.
	var zeroTelemetry KineticTelemetry
	if zeroTelemetry.Layers != nil || zeroTelemetry.LastStrikeAt != nil || zeroTelemetry.Coverage.Sensors != nil {
		t.Errorf("zero KineticTelemetry must have nil Layers/LastStrikeAt/Coverage.Sensors: %+v", zeroTelemetry)
	}
	zeroTelemetryJSON := s3cMarshal(t, "zero KineticTelemetry", zeroTelemetry)
	if !strings.Contains(zeroTelemetryJSON, `"layers":null`) || !strings.Contains(zeroTelemetryJSON, `"sensors":null`) {
		t.Errorf("zero KineticTelemetry must serialise nil maps as null: %s", zeroTelemetryJSON)
	}
	for _, key := range []string{`"ingress_mode"`, `"last_strike_at"`} {
		if strings.Contains(zeroTelemetryJSON, key) {
			t.Errorf("zero KineticTelemetry must omit %s, got %s", key, zeroTelemetryJSON)
		}
	}

	minimal := s3cTelemetryMinimal()
	if len(minimal.Layers) != 0 || minimal.Layers == nil || minimal.Coverage.Sensors == nil {
		t.Errorf("minimal KineticTelemetry must carry non-nil empty maps: %+v", minimal)
	}
	minimalJSON := s3cMarshal(t, "minimal KineticTelemetry", minimal)
	for _, key := range []string{`"layers":{}`, `"sensors":{}`} {
		if !strings.Contains(minimalJSON, key) {
			t.Errorf("minimal KineticTelemetry must keep empty map as %s: %s", key, minimalJSON)
		}
	}
	for _, key := range []string{`"ingress_mode"`, `"last_strike_at"`} {
		if strings.Contains(minimalJSON, key) {
			t.Errorf("minimal KineticTelemetry must omit %s, got %s", key, minimalJSON)
		}
	}

	full := s3cTelemetryFull(at, earlier)
	if full.LastStrikeAt == nil || !full.LastStrikeAt.Equal(at) || len(full.Layers) != 2 {
		t.Errorf("full KineticTelemetry fixture drift: %+v", full)
	}
	fullJSON := s3cMarshal(t, "full KineticTelemetry", full)
	for _, key := range []string{
		`"ingress_mode":"NATIVE_XDP"`, `"last_strike_at":"2026-12-24T10:00:00.123456789Z"`,
		`"layers":{"host_xdr":{`, `"ingress_network":{` + `"layer":"ingress_network"`,
		`"coverage":{"overall_status":"degraded"`,
	} {
		if !strings.Contains(fullJSON, key) {
			t.Errorf("full KineticTelemetry missing %s: %s", key, fullJSON)
		}
	}
	// IngressMode is independently optional: it stays omitted while LastStrikeAt is set.
	noIngressJSON := s3cMarshal(t, "KineticTelemetry no ingress", s3cTelemetryNoIngress(at))
	if strings.Contains(noIngressJSON, `"ingress_mode"`) || !strings.Contains(noIngressJSON, `"last_strike_at":"2026-12-24T10:00:00.123456789Z"`) {
		t.Errorf("IngressMode omitempty must be independent from LastStrikeAt: %s", noIngressJSON)
	}
	// LastStrikeAt is a pointer: a non-nil zero time is still emitted.
	zeroStrikeJSON := s3cMarshal(t, "KineticTelemetry zero LastStrikeAt", KineticTelemetry{LastStrikeAt: &zeroAt})
	if !strings.Contains(zeroStrikeJSON, `"last_strike_at":"0001-01-01T00:00:00Z"`) {
		t.Errorf("non-nil zero LastStrikeAt must serialise, got %s", zeroStrikeJSON)
	}
}

func TestKineticCoverageEnumMapAndPointerTypes(t *testing.T) {
	t.Parallel()
	at, earlier := s3cTimes()
	pkgPath := "github.com/visiongaiatechnology/gedefense/control/internal/state"

	enums := []struct {
		name  string
		typ   reflect.Type
		value any
		wire  string
	}{
		{"DefenseLayer", reflect.TypeOf(DefenseLayer("")), s3cLayerIngress, `"ingress_network"`},
		{"EnforcementMode", reflect.TypeOf(EnforcementMode("")), s3cEnforcementContain, `"contain"`},
		{"SensorCoverageStatus", reflect.TypeOf(SensorCoverageStatus("")), s3cCoverageDegraded, `"degraded"`},
	}
	for _, enum := range enums {
		if enum.typ.Kind() != reflect.String || enum.typ.Name() != enum.name || enum.typ.PkgPath() != pkgPath {
			t.Errorf("%s shape drift: %v (kind %v, name %q, pkg %q)", enum.name, enum.typ, enum.typ.Kind(), enum.typ.Name(), enum.typ.PkgPath())
		}
		if enum.typ.NumMethod() != 0 || reflect.PointerTo(enum.typ).NumMethod() != 0 {
			t.Errorf("%s must stay method-free", enum.name)
		}
		if got := s3cMarshal(t, enum.name, enum.value); got != enum.wire {
			t.Errorf("%s JSON = %s, want %s", enum.name, got, enum.wire)
		}
	}

	fieldTypes := []struct {
		name string
		got  reflect.Type
		want reflect.Type
	}{
		{"SensorCoverage.Layer", s3cFieldType(t, reflect.TypeOf(SensorCoverage{}), "Layer"), reflect.TypeOf(DefenseLayer(""))},
		{"SensorCoverage.Status", s3cFieldType(t, reflect.TypeOf(SensorCoverage{}), "Status"), reflect.TypeOf(SensorCoverageStatus(""))},
		{"SensorCoverage.LastOK", s3cFieldType(t, reflect.TypeOf(SensorCoverage{}), "LastOK"), reflect.TypeOf((*time.Time)(nil))},
		{"SystemCoverage.OverallStatus", s3cFieldType(t, reflect.TypeOf(SystemCoverage{}), "OverallStatus"), reflect.TypeOf(SensorCoverageStatus(""))},
		{"SystemCoverage.Sensors", s3cFieldType(t, reflect.TypeOf(SystemCoverage{}), "Sensors"), reflect.TypeOf(map[string]SensorCoverage{})},
		{"DefenseLayerState.Layer", s3cFieldType(t, reflect.TypeOf(DefenseLayerState{}), "Layer"), reflect.TypeOf(DefenseLayer(""))},
		{"DefenseLayerState.EnforcementMode", s3cFieldType(t, reflect.TypeOf(DefenseLayerState{}), "EnforcementMode"), reflect.TypeOf(EnforcementMode(""))},
		{"DefenseLayerState.Coverage", s3cFieldType(t, reflect.TypeOf(DefenseLayerState{}), "Coverage"), reflect.TypeOf(SensorCoverageStatus(""))},
		{"KineticTelemetry.LastStrikeAt", s3cFieldType(t, reflect.TypeOf(KineticTelemetry{}), "LastStrikeAt"), reflect.TypeOf((*time.Time)(nil))},
		{"KineticTelemetry.Layers", s3cFieldType(t, reflect.TypeOf(KineticTelemetry{}), "Layers"), reflect.TypeOf(map[DefenseLayer]DefenseLayerState{})},
		{"KineticTelemetry.Coverage", s3cFieldType(t, reflect.TypeOf(KineticTelemetry{}), "Coverage"), reflect.TypeOf(SystemCoverage{})},
	}
	for _, check := range fieldTypes {
		if check.got != check.want {
			t.Errorf("%s type = %v, want %v", check.name, check.got, check.want)
		}
	}

	layersType := s3cFieldType(t, reflect.TypeOf(KineticTelemetry{}), "Layers")
	if layersType.Kind() != reflect.Map || layersType.Key() != reflect.TypeOf(DefenseLayer("")) || layersType.Elem() != reflect.TypeOf(DefenseLayerState{}) {
		t.Errorf("KineticTelemetry.Layers must be map[DefenseLayer]DefenseLayerState, got %v (key %v, elem %v)", layersType, layersType.Key(), layersType.Elem())
	}
	sensorsType := s3cFieldType(t, reflect.TypeOf(SystemCoverage{}), "Sensors")
	if sensorsType.Kind() != reflect.Map || sensorsType.Key() != reflect.TypeOf("") || sensorsType.Elem() != reflect.TypeOf(SensorCoverage{}) {
		t.Errorf("SystemCoverage.Sensors must be map[string]SensorCoverage, got %v (key %v, elem %v)", sensorsType, sensorsType.Key(), sensorsType.Elem())
	}

	// Wire round-trip through a DefenseLayer-keyed map: the key is the raw
	// string value, lookup by the typed key works and nested values survive.
	var decoded KineticTelemetry
	if err := json.Unmarshal([]byte(s3cMarshal(t, "full KineticTelemetry", s3cTelemetryFull(at, earlier))), &decoded); err != nil {
		t.Fatalf("unmarshal full KineticTelemetry: %v", err)
	}
	if !reflect.DeepEqual(decoded, s3cTelemetryFull(at, earlier)) {
		t.Errorf("full KineticTelemetry round-trip drift:\n got: %+v\nwant: %+v", decoded, s3cTelemetryFull(at, earlier))
	}
	ingress, ok := decoded.Layers[s3cLayerIngress]
	if !ok || ingress.Layer != s3cLayerIngress || ingress.EnforcementMode != s3cEnforcementContain || ingress.Coverage != s3cCoverageOnline {
		t.Errorf("DefenseLayer-keyed lookup failed: ok=%v value=%+v", ok, ingress)
	}
	host, ok := decoded.Layers[s3cLayerHostXDR]
	if !ok || host.Layer != s3cLayerHostXDR || host.EnforcementMode != s3cEnforcementObserve || host.ModeReason != "" {
		t.Errorf("second DefenseLayer-keyed lookup failed: ok=%v value=%+v", ok, host)
	}
	if len(decoded.Layers) != 2 || len(decoded.Coverage.Sensors) != 2 {
		t.Errorf("decoded map sizes = layers %d / sensors %d, want 2 / 2", len(decoded.Layers), len(decoded.Coverage.Sensors))
	}
	if xdp, ok := decoded.Coverage.Sensors["xdp_ingress"]; !ok || xdp.Layer != s3cLayerIngress || xdp.Status != s3cCoverageDegraded || xdp.LastOK == nil || !xdp.LastOK.Equal(earlier) {
		t.Errorf("decoded SystemCoverage.Sensors lookup failed: ok=%v value=%+v", ok, xdp)
	}
}

func TestKineticCoverageDTOsHaveNoMethodsOrHiddenFields(t *testing.T) {
	t.Parallel()
	shapes := []struct {
		name    string
		typ     reflect.Type
		fields  int
		omitted []string
	}{
		{"SensorCoverage", reflect.TypeOf(SensorCoverage{}), 8, []string{"LastOK", "LastError", "SelfTest", "CoverageReason"}},
		{"SystemCoverage", reflect.TypeOf(SystemCoverage{}), 4, nil},
		{"DefenseLayerState", reflect.TypeOf(DefenseLayerState{}), 7, []string{"ModeReason"}},
		{"KineticTelemetry", reflect.TypeOf(KineticTelemetry{}), 26, []string{"IngressMode", "LastStrikeAt"}},
	}
	for _, shape := range shapes {
		if shape.typ.Kind() != reflect.Struct {
			t.Errorf("%s kind = %v, want struct", shape.name, shape.typ.Kind())
		}
		if shape.typ.NumField() != shape.fields {
			t.Errorf("%s has %d fields, want %d", shape.name, shape.typ.NumField(), shape.fields)
		}
		if shape.typ.NumMethod() != 0 || reflect.PointerTo(shape.typ).NumMethod() != 0 {
			t.Errorf("%s must stay method-free: value=%d pointer=%d", shape.name, shape.typ.NumMethod(), reflect.PointerTo(shape.typ).NumMethod())
		}
		wantOmit := map[string]bool{}
		for _, name := range shape.omitted {
			wantOmit[name] = true
		}
		for i := 0; i < shape.typ.NumField(); i++ {
			field := shape.typ.Field(i)
			if field.PkgPath != "" {
				t.Errorf("%s.%s is unexported", shape.name, field.Name)
			}
			if field.Anonymous {
				t.Errorf("%s.%s is embedded", shape.name, field.Name)
			}
			tag := strings.Split(field.Tag.Get("json"), ",")
			gotOmit := len(tag) > 1 && tag[1] == "omitempty"
			if gotOmit != wantOmit[field.Name] {
				t.Errorf("%s.%s omitempty = %v, want %v (tag %q)", shape.name, field.Name, gotOmit, wantOmit[field.Name], field.Tag.Get("json"))
			}
		}
	}
}
