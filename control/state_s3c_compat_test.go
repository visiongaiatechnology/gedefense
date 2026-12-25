// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3 / State-Hub S3c compatibility contract: DefenseLayer, EnforcementMode,
// SensorCoverageStatus, SensorCoverage, SystemCoverage, DefenseLayerState and
// KineticTelemetry are defined in internal/state and keep their historical
// package-main names as type aliases in control/kinetic_compat.go (alias anchor
// A since Welle 4 / W4-K1 moved the Kinetic core to internal/kinetic; NOT
// state_compat.go). A root alias must be the *same defined type* - not a copy,
// wrapper or converted struct: reflect identity, the internal/state package
// path, byte-identical JSON, DefenseLayer-keyed map types, nested field types
// and assignment in both directions prove that. EvaluateCoverage,
// DefaultKineticTelemetry, KineticEvent, BoundedEventQueue and all Layer* /
// Enforcement* / Coverage* constants now live in internal/kinetic and are
// re-exported by the root facade; their values are pinned against the pre-move
// baseline goldens.

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time proof that every historical root name is an alias, not a defined
// copy, and that the root-owned constants are assignable to the enum aliases.
var (
	_ DefenseLayer           = statecore.DefenseLayer("")
	_ statecore.DefenseLayer = DefenseLayer("")

	_ EnforcementMode           = statecore.EnforcementMode("")
	_ statecore.EnforcementMode = EnforcementMode("")

	_ SensorCoverageStatus           = statecore.SensorCoverageStatus("")
	_ statecore.SensorCoverageStatus = SensorCoverageStatus("")

	_ SensorCoverage           = statecore.SensorCoverage{}
	_ statecore.SensorCoverage = SensorCoverage{}

	_ SystemCoverage           = statecore.SystemCoverage{}
	_ statecore.SystemCoverage = SystemCoverage{}

	_ DefenseLayerState           = statecore.DefenseLayerState{}
	_ statecore.DefenseLayerState = DefenseLayerState{}

	_ KineticTelemetry           = statecore.KineticTelemetry{}
	_ statecore.KineticTelemetry = KineticTelemetry{}

	_ DefenseLayer                   = LayerIngressNetwork
	_ DefenseLayer                   = LayerPolicyTrust
	_ statecore.DefenseLayer         = LayerHostXDR
	_ EnforcementMode                = EnforcementObserve
	_ EnforcementMode                = EnforcementBlock
	_ statecore.EnforcementMode      = EnforcementContain
	_ SensorCoverageStatus           = CoverageOnline
	_ SensorCoverageStatus           = CoverageNotApplicable
	_ statecore.SensorCoverageStatus = CoverageDisabled
)

const s3cInternalPkgPath = "github.com/visiongaiatechnology/gedefense/control/internal/state"

func s3cCompatTimes() (time.Time, time.Time) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	return at, earlier
}

func s3cCompatJSON(t *testing.T, name string, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return raw
}

func s3cCompatFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func s3cCompatSensor(earlier time.Time) (SensorCoverage, statecore.SensorCoverage) {
	return SensorCoverage{
		Name: "xdp_ingress", Layer: LayerIngressNetwork, Status: CoverageDegraded, Required: true,
		LastOK: &earlier, LastError: "ring buffer read stall", SelfTest: "pass",
		CoverageReason: "probe completed with retries",
	}, statecore.SensorCoverage{
		Name: "xdp_ingress", Layer: statecore.DefenseLayer("ingress_network"),
		Status: statecore.SensorCoverageStatus("degraded"), Required: true,
		LastOK: &earlier, LastError: "ring buffer read stall", SelfTest: "pass",
		CoverageReason: "probe completed with retries",
	}
}

func s3cCompatSensorHost() (SensorCoverage, statecore.SensorCoverage) {
	return SensorCoverage{Name: "host_exec", Layer: LayerHostXDR, Status: CoverageOffline, Required: true,
			LastError: "sensor disconnected", SelfTest: "fail"},
		statecore.SensorCoverage{Name: "host_exec", Layer: statecore.DefenseLayer("host_xdr"),
			Status: statecore.SensorCoverageStatus("offline"), Required: true,
			LastError: "sensor disconnected", SelfTest: "fail"}
}

func s3cCompatSystem(earlier time.Time) (SystemCoverage, statecore.SystemCoverage) {
	sensor, innerSensor := s3cCompatSensor(earlier)
	host, innerHost := s3cCompatSensorHost()
	return SystemCoverage{
		OverallStatus: CoverageDegraded, Nominal: false,
		Sensors: map[string]SensorCoverage{"xdp_ingress": sensor, "host_exec": host},
		Summary: "Mandatory sensors degraded: xdp_ingress",
	}, statecore.SystemCoverage{
		OverallStatus: statecore.SensorCoverageStatus("degraded"), Nominal: false,
		Sensors: map[string]statecore.SensorCoverage{"xdp_ingress": innerSensor, "host_exec": innerHost},
		Summary: "Mandatory sensors degraded: xdp_ingress",
	}
}

func s3cCompatLayer() (DefenseLayerState, statecore.DefenseLayerState) {
	return DefenseLayerState{
		Layer: LayerIngressNetwork, DetectionEnabled: true, DetectionHealthy: true,
		EnforcementMode: EnforcementContain, EnforcementHealthy: true,
		ModeReason: "operator approved contain", Coverage: CoverageOnline,
	}, statecore.DefenseLayerState{
		Layer: statecore.DefenseLayer("ingress_network"), DetectionEnabled: true, DetectionHealthy: true,
		EnforcementMode: statecore.EnforcementMode("contain"), EnforcementHealthy: true,
		ModeReason: "operator approved contain", Coverage: statecore.SensorCoverageStatus("online"),
	}
}

func s3cCompatLayerCleared() (DefenseLayerState, statecore.DefenseLayerState) {
	return DefenseLayerState{
		Layer: LayerHostXDR, DetectionEnabled: false, DetectionHealthy: true,
		EnforcementMode: EnforcementObserve, EnforcementHealthy: true,
		Coverage: CoverageDegraded,
	}, statecore.DefenseLayerState{
		Layer: statecore.DefenseLayer("host_xdr"), DetectionEnabled: false, DetectionHealthy: true,
		EnforcementMode: statecore.EnforcementMode("observe"), EnforcementHealthy: true,
		Coverage: statecore.SensorCoverageStatus("degraded"),
	}
}

func s3cCompatTelemetry(at, earlier time.Time) (KineticTelemetry, statecore.KineticTelemetry) {
	layer, innerLayer := s3cCompatLayer()
	cleared, innerCleared := s3cCompatLayerCleared()
	system, innerSystem := s3cCompatSystem(earlier)
	root := KineticTelemetry{
		HitsTotal: 1200, VelocityBurstsTotal: 4, PortscansTotal: 9, SubnetStrikesTotal: 3,
		L7StrikesTotal: 11, BansEnforcedTotal: 5, BansExpiredTotal: 2,
		ResponseAppliedTotal: 6, ResponseSuppressedTotal: 1, ResponseRollbackTotal: 2,
		ResponseFailedTotal: 1, ActiveTrackingIPs: 17, ActiveSubnetsV4: 2, ActiveSubnetsV6: 1,
		ActiveWideV4: 0, TrackingCapacity: 65536, TrackingDropsTotal: 7,
		TrackingEvictionsTotal: 3, AggregateEvictionsTotal: 2, KernelEventsEmitted: 98765,
		KernelRingDrops: 4, KernelTrackInsertFailures: 1,
		IngressMode: "NATIVE_XDP", LastStrikeAt: &at,
		Layers: map[DefenseLayer]DefenseLayerState{
			LayerIngressNetwork: layer,
			LayerHostXDR:        cleared,
		},
		Coverage: system,
	}
	inner := statecore.KineticTelemetry{
		HitsTotal: 1200, VelocityBurstsTotal: 4, PortscansTotal: 9, SubnetStrikesTotal: 3,
		L7StrikesTotal: 11, BansEnforcedTotal: 5, BansExpiredTotal: 2,
		ResponseAppliedTotal: 6, ResponseSuppressedTotal: 1, ResponseRollbackTotal: 2,
		ResponseFailedTotal: 1, ActiveTrackingIPs: 17, ActiveSubnetsV4: 2, ActiveSubnetsV6: 1,
		ActiveWideV4: 0, TrackingCapacity: 65536, TrackingDropsTotal: 7,
		TrackingEvictionsTotal: 3, AggregateEvictionsTotal: 2, KernelEventsEmitted: 98765,
		KernelRingDrops: 4, KernelTrackInsertFailures: 1,
		IngressMode: "NATIVE_XDP", LastStrikeAt: &at,
		Layers: map[statecore.DefenseLayer]statecore.DefenseLayerState{
			statecore.DefenseLayer("ingress_network"): innerLayer,
			statecore.DefenseLayer("host_xdr"):        innerCleared,
		},
		Coverage: innerSystem,
	}
	return root, inner
}

func s3cCompatMinimal() (KineticTelemetry, statecore.KineticTelemetry) {
	return KineticTelemetry{TrackingCapacity: 65536, Layers: map[DefenseLayer]DefenseLayerState{},
			Coverage: SystemCoverage{OverallStatus: CoverageOnline, Nominal: true, Sensors: map[string]SensorCoverage{},
				Summary: "All mandatory sensors operational"}},
		statecore.KineticTelemetry{TrackingCapacity: 65536, Layers: map[statecore.DefenseLayer]statecore.DefenseLayerState{},
			Coverage: statecore.SystemCoverage{OverallStatus: statecore.SensorCoverageStatus("online"), Nominal: true,
				Sensors: map[string]statecore.SensorCoverage{}, Summary: "All mandatory sensors operational"}}
}

// TestStateS3CRootAliases locks the S3c facade: all seven root names are the
// internal/state defined types, carry the internal/state package path and the
// same field counts/kinds, are method-free and keep the nested field types.
func TestStateS3CRootAliases(t *testing.T) {
	t.Parallel()
	pairs := []struct {
		name   string
		root   any
		inner  any
		fields int
	}{
		{"DefenseLayer", DefenseLayer(""), statecore.DefenseLayer(""), -1},
		{"EnforcementMode", EnforcementMode(""), statecore.EnforcementMode(""), -1},
		{"SensorCoverageStatus", SensorCoverageStatus(""), statecore.SensorCoverageStatus(""), -1},
		{"SensorCoverage", SensorCoverage{}, statecore.SensorCoverage{}, 8},
		{"SystemCoverage", SystemCoverage{}, statecore.SystemCoverage{}, 4},
		{"DefenseLayerState", DefenseLayerState{}, statecore.DefenseLayerState{}, 7},
		{"KineticTelemetry", KineticTelemetry{}, statecore.KineticTelemetry{}, 26},
	}
	for _, pair := range pairs {
		rootType, innerType := reflect.TypeOf(pair.root), reflect.TypeOf(pair.inner)
		if rootType != innerType {
			t.Errorf("%s root type = %v, want alias of internal %v", pair.name, rootType, innerType)
			continue
		}
		if rootType.Name() != pair.name || rootType.PkgPath() != s3cInternalPkgPath {
			t.Errorf("%s identity = %q/%q, want %q/internal/state", pair.name, rootType.Name(), rootType.PkgPath(), pair.name)
		}
		wantKind := reflect.String
		if pair.fields >= 0 {
			wantKind = reflect.Struct
		}
		if rootType.Kind() != wantKind {
			t.Errorf("%s kind = %v, want %v", pair.name, rootType.Kind(), wantKind)
		}
		if pair.fields >= 0 && rootType.NumField() != pair.fields {
			t.Errorf("%s has %d fields, want %d", pair.name, rootType.NumField(), pair.fields)
		}
		if rootType.NumMethod() != 0 || reflect.PointerTo(rootType).NumMethod() != 0 {
			t.Errorf("%s must stay method-free: value=%d pointer=%d", pair.name, rootType.NumMethod(), reflect.PointerTo(rootType).NumMethod())
		}
		if !rootType.AssignableTo(innerType) || !innerType.AssignableTo(rootType) {
			t.Errorf("%s is not assignable in both directions: root=%v inner=%v", pair.name, rootType, innerType)
		}
	}

	rootSensor := reflect.TypeOf(SensorCoverage{})
	rootSystem := reflect.TypeOf(SystemCoverage{})
	rootLayer := reflect.TypeOf(DefenseLayerState{})
	rootTelemetry := reflect.TypeOf(KineticTelemetry{})
	snapshotType := reflect.TypeOf(Snapshot{})
	nested := []struct {
		name string
		got  reflect.Type
		want reflect.Type
	}{
		{"SensorCoverage.Layer", s3cCompatFieldType(t, rootSensor, "Layer"), reflect.TypeOf(DefenseLayer(""))},
		{"SensorCoverage.Status", s3cCompatFieldType(t, rootSensor, "Status"), reflect.TypeOf(SensorCoverageStatus(""))},
		{"SensorCoverage.LastOK", s3cCompatFieldType(t, rootSensor, "LastOK"), reflect.TypeOf((*time.Time)(nil))},
		{"SystemCoverage.OverallStatus", s3cCompatFieldType(t, rootSystem, "OverallStatus"), reflect.TypeOf(SensorCoverageStatus(""))},
		{"SystemCoverage.Sensors", s3cCompatFieldType(t, rootSystem, "Sensors"), reflect.TypeOf(map[string]SensorCoverage{})},
		{"SystemCoverage.Sensors (state)", s3cCompatFieldType(t, rootSystem, "Sensors"), reflect.TypeOf(map[string]statecore.SensorCoverage{})},
		{"DefenseLayerState.Layer", s3cCompatFieldType(t, rootLayer, "Layer"), reflect.TypeOf(DefenseLayer(""))},
		{"DefenseLayerState.EnforcementMode", s3cCompatFieldType(t, rootLayer, "EnforcementMode"), reflect.TypeOf(EnforcementMode(""))},
		{"DefenseLayerState.Coverage", s3cCompatFieldType(t, rootLayer, "Coverage"), reflect.TypeOf(SensorCoverageStatus(""))},
		{"KineticTelemetry.LastStrikeAt", s3cCompatFieldType(t, rootTelemetry, "LastStrikeAt"), reflect.TypeOf((*time.Time)(nil))},
		{"KineticTelemetry.Layers", s3cCompatFieldType(t, rootTelemetry, "Layers"), reflect.TypeOf(map[DefenseLayer]DefenseLayerState{})},
		{"KineticTelemetry.Layers (state)", s3cCompatFieldType(t, rootTelemetry, "Layers"), reflect.TypeOf(map[statecore.DefenseLayer]statecore.DefenseLayerState{})},
		{"KineticTelemetry.Coverage", s3cCompatFieldType(t, rootTelemetry, "Coverage"), reflect.TypeOf(SystemCoverage{})},
		{"Snapshot.Kinetic", s3cCompatFieldType(t, snapshotType, "Kinetic"), reflect.TypeOf(KineticTelemetry{})},
		{"Snapshot.Kinetic (state)", s3cCompatFieldType(t, snapshotType, "Kinetic"), reflect.TypeOf(statecore.KineticTelemetry{})},
		{"Snapshot.Coverage", s3cCompatFieldType(t, snapshotType, "Coverage"), reflect.TypeOf(SystemCoverage{})},
		{"Snapshot.Coverage (state)", s3cCompatFieldType(t, snapshotType, "Coverage"), reflect.TypeOf(statecore.SystemCoverage{})},
	}
	for _, check := range nested {
		if check.got != check.want {
			t.Errorf("%s type = %v, want %v", check.name, check.got, check.want)
		}
	}
}

// TestStateS3CJSONParity pins root-vs-internal JSON byte equality for zero,
// full and empty/cleared values, cross-spelling decode/re-encode and the
// nil-vs-empty map, pointer-time and omitempty semantics of the S3c contract.
func TestStateS3CJSONParity(t *testing.T) {
	t.Parallel()
	at, earlier := s3cCompatTimes()
	sensor, innerSensor := s3cCompatSensor(earlier)
	system, innerSystem := s3cCompatSystem(earlier)
	layer, innerLayer := s3cCompatLayer()
	cleared, innerCleared := s3cCompatLayerCleared()
	telemetry, innerTelemetry := s3cCompatTelemetry(at, earlier)
	minimal, innerMinimal := s3cCompatMinimal()

	pairs := []struct {
		name        string
		root, inner any
	}{
		{"SensorCoverage zero", SensorCoverage{}, statecore.SensorCoverage{}},
		{"SensorCoverage full", sensor, innerSensor},
		{"SensorCoverage cleared", SensorCoverage{Name: "xdp_ingress", Layer: LayerIngressNetwork, Status: CoverageOnline, Required: true},
			statecore.SensorCoverage{Name: "xdp_ingress", Layer: statecore.DefenseLayer("ingress_network"),
				Status: statecore.SensorCoverageStatus("online"), Required: true}},
		{"SystemCoverage zero", SystemCoverage{}, statecore.SystemCoverage{}},
		{"SystemCoverage full", system, innerSystem},
		{"DefenseLayerState zero", DefenseLayerState{}, statecore.DefenseLayerState{}},
		{"DefenseLayerState full", layer, innerLayer},
		{"DefenseLayerState cleared", cleared, innerCleared},
		{"KineticTelemetry zero", KineticTelemetry{}, statecore.KineticTelemetry{}},
		{"KineticTelemetry full", telemetry, innerTelemetry},
		{"KineticTelemetry minimal", minimal, innerMinimal},
	}
	for _, pair := range pairs {
		rootJSON := s3cCompatJSON(t, pair.name+" root", pair.root)
		innerJSON := s3cCompatJSON(t, pair.name+" internal", pair.inner)
		if !bytes.Equal(rootJSON, innerJSON) {
			t.Errorf("%s JSON drift:\nroot=%s\ninternal=%s", pair.name, rootJSON, innerJSON)
		}
		innerDecoded := reflect.New(reflect.TypeOf(pair.inner))
		if err := json.Unmarshal(rootJSON, innerDecoded.Interface()); err != nil {
			t.Fatalf("%s root JSON does not decode into internal type: %v", pair.name, err)
		}
		if !bytes.Equal(s3cCompatJSON(t, pair.name+" decoded internal", innerDecoded.Interface()), rootJSON) {
			t.Errorf("%s root -> internal round-trip drift", pair.name)
		}
		if strings.HasSuffix(pair.name, " full") && !reflect.DeepEqual(innerDecoded.Elem().Interface(), pair.inner) {
			t.Errorf("%s decoded internal value drift:\n got: %+v\nwant: %+v", pair.name, innerDecoded.Elem().Interface(), pair.inner)
		}
		rootDecoded := reflect.New(reflect.TypeOf(pair.root))
		if err := json.Unmarshal(innerJSON, rootDecoded.Interface()); err != nil {
			t.Fatalf("%s internal JSON does not decode into root type: %v", pair.name, err)
		}
		if !bytes.Equal(s3cCompatJSON(t, pair.name+" decoded root", rootDecoded.Interface()), innerJSON) {
			t.Errorf("%s internal -> root round-trip drift", pair.name)
		}
	}

	// Zero wire: mandatory fields are present, omitempty pointers/strings absent,
	// nil maps serialise as null.
	zeroJSON := string(s3cCompatJSON(t, "zero root KineticTelemetry", KineticTelemetry{}))
	for _, want := range []string{`"hits_total":0`, `"active_tracking_ips":0`, `"tracking_capacity":0`, `"layers":null`,
		`"coverage":{"overall_status":"","nominal":false,"sensors":null,"summary":""}`} {
		if !strings.Contains(zeroJSON, want) {
			t.Errorf("zero KineticTelemetry missing %s: %s", want, zeroJSON)
		}
	}
	for _, absent := range []string{`"ingress_mode"`, `"last_strike_at"`} {
		if strings.Contains(zeroJSON, absent) {
			t.Errorf("zero KineticTelemetry must omit %s: %s", absent, zeroJSON)
		}
	}

	// Full wire: RFC3339 timestamps, optional fields set, maps keyed by layer
	// and sensor name; both spellings stay byte-identical.
	fullJSON := string(s3cCompatJSON(t, "full root KineticTelemetry", telemetry))
	if fullStateJSON := string(s3cCompatJSON(t, "full state KineticTelemetry", innerTelemetry)); fullJSON != fullStateJSON {
		t.Errorf("full KineticTelemetry root/state JSON drift:\nroot=%s\nstate=%s", fullJSON, fullStateJSON)
	}
	for _, want := range []string{`"ingress_mode":"NATIVE_XDP"`, `"last_strike_at":"2026-12-24T10:00:00.123456789Z"`,
		`"last_ok":"2026-12-24T09:30:00Z"`, `"layers":{"host_xdr":{`, `"ingress_network":{"layer":"ingress_network"`,
		`"sensors":{"host_exec":{`, `"xdp_ingress":{"name":"xdp_ingress"`} {
		if !strings.Contains(fullJSON, want) {
			t.Errorf("full KineticTelemetry missing %s: %s", want, fullJSON)
		}
	}

	// Minimal wire: non-nil empty maps stay {} (never null); optional fields stay out.
	minimalJSON := string(s3cCompatJSON(t, "minimal root KineticTelemetry", minimal))
	for _, want := range []string{`"layers":{}`, `"sensors":{}`} {
		if !strings.Contains(minimalJSON, want) {
			t.Errorf("minimal KineticTelemetry must keep empty map as %s: %s", want, minimalJSON)
		}
	}
	for _, absent := range []string{`"ingress_mode"`, `"last_strike_at"`} {
		if strings.Contains(minimalJSON, absent) {
			t.Errorf("minimal KineticTelemetry must omit %s: %s", absent, minimalJSON)
		}
	}
	if !bytes.Contains(s3cCompatJSON(t, "zero SystemCoverage", SystemCoverage{}), []byte(`"sensors":null`)) {
		t.Error("zero SystemCoverage must serialise nil Sensors as null")
	}
	if bytes.Contains(s3cCompatJSON(t, "zero DefenseLayerState", DefenseLayerState{}), []byte(`"mode_reason"`)) {
		t.Error("zero DefenseLayerState must omit mode_reason")
	}

	// Typed DefenseLayer-keyed lookup on the decoded root wire form.
	var decoded statecore.KineticTelemetry
	if err := json.Unmarshal([]byte(fullJSON), &decoded); err != nil {
		t.Fatalf("unmarshal full root JSON into state type: %v", err)
	}
	ingress, ok := decoded.Layers[statecore.DefenseLayer("ingress_network")]
	if !ok || ingress.Layer != statecore.DefenseLayer("ingress_network") || ingress.EnforcementMode != statecore.EnforcementMode("contain") || ingress.Coverage != statecore.SensorCoverageStatus("online") {
		t.Errorf("DefenseLayer-keyed Layers lookup failed: ok=%v value=%+v", ok, ingress)
	}
	if host, ok := decoded.Layers[statecore.DefenseLayer("host_xdr")]; !ok || host.EnforcementMode != statecore.EnforcementMode("observe") || host.ModeReason != "" || len(decoded.Layers) != 2 {
		t.Errorf("second DefenseLayer-keyed Layers lookup failed: ok=%v value=%+v len=%d", ok, host, len(decoded.Layers))
	}
}

// TestStateS3CEnumAndMapIdentity pins every root-owned enum constant value (and
// its JSON spelling) against the internal/state enum type and both map shapes.
func TestStateS3CEnumAndMapIdentity(t *testing.T) {
	t.Parallel()
	enums := []struct {
		name        string
		root, inner any
		want        string
	}{
		{"LayerIngressNetwork", LayerIngressNetwork, statecore.DefenseLayer("ingress_network"), "ingress_network"},
		{"LayerHostXDR", LayerHostXDR, statecore.DefenseLayer("host_xdr"), "host_xdr"},
		{"LayerEgress", LayerEgress, statecore.DefenseLayer("egress"), "egress"},
		{"LayerApplicationL7", LayerApplicationL7, statecore.DefenseLayer("application_l7"), "application_l7"},
		{"LayerThreatIntel", LayerThreatIntel, statecore.DefenseLayer("threat_intel"), "threat_intel"},
		{"LayerFIM", LayerFIM, statecore.DefenseLayer("fim"), "fim"},
		{"LayerBootTrust", LayerBootTrust, statecore.DefenseLayer("boot_trust"), "boot_trust"},
		{"LayerPolicyTrust", LayerPolicyTrust, statecore.DefenseLayer("policy_trust"), "policy_trust"},
		{"EnforcementObserve", EnforcementObserve, statecore.EnforcementMode("observe"), "observe"},
		{"EnforcementContain", EnforcementContain, statecore.EnforcementMode("contain"), "contain"},
		{"EnforcementBlock", EnforcementBlock, statecore.EnforcementMode("block"), "block"},
		{"CoverageOnline", CoverageOnline, statecore.SensorCoverageStatus("online"), "online"},
		{"CoverageDegraded", CoverageDegraded, statecore.SensorCoverageStatus("degraded"), "degraded"},
		{"CoverageOffline", CoverageOffline, statecore.SensorCoverageStatus("offline"), "offline"},
		{"CoverageDisabled", CoverageDisabled, statecore.SensorCoverageStatus("disabled"), "disabled"},
		{"CoverageNotApplicable", CoverageNotApplicable, statecore.SensorCoverageStatus("not_applicable"), "not_applicable"},
	}
	for _, enum := range enums {
		if enum.root != enum.inner {
			t.Errorf("%s identity drift: root=%v state=%v", enum.name, enum.root, enum.inner)
		}
		rootJSON := s3cCompatJSON(t, enum.name+" root", enum.root)
		innerJSON := s3cCompatJSON(t, enum.name+" state", enum.inner)
		if string(rootJSON) != `"`+enum.want+`"` || !bytes.Equal(rootJSON, innerJSON) {
			t.Errorf("%s JSON drift: root=%s state=%s want=%q", enum.name, rootJSON, innerJSON, enum.want)
		}
	}

	layersType := s3cCompatFieldType(t, reflect.TypeOf(KineticTelemetry{}), "Layers")
	if layersType != reflect.TypeOf(map[DefenseLayer]DefenseLayerState{}) || layersType.Key() != reflect.TypeOf(DefenseLayer("")) ||
		layersType.Elem() != reflect.TypeOf(DefenseLayerState{}) {
		t.Errorf("KineticTelemetry.Layers = %v (key %v elem %v), want map[DefenseLayer]DefenseLayerState", layersType, layersType.Key(), layersType.Elem())
	}
	sensorsType := s3cCompatFieldType(t, reflect.TypeOf(SystemCoverage{}), "Sensors")
	if sensorsType != reflect.TypeOf(map[string]SensorCoverage{}) || sensorsType.Key() != reflect.TypeOf("") ||
		sensorsType.Elem() != reflect.TypeOf(SensorCoverage{}) {
		t.Errorf("SystemCoverage.Sensors = %v (key %v elem %v), want map[string]SensorCoverage", sensorsType, sensorsType.Key(), sensorsType.Elem())
	}
}

// TestStateS3CRootEvaluatorsUnchanged pins the root-owned evaluator values to
// goldens captured from the pre-move baseline (S3b HEAD 4c338dc): three
// EvaluateCoverage branches incl. sorted summaries and the complete
// DefaultKineticTelemetry fail-safe baseline.
func TestStateS3CRootEvaluatorsUnchanged(t *testing.T) {
	t.Parallel()
	zeta := SensorCoverage{Name: "zeta", Layer: LayerIngressNetwork, Status: CoverageOffline, Required: true}
	alpha := SensorCoverage{Name: "alpha", Layer: LayerHostXDR, Status: CoverageDisabled, Required: true}
	alphaOK := SensorCoverage{Name: "alpha", Layer: LayerHostXDR, Status: CoverageOnline, Required: true}
	host := SensorCoverage{Name: "host_exec", Layer: LayerHostXDR, Status: CoverageDegraded, Required: true}
	optional := SensorCoverage{Name: "optional_l7", Layer: LayerApplicationL7, Status: CoverageOffline, Required: false}

	cases := []struct {
		name    string
		sensors map[string]SensorCoverage
		want    string
	}{
		{"offline", map[string]SensorCoverage{"z_zulu": zeta, "a_alpha": alpha, "optional": optional},
			`{"overall_status":"offline","nominal":false,"sensors":{"a_alpha":{"name":"alpha","layer":"host_xdr","status":"disabled","required":true},"optional":{"name":"optional_l7","layer":"application_l7","status":"offline","required":false},"z_zulu":{"name":"zeta","layer":"ingress_network","status":"offline","required":true}},"summary":"Critical mandatory sensors offline: alpha, zeta"}`},
		{"degraded", map[string]SensorCoverage{"host_exec": host, "optional": optional},
			`{"overall_status":"degraded","nominal":false,"sensors":{"host_exec":{"name":"host_exec","layer":"host_xdr","status":"degraded","required":true},"optional":{"name":"optional_l7","layer":"application_l7","status":"offline","required":false}},"summary":"Mandatory sensors degraded: host_exec"}`},
		{"online", map[string]SensorCoverage{"a_alpha": alphaOK, "optional": optional},
			`{"overall_status":"online","nominal":true,"sensors":{"a_alpha":{"name":"alpha","layer":"host_xdr","status":"online","required":true},"optional":{"name":"optional_l7","layer":"application_l7","status":"offline","required":false}},"summary":"All mandatory sensors operational"}`},
	}
	for _, tc := range cases {
		for i := 0; i < 20; i++ {
			got := string(s3cCompatJSON(t, "EvaluateCoverage "+tc.name, EvaluateCoverage(tc.sensors)))
			if got != tc.want {
				t.Fatalf("EvaluateCoverage(%s) run %d drift:\n got: %s\nwant: %s", tc.name, i, got, tc.want)
			}
		}
	}

	const defaultGolden = `{"hits_total":0,"velocity_bursts_total":0,"portscans_total":0,"subnet_strikes_total":0,"l7_strikes_total":0,"bans_enforced_total":0,"bans_expired_total":0,"response_applied_total":0,"response_suppressed_total":0,"response_rollback_total":0,"response_failed_total":0,"active_tracking_ips":0,"active_subnets_v4":0,"active_subnets_v6":0,"active_wide_v4":0,"tracking_capacity":65536,"tracking_drops_total":0,"tracking_evictions_total":0,"aggregate_evictions_total":0,"kernel_events_emitted":0,"kernel_ring_drops":0,"kernel_track_insert_failures":0,"layers":{"application_l7":{"layer":"application_l7","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"reported by the L7 subsystem, not inferred by Kinetic Defense","coverage":"not_applicable"},"boot_trust":{"layer":"boot_trust","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"reported by the boot-trust subsystem","coverage":"not_applicable"},"egress":{"layer":"egress","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"reported by the egress subsystem, not inferred by Kinetic Defense","coverage":"not_applicable"},"fim":{"layer":"fim","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"reported by the integrity subsystem","coverage":"not_applicable"},"host_xdr":{"layer":"host_xdr","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"reported by the XDR subsystem, not inferred by Kinetic Defense","coverage":"not_applicable"},"ingress_network":{"layer":"ingress_network","detection_enabled":true,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"awaiting verified kernel ingress telemetry","coverage":"offline"},"policy_trust":{"layer":"policy_trust","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"reported by the policy/evidence subsystem","coverage":"not_applicable"},"threat_intel":{"layer":"threat_intel","detection_enabled":false,"detection_healthy":false,"enforcement_mode":"observe","enforcement_healthy":false,"mode_reason":"reported by the threat-intelligence subsystem","coverage":"not_applicable"}},"coverage":{"overall_status":"offline","nominal":false,"sensors":{"xdp_ingress":{"name":"xdp_ingress","layer":"ingress_network","status":"offline","required":true,"self_test":"unverified","coverage_reason":"no verified kernel ingress producer has reported yet"}},"summary":"Critical mandatory sensors offline: xdp_ingress"}}`
	def := DefaultKineticTelemetry()
	if got := string(s3cCompatJSON(t, "DefaultKineticTelemetry", def)); got != defaultGolden {
		t.Errorf("DefaultKineticTelemetry drift:\n got: %s\nwant: %s", got, defaultGolden)
	}
	if def.TrackingCapacity != 65536 || len(def.Layers) != 8 || len(def.Coverage.Sensors) != 1 {
		t.Errorf("DefaultKineticTelemetry shape drift: capacity=%d layers=%d sensors=%d", def.TrackingCapacity, len(def.Layers), len(def.Coverage.Sensors))
	}
	ingress := def.Layers[LayerIngressNetwork]
	if !ingress.DetectionEnabled || ingress.DetectionHealthy || ingress.EnforcementMode != EnforcementObserve ||
		ingress.EnforcementHealthy || ingress.Coverage != CoverageOffline || ingress.ModeReason != "awaiting verified kernel ingress telemetry" {
		t.Errorf("DefaultKineticTelemetry ingress layer drift: %+v", ingress)
	}
	xdp, ok := def.Coverage.Sensors["xdp_ingress"]
	if !ok || xdp.Name != "xdp_ingress" || xdp.Layer != LayerIngressNetwork || xdp.Status != CoverageOffline || !xdp.Required ||
		xdp.SelfTest != "unverified" || xdp.CoverageReason != "no verified kernel ingress producer has reported yet" || xdp.LastOK != nil || xdp.LastError != "" {
		t.Errorf("DefaultKineticTelemetry xdp_ingress sensor drift: ok=%v value=%+v", ok, xdp)
	}
	if def.Coverage.OverallStatus != CoverageOffline || def.Coverage.Nominal || def.Coverage.Summary != "Critical mandatory sensors offline: xdp_ingress" {
		t.Errorf("DefaultKineticTelemetry coverage drift: %+v", def.Coverage)
	}
}
