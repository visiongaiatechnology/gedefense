// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3 / State-Hub S3b compatibility contract (Welle 4 W4-I1 nachgezogen):
// FIMFinding, FIMScanSummary, FIMStatus, TitanSensorStatus, TitanTrustCounts,
// TitanCorrelationCounts, TitanStatus and TitanExecStatus moved to internal/state
// and keep their historical package-main names as type aliases. The FIM DTO
// aliases live in control/integrity_compat.go after the FIM engine moved to
// internal/integrity (W4-I1); the Titan/XDR aliases stay in control/titan.go and
// control/xdr_types.go (alias anchor, NOT state_compat.go). A root alias must be
// the *same defined type* - not a copy, wrapper or converted struct: reflect
// identity, the internal/state package path, byte-identical JSON, nested field
// types and assignment in both directions prove that. TitanMode stays the
// config-owned enum: the root, state and config spellings are the identical type
// and TitanStatus.Mode keeps that exact field type. FIMEngine is now
// internal/integrity.FIMEngine (root alias in integrity_compat.go); TitanEngine,
// TitanEvent, the policy compiler, the exec-gate syncer and all helpers stay
// root-owned and are covered unchanged by their existing suites.

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time proof that every historical root name is an alias, not a defined
// copy: plain assignment without conversion must compile in both directions.
var (
	_ FIMFinding           = statecore.FIMFinding{}
	_ statecore.FIMFinding = FIMFinding{}

	_ FIMScanSummary           = statecore.FIMScanSummary{}
	_ statecore.FIMScanSummary = FIMScanSummary{}

	_ FIMStatus           = statecore.FIMStatus{}
	_ statecore.FIMStatus = FIMStatus{}

	_ TitanSensorStatus           = statecore.TitanSensorStatus{}
	_ statecore.TitanSensorStatus = TitanSensorStatus{}

	_ TitanTrustCounts           = statecore.TitanTrustCounts{}
	_ statecore.TitanTrustCounts = TitanTrustCounts{}

	_ TitanCorrelationCounts           = statecore.TitanCorrelationCounts{}
	_ statecore.TitanCorrelationCounts = TitanCorrelationCounts{}

	_ TitanStatus           = statecore.TitanStatus{}
	_ statecore.TitanStatus = TitanStatus{}

	_ TitanExecStatus           = statecore.TitanExecStatus{}
	_ statecore.TitanExecStatus = TitanExecStatus{}

	_ TitanMode           = statecore.TitanMode("")
	_ statecore.TitanMode = TitanMode("")
	_ TitanMode           = config.TitanMode("")
	_ config.TitanMode    = statecore.TitanMode("")
	_ statecore.TitanMode = TitanModeStrict
	_ config.TitanMode    = TitanModeObserve
)

const (
	s3bInternalPkgPath = "github.com/visiongaiatechnology/gedefense/control/internal/state"
	s3bConfigPkgPath   = "github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func s3bCompatTimes() (time.Time, time.Time) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	return at, earlier
}

func s3bCompatJSON(t *testing.T, name string, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return raw
}

func s3bCompatFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func s3bCompatFinding() (FIMFinding, statecore.FIMFinding) {
	return FIMFinding{
		Path: "/etc/vgt/gedefense/gedefense.toml", Status: "TAMPERED",
		Size: 4096, Mode: "-rw-r-----", Message: "sha256 mismatch",
	}, statecore.FIMFinding{
		Path: "/etc/vgt/gedefense/gedefense.toml", Status: "TAMPERED",
		Size: 4096, Mode: "-rw-r-----", Message: "sha256 mismatch",
	}
}

func s3bCompatScanSummary(at, earlier time.Time) (FIMScanSummary, statecore.FIMScanSummary) {
	finding, innerFinding := s3bCompatFinding()
	return FIMScanSummary{
		StartedAt: earlier, FinishedAt: at,
		Total: 120, Verified: 114, Tampered: 2, Missing: 1, New: 3, Errors: 0,
		Findings: []FIMFinding{finding},
	}, statecore.FIMScanSummary{
		StartedAt: earlier, FinishedAt: at,
		Total: 120, Verified: 114, Tampered: 2, Missing: 1, New: 3, Errors: 0,
		Findings: []statecore.FIMFinding{innerFinding},
	}
}

func s3bCompatFIMStatus(at, earlier time.Time) (FIMStatus, statecore.FIMStatus) {
	summary, innerSummary := s3bCompatScanSummary(at, earlier)
	return FIMStatus{
		Enabled: true, Health: "TAMPERED", BaselineCount: 120, Generation: 7,
		Roots:    []string{"/etc/vgt/gedefense", "/opt/vgt/gedefense/current"},
		LastScan: &summary, Error: "2 files differ from the authenticated baseline",
	}, statecore.FIMStatus{
		Enabled: true, Health: "TAMPERED", BaselineCount: 120, Generation: 7,
		Roots:    []string{"/etc/vgt/gedefense", "/opt/vgt/gedefense/current"},
		LastScan: &innerSummary, Error: "2 files differ from the authenticated baseline",
	}
}

func s3bCompatTitanSensor(at time.Time) (TitanSensorStatus, statecore.TitanSensorStatus) {
	return TitanSensorStatus{State: "degraded", LastObservationUTC: &at, Error: "inotify watch lost"},
		statecore.TitanSensorStatus{State: "degraded", LastObservationUTC: &at, Error: "inotify watch lost"}
}

func s3bCompatTitanTrust() (TitanTrustCounts, statecore.TitanTrustCounts) {
	return TitanTrustCounts{Authorized: 12, Tolerated: 2, Unexpected: 3, Compromised: 1},
		statecore.TitanTrustCounts{Authorized: 12, Tolerated: 2, Unexpected: 3, Compromised: 1}
}

func s3bCompatTitanCorrelation() (TitanCorrelationCounts, statecore.TitanCorrelationCounts) {
	return TitanCorrelationCounts{Observed: 9, Temporal: 4, None: 5},
		statecore.TitanCorrelationCounts{Observed: 9, Temporal: 4, None: 5}
}

func s3bCompatTitanStatus(at time.Time) (TitanStatus, statecore.TitanStatus) {
	sensor, innerSensor := s3bCompatTitanSensor(at)
	trust, innerTrust := s3bCompatTitanTrust()
	correlation, innerCorrelation := s3bCompatTitanCorrelation()
	return TitanStatus{
		Version: "6.4.5", Mode: TitanModeStrict, Armed: true, AutoContain: true,
		Trust: trust, Correlation: correlation,
		EventsTotal: 42, OpenFindings: 3, QuarantineCount: 1,
		Sensor: sensor, UpdatedUTC: at,
	}, statecore.TitanStatus{
		Version: "6.4.5", Mode: config.TitanModeStrict, Armed: true, AutoContain: true,
		Trust: innerTrust, Correlation: innerCorrelation,
		EventsTotal: 42, OpenFindings: 3, QuarantineCount: 1,
		Sensor: innerSensor, UpdatedUTC: at,
	}
}

func s3bCompatTitanExec() (TitanExecStatus, statecore.TitanExecStatus) {
	return TitanExecStatus{
		State: "applied", SensorState: "active", Capability: "titan-exec-v1", Enabled: true,
		Mode: "untrusted", Path: "bpf-lsm", LSM: "active", Offsets: "valid",
		Entries: 42, Scopes: 3, EventsTotal: 1234, Denies: 7, Audits: 5,
		Dropped: 2, ParseErrors: 1, Incidents: 4,
	}, statecore.TitanExecStatus{
		State: "applied", SensorState: "active", Capability: "titan-exec-v1", Enabled: true,
		Mode: "untrusted", Path: "bpf-lsm", LSM: "active", Offsets: "valid",
		Entries: 42, Scopes: 3, EventsTotal: 1234, Denies: 7, Audits: 5,
		Dropped: 2, ParseErrors: 1, Incidents: 4,
	}
}

// TestStateS3BRootAliases locks the S3b facade: all eight root names are the
// internal/state defined types, carry the internal/state package path and the
// same field counts, are method-free and keep the nested field types.
func TestStateS3BRootAliases(t *testing.T) {
	t.Parallel()
	typePairs := []struct {
		name   string
		root   any
		inner  any
		fields int
	}{
		{"FIMFinding", FIMFinding{}, statecore.FIMFinding{}, 5},
		{"FIMScanSummary", FIMScanSummary{}, statecore.FIMScanSummary{}, 9},
		{"FIMStatus", FIMStatus{}, statecore.FIMStatus{}, 7},
		{"TitanSensorStatus", TitanSensorStatus{}, statecore.TitanSensorStatus{}, 3},
		{"TitanTrustCounts", TitanTrustCounts{}, statecore.TitanTrustCounts{}, 4},
		{"TitanCorrelationCounts", TitanCorrelationCounts{}, statecore.TitanCorrelationCounts{}, 3},
		{"TitanStatus", TitanStatus{}, statecore.TitanStatus{}, 11},
		{"TitanExecStatus", TitanExecStatus{}, statecore.TitanExecStatus{}, 16},
	}
	for _, pair := range typePairs {
		rootType, innerType := reflect.TypeOf(pair.root), reflect.TypeOf(pair.inner)
		if rootType != innerType {
			t.Errorf("%s root type = %v, want alias of internal %v", pair.name, rootType, innerType)
			continue
		}
		if rootType.Name() != pair.name {
			t.Errorf("%s root type name = %q, want %q", pair.name, rootType.Name(), pair.name)
		}
		if rootType.PkgPath() != s3bInternalPkgPath {
			t.Errorf("%s root type package = %q, want internal/state %q", pair.name, rootType.PkgPath(), s3bInternalPkgPath)
		}
		if rootType.Kind() != reflect.Struct {
			t.Errorf("%s kind = %v, want struct", pair.name, rootType.Kind())
		}
		if rootType.NumField() != pair.fields {
			t.Errorf("%s has %d fields, want %d", pair.name, rootType.NumField(), pair.fields)
		}
		if rootType.NumMethod() != 0 || reflect.PointerTo(rootType).NumMethod() != 0 {
			t.Errorf("%s must stay method-free: value=%d pointer=%d", pair.name, rootType.NumMethod(), reflect.PointerTo(rootType).NumMethod())
		}
		if !rootType.AssignableTo(innerType) || !innerType.AssignableTo(rootType) {
			t.Errorf("%s is not assignable in both directions: root=%v inner=%v", pair.name, rootType, innerType)
		}
		rootZero, innerZero := s3bCompatJSON(t, pair.name+" zero root", pair.root), s3bCompatJSON(t, pair.name+" zero internal", pair.inner)
		if !bytes.Equal(rootZero, innerZero) {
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
		{"FIMScanSummary.Findings", s3bCompatFieldType(t, reflect.TypeOf(FIMScanSummary{}), "Findings"), reflect.TypeOf([]FIMFinding{})},
		{"FIMScanSummary.Findings (state)", s3bCompatFieldType(t, reflect.TypeOf(FIMScanSummary{}), "Findings"), reflect.TypeOf([]statecore.FIMFinding{})},
		{"FIMStatus.LastScan", s3bCompatFieldType(t, reflect.TypeOf(FIMStatus{}), "LastScan"), reflect.TypeOf((*FIMScanSummary)(nil))},
		{"FIMStatus.LastScan (state)", s3bCompatFieldType(t, reflect.TypeOf(FIMStatus{}), "LastScan"), reflect.TypeOf((*statecore.FIMScanSummary)(nil))},
		{"TitanSensorStatus.LastObservationUTC", s3bCompatFieldType(t, reflect.TypeOf(TitanSensorStatus{}), "LastObservationUTC"), reflect.TypeOf((*time.Time)(nil))},
		{"TitanStatus.Mode", s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Mode"), reflect.TypeOf(config.TitanMode(""))},
		{"TitanStatus.Mode (state)", s3bCompatFieldType(t, reflect.TypeOf(statecore.TitanStatus{}), "Mode"), reflect.TypeOf(statecore.TitanMode(""))},
		{"TitanStatus.Trust", s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Trust"), reflect.TypeOf(TitanTrustCounts{})},
		{"TitanStatus.Trust (state)", s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Trust"), reflect.TypeOf(statecore.TitanTrustCounts{})},
		{"TitanStatus.Correlation", s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Correlation"), reflect.TypeOf(TitanCorrelationCounts{})},
		{"TitanStatus.Correlation (state)", s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Correlation"), reflect.TypeOf(statecore.TitanCorrelationCounts{})},
		{"TitanStatus.Sensor", s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Sensor"), reflect.TypeOf(TitanSensorStatus{})},
		{"TitanStatus.Sensor (state)", s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Sensor"), reflect.TypeOf(statecore.TitanSensorStatus{})},
		{"Snapshot.FIM", s3bCompatFieldType(t, reflect.TypeOf(Snapshot{}), "FIM"), reflect.TypeOf(FIMStatus{})},
		{"Snapshot.FIM (state)", s3bCompatFieldType(t, reflect.TypeOf(Snapshot{}), "FIM"), reflect.TypeOf(statecore.FIMStatus{})},
		{"Snapshot.Titan", s3bCompatFieldType(t, reflect.TypeOf(Snapshot{}), "Titan"), reflect.TypeOf(TitanStatus{})},
		{"Snapshot.Titan (state)", s3bCompatFieldType(t, reflect.TypeOf(Snapshot{}), "Titan"), reflect.TypeOf(statecore.TitanStatus{})},
		{"Snapshot.TitanExec", s3bCompatFieldType(t, reflect.TypeOf(Snapshot{}), "TitanExec"), reflect.TypeOf((*TitanExecStatus)(nil))},
		{"Snapshot.TitanExec (state)", s3bCompatFieldType(t, reflect.TypeOf(Snapshot{}), "TitanExec"), reflect.TypeOf((*statecore.TitanExecStatus)(nil))},
	}
	for _, nested := range nestedTypes {
		if nested.got != nested.want {
			t.Errorf("%s type = %v, want %v", nested.name, nested.got, nested.want)
		}
	}
}

// TestStateS3BJSONParity pins root-vs-internal JSON byte equality for zero,
// full and optional-cleared values, cross-spelling decode/re-encode and the
// nil-vs-empty/pointer semantics of the FIM and Titan contracts.
func TestStateS3BJSONParity(t *testing.T) {
	t.Parallel()
	at, earlier := s3bCompatTimes()
	finding, innerFinding := s3bCompatFinding()
	summary, innerSummary := s3bCompatScanSummary(at, earlier)
	fimStatus, innerFIMStatus := s3bCompatFIMStatus(at, earlier)
	sensor, innerSensor := s3bCompatTitanSensor(at)
	trust, innerTrust := s3bCompatTitanTrust()
	correlation, innerCorrelation := s3bCompatTitanCorrelation()
	titan, innerTitan := s3bCompatTitanStatus(at)
	exec, innerExec := s3bCompatTitanExec()

	verifiedScan := FIMScanSummary{StartedAt: earlier, FinishedAt: at, Total: 1, Verified: 1, Findings: []FIMFinding{}}
	innerVerifiedScan := statecore.FIMScanSummary{StartedAt: earlier, FinishedAt: at, Total: 1, Verified: 1, Findings: []statecore.FIMFinding{}}
	verified := FIMStatus{Enabled: true, Health: "VERIFIED", BaselineCount: 1, Generation: 1, Roots: []string{"/etc"}, LastScan: &verifiedScan}
	innerVerified := statecore.FIMStatus{Enabled: true, Health: "VERIFIED", BaselineCount: 1, Generation: 1, Roots: []string{"/etc"}, LastScan: &innerVerifiedScan}

	pairs := []struct {
		name  string
		root  any
		inner any
	}{
		{"FIMFinding full", finding, innerFinding},
		{"FIMFinding optional cleared", FIMFinding{Path: "/etc/hosts", Status: "VERIFIED"}, statecore.FIMFinding{Path: "/etc/hosts", Status: "VERIFIED"}},
		{"FIMScanSummary full", summary, innerSummary},
		{"FIMScanSummary cleared", FIMScanSummary{StartedAt: earlier, FinishedAt: at, Total: 1, Verified: 1, Findings: []FIMFinding{}}, statecore.FIMScanSummary{StartedAt: earlier, FinishedAt: at, Total: 1, Verified: 1, Findings: []statecore.FIMFinding{}}},
		{"FIMStatus full", fimStatus, innerFIMStatus},
		{"FIMStatus optional cleared", FIMStatus{Enabled: true, Health: "PENDING", Roots: []string{}}, statecore.FIMStatus{Enabled: true, Health: "PENDING", Roots: []string{}}},
		{"FIMStatus verified", verified, innerVerified},
		{"TitanSensorStatus full", sensor, innerSensor},
		{"TitanSensorStatus cleared", TitanSensorStatus{State: "healthy"}, statecore.TitanSensorStatus{State: "healthy"}},
		{"TitanTrustCounts full", trust, innerTrust},
		{"TitanCorrelationCounts full", correlation, innerCorrelation},
		{"TitanStatus full", titan, innerTitan},
		{"TitanStatus minimal", TitanStatus{Version: "6.4.5", Mode: TitanModeObserve, UpdatedUTC: at}, statecore.TitanStatus{Version: "6.4.5", Mode: config.TitanModeObserve, UpdatedUTC: at}},
		{"TitanExecStatus full", exec, innerExec},
	}
	for _, pair := range pairs {
		rootJSON := s3bCompatJSON(t, pair.name+" root", pair.root)
		innerJSON := s3bCompatJSON(t, pair.name+" internal", pair.inner)
		if !bytes.Equal(rootJSON, innerJSON) {
			t.Errorf("%s JSON drift:\nroot=%s\ninternal=%s", pair.name, rootJSON, innerJSON)
		}

		// Root JSON must decode losslessly into the internal type, and internal
		// JSON into the root spelling; re-encoding stays byte-identical.
		innerDecoded := reflect.New(reflect.TypeOf(pair.inner))
		if err := json.Unmarshal(rootJSON, innerDecoded.Interface()); err != nil {
			t.Fatalf("%s root JSON does not decode into internal type: %v", pair.name, err)
		}
		if !bytes.Equal(s3bCompatJSON(t, pair.name+" decoded internal", innerDecoded.Interface()), rootJSON) {
			t.Errorf("%s root -> internal round-trip drift", pair.name)
		}
		if strings.HasSuffix(pair.name, " full") && !reflect.DeepEqual(innerDecoded.Elem().Interface(), pair.inner) {
			t.Errorf("%s decoded internal value drift:\n got: %+v\nwant: %+v", pair.name, innerDecoded.Elem().Interface(), pair.inner)
		}
		rootDecoded := reflect.New(reflect.TypeOf(pair.root))
		if err := json.Unmarshal(innerJSON, rootDecoded.Interface()); err != nil {
			t.Fatalf("%s internal JSON does not decode into root type: %v", pair.name, err)
		}
		if !bytes.Equal(s3bCompatJSON(t, pair.name+" decoded root", rootDecoded.Interface()), innerJSON) {
			t.Errorf("%s internal -> root round-trip drift", pair.name)
		}
	}

	// Pointer and nil-vs-empty semantics survive the alias.
	if raw := s3bCompatJSON(t, "zero FIMStatus", FIMStatus{}); bytes.Contains(raw, []byte(`"last_scan"`)) || !bytes.Contains(raw, []byte(`"roots":null`)) {
		t.Errorf("zero FIMStatus must omit last_scan and serialise nil roots as null: %s", raw)
	}
	if raw := s3bCompatJSON(t, "cleared FIMStatus", FIMStatus{Enabled: true, Health: "PENDING", Roots: []string{}}); bytes.Contains(raw, []byte(`"last_scan"`)) || !bytes.Contains(raw, []byte(`"roots":[]`)) {
		t.Errorf("cleared FIMStatus must omit last_scan and keep roots as []: %s", raw)
	}
	if raw := s3bCompatJSON(t, "zero TitanSensorStatus", TitanSensorStatus{}); !bytes.Contains(raw, []byte(`"last_observation_utc":null`)) {
		t.Errorf("zero TitanSensorStatus must serialise nil last_observation_utc as null: %s", raw)
	}
	if raw := s3bCompatJSON(t, "full TitanSensorStatus", sensor); !bytes.Contains(raw, []byte(`"last_observation_utc":"2026-12-24T10:00:00.123456789Z"`)) {
		t.Errorf("full TitanSensorStatus lost its RFC3339 last_observation_utc: %s", raw)
	}
	fullTitanJSON := s3bCompatJSON(t, "full TitanStatus", titan)
	for _, want := range []string{
		`"trust":{"AUTHORIZED":12,"TOLERATED":2,"UNEXPECTED":3,"COMPROMISED":1}`,
		`"correlation":{"OBSERVED":9,"TEMPORAL":4,"NONE":5}`,
		`"sensor":{"state":"degraded","last_observation_utc":"2026-12-24T10:00:00.123456789Z","error":"inotify watch lost"}`,
	} {
		if !bytes.Contains(fullTitanJSON, []byte(want)) {
			t.Errorf("full TitanStatus missing %s: %s", want, fullTitanJSON)
		}
	}
}

// TestStateS3BTitanModeIdentityAndFieldType pins the alias chain
// state.TitanMode == root TitanMode == config.TitanMode and proves that
// TitanStatus.Mode keeps the config.TitanMode field type, not a plain string.
func TestStateS3BTitanModeIdentityAndFieldType(t *testing.T) {
	t.Parallel()
	rootMode := reflect.TypeOf(TitanMode(""))
	stateMode := reflect.TypeOf(statecore.TitanMode(""))
	configMode := reflect.TypeOf(config.TitanMode(""))
	if rootMode != stateMode || rootMode != configMode {
		t.Errorf("TitanMode identity drift: root=%v state=%v config=%v", rootMode, stateMode, configMode)
	}
	if rootMode.PkgPath() != s3bConfigPkgPath {
		t.Errorf("TitanMode package = %q, want internal/config %q", rootMode.PkgPath(), s3bConfigPkgPath)
	}
	if rootMode.Name() != "TitanMode" || rootMode.Kind() != reflect.String {
		t.Errorf("TitanMode type = %v (name %q, kind %v), want the string type TitanMode", rootMode, rootMode.Name(), rootMode.Kind())
	}

	rootField := s3bCompatFieldType(t, reflect.TypeOf(TitanStatus{}), "Mode")
	stateField := s3bCompatFieldType(t, reflect.TypeOf(statecore.TitanStatus{}), "Mode")
	if rootField != configMode || stateField != configMode {
		t.Errorf("TitanStatus.Mode field type drift: root=%v state=%v config=%v", rootField, stateField, configMode)
	}
	if rootField == reflect.TypeOf("") {
		t.Error("TitanStatus.Mode must stay the config.TitanMode type, not a plain string")
	}

	root := TitanStatus{Mode: TitanModeStrict}
	inner := statecore.TitanStatus{Mode: TitanModeStrict}
	if root.Mode != config.TitanModeStrict || inner.Mode != config.TitanModeStrict {
		t.Errorf("TitanMode values lost identity: root=%q state=%q", root.Mode, inner.Mode)
	}
	rawRoot := s3bCompatJSON(t, "root TitanStatus mode", root)
	rawState := s3bCompatJSON(t, "state TitanStatus mode", inner)
	if !bytes.Equal(rawRoot, rawState) {
		t.Errorf("TitanMode JSON drift:\nroot=%s\nstate=%s", rawRoot, rawState)
	}
	if !bytes.Contains(rawRoot, []byte(`"mode":"STRICT"`)) {
		t.Errorf("TitanModeStrict did not serialise as \"STRICT\": %s", rawRoot)
	}
	var decoded statecore.TitanStatus
	if err := json.Unmarshal(rawRoot, &decoded); err != nil {
		t.Fatalf("unmarshal TitanStatus mode: %v", err)
	}
	if decoded.Mode != TitanModeStrict {
		t.Errorf("TitanStatus.Mode round-trip = %q, want STRICT", decoded.Mode)
	}
}

// TestStateS3BTitanExecStatusJSON pins the execution-gate status attachment
// contract: exact root-vs-state JSON, all 16 mandatory fields even when zero,
// and the pointer carried by Snapshot.TitanExec.
func TestStateS3BTitanExecStatusJSON(t *testing.T) {
	t.Parallel()
	const (
		zeroGolden = `{"state":"","sensor_state":"","capability":"","enabled":false,"mode":"","path":"","lsm":"","offsets":"","entries":0,"scopes":0,"events_total":0,"denies":0,"audits":0,"dropped":0,"parse_errors":0,"incidents":0}`
		fullGolden = `{"state":"applied","sensor_state":"active","capability":"titan-exec-v1","enabled":true,"mode":"untrusted","path":"bpf-lsm","lsm":"active","offsets":"valid","entries":42,"scopes":3,"events_total":1234,"denies":7,"audits":5,"dropped":2,"parse_errors":1,"incidents":4}`
	)
	full, innerFull := s3bCompatTitanExec()
	rootZero := string(s3bCompatJSON(t, "zero root TitanExecStatus", TitanExecStatus{}))
	innerZero := string(s3bCompatJSON(t, "zero state TitanExecStatus", statecore.TitanExecStatus{}))
	if rootZero != zeroGolden || innerZero != zeroGolden {
		t.Errorf("zero TitanExecStatus JSON drift:\nroot=%s\nstate=%s\nwant=%s", rootZero, innerZero, zeroGolden)
	}
	rootFull := string(s3bCompatJSON(t, "full root TitanExecStatus", full))
	innerFullJSON := string(s3bCompatJSON(t, "full state TitanExecStatus", innerFull))
	if rootFull != fullGolden || innerFullJSON != fullGolden {
		t.Errorf("full TitanExecStatus JSON drift:\nroot=%s\nstate=%s\nwant=%s", rootFull, innerFullJSON, fullGolden)
	}

	// Every field is mandatory: present in the zero wire form, none omitempty.
	for _, key := range []string{
		"state", "sensor_state", "capability", "enabled", "mode", "path", "lsm", "offsets",
		"entries", "scopes", "events_total", "denies", "audits", "dropped", "parse_errors", "incidents",
	} {
		if !bytes.Contains([]byte(rootZero), []byte(`"`+key+`":`)) {
			t.Errorf("zero TitanExecStatus is missing mandatory key %q: %s", key, rootZero)
		}
	}

	var decodedRoot TitanExecStatus
	if err := json.Unmarshal([]byte(fullGolden), &decodedRoot); err != nil {
		t.Fatalf("unmarshal TitanExecStatus into root: %v", err)
	}
	if !reflect.DeepEqual(decodedRoot, full) {
		t.Errorf("TitanExecStatus full round-trip drift:\n got: %+v\nwant: %+v", decodedRoot, full)
	}
	var decodedState statecore.TitanExecStatus
	if err := json.Unmarshal([]byte(fullGolden), &decodedState); err != nil {
		t.Fatalf("unmarshal TitanExecStatus into state: %v", err)
	}
	if !reflect.DeepEqual(decodedState, innerFull) {
		t.Errorf("TitanExecStatus state round-trip drift:\n got: %+v\nwant: %+v", decodedState, innerFull)
	}

	// The status snapshot carries the same alias through its pointer field.
	snapshotType := reflect.TypeOf(Snapshot{})
	if got := s3bCompatFieldType(t, snapshotType, "TitanExec"); got != reflect.TypeOf((*TitanExecStatus)(nil)) {
		t.Errorf("Snapshot.TitanExec type = %v, want *TitanExecStatus", got)
	}
	snapshot := Snapshot{TitanExec: &full}
	if snapshot.TitanExec == nil || snapshot.TitanExec.State != "applied" || snapshot.TitanExec.Incidents != 4 {
		t.Errorf("Snapshot.TitanExec does not carry the TitanExecStatus alias value: %+v", snapshot.TitanExec)
	}
}
