package state

// Internal tests for the five Titan status DTOs moved in Wave 3 / State-Hub
// S3b (titan.go): exact JSON contract, field order, upper-case trust and
// correlation keys, the LastObservationUTC pointer, TitanExecStatus mandatory
// fields, TitanMode identity/round-trip and the method-free shape.
//
// All goldens below were captured from the pre-move baseline (S3a HEAD eb5082c,
// before the declarations left the root composition) with json.Marshal of the
// actual root types. The root compatibility facade is covered separately by
// control/state_s3b_compat_test.go; these tests never touch TitanEngine, State,
// Snapshot, a lock, the policy compiler or the exec-gate syncer.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func s3bTitanSensorFull(at time.Time) TitanSensorStatus {
	return TitanSensorStatus{State: "degraded", LastObservationUTC: &at, Error: "inotify watch lost"}
}

func s3bTitanTrustFull() TitanTrustCounts {
	return TitanTrustCounts{Authorized: 12, Tolerated: 2, Unexpected: 3, Compromised: 1}
}

func s3bTitanCorrelationFull() TitanCorrelationCounts {
	return TitanCorrelationCounts{Observed: 9, Temporal: 4, None: 5}
}

func s3bTitanStatusFull(at time.Time) TitanStatus {
	return TitanStatus{
		Version: "6.4.5", Mode: config.TitanModeStrict, Armed: true, AutoContain: true,
		Trust: s3bTitanTrustFull(), Correlation: s3bTitanCorrelationFull(),
		EventsTotal: 42, OpenFindings: 3, QuarantineCount: 1,
		Sensor: s3bTitanSensorFull(at), UpdatedUTC: at,
	}
}

func s3bTitanStatusMinimal(at time.Time) TitanStatus {
	return TitanStatus{Version: "6.4.5", Mode: config.TitanModeObserve, UpdatedUTC: at}
}

func s3bTitanExecFull() TitanExecStatus {
	return TitanExecStatus{
		State: "applied", SensorState: "active", Capability: "titan-exec-v1", Enabled: true,
		Mode: "untrusted", Path: "bpf-lsm", LSM: "active", Offsets: "valid",
		Entries: 42, Scopes: 3, EventsTotal: 1234, Denies: 7, Audits: 5,
		Dropped: 2, ParseErrors: 1, Incidents: 4,
	}
}

func TestTitanStatusClusterJSONContract(t *testing.T) {
	t.Parallel()
	at, _ := s3bTimes()
	cases := []s3bGolden{
		{
			"TitanSensorStatus zero",
			TitanSensorStatus{},
			`{"state":"","last_observation_utc":null,"error":""}`,
		},
		{
			"TitanSensorStatus full",
			s3bTitanSensorFull(at),
			`{"state":"degraded","last_observation_utc":"2026-12-24T10:00:00.123456789Z","error":"inotify watch lost"}`,
		},
		{
			"TitanSensorStatus cleared",
			TitanSensorStatus{State: "healthy"},
			`{"state":"healthy","last_observation_utc":null,"error":""}`,
		},
		{
			"TitanTrustCounts zero",
			TitanTrustCounts{},
			`{"AUTHORIZED":0,"TOLERATED":0,"UNEXPECTED":0,"COMPROMISED":0}`,
		},
		{
			"TitanTrustCounts full",
			s3bTitanTrustFull(),
			`{"AUTHORIZED":12,"TOLERATED":2,"UNEXPECTED":3,"COMPROMISED":1}`,
		},
		{
			"TitanCorrelationCounts zero",
			TitanCorrelationCounts{},
			`{"OBSERVED":0,"TEMPORAL":0,"NONE":0}`,
		},
		{
			"TitanCorrelationCounts full",
			s3bTitanCorrelationFull(),
			`{"OBSERVED":9,"TEMPORAL":4,"NONE":5}`,
		},
		{
			"TitanStatus zero",
			TitanStatus{},
			`{"version":"","mode":"","armed":false,"auto_contain":false,"trust":{"AUTHORIZED":0,"TOLERATED":0,"UNEXPECTED":0,"COMPROMISED":0},"correlation":{"OBSERVED":0,"TEMPORAL":0,"NONE":0},"events_total":0,"open_findings":0,"quarantine_count":0,"sensor":{"state":"","last_observation_utc":null,"error":""},"updated_utc":"0001-01-01T00:00:00Z"}`,
		},
		{
			"TitanStatus full",
			s3bTitanStatusFull(at),
			`{"version":"6.4.5","mode":"STRICT","armed":true,"auto_contain":true,"trust":{"AUTHORIZED":12,"TOLERATED":2,"UNEXPECTED":3,"COMPROMISED":1},"correlation":{"OBSERVED":9,"TEMPORAL":4,"NONE":5},"events_total":42,"open_findings":3,"quarantine_count":1,"sensor":{"state":"degraded","last_observation_utc":"2026-12-24T10:00:00.123456789Z","error":"inotify watch lost"},"updated_utc":"2026-12-24T10:00:00.123456789Z"}`,
		},
		{
			"TitanStatus minimal",
			s3bTitanStatusMinimal(at),
			`{"version":"6.4.5","mode":"OBSERVE","armed":false,"auto_contain":false,"trust":{"AUTHORIZED":0,"TOLERATED":0,"UNEXPECTED":0,"COMPROMISED":0},"correlation":{"OBSERVED":0,"TEMPORAL":0,"NONE":0},"events_total":0,"open_findings":0,"quarantine_count":0,"sensor":{"state":"","last_observation_utc":null,"error":""},"updated_utc":"2026-12-24T10:00:00.123456789Z"}`,
		},
		{
			"TitanExecStatus zero",
			TitanExecStatus{},
			`{"state":"","sensor_state":"","capability":"","enabled":false,"mode":"","path":"","lsm":"","offsets":"","entries":0,"scopes":0,"events_total":0,"denies":0,"audits":0,"dropped":0,"parse_errors":0,"incidents":0}`,
		},
		{
			"TitanExecStatus full",
			s3bTitanExecFull(),
			`{"state":"applied","sensor_state":"active","capability":"titan-exec-v1","enabled":true,"mode":"untrusted","path":"bpf-lsm","lsm":"active","offsets":"valid","entries":42,"scopes":3,"events_total":1234,"denies":7,"audits":5,"dropped":2,"parse_errors":1,"incidents":4}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s3bMarshal(t, tc.name, tc.value)
			if got != tc.want {
				t.Errorf("%s JSON drift:\n got: %s\nwant: %s", tc.name, got, tc.want)
			}
			// Decode the wire form into a fresh value of the same named type and
			// re-encode it: the round-trip must be byte-identical.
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

func TestTitanStatusClusterFieldOrderAndMandatoryFields(t *testing.T) {
	t.Parallel()
	at, _ := s3bTimes()

	s3bAssertKeyOrder(t, "TitanSensorStatus", s3bMarshal(t, "TitanSensorStatus", s3bTitanSensorFull(at)),
		[]string{"state", "last_observation_utc", "error"})
	s3bAssertKeyOrder(t, "TitanTrustCounts", s3bMarshal(t, "TitanTrustCounts", s3bTitanTrustFull()),
		[]string{"AUTHORIZED", "TOLERATED", "UNEXPECTED", "COMPROMISED"})
	s3bAssertKeyOrder(t, "TitanCorrelationCounts", s3bMarshal(t, "TitanCorrelationCounts", s3bTitanCorrelationFull()),
		[]string{"OBSERVED", "TEMPORAL", "NONE"})
	s3bAssertKeyOrder(t, "TitanStatus", s3bMarshal(t, "TitanStatus", s3bTitanStatusFull(at)),
		[]string{"version", "mode", "armed", "auto_contain", "trust", "correlation",
			"events_total", "open_findings", "quarantine_count", "sensor", "updated_utc"})
	s3bAssertKeyOrder(t, "TitanExecStatus", s3bMarshal(t, "TitanExecStatus", s3bTitanExecFull()),
		[]string{"state", "sensor_state", "capability", "enabled", "mode", "path", "lsm", "offsets",
			"entries", "scopes", "events_total", "denies", "audits", "dropped", "parse_errors", "incidents"})

	// Trust and correlation keys are deliberately upper-case wire names. The
	// exact goldens pin them; the nested TitanStatus JSON must not drift either.
	trustJSON := s3bMarshal(t, "TitanTrustCounts", s3bTitanTrustFull())
	if trustJSON != `{"AUTHORIZED":12,"TOLERATED":2,"UNEXPECTED":3,"COMPROMISED":1}` {
		t.Errorf("TitanTrustCounts keys are not the upper-case wire names: %s", trustJSON)
	}
	correlationJSON := s3bMarshal(t, "TitanCorrelationCounts", s3bTitanCorrelationFull())
	if correlationJSON != `{"OBSERVED":9,"TEMPORAL":4,"NONE":5}` {
		t.Errorf("TitanCorrelationCounts keys are not the upper-case wire names: %s", correlationJSON)
	}
	titanJSON := s3bMarshal(t, "TitanStatus full", s3bTitanStatusFull(at))
	if !strings.Contains(titanJSON, `"trust":{"AUTHORIZED":12,"TOLERATED":2,"UNEXPECTED":3,"COMPROMISED":1}`) ||
		!strings.Contains(titanJSON, `"correlation":{"OBSERVED":9,"TEMPORAL":4,"NONE":5}`) {
		t.Errorf("TitanStatus lost the upper-case trust/correlation projection: %s", titanJSON)
	}
	for _, lower := range []string{`"authorized"`, `"tolerated"`, `"unexpected"`, `"compromised"`, `"observed"`, `"temporal"`, `"none"`} {
		if strings.Contains(titanJSON, lower) {
			t.Errorf("TitanStatus emitted a lower-case count key %s: %s", lower, titanJSON)
		}
	}

	// LastObservationUTC is a *time.Time: nil serialises as null, a set pointer
	// as an RFC3339 timestamp.
	var zeroSensor TitanSensorStatus
	if zeroSensor.LastObservationUTC != nil {
		t.Errorf("zero TitanSensorStatus.LastObservationUTC must be nil, got %v", zeroSensor.LastObservationUTC)
	}
	if zeroJSON := s3bMarshal(t, "zero TitanSensorStatus", zeroSensor); !strings.Contains(zeroJSON, `"last_observation_utc":null`) {
		t.Errorf("zero TitanSensorStatus must serialise nil last_observation_utc as null: %s", zeroJSON)
	}
	fullSensor := s3bTitanSensorFull(at)
	if fullSensor.LastObservationUTC == nil {
		t.Fatal("full TitanSensorStatus.LastObservationUTC must be set")
	}
	if fullJSON := s3bMarshal(t, "full TitanSensorStatus", fullSensor); !strings.Contains(fullJSON, `"last_observation_utc":"2026-12-24T10:00:00.123456789Z"`) {
		t.Errorf("full TitanSensorStatus lost the RFC3339 last_observation_utc: %s", fullJSON)
	}
	if clearedJSON := s3bMarshal(t, "cleared TitanSensorStatus", TitanSensorStatus{State: "healthy"}); !strings.Contains(clearedJSON, `"last_observation_utc":null`) {
		t.Errorf("cleared TitanSensorStatus must serialise nil last_observation_utc as null: %s", clearedJSON)
	}

	// TitanExecStatus is the status attachment contract: every one of its 16
	// fields is mandatory - no omitempty, present even in the zero value.
	mandatory := []struct {
		goName string
		json   string
	}{
		{"State", "state"}, {"SensorState", "sensor_state"}, {"Capability", "capability"},
		{"Enabled", "enabled"}, {"Mode", "mode"}, {"Path", "path"}, {"LSM", "lsm"},
		{"Offsets", "offsets"}, {"Entries", "entries"}, {"Scopes", "scopes"},
		{"EventsTotal", "events_total"}, {"Denies", "denies"}, {"Audits", "audits"},
		{"Dropped", "dropped"}, {"ParseErrors", "parse_errors"}, {"Incidents", "incidents"},
	}
	execType := reflect.TypeOf(TitanExecStatus{})
	if execType.NumField() != len(mandatory) {
		t.Fatalf("TitanExecStatus has %d fields, want %d mandatory fields", execType.NumField(), len(mandatory))
	}
	zeroExecJSON := s3bMarshal(t, "zero TitanExecStatus", TitanExecStatus{})
	for _, field := range mandatory {
		structField, ok := execType.FieldByName(field.goName)
		if !ok {
			t.Errorf("TitanExecStatus has no field %s", field.goName)
			continue
		}
		tag := structField.Tag.Get("json")
		if tag != field.json {
			t.Errorf("TitanExecStatus.%s json tag = %q, want %q", field.goName, tag, field.json)
		}
		if strings.Contains(tag, "omitempty") {
			t.Errorf("TitanExecStatus.%s must not be omitempty", field.goName)
		}
		if !strings.Contains(zeroExecJSON, `"`+field.json+`":`) {
			t.Errorf("zero TitanExecStatus is missing mandatory key %q: %s", field.json, zeroExecJSON)
		}
	}
}

func TestTitanModeIdentityAndRoundTrip(t *testing.T) {
	t.Parallel()
	modeType := reflect.TypeOf(TitanMode(""))
	configType := reflect.TypeOf(config.TitanMode(""))
	if modeType != configType {
		t.Errorf("TitanMode type = %v, want the config.TitanMode type %v", modeType, configType)
	}
	if modeType.PkgPath() != "github.com/visiongaiatechnology/gedefense/control/internal/config" {
		t.Errorf("TitanMode package = %q, want internal/config", modeType.PkgPath())
	}
	if modeType.Name() != "TitanMode" {
		t.Errorf("TitanMode name = %q, want TitanMode", modeType.Name())
	}
	if modeType.Kind() != reflect.String {
		t.Errorf("TitanMode kind = %v, want string", modeType.Kind())
	}

	fieldType := s3bFieldType(t, reflect.TypeOf(TitanStatus{}), "Mode")
	if fieldType != configType {
		t.Errorf("TitanStatus.Mode field type = %v, want the config.TitanMode type %v", fieldType, configType)
	}
	if fieldType == reflect.TypeOf("") {
		t.Error("TitanStatus.Mode must stay the config.TitanMode type, not a plain string")
	}

	var mode TitanMode = config.TitanModeStrict
	if mode != config.TitanModeStrict || string(mode) != "STRICT" {
		t.Errorf("TitanMode alias does not preserve the config.TitanMode value: %q", mode)
	}

	at, _ := s3bTimes()
	variants := []struct {
		mode config.TitanMode
		wire string
	}{
		{config.TitanModeObserve, "OBSERVE"},
		{config.TitanModeContain, "CONTAIN"},
		{config.TitanModeStrict, "STRICT"},
	}
	for _, variant := range variants {
		status := TitanStatus{Version: "6.4.5", Mode: variant.mode, UpdatedUTC: at}
		raw := s3bMarshal(t, "TitanStatus mode "+variant.wire, status)
		if !strings.Contains(raw, `"mode":"`+variant.wire+`"`) {
			t.Errorf("TitanMode %s did not serialise as %q: %s", variant.wire, variant.wire, raw)
		}
		var decoded TitanStatus
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("unmarshal TitanStatus mode %s: %v", variant.wire, err)
		}
		if decoded.Mode != variant.mode || decoded.Mode != TitanMode(variant.wire) {
			t.Errorf("TitanStatus.Mode round-trip = %q, want %q", decoded.Mode, variant.mode)
		}
	}
}

func TestTitanStatusDTOsHaveNoMethodsOrHiddenFields(t *testing.T) {
	t.Parallel()
	shapes := []struct {
		name   string
		typ    reflect.Type
		fields int
	}{
		{"TitanSensorStatus", reflect.TypeOf(TitanSensorStatus{}), 3},
		{"TitanTrustCounts", reflect.TypeOf(TitanTrustCounts{}), 4},
		{"TitanCorrelationCounts", reflect.TypeOf(TitanCorrelationCounts{}), 3},
		{"TitanStatus", reflect.TypeOf(TitanStatus{}), 11},
		{"TitanExecStatus", reflect.TypeOf(TitanExecStatus{}), 16},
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
		for i := 0; i < shape.typ.NumField(); i++ {
			field := shape.typ.Field(i)
			if field.PkgPath != "" {
				t.Errorf("%s.%s is unexported", shape.name, field.Name)
			}
			if field.Anonymous {
				t.Errorf("%s.%s is embedded", shape.name, field.Name)
			}
		}
	}

	fieldTypes := []struct {
		name string
		got  reflect.Type
		want reflect.Type
	}{
		{"TitanSensorStatus.LastObservationUTC", s3bFieldType(t, reflect.TypeOf(TitanSensorStatus{}), "LastObservationUTC"), reflect.TypeOf((*time.Time)(nil))},
		{"TitanStatus.Mode", s3bFieldType(t, reflect.TypeOf(TitanStatus{}), "Mode"), reflect.TypeOf(config.TitanMode(""))},
		{"TitanStatus.Trust", s3bFieldType(t, reflect.TypeOf(TitanStatus{}), "Trust"), reflect.TypeOf(TitanTrustCounts{})},
		{"TitanStatus.Correlation", s3bFieldType(t, reflect.TypeOf(TitanStatus{}), "Correlation"), reflect.TypeOf(TitanCorrelationCounts{})},
		{"TitanStatus.UpdatedUTC", s3bFieldType(t, reflect.TypeOf(TitanStatus{}), "UpdatedUTC"), reflect.TypeOf(time.Time{})},
	}
	for _, check := range fieldTypes {
		if check.got != check.want {
			t.Errorf("%s type = %v, want %v", check.name, check.got, check.want)
		}
	}
	if got := s3bFieldType(t, reflect.TypeOf(TitanStatus{}), "Sensor"); got != reflect.TypeOf(TitanSensorStatus{}) {
		t.Errorf("TitanStatus.Sensor type = %v, want %v", got, reflect.TypeOf(TitanSensorStatus{}))
	}
	if got := s3bFieldType(t, reflect.TypeOf(TitanExecStatus{}), "Enabled"); got != reflect.TypeOf(false) {
		t.Errorf("TitanExecStatus.Enabled type = %v, want bool", got)
	}
	if got := s3bFieldType(t, reflect.TypeOf(TitanExecStatus{}), "EventsTotal"); got != reflect.TypeOf(uint64(0)) {
		t.Errorf("TitanExecStatus.EventsTotal type = %v, want uint64", got)
	}
}
