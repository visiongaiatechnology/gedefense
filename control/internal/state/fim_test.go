package state

// Internal tests for the three FIM status DTOs moved in Wave 3 / State-Hub S3b
// (fim.go): exact JSON contract, field order, omitempty, LastScan pointer
// semantics, nil-vs-empty slices, round-trip and the method-free shape.
//
// All goldens below were captured from the pre-move baseline (S3a HEAD eb5082c,
// before the declarations left the root composition) with json.Marshal of the
// actual root types. The root compatibility facade is covered separately by
// control/state_s3b_compat_test.go; these tests never touch FIMEngine, State,
// Snapshot, a lock or a scan.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// s3bGolden is shared with titan_test.go (same package).
type s3bGolden struct {
	name  string
	value any
	want  string
}

func s3bTimes() (time.Time, time.Time) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	return at, earlier
}

// s3bMarshal is shared with titan_test.go.
func s3bMarshal(t *testing.T, name string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return string(raw)
}

// s3bAssertKeyOrder verifies the declaration order of the top-level JSON keys.
// Exact goldens pin the full byte sequence as well; this helper names the field
// order requirement explicitly.
func s3bAssertKeyOrder(t *testing.T, name, raw string, keys []string) {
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

// s3bFieldType is shared with titan_test.go.
func s3bFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func s3bFIMFindingFull() FIMFinding {
	return FIMFinding{
		Path: "/etc/vgt/gedefense/gedefense.toml", Status: "TAMPERED",
		Size: 4096, Mode: "-rw-r-----", Message: "sha256 mismatch",
	}
}

func s3bFIMScanSummaryFull(at, earlier time.Time) FIMScanSummary {
	return FIMScanSummary{
		StartedAt: earlier, FinishedAt: at,
		Total: 120, Verified: 114, Tampered: 2, Missing: 1, New: 3, Errors: 0,
		Findings: []FIMFinding{s3bFIMFindingFull()},
	}
}

func s3bFIMStatusFull(at, earlier time.Time) FIMStatus {
	summary := s3bFIMScanSummaryFull(at, earlier)
	return FIMStatus{
		Enabled: true, Health: "TAMPERED", BaselineCount: 120, Generation: 7,
		Roots:    []string{"/etc/vgt/gedefense", "/opt/vgt/gedefense/current"},
		LastScan: &summary, Error: "2 files differ from the authenticated baseline",
	}
}

func s3bFIMStatusVerified(at, earlier time.Time) FIMStatus {
	return FIMStatus{
		Enabled: true, Health: "VERIFIED", BaselineCount: 1, Generation: 1,
		Roots: []string{"/etc"},
		LastScan: &FIMScanSummary{
			StartedAt: earlier, FinishedAt: at,
			Total: 1, Verified: 1, Findings: []FIMFinding{},
		},
	}
}

func TestFIMStatusClusterJSONContract(t *testing.T) {
	t.Parallel()
	at, earlier := s3bTimes()
	cases := []s3bGolden{
		{
			"FIMFinding zero",
			FIMFinding{},
			`{"path":"","status":""}`,
		},
		{
			"FIMFinding full",
			s3bFIMFindingFull(),
			`{"path":"/etc/vgt/gedefense/gedefense.toml","status":"TAMPERED","size":4096,"mode":"-rw-r-----","message":"sha256 mismatch"}`,
		},
		{
			"FIMFinding optional cleared",
			FIMFinding{Path: "/etc/hosts", Status: "VERIFIED"},
			`{"path":"/etc/hosts","status":"VERIFIED"}`,
		},
		{
			"FIMScanSummary zero",
			FIMScanSummary{},
			`{"started_at":"0001-01-01T00:00:00Z","finished_at":"0001-01-01T00:00:00Z","total":0,"verified":0,"tampered":0,"missing":0,"new":0,"errors":0,"findings":null}`,
		},
		{
			"FIMScanSummary full",
			s3bFIMScanSummaryFull(at, earlier),
			`{"started_at":"2026-12-24T09:30:00Z","finished_at":"2026-12-24T10:00:00.123456789Z","total":120,"verified":114,"tampered":2,"missing":1,"new":3,"errors":0,"findings":[{"path":"/etc/vgt/gedefense/gedefense.toml","status":"TAMPERED","size":4096,"mode":"-rw-r-----","message":"sha256 mismatch"}]}`,
		},
		{
			"FIMScanSummary cleared",
			FIMScanSummary{StartedAt: earlier, FinishedAt: at, Total: 1, Verified: 1, Findings: []FIMFinding{}},
			`{"started_at":"2026-12-24T09:30:00Z","finished_at":"2026-12-24T10:00:00.123456789Z","total":1,"verified":1,"tampered":0,"missing":0,"new":0,"errors":0,"findings":[]}`,
		},
		{
			"FIMStatus zero",
			FIMStatus{},
			`{"enabled":false,"health":"","baseline_count":0,"generation":0,"roots":null}`,
		},
		{
			"FIMStatus full",
			s3bFIMStatusFull(at, earlier),
			`{"enabled":true,"health":"TAMPERED","baseline_count":120,"generation":7,"roots":["/etc/vgt/gedefense","/opt/vgt/gedefense/current"],"last_scan":{"started_at":"2026-12-24T09:30:00Z","finished_at":"2026-12-24T10:00:00.123456789Z","total":120,"verified":114,"tampered":2,"missing":1,"new":3,"errors":0,"findings":[{"path":"/etc/vgt/gedefense/gedefense.toml","status":"TAMPERED","size":4096,"mode":"-rw-r-----","message":"sha256 mismatch"}]},"error":"2 files differ from the authenticated baseline"}`,
		},
		{
			"FIMStatus optional cleared",
			FIMStatus{Enabled: true, Health: "PENDING", Roots: []string{}},
			`{"enabled":true,"health":"PENDING","baseline_count":0,"generation":0,"roots":[]}`,
		},
		{
			"FIMStatus verified",
			s3bFIMStatusVerified(at, earlier),
			`{"enabled":true,"health":"VERIFIED","baseline_count":1,"generation":1,"roots":["/etc"],"last_scan":{"started_at":"2026-12-24T09:30:00Z","finished_at":"2026-12-24T10:00:00.123456789Z","total":1,"verified":1,"tampered":0,"missing":0,"new":0,"errors":0,"findings":[]}}`,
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

func TestFIMStatusClusterFieldOrderAndOptionalFields(t *testing.T) {
	t.Parallel()
	at, earlier := s3bTimes()

	s3bAssertKeyOrder(t, "FIMFinding", s3bMarshal(t, "FIMFinding", s3bFIMFindingFull()),
		[]string{"path", "status", "size", "mode", "message"})
	s3bAssertKeyOrder(t, "FIMScanSummary", s3bMarshal(t, "FIMScanSummary", s3bFIMScanSummaryFull(at, earlier)),
		[]string{"started_at", "finished_at", "total", "verified", "tampered", "missing", "new", "errors", "findings"})
	s3bAssertKeyOrder(t, "FIMStatus", s3bMarshal(t, "FIMStatus", s3bFIMStatusFull(at, earlier)),
		[]string{"enabled", "health", "baseline_count", "generation", "roots", "last_scan", "error"})

	zeroFinding := s3bMarshal(t, "zero FIMFinding", FIMFinding{})
	for _, key := range []string{`"size"`, `"mode"`, `"message"`} {
		if strings.Contains(zeroFinding, key) {
			t.Errorf("zero FIMFinding must omit %s, got %s", key, zeroFinding)
		}
	}
	fullFinding := s3bMarshal(t, "full FIMFinding", s3bFIMFindingFull())
	for _, key := range []string{`"size":4096`, `"mode":"-rw-r-----"`, `"message":"sha256 mismatch"`} {
		if !strings.Contains(fullFinding, key) {
			t.Errorf("full FIMFinding lost optional field %s: %s", key, fullFinding)
		}
	}

	// LastScan is a pointer field with omitempty: nil omits the key entirely,
	// a set pointer serialises the nested summary, and an empty Findings slice
	// inside it stays [] instead of turning into null.
	var zeroStatus FIMStatus
	if zeroStatus.LastScan != nil {
		t.Errorf("zero FIMStatus.LastScan must be nil, got %+v", zeroStatus.LastScan)
	}
	zeroStatusJSON := s3bMarshal(t, "zero FIMStatus", zeroStatus)
	if !strings.Contains(zeroStatusJSON, `"roots":null`) {
		t.Errorf("zero FIMStatus must serialise nil roots as null, got %s", zeroStatusJSON)
	}
	for _, key := range []string{`"last_scan"`, `"error"`} {
		if strings.Contains(zeroStatusJSON, key) {
			t.Errorf("zero FIMStatus must omit %s, got %s", key, zeroStatusJSON)
		}
	}
	clearedStatus := FIMStatus{Enabled: true, Health: "PENDING", Roots: []string{}}
	if clearedStatus.LastScan != nil {
		t.Errorf("optional-cleared FIMStatus.LastScan must be nil, got %+v", clearedStatus.LastScan)
	}
	clearedJSON := s3bMarshal(t, "optional-cleared FIMStatus", clearedStatus)
	if !strings.Contains(clearedJSON, `"roots":[]`) {
		t.Errorf("optional-cleared FIMStatus must keep empty roots as [], got %s", clearedJSON)
	}
	for _, key := range []string{`"last_scan"`, `"error"`} {
		if strings.Contains(clearedJSON, key) {
			t.Errorf("optional-cleared FIMStatus must omit %s, got %s", key, clearedJSON)
		}
	}

	fullStatus := s3bFIMStatusFull(at, earlier)
	if fullStatus.LastScan == nil {
		t.Fatal("full FIMStatus.LastScan must be set")
	}
	fullStatusJSON := s3bMarshal(t, "full FIMStatus", fullStatus)
	for _, key := range []string{`"last_scan":{`, `"error":"2 files differ from the authenticated baseline"`} {
		if !strings.Contains(fullStatusJSON, key) {
			t.Errorf("full FIMStatus lost optional field %s: %s", key, fullStatusJSON)
		}
	}
	verifiedJSON := s3bMarshal(t, "verified FIMStatus", s3bFIMStatusVerified(at, earlier))
	if !strings.Contains(verifiedJSON, `"last_scan":{`) || !strings.Contains(verifiedJSON, `"findings":[]`) {
		t.Errorf("verified FIMStatus must keep an empty findings slice as []: %s", verifiedJSON)
	}
	if strings.Contains(verifiedJSON, `"error"`) {
		t.Errorf("verified FIMStatus must omit empty error, got %s", verifiedJSON)
	}
}

func TestFIMStatusDTOsHaveNoMethodsOrHiddenFields(t *testing.T) {
	t.Parallel()
	shapes := []struct {
		name   string
		typ    reflect.Type
		fields int
	}{
		{"FIMFinding", reflect.TypeOf(FIMFinding{}), 5},
		{"FIMScanSummary", reflect.TypeOf(FIMScanSummary{}), 9},
		{"FIMStatus", reflect.TypeOf(FIMStatus{}), 7},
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
		{"FIMFinding.Size", s3bFieldType(t, reflect.TypeOf(FIMFinding{}), "Size"), reflect.TypeOf(int64(0))},
		{"FIMFinding.Mode", s3bFieldType(t, reflect.TypeOf(FIMFinding{}), "Mode"), reflect.TypeOf("")},
		{"FIMScanSummary.Findings", s3bFieldType(t, reflect.TypeOf(FIMScanSummary{}), "Findings"), reflect.TypeOf([]FIMFinding{})},
		{"FIMStatus.Roots", s3bFieldType(t, reflect.TypeOf(FIMStatus{}), "Roots"), reflect.TypeOf([]string{})},
		{"FIMStatus.LastScan", s3bFieldType(t, reflect.TypeOf(FIMStatus{}), "LastScan"), reflect.TypeOf((*FIMScanSummary)(nil))},
	}
	for _, check := range fieldTypes {
		if check.got != check.want {
			t.Errorf("%s type = %v, want %v", check.name, check.got, check.want)
		}
	}
}
