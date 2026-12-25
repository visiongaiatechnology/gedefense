package state

// Internal tests for the three case DTOs moved in Wave 3 / State-Hub S3a
// (cases.go): exact JSON contract, field order, omitempty, nil-vs-empty slices,
// round-trip and the method-free shape.
//
// All goldens below were captured from the pre-move baseline (S2 HEAD 06c5a56,
// before the declarations left the root composition) with json.Marshal of the
// actual root types. The root compatibility facade is covered separately by
// control/state_s3a_compat_test.go; these tests never touch State, Snapshot, a
// lock, caseStore or an engine.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// s3aGolden is shared with gaia_cells_test.go (same package).
type s3aGolden struct {
	name  string
	value any
	want  string
}

func s3aTimes() (time.Time, time.Time) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	return at, earlier
}

func s3aCaseObservationFull(at time.Time) CaseObservation {
	return CaseObservation{
		At: at, Source: "xdr-correlator", Message: "credential read after exec",
		Target: "PID:1001",
	}
}

func s3aSecurityCaseFull(at, earlier time.Time) SecurityCase {
	return SecurityCase{
		ID: "case-1", Fingerprint: "fp-cred-read-1", Title: "Credential read after exec",
		Status: "resolved", Severity: "HIGH", Confidence: "high",
		CreatedAt: earlier, UpdatedAt: at,
		Observations: []CaseObservation{s3aCaseObservationFull(at)},
		EvidenceIDs:  []string{"ev-1", "ev-2"},
		RuleIDs:      []string{"XDR.RULE_CRED_READ", "XDR.RULE_EXEC_CHAIN"},
		Categories:   []string{"EXECUTION", "CREDENTIAL"},
		Recommended:  []string{"isolate cell", "rotate credential"},
		Resolution:   "credential rotated and cell confined", OccurrenceCount: 3,
	}
}

func s3aSecurityCaseCleared(earlier time.Time) SecurityCase {
	return SecurityCase{
		ID: "case-2", Fingerprint: "fp-cleared", Title: "No observations yet",
		Status: "open", Severity: "LOW", Confidence: "low",
		CreatedAt: earlier, UpdatedAt: earlier,
		Observations: []CaseObservation{}, EvidenceIDs: []string{}, RuleIDs: []string{},
		Categories: []string{}, Recommended: []string{},
	}
}

func s3aCaseStatusFull(at, earlier time.Time) CaseStatus {
	return CaseStatus{
		Healthy: true, Revision: 7, Count: 1, Open: 0,
		Cases:    []SecurityCase{s3aSecurityCaseFull(at, earlier)},
		Repaired: 2, Error: "legacy case record repaired",
	}
}

// s3aMarshal is shared with gaia_cells_test.go.
func s3aMarshal(t *testing.T, name string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return string(raw)
}

// s3aAssertKeyOrder verifies the declaration order of the top-level JSON keys.
// Exact goldens pin the full byte sequence as well; this helper names the field
// order requirement explicitly.
func s3aAssertKeyOrder(t *testing.T, name, raw string, keys []string) {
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

func TestCaseClusterJSONContract(t *testing.T) {
	t.Parallel()
	at, earlier := s3aTimes()
	cases := []s3aGolden{
		{
			"CaseObservation zero",
			CaseObservation{},
			`{"at":"0001-01-01T00:00:00Z","source":"","message":""}`,
		},
		{
			"CaseObservation full",
			s3aCaseObservationFull(at),
			`{"at":"2026-12-24T10:00:00.123456789Z","source":"xdr-correlator","message":"credential read after exec","target":"PID:1001"}`,
		},
		{
			"SecurityCase zero",
			SecurityCase{},
			`{"id":"","fingerprint":"","title":"","status":"","severity":"","confidence":"","created_at":"0001-01-01T00:00:00Z","updated_at":"0001-01-01T00:00:00Z","observations":null,"evidence_ids":null,"rule_ids":null,"categories":null,"recommended_actions":null,"occurrence_count":0}`,
		},
		{
			"SecurityCase full",
			s3aSecurityCaseFull(at, earlier),
			`{"id":"case-1","fingerprint":"fp-cred-read-1","title":"Credential read after exec","status":"resolved","severity":"HIGH","confidence":"high","created_at":"2026-12-24T09:30:00Z","updated_at":"2026-12-24T10:00:00.123456789Z","observations":[{"at":"2026-12-24T10:00:00.123456789Z","source":"xdr-correlator","message":"credential read after exec","target":"PID:1001"}],"evidence_ids":["ev-1","ev-2"],"rule_ids":["XDR.RULE_CRED_READ","XDR.RULE_EXEC_CHAIN"],"categories":["EXECUTION","CREDENTIAL"],"recommended_actions":["isolate cell","rotate credential"],"resolution":"credential rotated and cell confined","occurrence_count":3}`,
		},
		{
			"SecurityCase optional cleared",
			s3aSecurityCaseCleared(earlier),
			`{"id":"case-2","fingerprint":"fp-cleared","title":"No observations yet","status":"open","severity":"LOW","confidence":"low","created_at":"2026-12-24T09:30:00Z","updated_at":"2026-12-24T09:30:00Z","observations":[],"evidence_ids":[],"rule_ids":[],"categories":[],"recommended_actions":[],"occurrence_count":0}`,
		},
		{
			"CaseStatus zero",
			CaseStatus{},
			`{"healthy":false,"revision":0,"count":0,"open":0,"cases":null}`,
		},
		{
			"CaseStatus full",
			s3aCaseStatusFull(at, earlier),
			`{"healthy":true,"revision":7,"count":1,"open":0,"cases":[{"id":"case-1","fingerprint":"fp-cred-read-1","title":"Credential read after exec","status":"resolved","severity":"HIGH","confidence":"high","created_at":"2026-12-24T09:30:00Z","updated_at":"2026-12-24T10:00:00.123456789Z","observations":[{"at":"2026-12-24T10:00:00.123456789Z","source":"xdr-correlator","message":"credential read after exec","target":"PID:1001"}],"evidence_ids":["ev-1","ev-2"],"rule_ids":["XDR.RULE_CRED_READ","XDR.RULE_EXEC_CHAIN"],"categories":["EXECUTION","CREDENTIAL"],"recommended_actions":["isolate cell","rotate credential"],"resolution":"credential rotated and cell confined","occurrence_count":3}],"repaired":2,"error":"legacy case record repaired"}`,
		},
		{
			"CaseStatus optional cleared",
			CaseStatus{Healthy: true, Revision: 8, Count: 0, Open: 0, Cases: []SecurityCase{}},
			`{"healthy":true,"revision":8,"count":0,"open":0,"cases":[]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s3aMarshal(t, tc.name, tc.value)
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

func TestCaseClusterFieldOrderAndOptionalFields(t *testing.T) {
	t.Parallel()
	at, earlier := s3aTimes()

	s3aAssertKeyOrder(t, "CaseObservation", s3aMarshal(t, "CaseObservation", s3aCaseObservationFull(at)),
		[]string{"at", "source", "message", "target"})
	s3aAssertKeyOrder(t, "SecurityCase", s3aMarshal(t, "SecurityCase", s3aSecurityCaseFull(at, earlier)),
		[]string{"id", "fingerprint", "title", "status", "severity", "confidence", "created_at", "updated_at",
			"observations", "evidence_ids", "rule_ids", "categories", "recommended_actions", "resolution", "occurrence_count"})
	s3aAssertKeyOrder(t, "CaseStatus", s3aMarshal(t, "CaseStatus", s3aCaseStatusFull(at, earlier)),
		[]string{"healthy", "revision", "count", "open", "cases", "repaired", "error"})

	zeroObs := s3aMarshal(t, "zero CaseObservation", CaseObservation{})
	if strings.Contains(zeroObs, `"target"`) {
		t.Errorf("zero CaseObservation must omit empty target, got %s", zeroObs)
	}
	fullObs := s3aMarshal(t, "full CaseObservation", s3aCaseObservationFull(at))
	if !strings.Contains(fullObs, `"target":"PID:1001"`) {
		t.Errorf("full CaseObservation lost target: %s", fullObs)
	}

	zeroCase := s3aMarshal(t, "zero SecurityCase", SecurityCase{})
	if strings.Contains(zeroCase, `"resolution"`) {
		t.Errorf("zero SecurityCase must omit empty resolution, got %s", zeroCase)
	}
	for _, key := range []string{`"observations":null`, `"evidence_ids":null`, `"rule_ids":null`, `"categories":null`, `"recommended_actions":null`} {
		if !strings.Contains(zeroCase, key) {
			t.Errorf("zero SecurityCase must serialise nil slices as %s, got %s", key, zeroCase)
		}
	}
	clearedCase := s3aMarshal(t, "cleared SecurityCase", s3aSecurityCaseCleared(earlier))
	if strings.Contains(clearedCase, `"resolution"`) {
		t.Errorf("cleared SecurityCase must omit empty resolution, got %s", clearedCase)
	}
	for _, key := range []string{`"observations":[]`, `"evidence_ids":[]`, `"rule_ids":[]`, `"categories":[]`, `"recommended_actions":[]`} {
		if !strings.Contains(clearedCase, key) {
			t.Errorf("cleared SecurityCase must keep mandatory empty slices as %s, got %s", key, clearedCase)
		}
	}

	zeroStatus := s3aMarshal(t, "zero CaseStatus", CaseStatus{})
	if !strings.Contains(zeroStatus, `"cases":null`) {
		t.Errorf("zero CaseStatus must serialise nil cases as null, got %s", zeroStatus)
	}
	for _, key := range []string{`"repaired"`, `"error"`} {
		if strings.Contains(zeroStatus, key) {
			t.Errorf("zero CaseStatus must omit %s, got %s", key, zeroStatus)
		}
	}
	fullStatus := s3aMarshal(t, "full CaseStatus", s3aCaseStatusFull(at, earlier))
	for _, key := range []string{`"repaired":2`, `"error":"legacy case record repaired"`} {
		if !strings.Contains(fullStatus, key) {
			t.Errorf("full CaseStatus lost optional field %s: %s", key, fullStatus)
		}
	}
}

func TestCaseDTOsHaveNoMethodsOrHiddenFields(t *testing.T) {
	t.Parallel()
	shapes := []struct {
		name   string
		typ    reflect.Type
		fields int
	}{
		{"CaseObservation", reflect.TypeOf(CaseObservation{}), 4},
		{"SecurityCase", reflect.TypeOf(SecurityCase{}), 15},
		{"CaseStatus", reflect.TypeOf(CaseStatus{}), 7},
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
}
