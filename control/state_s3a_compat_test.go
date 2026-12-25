// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3 / State-Hub S3a compatibility contract: CaseObservation, SecurityCase,
// CaseStatus and GaiaCell, GaiaCellsStatus moved to internal/state and keep
// their historical package-main names as type aliases in their defining files
// (control/cases.go and control/cells.go - alias anchor A, NOT
// state_compat.go). A root alias must be the *same defined type* - not a copy,
// wrapper or converted struct: reflect identity, the internal/state package
// path, byte-identical JSON, nested field types and assignment in both
// directions prove that. caseStore persists the very same SecurityCase
// contract; its JSON round-trip is pinned here. CaseEngine, GaiaCellsAdapter,
// the local cell registry and all helpers stay root-owned and are covered
// unchanged by their existing suites.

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
// copy: plain assignment without conversion must compile in both directions.
var (
	_ CaseObservation           = statecore.CaseObservation{}
	_ statecore.CaseObservation = CaseObservation{}

	_ SecurityCase           = statecore.SecurityCase{}
	_ statecore.SecurityCase = SecurityCase{}

	_ CaseStatus           = statecore.CaseStatus{}
	_ statecore.CaseStatus = CaseStatus{}

	_ GaiaCell           = statecore.GaiaCell{}
	_ statecore.GaiaCell = GaiaCell{}

	_ GaiaCellsStatus           = statecore.GaiaCellsStatus{}
	_ statecore.GaiaCellsStatus = GaiaCellsStatus{}
)

const s3aInternalPkgPath = "github.com/visiongaiatechnology/gedefense/control/internal/state"

func s3aCompatTimes() (time.Time, time.Time) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 123456789, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	return at, earlier
}

func s3aCompatJSON(t *testing.T, name string, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return raw
}

func s3aCompatFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func s3aCompatRootObservation(at time.Time) CaseObservation {
	return CaseObservation{
		At: at, Source: "xdr-correlator", Message: "credential read after exec",
		Target: "PID:1001",
	}
}

func s3aCompatStateObservation(at time.Time) statecore.CaseObservation {
	return statecore.CaseObservation{
		At: at, Source: "xdr-correlator", Message: "credential read after exec",
		Target: "PID:1001",
	}
}

func s3aCompatRootCase(at, earlier time.Time) SecurityCase {
	return SecurityCase{
		ID: "case-1", Fingerprint: "fp-cred-read-1", Title: "Credential read after exec",
		Status: "resolved", Severity: "HIGH", Confidence: "high",
		CreatedAt: earlier, UpdatedAt: at,
		Observations: []CaseObservation{s3aCompatRootObservation(at)},
		EvidenceIDs:  []string{"ev-1", "ev-2"},
		RuleIDs:      []string{"XDR.RULE_CRED_READ", "XDR.RULE_EXEC_CHAIN"},
		Categories:   []string{"EXECUTION", "CREDENTIAL"},
		Recommended:  []string{"isolate cell", "rotate credential"},
		Resolution:   "credential rotated and cell confined", OccurrenceCount: 3,
	}
}

func s3aCompatStateCase(at, earlier time.Time) statecore.SecurityCase {
	return statecore.SecurityCase{
		ID: "case-1", Fingerprint: "fp-cred-read-1", Title: "Credential read after exec",
		Status: "resolved", Severity: "HIGH", Confidence: "high",
		CreatedAt: earlier, UpdatedAt: at,
		Observations: []statecore.CaseObservation{s3aCompatStateObservation(at)},
		EvidenceIDs:  []string{"ev-1", "ev-2"},
		RuleIDs:      []string{"XDR.RULE_CRED_READ", "XDR.RULE_EXEC_CHAIN"},
		Categories:   []string{"EXECUTION", "CREDENTIAL"},
		Recommended:  []string{"isolate cell", "rotate credential"},
		Resolution:   "credential rotated and cell confined", OccurrenceCount: 3,
	}
}

func s3aCompatRootCaseStatus(at, earlier time.Time) CaseStatus {
	return CaseStatus{
		Healthy: true, Revision: 7, Count: 1, Open: 0,
		Cases:    []SecurityCase{s3aCompatRootCase(at, earlier)},
		Repaired: 2, Error: "legacy case record repaired",
	}
}

func s3aCompatStateCaseStatus(at, earlier time.Time) statecore.CaseStatus {
	return statecore.CaseStatus{
		Healthy: true, Revision: 7, Count: 1, Open: 0,
		Cases:    []statecore.SecurityCase{s3aCompatStateCase(at, earlier)},
		Repaired: 2, Error: "legacy case record repaired",
	}
}

func s3aCompatRootCell(at time.Time) GaiaCell {
	return GaiaCell{
		Version: 1, UUID: "cell-browser-01", Label: "browser", Profile: "browser", Class: "application",
		CgroupPath: "/sys/fs/cgroup/user.slice/cell-browser-01", CgroupID: 4021,
		PolicyDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Generation:   5, State: "enforced", NetworkState: "leased", ObservedAt: at,
	}
}

func s3aCompatStateCell(at time.Time) statecore.GaiaCell {
	return statecore.GaiaCell{
		Version: 1, UUID: "cell-browser-01", Label: "browser", Profile: "browser", Class: "application",
		CgroupPath: "/sys/fs/cgroup/user.slice/cell-browser-01", CgroupID: 4021,
		PolicyDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Generation:   5, State: "enforced", NetworkState: "leased", ObservedAt: at,
	}
}

func s3aCompatRootCellsStatus(at time.Time) GaiaCellsStatus {
	return GaiaCellsStatus{
		Enabled: true, Healthy: true, Availability: "available", Mode: "local",
		PlatformSupported: true, Fallback: "local-registry", Reason: "external runtime unavailable",
		Socket: "/run/vgt-gedefense-gaia-cells.sock", GeneratedAt: at,
		Cells: []GaiaCell{s3aCompatRootCell(at)}, Error: "one cell report degraded",
	}
}

func s3aCompatStateCellsStatus(at time.Time) statecore.GaiaCellsStatus {
	return statecore.GaiaCellsStatus{
		Enabled: true, Healthy: true, Availability: "available", Mode: "local",
		PlatformSupported: true, Fallback: "local-registry", Reason: "external runtime unavailable",
		Socket: "/run/vgt-gedefense-gaia-cells.sock", GeneratedAt: at,
		Cells: []statecore.GaiaCell{s3aCompatStateCell(at)}, Error: "one cell report degraded",
	}
}

// TestStateS3ARootAliases locks the S3a facade: all five root names are the
// internal/state defined types, carry the internal/state package path and the
// same field counts, are method-free and keep the nested slice field types.
func TestStateS3ARootAliases(t *testing.T) {
	t.Parallel()
	typePairs := []struct {
		name   string
		root   any
		inner  any
		fields int
	}{
		{"CaseObservation", CaseObservation{}, statecore.CaseObservation{}, 4},
		{"SecurityCase", SecurityCase{}, statecore.SecurityCase{}, 15},
		{"CaseStatus", CaseStatus{}, statecore.CaseStatus{}, 7},
		{"GaiaCell", GaiaCell{}, statecore.GaiaCell{}, 12},
		{"GaiaCellsStatus", GaiaCellsStatus{}, statecore.GaiaCellsStatus{}, 11},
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
		if rootType.PkgPath() != s3aInternalPkgPath {
			t.Errorf("%s root type package = %q, want internal/state %q", pair.name, rootType.PkgPath(), s3aInternalPkgPath)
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
		rootZero, innerZero := s3aCompatJSON(t, pair.name+" zero root", pair.root), s3aCompatJSON(t, pair.name+" zero internal", pair.inner)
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
		{"SecurityCase.Observations", s3aCompatFieldType(t, reflect.TypeOf(SecurityCase{}), "Observations"), reflect.TypeOf([]CaseObservation{})},
		{"SecurityCase.Observations (state)", s3aCompatFieldType(t, reflect.TypeOf(SecurityCase{}), "Observations"), reflect.TypeOf([]statecore.CaseObservation{})},
		{"CaseStatus.Cases", s3aCompatFieldType(t, reflect.TypeOf(CaseStatus{}), "Cases"), reflect.TypeOf([]SecurityCase{})},
		{"CaseStatus.Cases (state)", s3aCompatFieldType(t, reflect.TypeOf(CaseStatus{}), "Cases"), reflect.TypeOf([]statecore.SecurityCase{})},
		{"GaiaCellsStatus.Cells", s3aCompatFieldType(t, reflect.TypeOf(GaiaCellsStatus{}), "Cells"), reflect.TypeOf([]GaiaCell{})},
		{"GaiaCellsStatus.Cells (state)", s3aCompatFieldType(t, reflect.TypeOf(GaiaCellsStatus{}), "Cells"), reflect.TypeOf([]statecore.GaiaCell{})},
		{"caseStore.Cases", s3aCompatFieldType(t, reflect.TypeOf(caseStore{}), "Cases"), reflect.TypeOf([]SecurityCase{})},
		{"caseStore.Cases (state)", s3aCompatFieldType(t, reflect.TypeOf(caseStore{}), "Cases"), reflect.TypeOf([]statecore.SecurityCase{})},
	}
	for _, nested := range nestedTypes {
		if nested.got != nested.want {
			t.Errorf("%s type = %v, want %v", nested.name, nested.got, nested.want)
		}
	}
}

// TestStateS3AJSONParity pins root-vs-internal JSON byte equality for zero, full
// and optional-cleared values, cross-spelling decode/re-encode and the
// nil-vs-empty slice semantics of the mandatory slices.
func TestStateS3AJSONParity(t *testing.T) {
	t.Parallel()
	at, earlier := s3aCompatTimes()
	pairs := []struct {
		name  string
		root  any
		inner any
	}{
		{"CaseObservation full", s3aCompatRootObservation(at), s3aCompatStateObservation(at)},
		{"SecurityCase full", s3aCompatRootCase(at, earlier), s3aCompatStateCase(at, earlier)},
		{"CaseStatus full", s3aCompatRootCaseStatus(at, earlier), s3aCompatStateCaseStatus(at, earlier)},
		{"GaiaCell full", s3aCompatRootCell(at), s3aCompatStateCell(at)},
		{"GaiaCellsStatus full", s3aCompatRootCellsStatus(at), s3aCompatStateCellsStatus(at)},
		{"CaseObservation optional cleared", CaseObservation{At: at, Source: "s", Message: "m"}, statecore.CaseObservation{At: at, Source: "s", Message: "m"}},
		{
			"SecurityCase optional cleared",
			SecurityCase{
				ID: "case-2", Fingerprint: "fp-cleared", Title: "No observations yet",
				Status: "open", Severity: "LOW", Confidence: "low", CreatedAt: earlier, UpdatedAt: earlier,
				Observations: []CaseObservation{}, EvidenceIDs: []string{}, RuleIDs: []string{},
				Categories: []string{}, Recommended: []string{},
			},
			statecore.SecurityCase{
				ID: "case-2", Fingerprint: "fp-cleared", Title: "No observations yet",
				Status: "open", Severity: "LOW", Confidence: "low", CreatedAt: earlier, UpdatedAt: earlier,
				Observations: []statecore.CaseObservation{}, EvidenceIDs: []string{}, RuleIDs: []string{},
				Categories: []string{}, Recommended: []string{},
			},
		},
		{
			"CaseStatus optional cleared",
			CaseStatus{Healthy: true, Revision: 8, Count: 0, Open: 0, Cases: []SecurityCase{}},
			statecore.CaseStatus{Healthy: true, Revision: 8, Count: 0, Open: 0, Cases: []statecore.SecurityCase{}},
		},
		{
			"GaiaCellsStatus optional cleared",
			GaiaCellsStatus{Enabled: true, Healthy: false, Availability: "unavailable", PlatformSupported: false, GeneratedAt: earlier, Cells: []GaiaCell{}},
			statecore.GaiaCellsStatus{Enabled: true, Healthy: false, Availability: "unavailable", PlatformSupported: false, GeneratedAt: earlier, Cells: []statecore.GaiaCell{}},
		},
	}
	for _, pair := range pairs {
		rootJSON := s3aCompatJSON(t, pair.name+" root", pair.root)
		innerJSON := s3aCompatJSON(t, pair.name+" internal", pair.inner)
		if !bytes.Equal(rootJSON, innerJSON) {
			t.Errorf("%s JSON drift:\nroot=%s\ninternal=%s", pair.name, rootJSON, innerJSON)
		}

		// Root JSON must decode losslessly into the internal type, and internal
		// JSON into the root spelling; re-encoding stays byte-identical.
		innerDecoded := reflect.New(reflect.TypeOf(pair.inner))
		if err := json.Unmarshal(rootJSON, innerDecoded.Interface()); err != nil {
			t.Fatalf("%s root JSON does not decode into internal type: %v", pair.name, err)
		}
		if !bytes.Equal(s3aCompatJSON(t, pair.name+" decoded internal", innerDecoded.Interface()), rootJSON) {
			t.Errorf("%s root -> internal round-trip drift", pair.name)
		}
		// Fully populated values decode back to the exact original value,
		// including UTC timestamps and nested slices. Cleared variants are
		// pinned by the byte comparison above (zero time.Time differs only in
		// its internal location pointer, not on the wire).
		if strings.HasSuffix(pair.name, " full") && !reflect.DeepEqual(innerDecoded.Elem().Interface(), pair.inner) {
			t.Errorf("%s decoded internal value drift:\n got: %+v\nwant: %+v", pair.name, innerDecoded.Elem().Interface(), pair.inner)
		}
		rootDecoded := reflect.New(reflect.TypeOf(pair.root))
		if err := json.Unmarshal(innerJSON, rootDecoded.Interface()); err != nil {
			t.Fatalf("%s internal JSON does not decode into root type: %v", pair.name, err)
		}
		if !bytes.Equal(s3aCompatJSON(t, pair.name+" decoded root", rootDecoded.Interface()), innerJSON) {
			t.Errorf("%s internal -> root round-trip drift", pair.name)
		}
	}

	// Mandatory slices keep their nil-vs-empty distinction across the alias.
	if raw := s3aCompatJSON(t, "zero CaseStatus", CaseStatus{}); !bytes.Contains(raw, []byte(`"cases":null`)) {
		t.Errorf("zero CaseStatus must serialise nil cases as null: %s", raw)
	}
	if raw := s3aCompatJSON(t, "zero GaiaCellsStatus", GaiaCellsStatus{}); !bytes.Contains(raw, []byte(`"cells":null`)) {
		t.Errorf("zero GaiaCellsStatus must serialise nil cells as null: %s", raw)
	}
	if raw := s3aCompatJSON(t, "cleared CaseStatus", CaseStatus{Healthy: true, Cases: []SecurityCase{}}); !bytes.Contains(raw, []byte(`"cases":[]`)) {
		t.Errorf("empty cases/Cells must serialise as []: %s", raw)
	}
	if raw := s3aCompatJSON(t, "cleared GaiaCellsStatus", GaiaCellsStatus{Cells: []GaiaCell{}}); !bytes.Contains(raw, []byte(`"cells":[]`)) {
		t.Errorf("empty cells must serialise as []: %s", raw)
	}
}

// TestStateS3ACaseStoreJSONRoundTrip pins the persisted case store contract:
// caseStore keeps Schema/Revision/Cases with the same JSON tags, its Cases
// field is the SecurityCase alias slice, and an encrypted-store plaintext
// document round-trips byte-identically through the root spelling and through
// an independently declared internal/state spelling.
func TestStateS3ACaseStoreJSONRoundTrip(t *testing.T) {
	t.Parallel()
	at, earlier := s3aCompatTimes()
	store := caseStore{
		Schema: caseSchema, Revision: 7,
		Cases: []SecurityCase{s3aCompatRootCase(at, earlier)},
	}
	storeType := reflect.TypeOf(caseStore{})
	for _, field := range []struct {
		name string
		typ  reflect.Type
		tag  string
	}{
		{"Schema", reflect.TypeOf(""), "schema"},
		{"Revision", reflect.TypeOf(uint64(0)), "revision"},
		{"Cases", reflect.TypeOf([]SecurityCase(nil)), "cases"},
	} {
		got, ok := storeType.FieldByName(field.name)
		if !ok {
			t.Fatalf("caseStore has no field %s", field.name)
		}
		if got.Type != field.typ {
			t.Errorf("caseStore.%s type = %v, want %v", field.name, got.Type, field.typ)
		}
		if got.Tag.Get("json") != field.tag {
			t.Errorf("caseStore.%s json tag = %q, want %q", field.name, got.Tag.Get("json"), field.tag)
		}
	}

	raw := s3aCompatJSON(t, "caseStore", store)
	want := `{"schema":"` + caseSchema + `","revision":7,"cases":[` + string(s3aCompatJSON(t, "SecurityCase full", s3aCompatRootCase(at, earlier))) + `]}`
	if string(raw) != want {
		t.Errorf("caseStore JSON layout drift:\n got: %s\nwant: %s", raw, want)
	}

	decoded := reflect.New(storeType)
	if err := json.Unmarshal(raw, decoded.Interface()); err != nil {
		t.Fatalf("unmarshal caseStore: %v", err)
	}
	roundTrip, ok := decoded.Elem().Interface().(caseStore)
	if !ok {
		t.Fatal("decoded caseStore has the wrong type")
	}
	if !reflect.DeepEqual(roundTrip, store) {
		t.Errorf("caseStore round-trip drift:\n got: %+v\nwant: %+v", roundTrip, store)
	}
	if again := s3aCompatJSON(t, "caseStore round-trip", roundTrip); !bytes.Equal(again, raw) {
		t.Errorf("caseStore re-marshal drift:\n got: %s\nwant: %s", again, raw)
	}

	// The same persisted bytes decode into an internal/state spelling of the
	// store; the SecurityCase values are identical and re-encode byte-for-byte.
	internalStore := struct {
		Schema   string                   `json:"schema"`
		Revision uint64                   `json:"revision"`
		Cases    []statecore.SecurityCase `json:"cases"`
	}{}
	if err := json.Unmarshal(raw, &internalStore); err != nil {
		t.Fatalf("unmarshal caseStore into internal spelling: %v", err)
	}
	if internalStore.Schema != caseSchema || internalStore.Revision != 7 {
		t.Errorf("internal caseStore header = (%q,%d), want (%q,7)", internalStore.Schema, internalStore.Revision, caseSchema)
	}
	if len(internalStore.Cases) != 1 {
		t.Fatalf("internal caseStore has %d cases, want 1", len(internalStore.Cases))
	}
	if !reflect.DeepEqual(internalStore.Cases[0], s3aCompatStateCase(at, earlier)) {
		t.Errorf("internal caseStore case = %+v, want %+v", internalStore.Cases[0], s3aCompatStateCase(at, earlier))
	}
	internalRaw, err := json.Marshal(internalStore)
	if err != nil {
		t.Fatalf("marshal internal caseStore: %v", err)
	}
	if !bytes.Equal(internalRaw, raw) {
		t.Errorf("internal caseStore JSON drift:\n got: %s\nwant: %s", internalRaw, raw)
	}
}
