package state

// Internal tests for the two Gaia Cells DTOs moved in Wave 3 / State-Hub S3a
// (gaia_cells.go): exact JSON contract, field order, omitempty, nil-vs-empty
// cells, round-trip and the method-free shape.
//
// All goldens below were captured from the pre-move baseline (S2 HEAD 06c5a56,
// before the declarations left the root composition) with json.Marshal of the
// actual root types. The root compatibility facade is covered separately by
// control/state_s3a_compat_test.go; these tests never touch State, Snapshot, a
// lock, GaiaCellsAdapter, CellGuard or a registry.

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func s3aGaiaCellFull(at time.Time) GaiaCell {
	return GaiaCell{
		Version: 1, UUID: "cell-browser-01", Label: "browser", Profile: "browser", Class: "application",
		CgroupPath: "/sys/fs/cgroup/user.slice/cell-browser-01", CgroupID: 4021,
		PolicyDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Generation:   5, State: "enforced", NetworkState: "leased", ObservedAt: at,
	}
}

func s3aGaiaCellsStatusFull(at time.Time) GaiaCellsStatus {
	return GaiaCellsStatus{
		Enabled: true, Healthy: true, Availability: "available", Mode: "local",
		PlatformSupported: true, Fallback: "local-registry", Reason: "external runtime unavailable",
		Socket: "/run/vgt-gedefense-gaia-cells.sock", GeneratedAt: at,
		Cells: []GaiaCell{s3aGaiaCellFull(at)}, Error: "one cell report degraded",
	}
}

func TestGaiaCellsClusterJSONContract(t *testing.T) {
	t.Parallel()
	at, earlier := s3aTimes()
	cases := []s3aGolden{
		{
			"GaiaCell zero",
			GaiaCell{},
			`{"version":0,"uuid":"","label":"","profile":"","class":"","cgroup_path":"","cgroup_id":0,"policy_digest":"","generation":0,"state":"","network_state":"","observed_at":"0001-01-01T00:00:00Z"}`,
		},
		{
			"GaiaCell full",
			s3aGaiaCellFull(at),
			`{"version":1,"uuid":"cell-browser-01","label":"browser","profile":"browser","class":"application","cgroup_path":"/sys/fs/cgroup/user.slice/cell-browser-01","cgroup_id":4021,"policy_digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","generation":5,"state":"enforced","network_state":"leased","observed_at":"2026-12-24T10:00:00.123456789Z"}`,
		},
		{
			"GaiaCellsStatus zero",
			GaiaCellsStatus{},
			`{"enabled":false,"healthy":false,"availability":"","platform_supported":false,"socket":"","generated_at":"0001-01-01T00:00:00Z","cells":null}`,
		},
		{
			"GaiaCellsStatus full",
			s3aGaiaCellsStatusFull(at),
			`{"enabled":true,"healthy":true,"availability":"available","mode":"local","platform_supported":true,"fallback":"local-registry","reason":"external runtime unavailable","socket":"/run/vgt-gedefense-gaia-cells.sock","generated_at":"2026-12-24T10:00:00.123456789Z","cells":[{"version":1,"uuid":"cell-browser-01","label":"browser","profile":"browser","class":"application","cgroup_path":"/sys/fs/cgroup/user.slice/cell-browser-01","cgroup_id":4021,"policy_digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","generation":5,"state":"enforced","network_state":"leased","observed_at":"2026-12-24T10:00:00.123456789Z"}],"error":"one cell report degraded"}`,
		},
		{
			"GaiaCellsStatus optional cleared",
			GaiaCellsStatus{
				Enabled: true, Healthy: false, Availability: "unavailable", PlatformSupported: false,
				GeneratedAt: earlier, Cells: []GaiaCell{},
			},
			`{"enabled":true,"healthy":false,"availability":"unavailable","platform_supported":false,"socket":"","generated_at":"2026-12-24T09:30:00Z","cells":[]}`,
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

func TestGaiaCellsClusterFieldOrderAndOptionalFields(t *testing.T) {
	t.Parallel()
	at, earlier := s3aTimes()

	s3aAssertKeyOrder(t, "GaiaCell", s3aMarshal(t, "GaiaCell", s3aGaiaCellFull(at)),
		[]string{"version", "uuid", "label", "profile", "class", "cgroup_path", "cgroup_id",
			"policy_digest", "generation", "state", "network_state", "observed_at"})
	s3aAssertKeyOrder(t, "GaiaCellsStatus", s3aMarshal(t, "GaiaCellsStatus", s3aGaiaCellsStatusFull(at)),
		[]string{"enabled", "healthy", "availability", "mode", "platform_supported", "fallback",
			"reason", "socket", "generated_at", "cells", "error"})

	zero := s3aMarshal(t, "zero GaiaCellsStatus", GaiaCellsStatus{})
	if !strings.Contains(zero, `"cells":null`) {
		t.Errorf("zero GaiaCellsStatus must serialise nil cells as null, got %s", zero)
	}
	for _, key := range []string{`"mode"`, `"fallback"`, `"reason"`, `"error"`} {
		if strings.Contains(zero, key) {
			t.Errorf("zero GaiaCellsStatus must omit %s, got %s", key, zero)
		}
	}
	cleared := s3aMarshal(t, "cleared GaiaCellsStatus", GaiaCellsStatus{
		Enabled: true, Healthy: false, Availability: "unavailable", PlatformSupported: false,
		GeneratedAt: earlier, Cells: []GaiaCell{},
	})
	if !strings.Contains(cleared, `"cells":[]`) {
		t.Errorf("cleared GaiaCellsStatus must keep mandatory empty cells as [], got %s", cleared)
	}
	for _, key := range []string{`"mode"`, `"fallback"`, `"reason"`, `"error"`} {
		if strings.Contains(cleared, key) {
			t.Errorf("cleared GaiaCellsStatus must omit %s, got %s", key, cleared)
		}
	}
	full := s3aMarshal(t, "full GaiaCellsStatus", s3aGaiaCellsStatusFull(at))
	for _, key := range []string{
		`"mode":"local"`, `"fallback":"local-registry"`,
		`"reason":"external runtime unavailable"`, `"error":"one cell report degraded"`,
	} {
		if !strings.Contains(full, key) {
			t.Errorf("full GaiaCellsStatus lost optional field %s: %s", key, full)
		}
	}
	// GaiaCell has no omitempty fields: even the zero value spells all twelve.
	zeroCell := s3aMarshal(t, "zero GaiaCell", GaiaCell{})
	for _, key := range []string{
		`"version":0`, `"uuid":""`, `"label":""`, `"profile":""`, `"class":""`,
		`"cgroup_path":""`, `"cgroup_id":0`, `"policy_digest":""`, `"generation":0`,
		`"state":""`, `"network_state":""`, `"observed_at":"0001-01-01T00:00:00Z"`,
	} {
		if !strings.Contains(zeroCell, key) {
			t.Errorf("zero GaiaCell is missing mandatory field %s: %s", key, zeroCell)
		}
	}
}

func TestGaiaCellsDTOsHaveNoMethodsOrHiddenFields(t *testing.T) {
	t.Parallel()
	shapes := []struct {
		name   string
		typ    reflect.Type
		fields int
	}{
		{"GaiaCell", reflect.TypeOf(GaiaCell{}), 12},
		{"GaiaCellsStatus", reflect.TypeOf(GaiaCellsStatus{}), 11},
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
