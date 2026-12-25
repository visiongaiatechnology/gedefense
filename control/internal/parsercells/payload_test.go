// STATUS: DIAMANT VGT SUPREME
package parsercells

// Independent Welle-3A tests for the all-or-nothing VGTGC2 payload codec. They
// live entirely inside internal/parsercells and do not import the root package.

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestBuildAndParsePayloadRoundTrip(t *testing.T) {
	t.Parallel()
	fields := []string{
		"uuid=" + strings.Repeat("a", 32),
		"generation=7",
		"state=isolated",
		"profile=pdf-viewer",
	}
	raw, err := BuildPayload(fields)
	if err != nil {
		t.Fatalf("build valid payload: %v", err)
	}
	want := strings.Join(fields, FieldSep)
	if raw != want {
		t.Fatalf("built payload = %q, want %q", raw, want)
	}
	values, err := ParsePayload([]byte(raw), "uuid", "generation", "state", "profile")
	if err != nil {
		t.Fatalf("parse valid payload: %v", err)
	}
	for index, value := range values {
		if value != fields[index][strings.IndexByte(fields[index], '=')+1:] {
			t.Fatalf("value %d = %q, want %q", index, value, fields[index])
		}
	}
	if empty, err := BuildPayload(nil); err != nil || empty != "" {
		t.Fatalf("empty payload = %q, %v; want empty", empty, err)
	}
	if values, err := ParsePayload(nil); err != nil || values != nil {
		t.Fatalf("parse empty payload without keys = %v, %v; want nil, nil", values, err)
	}
	if _, err := ParsePayload(nil, "state"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("empty payload for required fields: err = %v, want ErrProtocol", err)
	}
}

func TestParsePayloadIsAllOrNothing(t *testing.T) {
	t.Parallel()
	keys := []string{"uuid", "generation"}
	oversized := append([]byte("uuid=x\x1fgeneration=1\x1f"), bytes.Repeat([]byte("A"), ResponseMaxBytes)...)
	manyFields := strings.TrimSuffix(strings.Repeat("a=1\x1f", MaxFields+1), "\x1f")
	hostile := []struct {
		name string
		raw  []byte
	}{
		{"missing-field", []byte("uuid=" + strings.Repeat("a", 32))},
		{"unknown-field", []byte("uuid=" + strings.Repeat("a", 32) + "\x1fgeneration=1\x1fextra=1")},
		{"duplicate-field", []byte("uuid=x\x1fuuid=y\x1fgeneration=1")},
		{"whitespace-value", []byte("uuid=x y\x1fgeneration=1")},
		{"nul-value", []byte("uuid=\x00\x1fgeneration=1")},
		{"trailing-separator", []byte("uuid=x\x1fgeneration=1\x1f")},
		{"field-without-equals", []byte("uuid=x\x1fgeneration=1\x1fgarbage")},
		{"uppercase-key", []byte("UUID=x\x1fgeneration=1")},
		{"value-too-long", []byte("uuid=" + strings.Repeat("a", MaxValueBytes+1) + "\x1fgeneration=1")},
		{"too-many-fields", []byte(manyFields)},
		{"oversized", oversized},
	}
	for _, testCase := range hostile {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParsePayload(testCase.raw, keys...); !errors.Is(err, ErrProtocol) {
				t.Fatalf("hostile payload %q: err = %v, want ErrProtocol", testCase.name, err)
			}
		})
	}
}

func TestBuildPayloadRejectsUnsafeFields(t *testing.T) {
	t.Parallel()
	tooMany := make([]string, 0, MaxFields+1)
	for index := 0; index <= MaxFields; index++ {
		tooMany = append(tooMany, "k=1")
	}
	hostile := [][]string{
		{"novalue"},
		{"profile=bad value"},
		{"Profile=ok"},
		{"profile=" + strings.Repeat("a", MaxValueBytes+1)},
		{"profile=\x00"},
		{"=value"},
		{""},
		tooMany,
	}
	for _, fields := range hostile {
		if _, err := BuildPayload(fields); !errors.Is(err, ErrProtocol) {
			t.Fatalf("unsafe fields %q: err = %v, want ErrProtocol", fields, err)
		}
	}
	// The documented profiles csv is the one comma-bearing value; the field
	// separator is 0x1f, so the comma cannot inject a field.
	raw, err := BuildPayload([]string{"profiles=pdf-viewer,text-viewer"})
	if err != nil || raw != "profiles=pdf-viewer,text-viewer" {
		t.Fatalf("comma-bearing capability value rejected: %q, %v", raw, err)
	}
}

func TestPayloadCharAndFieldValidators(t *testing.T) {
	t.Parallel()
	keys := map[string]bool{
		"uuid": true, "a": true, "_x": true, "a1": true,
		strings.Repeat("a", 32): true,
		"":                      false, "1a": false, "a-b": false, "a b": false, "Uuid": false, "a.b": false,
		strings.Repeat("a", 33): false,
	}
	for key, want := range keys {
		if got := PayloadKeyValid(key); got != want {
			t.Fatalf("PayloadKeyValid(%q) = %v, want %v", key, got, want)
		}
	}
	values := map[string]bool{
		"": true, "abcXYZ019._:/+-,a": true,
		strings.Repeat("a", MaxValueBytes): true,
		" ":                                false, "\x1f": false, "=": false, "\x00": false, "ä": false,
		strings.Repeat("a", MaxValueBytes+1): false,
	}
	for value, want := range values {
		if got := PayloadValueValid(value); got != want {
			t.Fatalf("PayloadValueValid(%q) = %v, want %v", value, got, want)
		}
	}
	states := []string{"ok", "degraded", "requested", "spawned", "isolated", "expiring", "burning", "burned", "failed"}
	for _, state := range states {
		if !StateValid(state) {
			t.Fatalf("StateValid(%q) = false, want true", state)
		}
	}
	for _, state := range []string{"", "OK", "unknown", "isolated "} {
		if StateValid(state) {
			t.Fatalf("StateValid(%q) = true, want false", state)
		}
	}
}

func TestTokenSanitisationAndBounds(t *testing.T) {
	t.Parallel()
	if got := Token(""); got != "-" {
		t.Fatalf("Token(empty) = %q, want -", got)
	}
	if got := Token("ev/1 2?x"); got != "ev/1-2-x" {
		t.Fatalf("Token sanitisation = %q", got)
	}
	if got := Token("///"); got != "///" {
		t.Fatalf("Token(///) = %q, want ///", got)
	}
	long := Token(strings.Repeat("a", ErrorMaxBytes+50))
	if len(long) != ErrorMaxBytes {
		t.Fatalf("Token length = %d, want %d", len(long), ErrorMaxBytes)
	}
	if !PayloadValueValid(long) {
		t.Fatal("sanitised token is not wire-safe")
	}
}

func TestProfileValidAndList(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{"pdf-viewer", "1profile", "a.b_c-9", strings.Repeat("a", MaxProfileIDBytes)} {
		if !ProfileValid(profile) {
			t.Fatalf("ProfileValid(%q) = false, want true", profile)
		}
	}
	for _, profile := range []string{"", "a/b", "a b", "ä", strings.Repeat("a", MaxProfileIDBytes+1)} {
		if ProfileValid(profile) {
			t.Fatalf("ProfileValid(%q) = true, want false", profile)
		}
	}
	if profiles, err := ProfileList(""); err != nil || profiles == nil || len(profiles) != 0 {
		t.Fatalf("ProfileList(empty) = %v, %v; want empty non-nil", profiles, err)
	}
	if profiles, err := ProfileList("pdf-viewer,text-viewer,1x"); err != nil || len(profiles) != 3 {
		t.Fatalf("ProfileList(valid) = %v, %v", profiles, err)
	}
	tooMany := strings.TrimSuffix(strings.Repeat("pdf,", MaxProfiles+1), ",")
	if _, err := ProfileList(tooMany); !errors.Is(err, ErrProtocol) {
		t.Fatalf("ProfileList(too many) err = %v, want ErrProtocol", err)
	}
	if _, err := ProfileList("pdf-viewer,bad profile"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("ProfileList(invalid) err = %v, want ErrProtocol", err)
	}
}

func validListRow(uuid byte, generation, cgroupID uint64, profile, state string) string {
	return "uuid=" + strings.Repeat(string([]byte{uuid}), 32) +
		"\x1fgeneration=" + uintString(generation) +
		"\x1fcgroup_id=" + uintString(cgroupID) +
		"\x1fprofile=" + profile +
		"\x1fstate=" + state +
		"\x1fexpires_at=1700000001\x1fpid=201\x1fexport_size=123"
}

func uintString(value uint64) string {
	// tiny local formatter keeps the table literal readable and independent of
	// the production field helpers.
	if value == 0 {
		return "0"
	}
	var out [20]byte
	index := len(out)
	for value > 0 {
		index--
		out[index] = byte('0' + value%10)
		value /= 10
	}
	return string(out[index:])
}

func TestParseListRows(t *testing.T) {
	t.Parallel()
	raw := "count=2\n" +
		validListRow('a', 1, 42, "pdf-viewer", "isolated") + "\n" +
		validListRow('b', 2, 43, "", "burned") + "\n"
	rows, err := ParseList([]byte(raw))
	if err != nil {
		t.Fatalf("parse valid list: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	if rows[0].UUID != strings.Repeat("a", 32) || rows[0].Generation != 1 || rows[0].CgroupID != 42 ||
		rows[0].Profile != "pdf-viewer" || rows[0].State != "isolated" || rows[0].ExpiresAt != 1700000001 ||
		rows[0].PID != 201 || rows[0].ExportSize != 123 {
		t.Fatalf("row[0] = %+v", rows[0])
	}
	if rows[1].UUID != strings.Repeat("b", 32) || rows[1].Profile != "" || rows[1].State != "burned" {
		t.Fatalf("row[1] = %+v", rows[1])
	}
	empty, err := ParseList([]byte("count=0"))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty list = %v, %v; want empty", empty, err)
	}
}

func TestParseListRejectsMalformedFraming(t *testing.T) {
	t.Parallel()
	row := validListRow('a', 1, 42, "pdf-viewer", "isolated")
	cases := map[string]string{
		"empty":             "",
		"blank-line":        "count=0\n\n",
		"count-too-high":    "count=2\n" + row + "\n",
		"count-too-low":     "count=1\n" + row + "\n" + validListRow('b', 2, 43, "pdf-viewer", "burned") + "\n",
		"count-over-cap":    "count=65\n",
		"missing-row-field": "count=1\nuuid=" + strings.Repeat("a", 32) + "\x1fgeneration=1\n",
		"bad-state":         "count=1\n" + validListRow('a', 1, 42, "pdf-viewer", "exploded") + "\n",
		"bad-profile":       "count=1\n" + validListRow('a', 1, 42, "bad profile", "isolated") + "\n",
		"zero-generation":   "count=1\n" + validListRow('a', 0, 42, "pdf-viewer", "isolated") + "\n",
		"zero-cgroup":       "count=1\n" + validListRow('a', 1, 0, "pdf-viewer", "isolated") + "\n",
		"uppercase-uuid":    "count=1\n" + validListRow('A', 1, 42, "pdf-viewer", "isolated") + "\n",
		"unknown-row-field": "count=1\n" + validListRow('a', 1, 42, "pdf-viewer", "isolated") + "\x1fextra=1\n",
	}
	for name, raw := range cases {
		raw := raw
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseList([]byte(raw)); !errors.Is(err, ErrProtocol) {
				t.Fatalf("ParseList(%s): err = %v, want ErrProtocol", name, err)
			}
		})
	}
}
