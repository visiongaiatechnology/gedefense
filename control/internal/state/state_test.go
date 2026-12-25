package state

// Internal tests for the moved state DTO JSON contract, the pure block TTL
// helpers and the evidence identifier source (Welle 2C). The root compatibility
// facade is exercised unchanged by the existing package-main suites.

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// stateDTOTestValue pairs a DTO value with its exact expected JSON wire form.
// The golden strings pin every JSON tag, field order, omitempty and omitzero
// behaviour of the historical package-main structs after the alias move.
type stateDTOTestValue struct {
	name  string
	value any
	want  string
}

func stateDTOTestCases(at time.Time) []stateDTOTestValue {
	return []stateDTOTestValue{
		{
			"event with target",
			Event{ID: "ev-1", Time: at, Severity: "high", Kind: "xdr.exec", Source: "xdr", Message: "blocked executable", Target: "10.0.0.5"},
			`{"id":"ev-1","time":"2026-12-23T22:00:00Z","severity":"high","kind":"xdr.exec","source":"xdr","message":"blocked executable","target":"10.0.0.5"}`,
		},
		{
			"event omits an empty target",
			Event{ID: "ev-2", Time: at, Severity: "info", Kind: "state.start", Source: "state", Message: "started"},
			`{"id":"ev-2","time":"2026-12-23T22:00:00Z","severity":"info","kind":"state.start","source":"state","message":"started"}`,
		},
		{
			"telemetry",
			Telemetry{CPUPercent: 12.5, MemoryPercent: 42.25, MemoryUsed: 1024, MemoryTotal: 4096, RXBytes: 100, TXBytes: 200, RXRate: 1.5, TXRate: 2.5, Interface: "eth0"},
			`{"cpu_percent":12.5,"memory_percent":42.25,"memory_used":1024,"memory_total":4096,"rx_bytes":100,"tx_bytes":200,"rx_rate":1.5,"tx_rate":2.5,"interface":"eth0"}`,
		},
		{
			"protection domain omits an empty detail",
			ProtectionDomain{Name: "kernel", Active: true, Mode: "enforce"},
			`{"name":"kernel","active":true,"mode":"enforce"}`,
		},
		{
			"protection domain with detail",
			ProtectionDomain{Name: "kinetic", Active: true, Mode: "block", Detail: "all mandatory sensors online"},
			`{"name":"kinetic","active":true,"mode":"block","detail":"all mandatory sensors online"}`,
		},
		{
			"protection status",
			ProtectionStatus{
				Effective: true,
				Level:     "full",
				Summary:   "every protection layer enforces",
				Domains:   []ProtectionDomain{{Name: "kernel", Active: true, Mode: "enforce"}},
				Gaps:      []string{},
			},
			`{"effective":true,"level":"full","summary":"every protection layer enforces","domains":[{"name":"kernel","active":true,"mode":"enforce"}],"gaps":[]}`,
		},
		{
			"detection rules count",
			DetectionRulesCount{BuiltinXDR: 8, Custom: 2, Behavior: 1, Kinetic: 7, L7: 3, ThreatFeeds: 5, Total: 26},
			`{"builtin_xdr":8,"custom":2,"behavior":1,"kinetic":7,"l7":3,"threat_feeds":5,"total":26}`,
		},
		{
			"stream diagnostics omits a nil heartbeat",
			StreamDiagnostics{ActiveClients: 2, TotalConnects: 5, TotalDisconnects: 1, WriteErrors: 3},
			`{"active_clients":2,"total_connects":5,"total_disconnects":1,"write_errors":3}`,
		},
		{
			"stream diagnostics with heartbeat",
			StreamDiagnostics{ActiveClients: 2, TotalConnects: 5, TotalDisconnects: 1, LastHeartbeatAt: &at, WriteErrors: 3},
			`{"active_clients":2,"total_connects":5,"total_disconnects":1,"last_heartbeat_at":"2026-12-23T22:00:00Z","write_errors":3}`,
		},
	}
}

func TestStateDTOJSONContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	for _, tc := range stateDTOTestCases(at) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			encoded, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(encoded) != tc.want {
				t.Fatalf("JSON = %s, want %s", encoded, tc.want)
			}
			// A round-trip through the same struct proves the alias move did not
			// change the decoder side (snake_case keys, optional fields).
			decoded := reflect.New(reflect.TypeOf(tc.value))
			if err := json.Unmarshal([]byte(tc.want), decoded.Interface()); err != nil {
				t.Fatalf("unmarshal golden JSON: %v", err)
			}
			if got := decoded.Elem().Interface(); !reflect.DeepEqual(got, tc.value) {
				t.Fatalf("round-trip = %+v, want %+v", got, tc.value)
			}
		})
	}
}

func TestStateDTOJSONUsesSnakeCase(t *testing.T) {
	t.Parallel()
	// A decode from the documented wire names must populate every field; a
	// renamed tag would leave the zero value and fail here.
	var count DetectionRulesCount
	if err := json.Unmarshal([]byte(`{"builtin_xdr":8,"custom":2,"behavior":1,"kinetic":7,"l7":3,"threat_feeds":5,"total":26}`), &count); err != nil {
		t.Fatalf("decode detection rules: %v", err)
	}
	if count != (DetectionRulesCount{BuiltinXDR: 8, Custom: 2, Behavior: 1, Kinetic: 7, L7: 3, ThreatFeeds: 5, Total: 26}) {
		t.Fatalf("decoded count = %+v", count)
	}
	var stream StreamDiagnostics
	if err := json.Unmarshal([]byte(`{"active_clients":2,"total_connects":5,"total_disconnects":1,"last_heartbeat_at":"2026-12-23T22:00:00Z","write_errors":3}`), &stream); err != nil {
		t.Fatalf("decode stream diagnostics: %v", err)
	}
	if stream.ActiveClients != 2 || stream.TotalConnects != 5 || stream.TotalDisconnects != 1 || stream.WriteErrors != 3 || stream.LastHeartbeatAt == nil {
		t.Fatalf("decoded stream diagnostics = %+v", stream)
	}
}

func TestBlockExpiredWallClock(t *testing.T) {
	t.Parallel()
	wall := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	deadline := wall.Add(time.Minute)
	// A plain wall-clock deadline (the restored-from-disk case, or a value built
	// from a calendar date) has no monotonic reading; the wall clock decides.
	irrelevantMono := wall.Add(-24 * time.Hour)
	cases := []struct {
		name    string
		wallNow time.Time
		monoNow time.Time
		want    bool
	}{
		{"before the deadline", deadline.Add(-time.Second), irrelevantMono, false},
		{"at the deadline", deadline, irrelevantMono, true},
		{"after the deadline", deadline.Add(time.Second), irrelevantMono, true},
		{"monotonic past does not expire a future wall deadline", deadline.Add(-time.Second), deadline.Add(time.Hour), false},
		{"monotonic future does not keep an elapsed wall deadline alive", deadline.Add(time.Second), deadline.Add(-time.Hour), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if deadline.Round(0) != deadline {
				t.Fatal("precondition: test deadline unexpectedly carries a monotonic reading")
			}
			if got := BlockExpired(deadline, tc.wallNow, tc.monoNow); got != tc.want {
				t.Fatalf("BlockExpired(%v, wall=%v, mono=%v) = %v, want %v", deadline, tc.wallNow, tc.monoNow, got, tc.want)
			}
		})
	}
}

func TestBlockExpiredUsesMonotonicReadingWhenPresent(t *testing.T) {
	t.Parallel()
	base := time.Now()
	deadline := base.Add(30 * time.Second)
	if deadline.Round(0) == deadline {
		t.Fatal("precondition: time.Now-derived deadline has no monotonic reading")
	}
	// A forward wall-clock step past the wall deadline must not expire the block:
	// the monotonic reading still lies in the future. This is F-26 / G-STATE-06.
	if BlockExpired(deadline, base.Add(2*time.Hour), base) {
		t.Fatal("forward wall-clock step expired a block that still has monotonic time left")
	}
	// A backward wall-clock step must not keep an elapsed monotonic block alive.
	if !BlockExpired(deadline, base.Add(-2*time.Hour), deadline) {
		t.Fatal("monotonic deadline was not reported expired at the boundary")
	}
	if !BlockExpired(base.Add(-time.Second), base.Add(-time.Hour), base) {
		t.Fatal("monotonic deadline in the past was not reported expired")
	}
	if BlockExpired(deadline, base.Add(2*time.Hour), deadline.Add(-time.Nanosecond)) {
		t.Fatal("monotonic deadline was reported expired before its boundary")
	}
}

func TestBlockExpiryDeadlineSelection(t *testing.T) {
	t.Parallel()
	fallback := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)
	live := time.Now().Add(time.Minute)
	cases := []struct {
		name        string
		deadline    time.Time
		hasDeadline bool
		fallback    time.Time
		want        time.Time
	}{
		{"live monotonic deadline wins", live, true, fallback, live},
		{"missing live entry falls back to the wall expiry", live, false, fallback, fallback},
		{"zero live deadline falls back to the wall expiry", time.Time{}, true, fallback, fallback},
		{"zero live deadline and zero fallback stay zero", time.Time{}, true, time.Time{}, time.Time{}},
		{"wall-only live deadline is kept over a different fallback", fallback, true, fallback.Add(time.Hour), fallback},
		{"missing live entry and zero fallback stay zero", time.Time{}, false, time.Time{}, time.Time{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := BlockExpiryDeadline(tc.deadline, tc.hasDeadline, tc.fallback)
			if got != tc.want {
				t.Fatalf("BlockExpiryDeadline = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRandomIDFormatAndUniqueness(t *testing.T) {
	t.Parallel()
	const draws = 1024
	seen := make(map[string]struct{}, draws)
	for i := 0; i < draws; i++ {
		id := RandomID()
		if len(id) != 16 {
			t.Fatalf("RandomID() length = %d (%q), want 16 hex chars (8 bytes)", len(id), id)
		}
		raw, err := hex.DecodeString(id)
		if err != nil {
			t.Fatalf("RandomID() = %q is not hex: %v", id, err)
		}
		if len(raw) != 8 {
			t.Fatalf("RandomID() decoded to %d bytes, want 8", len(raw))
		}
		if id != strings.ToLower(id) {
			t.Fatalf("RandomID() = %q, want lowercase hex", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("RandomID() repeated %q within %d draws", id, draws)
		}
		seen[id] = struct{}{}
	}
}
