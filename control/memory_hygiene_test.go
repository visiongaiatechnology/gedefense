// STATUS: V6.3.2 AP-3
package main

// V6.3.2 AP-3 regression tests for the runtime memory helpers: GOMEMLIMIT parsing,
// clamping and the process-wide install, plus the seen-map compaction that lets
// the Go runtime release dedupe-map buckets after a burst.

import (
	"fmt"
	"runtime/debug"
	"testing"
	"time"
)

func TestParseGoMemoryLimit(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want int64
	}{
		{"1048576", 1 << 20},
		{"512B", 512},
		{"512MiB", 512 << 20},
		{"512mib", 512 << 20},
		{"512MB", 512 << 20},
		{" 1 GiB ", 1 << 30},
		{"2GiB", 2 << 30},
		{"1TiB", 1 << 40},
	}
	for _, tc := range cases {
		got, err := parseGoMemoryLimit(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("parseGoMemoryLimit(%q) = %d, %v; want %d", tc.raw, got, err, tc.want)
		}
	}
	for _, invalid := range []string{"", "   ", "0", "-512MiB", "abc", "512M", "MiB", "9223372036854775807GiB"} {
		if got, err := parseGoMemoryLimit(invalid); err == nil {
			t.Fatalf("parseGoMemoryLimit(%q) = %d, want an error", invalid, got)
		}
	}
}

func TestResolveGoMemoryLimitDefaultsAndBounds(t *testing.T) {
	t.Parallel()
	if got, source := resolveGoMemoryLimit(""); got != goMemoryLimitDefault || source != "default" {
		t.Fatalf("unset GOMEMLIMIT resolved to %d (%s), want the %d MiB default", got, source, goMemoryLimitDefault>>20)
	}
	if got, _ := resolveGoMemoryLimit("1GiB"); got != 1<<30 {
		t.Fatalf("valid GOMEMLIMIT resolved to %d, want 1 GiB", got)
	}
	if got, source := resolveGoMemoryLimit("64MiB"); got != goMemoryLimitMin {
		t.Fatalf("small GOMEMLIMIT resolved to %d (%s), want the %d MiB floor", got, source, goMemoryLimitMin>>20)
	}
	if got, source := resolveGoMemoryLimit("8GiB"); got != goMemoryLimitMax {
		t.Fatalf("large GOMEMLIMIT resolved to %d (%s), want the %d MiB ceiling", got, source, goMemoryLimitMax>>20)
	}
	if got, source := resolveGoMemoryLimit("not-a-size"); got != goMemoryLimitDefault || source == "" {
		t.Fatalf("malformed GOMEMLIMIT resolved to %d (%s), want the bounded default", got, source)
	}
}

func TestApplyGoMemoryLimitInstallsTheRuntimeLimit(t *testing.T) {
	t.Parallel()
	previous := debug.SetMemoryLimit(-1) // -1 queries without changing the limit
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
	if got := applyGoMemoryLimit("300MiB"); got != 300<<20 {
		t.Fatalf("applyGoMemoryLimit reported %d, want 300 MiB", got)
	}
	if got := debug.SetMemoryLimit(-1); got != 300<<20 {
		t.Fatalf("runtime memory limit is %d, want 300 MiB", got)
	}
}

func TestCompactSeenMapDropsExpiredAndReleasesBuckets(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0).UTC()
	seen := map[string]time.Time{
		"expired-a": now.Add(-time.Second),
		"expired-b": now,
		"live-a":    now.Add(time.Minute),
		"live-b":    now.Add(20 * time.Minute),
	}
	before := fmt.Sprintf("%p", seen)
	compacted := compactSeenMap(seen, now, 0)
	if compacted == nil {
		t.Fatal("compaction returned a nil map")
	}
	if got := fmt.Sprintf("%p", compacted); got == before {
		t.Fatal("compaction reused the old map instance; buckets cannot be released")
	}
	if len(compacted) != 2 {
		t.Fatalf("compacted map holds %d entries, want 2: %v", len(compacted), compacted)
	}
	if until, ok := compacted["live-a"]; !ok || !until.Equal(now.Add(time.Minute)) {
		t.Fatalf("live entry lost or moved: %v", compacted)
	}
	if until, ok := compacted["live-b"]; !ok || !until.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("live entry lost or moved: %v", compacted)
	}
	if _, ok := compacted["expired-b"]; ok {
		t.Fatal("an entry whose deadline equals now must expire (same rule as the claim path)")
	}
	// The input map is never mutated: the caller swaps the returned map under its
	// own mutex, a concurrent reader may still hold the old one.
	if len(seen) != 4 {
		t.Fatalf("compaction mutated the input map: %d entries", len(seen))
	}
}

func TestCompactSeenMapBelowThresholdIsUnchanged(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0).UTC()
	seen := map[string]time.Time{"live": now.Add(time.Minute)}
	before := fmt.Sprintf("%p", seen)
	if got := compactSeenMap(seen, now, 2); fmt.Sprintf("%p", got) != before {
		t.Fatal("a map below the threshold was rebuilt")
	}
	if got := compactSeenMap(seen, now, 1); fmt.Sprintf("%p", got) == before {
		t.Fatal("a map at the threshold was not rebuilt")
	}
	// All-expired input still produces a usable empty map, never nil: callers
	// assign the result and keep claiming entries.
	if got := compactSeenMap(map[string]time.Time{"old": now.Add(-time.Minute)}, now, 1); got == nil || len(got) != 0 {
		t.Fatalf("all-expired compaction returned %v", got)
	}
	if got := compactSeenMap(nil, now, 1); got != nil {
		t.Fatalf("nil input compaction returned %v, want nil", got)
	}
}
