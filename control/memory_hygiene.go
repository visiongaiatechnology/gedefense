// STATUS: V6.3.2 AP-3
package main

// V6.3.2 AP-3: bounded Go runtime memory for the control plane.
//
// gedefense-control measured 4.0 GiB RSS / 6.3 GiB peak in the field. Three
// mechanisms grow without giving memory back to the runtime or the OS:
//
//   - dedupe maps (*Seen): deleting a map entry never releases a Go map's hash
//     buckets, so a burst leaves the peak layout resident for the process
//     lifetime. compactSeenMap rebuilds such a map into a fresh allocation.
//   - no heap ceiling: the runtime grows the heap towards host memory and only
//     then collects hard. GOMEMLIMIT gives the GC a target; the packaged systemd
//     unit mirrors it with MemoryHigh/MemoryMax.
//   - large transient working sets: a full ledger verification, a rotation
//     archive copy and a one-off case-store repair read and hash large histories.
//     releaseHeapToOS returns that garbage to the OS after the operation instead
//     of waiting for the next growth cycle.
//
// Nothing here changes a security guarantee: verification, rotation and repair
// behave exactly as before - the release only happens after they completed.

import (
	"errors"
	"fmt"
	"log"
	"math"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Go memory ceiling (AP 3). The default leaves headroom for the bounded sensor
// and evidence working sets while keeping the process far below the measured
// 4.0 GiB/RSS failure mode; the bounds make an operator-provided GOMEMLIMIT
// effective without letting a typo remove the ceiling or starve the control
// plane.
const (
	goMemoryLimitEnv     = "GOMEMLIMIT"
	goMemoryLimitDefault = int64(512 << 20)
	goMemoryLimitMin     = int64(256 << 20)
	goMemoryLimitMax     = int64(4 << 30)
)

// goMemoryLimitSuffixes is the documented GOMEMLIMIT suffix set. Decimal KB/MB/
// GB/TB are accepted as the same binary multiples so an operator value is never
// silently ignored; the comparison is case-insensitive and longest-first.
var goMemoryLimitSuffixes = []struct {
	token  string
	factor int64
}{
	{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
	{"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"TB", 1 << 40},
	{"B", 1},
}

// parseGoMemoryLimit parses one GOMEMLIMIT value: an integer byte count or an
// integer with one of the documented suffixes. It never guesses: a malformed
// value is an error and the caller keeps the bounded default.
func parseGoMemoryLimit(raw string) (int64, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return 0, errors.New("empty memory limit")
	}
	multiplier := int64(1)
	for _, suffix := range goMemoryLimitSuffixes {
		if len(text) > len(suffix.token) && strings.EqualFold(text[len(text)-len(suffix.token):], suffix.token) {
			multiplier = suffix.factor
			text = strings.TrimSpace(text[:len(text)-len(suffix.token)])
			break
		}
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid memory limit %q: %w", raw, err)
	}
	if value <= 0 {
		return 0, fmt.Errorf("invalid memory limit %q: must be positive", raw)
	}
	if value > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("memory limit %q overflows", raw)
	}
	return value * multiplier, nil
}

// resolveGoMemoryLimit turns the environment value into the effective ceiling and
// names the source for the startup log. It is the pure half of
// applyGoMemoryLimit so the parsing and clamping are testable without touching
// the process-wide runtime limit.
func resolveGoMemoryLimit(raw string) (limit int64, source string) {
	if strings.TrimSpace(raw) == "" {
		return goMemoryLimitDefault, "default"
	}
	parsed, err := parseGoMemoryLimit(raw)
	if err != nil {
		return goMemoryLimitDefault, "default (unparsable " + goMemoryLimitEnv + ")"
	}
	switch {
	case parsed < goMemoryLimitMin:
		return goMemoryLimitMin, fmt.Sprintf("%s=%s clamped up to the %d MiB floor", goMemoryLimitEnv, strings.TrimSpace(raw), goMemoryLimitMin>>20)
	case parsed > goMemoryLimitMax:
		return goMemoryLimitMax, fmt.Sprintf("%s=%s clamped down to the %d MiB ceiling", goMemoryLimitEnv, strings.TrimSpace(raw), goMemoryLimitMax>>20)
	default:
		return parsed, goMemoryLimitEnv + "=" + strings.TrimSpace(raw)
	}
}

// applyGoMemoryLimit installs the heap ceiling once at process start and logs the
// effective value and its source. The limit is a GC planning target, not an
// allocation failure: the process keeps working under pressure and the systemd
// unit's MemoryMax remains the hard boundary against a runaway leak.
func applyGoMemoryLimit(raw string) int64 {
	limit, source := resolveGoMemoryLimit(raw)
	debug.SetMemoryLimit(limit)
	log.Printf("memory ceiling: %d MiB (source: %s; %s is clamped to [%d MiB, %d MiB])",
		limit>>20, source, goMemoryLimitEnv, goMemoryLimitMin>>20, goMemoryLimitMax>>20)
	return limit
}

// releaseHeapToOS returns the garbage of a completed large-transient operation to
// the operating system. runtime/debug.FreeOSMemory forces a GC and a scavenge, so
// it is only called after a bounded and rare operation (a full evidence
// verification, a ledger rotation/archive copy, a one-off case-store repair) -
// never on a timer and never in a hot path.
func releaseHeapToOS() {
	debug.FreeOSMemory()
}

// compactSeenMap returns a fresh map holding only the entries whose hold is still
// active at `now`, so the Go runtime can release the hash buckets of the old map.
// Deleting entries from a map does not release its buckets: after a burst a
// dedupe map kept its peak layout alive for the process lifetime even though every
// reservation had expired.
//
// The caller holds the mutex that protects `seen` and reassigns the returned map
// under that same lock; this function never mutates the input map. The dedupe/TTL
// semantics are unchanged: an entry is dropped exactly when its deadline is not
// after `now`, which is also the moment the claim path stops suppressing it.
//
// A map below `minEntries` is returned unchanged - no allocation and no scan - so
// the bounded steady state of a quiet sensor costs a single length check.
// `minEntries` <= 0 always compacts. A nil input stays nil.
func compactSeenMap(seen map[string]time.Time, now time.Time, minEntries int) map[string]time.Time {
	if seen == nil {
		return nil
	}
	if minEntries > 0 && len(seen) < minEntries {
		return seen
	}
	live := 0
	for _, until := range seen {
		if until.After(now) {
			live++
		}
	}
	compacted := make(map[string]time.Time, live)
	for key, until := range seen {
		if until.After(now) {
			compacted[key] = until
		}
	}
	return compacted
}
