// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// O(1) kinetic strike aggregation (V6.4.1 AP E1).
//
// Every packet-level strike used to append a signed evidence record to the ledger. A
// botnet flood therefore turned into a synchronous crypto/disk DoS: ML-DSA-87 + AES-GCM +
// two fsyncs per target. The cache aggregates strikes in a bounded hash map and the runtime
// flushes at most one consolidated kinetic.strike_summary event per window, so the
// crypto/disk cost is constant regardless of the number of sources or packets.

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	defaultKineticStrikeCacheEntries = 4096
	kineticStrikeBucketMaxLen        = 64
	kineticStrikeSampleCap           = 64
	kineticStrikeRuleSampleCap       = 8
)

type kineticStrikeKey struct {
	rule     string
	bucket   string
	action   string
	decision string
}

type kineticStrikeEntry struct {
	hits      uint64
	firstSeen time.Time
	lastSeen  time.Time
	maxScore  int
}

// KineticStrikeSummary is the bounded aggregate of one flush window.
type KineticStrikeSummary struct {
	RateLimited  bool
	Requests     uint64
	UniqueIPs    int
	FirstSeen    time.Time
	LastSeen     time.Time
	MaxScore     int
	Buckets      int
	OverflowHits uint64
	RuleSample   []string
}

func (s KineticStrikeSummary) eventMessage() string {
	rules := "none"
	if len(s.RuleSample) > 0 {
		rules = strings.Join(s.RuleSample, ",")
	}
	return fmt.Sprintf(
		"kinetic strikes coalesced: hits=%d buckets=%d overflow_hits=%d unique_ips=%d max_score=%d rules=%s",
		s.Requests, s.Buckets, s.OverflowHits, s.UniqueIPs, s.MaxScore, rules,
	)
}

// KineticStrikeCache is a bounded, concurrency-safe aggregation window.
type KineticStrikeCache struct {
	mu           sync.Mutex
	maxEntries   int
	entries      map[kineticStrikeKey]*kineticStrikeEntry
	requests     uint64
	unique       map[uint32]struct{}
	firstSeen    time.Time
	lastSeen     time.Time
	maxScore     int
	overflowHits uint64
	sampled      bool
}

func NewKineticStrikeCache(maxEntries int) *KineticStrikeCache {
	if maxEntries <= 0 {
		maxEntries = defaultKineticStrikeCacheEntries
	}
	return &KineticStrikeCache{
		maxEntries: maxEntries,
		entries:    make(map[kineticStrikeKey]*kineticStrikeEntry, maxEntries),
		unique:     make(map[uint32]struct{}, kineticStrikeSampleCap),
	}
}

// Observe aggregates one strike and reports whether it may also be emitted as one bounded
// high-value sample event. Only the first distinct bucket per flush window is sampled, so a
// 10k-strike burst emits at most one sample plus the summary.
func (c *KineticStrikeCache) Observe(event KineticEvent) bool {
	if c == nil {
		return false
	}
	now := event.Time
	if now.IsZero() {
		now = time.Now().UTC()
	}
	bucket := strings.TrimSpace(event.Subnet)
	if bucket == "" {
		bucket = event.SourceIP
	}
	if len(bucket) > kineticStrikeBucketMaxLen {
		bucket = bucket[:kineticStrikeBucketMaxLen]
	}
	key := kineticStrikeKey{
		rule:     boundedStrikeText(event.RuleID),
		bucket:   boundedStrikeText(bucket),
		action:   boundedStrikeText(event.Action),
		decision: boundedStrikeText(event.Decision),
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = saturatingAddU64(c.requests, 1)
	if c.firstSeen.IsZero() || now.Before(c.firstSeen) {
		c.firstSeen = now
	}
	if now.After(c.lastSeen) {
		c.lastSeen = now
	}
	if event.Score > c.maxScore {
		c.maxScore = event.Score
	}
	if len(c.unique) < kineticStrikeSampleCap {
		c.unique[kineticStrikeIPHash(event.SourceIP)] = struct{}{}
	}
	entry, exists := c.entries[key]
	if !exists {
		if len(c.entries) >= c.maxEntries {
			c.overflowHits = saturatingAddU64(c.overflowHits, 1)
			return false
		}
		entry = &kineticStrikeEntry{firstSeen: now, lastSeen: now, maxScore: event.Score}
		c.entries[key] = entry
		sample := !c.sampled
		c.sampled = true
		entry.hits = 1
		return sample
	}
	entry.hits = saturatingAddU64(entry.hits, 1)
	if now.Before(entry.firstSeen) {
		entry.firstSeen = now
	}
	if now.After(entry.lastSeen) {
		entry.lastSeen = now
	}
	if event.Score > entry.maxScore {
		entry.maxScore = event.Score
	}
	return false
}

// Flush returns and resets one summary. A flush window with no strikes returns ok=false.
func (c *KineticStrikeCache) Flush(now time.Time) (KineticStrikeSummary, bool) {
	if c == nil {
		return KineticStrikeSummary{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.requests == 0 {
		return KineticStrikeSummary{}, false
	}
	rules := make([]string, 0, kineticStrikeRuleSampleCap)
	uniqueRules := make(map[string]struct{}, kineticStrikeRuleSampleCap)
	for key := range c.entries {
		uniqueRules[key.rule] = struct{}{}
	}
	for rule := range uniqueRules {
		if len(rules) >= kineticStrikeRuleSampleCap {
			break
		}
		rules = append(rules, rule)
	}
	sort.Strings(rules)
	summary := KineticStrikeSummary{
		Requests: c.requests, UniqueIPs: len(c.unique), FirstSeen: c.firstSeen,
		LastSeen: c.lastSeen, MaxScore: c.maxScore, Buckets: len(c.entries),
		OverflowHits: c.overflowHits, RuleSample: rules,
	}
	if !now.IsZero() && summary.LastSeen.IsZero() {
		summary.LastSeen = now
	}
	c.entries = make(map[kineticStrikeKey]*kineticStrikeEntry, c.maxEntries)
	c.requests = 0
	c.unique = make(map[uint32]struct{}, kineticStrikeSampleCap)
	c.firstSeen = time.Time{}
	c.lastSeen = time.Time{}
	c.maxScore = 0
	c.overflowHits = 0
	c.sampled = false
	return summary, true
}

// Size returns the number of tracked buckets (never above maxEntries).
func (c *KineticStrikeCache) Size() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// OverflowHits returns the deterministic overflow count of the current window.
func (c *KineticStrikeCache) OverflowHits() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.overflowHits
}

func boundedStrikeText(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > kineticStrikeBucketMaxLen {
		return value[:kineticStrikeBucketMaxLen]
	}
	return value
}

func kineticStrikeIPHash(raw string) uint32 {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err == nil {
		raw = addr.String()
	}
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(raw))
	return hash.Sum32()
}

func saturatingAddU64(value, delta uint64) uint64 {
	sum := value + delta
	if sum < value {
		return ^uint64(0)
	}
	return sum
}

// FlushKineticStrikeSummary flushes one bounded summary into the evidence queue. The
// caller does not need to check for a quiet window.
func (e *KineticEngine) FlushKineticStrikeSummary(now time.Time) bool {
	if e == nil || e.strikeCache == nil || e.state == nil {
		return false
	}
	summary, ok := e.strikeCache.Flush(now)
	if !ok {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.state.AddEvent(state.Event{
		Time: now, Severity: "medium", Kind: "kinetic.strike_summary",
		Source: "kinetic_engine", Message: summary.eventMessage(), Target: "ingress",
	})
	return true
}
