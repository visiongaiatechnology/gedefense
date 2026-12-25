// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3C compatibility tests: aliases, constants, delegation wrappers, JSON
// parity, error identity and the root ThreatIntelLock adapter. They pin that
// the facade adds no logic of its own and that the historical package-main view
// is byte- and behavior-identical to internal/feeds.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/feeds"
)

func TestFeedsCompatTypeAliasesAreIdentical(t *testing.T) {
	t.Parallel()
	pairs := []struct {
		name        string
		root, inner any
	}{
		{"ThreatIntelException", ThreatIntelException{}, feeds.ThreatIntelException{}},
		{"ThreatIntelValidationException", ThreatIntelValidationException{}, feeds.ThreatIntelValidationException{}},
		{"ThreatIntelSecurityException", ThreatIntelSecurityException{}, feeds.ThreatIntelSecurityException{}},
		{"ThreatIntelLockException", ThreatIntelLockException{}, feeds.ThreatIntelLockException{}},
		{"ThreatIntelKernelSyncException", ThreatIntelKernelSyncException{}, feeds.ThreatIntelKernelSyncException{}},
		{"FeedGenerationState", FeedGenerationState{}, feeds.FeedGenerationState{}},
		{"ThreatIntelPersistentState", ThreatIntelPersistentState{}, feeds.ThreatIntelPersistentState{}},
		{"ThreatIndex", ThreatIndex{}, feeds.ThreatIndex{}},
		{"threatIntelStateEnvelope", threatIntelStateEnvelope{}, feeds.ThreatIntelStateEnvelope{}},
		{"threatIntelStateIntegrityEvent", threatIntelStateIntegrityEvent{}, feeds.ThreatIntelStateIntegrityEvent{}},
		{"threatFeedStats", threatFeedStats{}, feeds.ThreatFeedStats{}},
		{"threatLineKind", threatLineKind(0), feeds.ThreatLineKind(0)},
		{"feedTransientError", feedTransientError{}, feeds.TransientError{}},
	}
	for _, pair := range pairs {
		if got, want := reflect.TypeOf(pair.root), reflect.TypeOf(pair.inner); got != want {
			t.Errorf("%s type = %v, want alias of %v", pair.name, got, want)
		}
	}

	// Bidirectional assignability: both historical directions must compile.
	var innerValidation *feeds.ThreatIntelValidationException = NewThreatIntelValidationException("from root", nil)
	var rootSecurity *ThreatIntelSecurityException = feeds.NewThreatIntelSecurityException("from internal", nil)
	var rootIndex *ThreatIndex = feeds.NewThreatIndex()
	var innerKind feeds.ThreatLineKind = threatLineAccepted
	var rootKind threatLineKind = feeds.ThreatLineAccepted
	if innerValidation == nil || rootSecurity == nil || rootIndex == nil || innerKind != feeds.ThreatLineAccepted || rootKind != threatLineAccepted {
		t.Fatal("alias assignability check failed")
	}
}

func TestFeedsCompatConstantsMatchInternal(t *testing.T) {
	t.Parallel()
	pairs := []struct {
		name        string
		root, inner any
	}{
		{"threatIntelLockTTL", threatIntelLockTTL, feeds.ThreatIntelLockTTL},
		{"threatIntelCronKey", threatIntelCronKey, feeds.ThreatIntelCronKey},
		{"threatIntelLockKey", threatIntelLockKey, feeds.ThreatIntelLockKey},
		{"threatIntelStateSchemaV1", threatIntelStateSchemaV1, feeds.ThreatIntelStateSchemaV1},
		{"threatIntelStateSchemaV2", threatIntelStateSchemaV2, feeds.ThreatIntelStateSchemaV2},
		{"threatIntelStateSchemaV3", threatIntelStateSchemaV3, feeds.ThreatIntelStateSchemaV3},
		{"threatIntelStateSchema", threatIntelStateSchema, feeds.ThreatIntelStateSchema},
		{"threatIntelDefaultStateDir", threatIntelDefaultStateDir, feeds.ThreatIntelDefaultStateDir},
		{"kernelApplyNotApplied", kernelApplyNotApplied, feeds.KernelApplyNotApplied},
		{"kernelApplyApplied", kernelApplyApplied, feeds.KernelApplyApplied},
		{"kernelApplyError", kernelApplyError, feeds.KernelApplyError},
		{"kernelApplyDivergent", kernelApplyDivergent, feeds.KernelApplyDivergent},
		{"threatIntelStateEnvelopeSchema", threatIntelStateEnvelopeSchema, feeds.ThreatIntelStateEnvelopeSchema},
		{"threatIntelStateModeSigned", threatIntelStateModeSigned, feeds.ThreatIntelStateModeSigned},
		{"threatIntelStateModeAnchor", threatIntelStateModeAnchor, feeds.ThreatIntelStateModeAnchor},
		{"threatIntelStateSignatureTag", threatIntelStateSignatureTag, feeds.ThreatIntelStateSignatureTag},
		{"maxThreatIntelStateBytes", maxThreatIntelStateBytes, feeds.MaxThreatIntelStateBytes},
		{"threatIntelStateIntegrityEventLimit", threatIntelStateIntegrityEventLimit, feeds.ThreatIntelStateIntegrityEventLimit},
		{"threatIntelStateQuarantineSuffix", threatIntelStateQuarantineSuffix, feeds.ThreatIntelStateQuarantineSuffix},
		{"threatLineAccepted", threatLineAccepted, feeds.ThreatLineAccepted},
		{"threatLineMalformed", threatLineMalformed, feeds.ThreatLineMalformed},
		{"threatLineSkipped", threatLineSkipped, feeds.ThreatLineSkipped},
		{"threatLineFiltered", threatLineFiltered, feeds.ThreatLineFiltered},
	}
	for _, pair := range pairs {
		if !reflect.DeepEqual(pair.root, pair.inner) {
			t.Errorf("%s = %#v, want %#v", pair.name, pair.root, pair.inner)
		}
	}
	if threatIntelLockTTL != 15*time.Minute {
		t.Fatalf("threatIntelLockTTL = %v, want 15m", threatIntelLockTTL)
	}
}

func TestFeedsCompatConstructorsErrorIdentity(t *testing.T) {
	t.Parallel()
	cause := errors.New("root cause")
	rootValidation := NewThreatIntelValidationException("validation failed", cause)
	var innerValidation *feeds.ThreatIntelValidationException
	if !errors.As(rootValidation, &innerValidation) || innerValidation != rootValidation {
		t.Fatal("root validation exception is not the internal exception type")
	}
	if !errors.Is(rootValidation, cause) || rootValidation.Error() != "validation failed: root cause" {
		t.Fatalf("validation exception identity/format broken: %v", rootValidation)
	}
	innerSecurity := feeds.NewThreatIntelSecurityException("security refused", nil)
	var rootSecurity *ThreatIntelSecurityException
	if !errors.As(innerSecurity, &rootSecurity) || rootSecurity != innerSecurity {
		t.Fatal("internal security exception is not assignable to the root alias")
	}
	if NewThreatIntelLockException("lock held", nil).Error() != "lock held" {
		t.Fatal("lock exception constructor mismatch")
	}
	if NewThreatIntelKernelSyncException("kernel divergence", nil).Error() != "kernel divergence" {
		t.Fatal("kernel-sync exception constructor mismatch")
	}

	transient := newFeedTransientError("feed request failed", cause)
	var innerTransient *feeds.TransientError
	if !errors.As(transient, &innerTransient) || innerTransient != transient {
		t.Fatal("root transient error is not the internal TransitionError alias")
	}
	if !threatFeedRetryable(transient) || !threatFeedRetryable(feeds.NewTransientError("HTTP 503", nil)) {
		t.Fatal("transient error identity broken for threatFeedRetryable")
	}
	if threatFeedRetryable(NewThreatIntelValidationException("feed returned HTTP 404", nil)) {
		t.Fatal("deterministic validation exception classified as retryable")
	}
}

func TestFeedsCompatTokenPrefixAndIndexDelegation(t *testing.T) {
	t.Parallel()
	tokenCases := []string{"203.0.113.4", "203.0.113.9/24", "2001:db8::1", "::ffff:203.0.113.7/128", "127.0.0.1", "203.0.113.0/15", "", "garbage"}
	for _, input := range tokenCases {
		gotToken, okToken := parseThreatToken(input)
		wantToken, wantTokenOK := feeds.ParseThreatToken(input)
		if gotToken != wantToken || okToken != wantTokenOK {
			t.Fatalf("parseThreatToken(%q) wrapper diverged", input)
		}
		gotLine, okLine := parseThreatLine(input)
		wantLine, wantLineOK := feeds.ParseThreatLine(input)
		if gotLine != wantLine || okLine != wantLineOK {
			t.Fatalf("parseThreatLine(%q) wrapper diverged", input)
		}
		if couldBeNetworkToken(input) != feeds.CouldBeNetworkToken(input) {
			t.Fatalf("couldBeNetworkToken(%q) wrapper diverged", input)
		}
	}
	for _, raw := range []string{"203.0.113.0/24", "203.0.113.9/24", "::ffff:203.0.113.7/128", "::ffff:203.0.113.7/80", "10.0.0.1/32", "0.0.0.0/0", "2001:db8::/32"} {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			t.Fatalf("parse prefix %q: %v", raw, err)
		}
		got, ok := normalizeThreatPrefix(prefix)
		want, wantOK := feeds.NormalizeThreatPrefix(prefix)
		if got != want || ok != wantOK {
			t.Fatalf("normalizeThreatPrefix(%q) wrapper diverged: %v/%v vs %v/%v", raw, got, ok, want, wantOK)
		}
		if threatPrefixTooBroad(prefix) != feeds.ThreatPrefixTooBroad(prefix) || threatPrefixTouchesReserved(prefix) != feeds.ThreatPrefixTouchesReserved(prefix) {
			t.Fatalf("reserved-prefix wrapper diverged for %q", raw)
		}
	}
	addr, _ := netip.ParseAddr("fd00:ec2::254")
	if isCloudMetadataNetip(addr) != feeds.IsCloudMetadataNetip(addr) || !isCloudMetadataNetip(addr) {
		t.Fatal("isCloudMetadataNetip wrapper diverged")
	}
	if maskIPv4([4]byte{203, 0, 113, 99}, 24) != feeds.MaskIPv4([4]byte{203, 0, 113, 99}, 24) {
		t.Fatal("maskIPv4 wrapper diverged")
	}
	if maskIPv6([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0xff}, 48) != feeds.MaskIPv6([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0xff}, 48) {
		t.Fatal("maskIPv6 wrapper diverged")
	}

	items := []string{"203.0.113.0/24", "198.51.100.7/32", "2001:db8::/48", "::ffff:198.51.100.0/120", "garbage"}
	rootIndex, innerIndex := NewThreatIndex(), feeds.NewThreatIndex()
	rootIndex.Replace(items)
	innerIndex.Replace(items)
	for _, query := range []string{"203.0.113.9", "198.51.100.7", "::ffff:198.51.100.7", "2001:db8::1", "203.0.114.9", "garbage"} {
		if rootIndex.ContainsString(query) != innerIndex.ContainsString(query) {
			t.Fatalf("ThreatIndex.ContainsString(%q) wrapper diverged", query)
		}
	}
	if rootIndex.Count() != innerIndex.Count() || rootIndex.Fingerprint() != innerIndex.Fingerprint() || rootIndex.Generation() != innerIndex.Generation() {
		t.Fatal("ThreatIndex counters/fingerprint diverged through the alias")
	}
	if computeFingerprint(items) != feeds.ComputeFingerprint(items) {
		t.Fatal("computeFingerprint wrapper diverged")
	}
}

func TestFeedsCompatParserDelegation(t *testing.T) {
	t.Parallel()
	policy := ThreatIntelValidationSettings{IPv4Enabled: true, IPv6Enabled: true, GenerationPolicy: "bump", MalformedEntryPermille: 250, MinimumValidEntryPermille: 500}
	document := `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2001:db8::/32","sblid":"SBL256896","rir":"ripencc"}
`
	rootSet, innerSet := map[string]struct{}{}, map[string]struct{}{}
	rootStats, innerStats := threatFeedStats{}, feeds.ThreatFeedStats{}
	rootErr := collectJSONThreatEntries(strings.NewReader(document), 100, policy, rootSet, &rootStats)
	innerErr := feeds.CollectJSONThreatEntries(strings.NewReader(document), 100, policy, innerSet, &innerStats)
	if !sameErr(rootErr, innerErr) || rootStats != innerStats || !reflect.DeepEqual(rootSet, innerSet) {
		t.Fatalf("collectJSONThreatEntries wrapper diverged: err=%v/%v stats=%+v/%+v", rootErr, innerErr, rootStats, innerStats)
	}
	rootItems, rootErr := parseJSONThreatFeed(strings.NewReader(document), 100)
	innerItems, innerErr := feeds.ParseJSONThreatFeed(strings.NewReader(document), 100)
	if !sameErr(rootErr, innerErr) || !reflect.DeepEqual(rootItems, innerItems) {
		t.Fatalf("parseJSONThreatFeed wrapper diverged: %v/%v", rootItems, innerItems)
	}

	lines := []byte("203.0.113.4\n198.51.100.0/24\n127.0.0.1\n")
	src := ThreatFeedSource{URL: "https://example.invalid/feed.txt", Format: "lines"}
	rootParsed, rootErr := parseFeedRaw(src, lines, "text/plain", policy, 100)
	innerParsed, innerErr := feeds.ParseFeedRaw(src, lines, "text/plain", policy, 100)
	if !sameErr(rootErr, innerErr) || !reflect.DeepEqual(rootParsed, innerParsed) {
		t.Fatalf("parseFeedRaw error path diverged: %v/%v vs %v/%v", rootParsed, rootErr, innerParsed, innerErr)
	}
	clean := []byte("203.0.113.4\n198.51.100.0/24\n")
	rootParsed, rootErr = parseFeedRaw(src, clean, "text/plain", policy, 100)
	innerParsed, innerErr = feeds.ParseFeedRaw(src, clean, "text/plain", policy, 100)
	if !sameErr(rootErr, innerErr) || !reflect.DeepEqual(rootParsed, innerParsed) {
		t.Fatalf("parseFeedRaw wrapper diverged: %v/%v vs %v/%v", rootParsed, rootErr, innerParsed, innerErr)
	}
	_, rootBoundErr := parseFeedRaw(src, clean, "text/plain", policy, 0)
	_, innerBoundErr := feeds.ParseFeedRaw(src, clean, "text/plain", policy, 0)
	if !sameErr(rootBoundErr, innerBoundErr) || rootBoundErr == nil {
		t.Fatalf("parseFeedRaw bound error diverged: %v/%v", rootBoundErr, innerBoundErr)
	}

	set := map[string]struct{}{"203.0.113.4/32": {}, "198.51.100.0/24": {}}
	stats := threatFeedStats{Candidates: 4, Accepted: 3, Malformed: 1}
	rootFinal, rootErr := finalizeThreatFeed(set, stats, policy)
	innerFinal, innerErr := feeds.FinalizeThreatFeed(set, feeds.ThreatFeedStats(stats), policy)
	if !sameErr(rootErr, innerErr) || !reflect.DeepEqual(rootFinal, innerFinal) {
		t.Fatalf("finalizeThreatFeed wrapper diverged: %v/%v vs %v/%v", rootFinal, rootErr, innerFinal, innerErr)
	}

	_, rootParseErr := parseJSONThreatFeed(feedsCompatFailingReader{}, 10)
	_, innerParseErr := feeds.ParseJSONThreatFeed(feedsCompatFailingReader{}, 10)
	if !sameErr(rootParseErr, innerParseErr) || rootParseErr == nil {
		t.Fatalf("JSON read-error wrapper diverged: %v/%v", rootParseErr, innerParseErr)
	}
	if !threatFeedRetryable(rootParseErr) || !threatFeedRetryable(innerParseErr) {
		t.Fatal("internal transient error is not classified as retryable by the root alias")
	}
}

func TestFeedsCompatClassificationAndStatusDelegation(t *testing.T) {
	t.Parallel()
	policy := ThreatIntelValidationSettings{IPv4Enabled: true, IPv6Enabled: true, GenerationPolicy: "bump"}
	ipv4Only := policy
	ipv4Only.IPv6Enabled = false
	cases := []struct {
		line   string
		policy ThreatIntelValidationSettings
	}{
		{"203.0.113.4", policy},
		{"# comment", policy},
		{"not-an-address", policy},
		{"127.0.0.1", policy},
		{"2001:db8::1", ipv4Only},
		{"2001:db8::1", policy},
	}
	for _, tc := range cases {
		got, kind := classifyThreatLine(tc.line, tc.policy)
		want, wantKind := feeds.ClassifyThreatLine(tc.line, tc.policy)
		if got != want || feeds.ThreatLineKind(kind) != wantKind {
			t.Fatalf("classifyThreatLine(%q) wrapper diverged: %q/%v vs %q/%v", tc.line, got, kind, want, wantKind)
		}
	}

	state := &FeedGenerationState{LastAttemptAt: time.Now().UTC(), LastError: "upstream failed"}
	cfg := ThreatIntelFabricSettings{}
	if got, want := computeFeedStatus(state, cfg), feeds.ComputeFeedStatus(state, cfg); got != want || got != "ERROR" {
		t.Fatalf("computeFeedStatus wrapper diverged: %q vs %q", got, want)
	}
	if got := computeFeedStatus(nil, cfg); got != "NEVER_SYNCED" {
		t.Fatalf("nil computeFeedStatus = %q", got)
	}
	payload := []byte(`{"schema":"vgt-gedefense-threat-intel-state-v3"}`)
	if !bytes.Equal(threatIntelStateSignatureMessage(payload), feeds.ThreatIntelStateSignatureMessage(payload)) {
		t.Fatal("threatIntelStateSignatureMessage wrapper diverged")
	}
}

func TestFeedsCompatJSONParity(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	rootState := FeedGenerationState{
		ID: "feodo-c2", Name: "Feodo Tracker C2", Action: FeedActionBlock,
		LastGoodItems: []string{"203.0.113.4/32"}, LastGoodCount: 1, LastGoodGen: 2,
		LastGoodAt: at, LastAttemptAt: at.Add(time.Hour), LastError: "upstream timeout",
		ConsecutiveFails: 1, Status: "STALE", LastGoodFingerprint: "abc",
		ManifestVersion: 3, ManifestValidUntil: at.Add(24 * time.Hour), ManifestVerified: true, ManifestAuthenticity: "SIGNED",
	}
	var innerState feeds.FeedGenerationState = rootState
	rootJSON, err := json.Marshal(rootState)
	if err != nil {
		t.Fatalf("marshal root state: %v", err)
	}
	innerJSON, err := json.Marshal(innerState)
	if err != nil {
		t.Fatalf("marshal internal state: %v", err)
	}
	if !bytes.Equal(rootJSON, innerJSON) {
		t.Fatalf("FeedGenerationState JSON diverged:\nroot: %s\ninner: %s", rootJSON, innerJSON)
	}

	rootDoc := ThreatIntelPersistentState{
		Schema: threatIntelStateSchema, OverallStatus: "DEGRADED", LastAttemptAt: at,
		LastSuccessfulSyncAt: at, LastPartialSuccessfulSyncAt: at, LastFullySuccessfulSyncAt: at,
		KernelApplyLastAt: at, KernelApplyStatus: kernelApplyApplied, KernelGeneration: 2,
		LastKernelAdded: 1, Generation: 3, Fingerprint: "fp",
		Feeds: map[string]*FeedGenerationState{"feodo-c2": nil},
	}
	innerDoc := feeds.ThreatIntelPersistentState{
		Schema: feeds.ThreatIntelStateSchema, OverallStatus: "DEGRADED", LastAttemptAt: at,
		LastSuccessfulSyncAt: at, LastPartialSuccessfulSyncAt: at, LastFullySuccessfulSyncAt: at,
		KernelApplyLastAt: at, KernelApplyStatus: feeds.KernelApplyApplied, KernelGeneration: 2,
		LastKernelAdded: 1, Generation: 3, Fingerprint: "fp",
		Feeds: map[string]*feeds.FeedGenerationState{"feodo-c2": nil},
	}
	rootJSON, err = json.Marshal(rootDoc)
	if err != nil {
		t.Fatalf("marshal root persistent state: %v", err)
	}
	innerJSON, err = json.Marshal(innerDoc)
	if err != nil {
		t.Fatalf("marshal internal persistent state: %v", err)
	}
	if !bytes.Equal(rootJSON, innerJSON) {
		t.Fatalf("ThreatIntelPersistentState JSON diverged:\nroot: %s\ninner: %s", rootJSON, innerJSON)
	}
	var decodedRoot ThreatIntelPersistentState
	if err := json.Unmarshal(innerJSON, &decodedRoot); err != nil {
		t.Fatalf("unmarshal internal JSON into root alias: %v", err)
	}
	if decodedRoot.Generation != 3 || decodedRoot.Feeds == nil || decodedRoot.Feeds["feodo-c2"] != nil {
		t.Fatalf("root alias decode mismatch: %+v", decodedRoot)
	}

	rootEnvelope := threatIntelStateEnvelope{Schema: threatIntelStateEnvelopeSchema, Mode: threatIntelStateModeSigned, Payload: "cA==", Signature: "c2ln"}
	innerEnvelope := feeds.ThreatIntelStateEnvelope{Schema: feeds.ThreatIntelStateEnvelopeSchema, Mode: feeds.ThreatIntelStateModeSigned, Payload: "cA==", Signature: "c2ln"}
	rootJSON, _ = json.Marshal(rootEnvelope)
	innerJSON, _ = json.Marshal(innerEnvelope)
	if !bytes.Equal(rootJSON, innerJSON) {
		t.Fatalf("state envelope JSON diverged: %s vs %s", rootJSON, innerJSON)
	}
	rootEvent := threatIntelStateIntegrityEvent{At: at, Kind: "quarantined", Detail: "signature mismatch"}
	innerEvent := feeds.ThreatIntelStateIntegrityEvent{At: at, Kind: "quarantined", Detail: "signature mismatch"}
	rootJSON, _ = json.Marshal(rootEvent)
	innerJSON, _ = json.Marshal(innerEvent)
	if !bytes.Equal(rootJSON, innerJSON) {
		t.Fatalf("integrity-event JSON diverged: %s vs %s", rootJSON, innerJSON)
	}
}

func TestFeedsCompatThreatIntelLockAdapter(t *testing.T) {
	t.Parallel()
	var lock ThreatIntelLock
	acquired, remaining := lock.TryLock("operator")
	if !acquired || remaining != 0 {
		t.Fatalf("lock.TryLock = %v/%v, want true/0", acquired, remaining)
	}
	if !lock.active || lock.ownerID != "operator" || lock.acquiredAt.IsZero() || lock.persistedAt.IsZero() {
		t.Fatalf("root lock fields were not mirrored from LockState: active=%v owner=%q acquired=%v persisted=%v",
			lock.active, lock.ownerID, lock.acquiredAt, lock.persistedAt)
	}
	locked, at, owner, ttl := lock.Status()
	if !locked || at.IsZero() || owner != "operator" || ttl != threatIntelLockTTL {
		t.Fatalf("lock.Status = %v/%v/%q/%v", locked, at, owner, ttl)
	}
	if again, _ := lock.TryLock("vis_threat_intel_cron_sync"); again {
		t.Fatal("live owner was not protected")
	}

	lock.Unlock()
	if lock.active || lock.ownerID != "" || !lock.persistedAt.IsZero() || lock.acquiredAt.IsZero() {
		t.Fatalf("lock.Unlock mirror mismatch: active=%v owner=%q acquired=%v persisted=%v",
			lock.active, lock.ownerID, lock.acquiredAt, lock.persistedAt)
	}
	if locked, _, _, _ := lock.Status(); locked {
		t.Fatal("lock still reports held after Unlock")
	}

	// Crash-recovery window is owned by feeds.LockState, driven through the
	// legacy fields the frozen feeds_sync_test.go manipulates.
	lock.mu.Lock()
	lock.active = false
	lock.persistedAt = time.Now().UTC().Add(-5 * time.Minute)
	lock.mu.Unlock()
	if acquired, remaining := lock.TryLock("worker-3"); acquired || remaining <= 8*time.Minute || remaining > 10*time.Minute {
		t.Fatalf("crash-recent TryLock = %v/%v, want refused with ~10m remaining", acquired, remaining)
	}
	lock.mu.Lock()
	lock.persistedAt = time.Now().UTC().Add(-16 * time.Minute)
	lock.mu.Unlock()
	if acquired, _ := lock.TryLock("worker-3"); !acquired {
		t.Fatal("crash lock did not recover after 16 minutes")
	}
	lock.Unlock()

	// Mutex serialization: exactly one of the racing workers may acquire.
	var racing ThreatIntelLock
	results := make(chan bool, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, _ := racing.TryLock(fmt.Sprintf("worker-%d", i))
			results <- ok
		}(i)
	}
	wg.Wait()
	close(results)
	acquiredCount := 0
	for ok := range results {
		if ok {
			acquiredCount++
		}
	}
	if acquiredCount != 1 {
		t.Fatalf("racing TryLock acquired %d times, want exactly 1", acquiredCount)
	}
	racing.Unlock()
}

func sameErr(a, b error) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Error() == b.Error()
}

type feedsCompatFailingReader struct{}

func (feedsCompatFailingReader) Read([]byte) (int, error) { return 0, errors.New("boom") }
