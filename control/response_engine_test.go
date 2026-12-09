// STATUS: DIAMANT VGT SUPREME
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockActionDispatcher struct {
	blockedIPs     map[string]bool
	frozenPIDs     map[int]bool
	freezeTicks    map[int]uint64
	unfreezeTicks  map[int]uint64
	cellPolicies   map[uint64]uint8
	failNextAction bool
}

func newMockDispatcher() *mockActionDispatcher {
	return &mockActionDispatcher{
		blockedIPs:    make(map[string]bool),
		frozenPIDs:    make(map[int]bool),
		freezeTicks:   make(map[int]uint64),
		unfreezeTicks: make(map[int]uint64),
		cellPolicies:  make(map[uint64]uint8),
	}
}

func (m *mockActionDispatcher) BlockIP(ip string) error {
	if m.failNextAction {
		return errors.New("kernel trie allocation failed")
	}
	m.blockedIPs[ip] = true
	return nil
}

func (m *mockActionDispatcher) UnblockIP(ip string) error {
	if m.failNextAction {
		return errors.New("kernel trie unblock failed")
	}
	delete(m.blockedIPs, ip)
	return nil
}

func (m *mockActionDispatcher) FreezeProcess(pid int, startTicks uint64, reason string) error {
	if m.failNextAction {
		return errors.New("pidfd signal rejected")
	}
	if startTicks == 0 {
		return errors.New("pidfd_signal rejected: zero start_ticks")
	}
	m.frozenPIDs[pid] = true
	m.freezeTicks[pid] = startTicks
	return nil
}

func (m *mockActionDispatcher) UnfreezeProcess(pid int, startTicks uint64) error {
	if m.failNextAction {
		return errors.New("pidfd signal rejected")
	}
	if startTicks == 0 {
		return errors.New("pidfd_signal rejected: zero start_ticks")
	}
	delete(m.frozenPIDs, pid)
	m.unfreezeTicks[pid] = startTicks
	return nil
}

func (m *mockActionDispatcher) SetCellPolicy(cgroupID uint64, flags uint8) error {
	m.cellPolicies[cgroupID] = flags
	return nil
}

func (m *mockActionDispatcher) DeleteCellPolicy(cgroupID uint64) error {
	delete(m.cellPolicies, cgroupID)
	return nil
}

func TestResponseEngine_ApplyAndAutoRollback(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	cfg.ActorBanTTL = 2 * time.Second
	engine := NewResponseEngine(cfg, dispatcher, nil)

	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Apply IP block
	rec, err := engine.ApplyResponse(
		ctx, now, "inc-100", ActionContainIP, "IP", "203.0.113.55", 95, "BRUTE_FORCE", "evidence-root-1",
	)
	if err != nil {
		t.Fatalf("failed to apply containment: %v", err)
	}
	if rec.Status != StatusApplied {
		t.Fatalf("expected status APPLIED, got %s", rec.Status)
	}
	if !dispatcher.blockedIPs["203.0.113.55"] {
		t.Fatal("expected IP to be blocked in kernel dispatcher")
	}

	// Verify active response
	active := engine.ActiveResponses()
	if len(active) != 1 {
		t.Fatalf("expected 1 active response, got %d", len(active))
	}

	// 2. Advance time past TTL and test rollback
	future := now.Add(3 * time.Second)
	rolledBack, err := engine.RollbackExpired(ctx, future)
	if err != nil {
		t.Fatalf("failed to rollback expired: %v", err)
	}
	if len(rolledBack) != 1 {
		t.Fatalf("expected 1 rolled back record, got %d", len(rolledBack))
	}
	if rolledBack[0].Status != StatusRolledBack {
		t.Fatalf("expected status ROLLED_BACK, got %s", rolledBack[0].Status)
	}

	// Verify dispatcher unblocked
	if dispatcher.blockedIPs["203.0.113.55"] {
		t.Fatal("expected IP to be unblocked in kernel dispatcher after rollback")
	}
	if len(engine.ActiveResponses()) != 0 {
		t.Fatalf("expected 0 active responses, got %d", len(engine.ActiveResponses()))
	}
}

func TestResponseEngine_EscalationPolicy(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	cfg.ActorBanTTL = 100 * time.Second
	cfg.EscalationEnabled = true
	engine := NewResponseEngine(cfg, dispatcher, nil)

	ctx := context.Background()
	now := time.Now().UTC()

	// First violation
	r1, err := engine.ApplyResponse(ctx, now, "inc-1", ActionContainIP, "IP", "198.51.100.10", 90, "RULE_1", "ev-1")
	if err != nil {
		t.Fatalf("r1 failed: %v", err)
	}
	dur1 := r1.ExpiresAt.Sub(r1.StartedAt)
	if dur1 != 100*time.Second {
		t.Fatalf("expected first TTL 100s, got %s", dur1)
	}

	// Second violation within 2 hours -> 4x escalation
	later := now.Add(2 * time.Hour)
	r2, err := engine.ApplyResponse(ctx, later, "inc-2", ActionContainIP, "IP", "198.51.100.10", 95, "RULE_2", "ev-2")
	if err != nil {
		t.Fatalf("r2 failed: %v", err)
	}
	dur2 := r2.ExpiresAt.Sub(r2.StartedAt)
	if dur2 != 400*time.Second {
		t.Fatalf("expected escalated TTL 400s (4x), got %s", dur2)
	}
}

func TestResponseEngine_ValidationExceptions(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	engine := NewResponseEngine(DefaultResponseConfig(), dispatcher, nil)
	ctx := context.Background()
	now := time.Now().UTC()

	// Empty target ID -> validation error
	_, err := engine.ApplyResponse(ctx, now, "inc-err", ActionContainIP, "IP", "", 80, "REASON", "")
	if err == nil {
		t.Fatal("expected error on empty target ID, got nil")
	}
	var valErr *ResponseValidationException
	if !errors.As(err, &valErr) {
		t.Fatalf("expected ResponseValidationException, got %T", err)
	}

	// Invalid IP format
	_, err = engine.ApplyResponse(ctx, now, "inc-err", ActionContainIP, "IP", "not-a-valid-ip", 80, "REASON", "")
	if err == nil {
		t.Fatal("expected error on malformed IP, got nil")
	}
	if !errors.As(err, &valErr) {
		t.Fatalf("expected ResponseValidationException, got %T", err)
	}
}

func TestResponseEngine_FreezeAndUnfreezeLifecycle(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	cfg.ProcessRestrTTL = 2 * time.Second
	engine := NewResponseEngine(cfg, dispatcher, nil)

	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Apply process freeze with explicit start_ticks
	const testPID = 4242
	const expectedTicks = uint64(999888777)
	targetID := fmt.Sprintf("%d:%d", testPID, expectedTicks)

	rec, err := engine.ApplyResponse(
		ctx, now, "inc-freeze-1", ActionFreezeExecution, "PID", targetID, 95, "XDR.MEMFD_EXEC", "evidence-freeze-root",
	)
	if err != nil {
		t.Fatalf("failed to apply process freeze containment: %v", err)
	}
	if rec.Status != StatusApplied {
		t.Fatalf("expected status APPLIED, got %s", rec.Status)
	}
	if !dispatcher.frozenPIDs[testPID] {
		t.Fatalf("expected PID %d to be marked frozen in dispatcher", testPID)
	}
	if dispatcher.freezeTicks[testPID] != expectedTicks {
		t.Fatalf("expected FreezeProcess startTicks %d, got %d", expectedTicks, dispatcher.freezeTicks[testPID])
	}

	// Verify RollbackJSON contains the resolved non-zero start_ticks
	if !strings.Contains(rec.RollbackJSON, fmt.Sprintf("%d", expectedTicks)) {
		t.Fatalf("expected RollbackJSON to contain start_ticks %d, got %s", expectedTicks, rec.RollbackJSON)
	}

	// 2. Advance time past TTL and test rollback unfreeze
	future := now.Add(3 * time.Second)
	rolledBack, err := engine.RollbackExpired(ctx, future)
	if err != nil {
		t.Fatalf("failed to rollback expired freeze: %v", err)
	}
	if len(rolledBack) != 1 {
		t.Fatalf("expected 1 rolled back record, got %d", len(rolledBack))
	}
	if rolledBack[0].Status != StatusRolledBack {
		t.Fatalf("expected status ROLLED_BACK, got %s", rolledBack[0].Status)
	}

	// Verify unfreeze was invoked with matching non-zero startTicks
	if dispatcher.frozenPIDs[testPID] {
		t.Fatalf("expected PID %d to be unfrozen in dispatcher", testPID)
	}
	if dispatcher.unfreezeTicks[testPID] != expectedTicks {
		t.Fatalf("expected UnfreezeProcess startTicks %d, got %d", expectedTicks, dispatcher.unfreezeTicks[testPID])
	}
	if len(engine.ActiveResponses()) != 0 {
		t.Fatalf("expected 0 active responses, got %d", len(engine.ActiveResponses()))
	}
}

func TestResponseEngine_FreezeRejectsZeroStartTicks(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	engine := NewResponseEngine(DefaultResponseConfig(), dispatcher, nil)
	ctx := context.Background()
	now := time.Now().UTC()

	// Using PID without ticks when /proc is unavailable (or PID does not exist) yields startTicks = 0.
	// The mock dispatcher enforces non-zero startTicks, rejecting zero start_ticks.
	_, err := engine.ApplyResponse(
		ctx, now, "inc-zero-ticks", ActionFreezeExecution, "PID", "999999999", 90, "XDR.MEMFD_EXEC", "",
	)
	if err == nil {
		t.Fatal("expected freeze to fail when startTicks is 0, got nil")
	}
	var secErr *ResponseSecurityException
	if !errors.As(err, &secErr) {
		t.Fatalf("expected ResponseSecurityException, got %T: %v", err, err)
	}
	if !strings.Contains(secErr.Error(), "zero start_ticks") {
		t.Fatalf("expected error mentioning zero start_ticks, got %v", secErr)
	}
}

func TestResponseEngine_FreezeValidationExceptions(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	engine := NewResponseEngine(DefaultResponseConfig(), dispatcher, nil)
	ctx := context.Background()
	now := time.Now().UTC()

	invalidTargets := []string{
		"not-a-pid",
		"abc:12345",
		"1234:not-a-number",
		"-10",
		"0",
	}

	for _, target := range invalidTargets {
		_, err := engine.ApplyResponse(ctx, now, "inc-val", ActionFreezeExecution, "PID", target, 90, "REASON", "")
		if err == nil {
			t.Fatalf("expected validation error for target %q, got nil", target)
		}
		var valErr *ResponseValidationException
		if !errors.As(err, &valErr) {
			t.Fatalf("expected ResponseValidationException for target %q, got %T: %v", target, err, err)
		}
	}
}

func TestResolveProcessTargetAndStartTicks(t *testing.T) {
	t.Parallel()
	// Resolving invalid / non-existent PIDs returns 0 start ticks
	if ticks := ResolveProcessStartTicks(0); ticks != 0 {
		t.Fatalf("expected 0 ticks for PID 0, got %d", ticks)
	}
	if ticks := ResolveProcessStartTicks(-1); ticks != 0 {
		t.Fatalf("expected 0 ticks for PID -1, got %d", ticks)
	}

	// Parsing explicit targetID "pid:start_ticks"
	pid, ticks, err := ResolveProcessTarget("12345:67890")
	if err != nil || pid != 12345 || ticks != 67890 {
		t.Fatalf("ResolveProcessTarget failed: pid=%d ticks=%d err=%v", pid, ticks, err)
	}

	// Parsing invalid targets
	if _, _, err := ResolveProcessTarget("invalid"); err == nil {
		t.Fatal("expected error for invalid PID, got nil")
	}
	if _, _, err := ResolveProcessTarget("1234:badticks"); err == nil {
		t.Fatal("expected error for bad ticks, got nil")
	}
}

func TestResponseEngine_RollbackFailureEntersDegradedState(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	cfg.ActorBanTTL = 1 * time.Second
	engine := NewResponseEngine(cfg, dispatcher, nil)

	ctx := context.Background()
	now := time.Now().UTC()

	// Apply response
	rec, err := engine.ApplyResponse(ctx, now, "inc-deg-1", ActionContainIP, "IP", "192.0.2.1", 90, "TEST_DEGRADED", "")
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if rec.Status != StatusApplied {
		t.Fatalf("expected APPLIED, got %s", rec.Status)
	}

	// Make dispatcher fail rollback mutation
	dispatcher.failNextAction = true

	// Run RollbackExpired after TTL
	future := now.Add(2 * time.Second)
	rolledBack, err := engine.RollbackExpired(ctx, future)
	if err != nil {
		t.Fatalf("rollback expired failed: %v", err)
	}
	if len(rolledBack) != 0 {
		t.Fatalf("expected 0 successfully rolled back records, got %d", len(rolledBack))
	}

	// Target MUST remain active in active responses with DEGRADED status (No False Assurance!)
	active := engine.ActiveResponses()
	if len(active) != 1 {
		t.Fatalf("expected 1 active degraded response remaining, got %d", len(active))
	}
	if active[0].Status != StatusDegraded {
		t.Fatalf("expected status DEGRADED, got %s", active[0].Status)
	}
	if !strings.Contains(active[0].FailureReason, "failed") {
		t.Fatalf("expected failure reason recorded, got %q", active[0].FailureReason)
	}
}

func TestResponseEngine_DistinctActionsOnSameTarget(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	engine := NewResponseEngine(cfg, dispatcher, nil)

	ctx := context.Background()
	now := time.Now().UTC()

	// Apply ActionFreezeExecution on PID 1234:555
	r1, err1 := engine.ApplyResponse(ctx, now, "inc-act-1", ActionFreezeExecution, "PID", "1234:555", 95, "SUSPICIOUS_EXEC", "")
	if err1 != nil {
		t.Fatalf("freeze apply failed: %v", err1)
	}

	// Apply ActionRestrictProcess on the same PID 1234:555
	r2, err2 := engine.ApplyResponse(ctx, now, "inc-act-2", ActionRestrictProcess, "PID", "1234:555", 85, "RESOURCE_CONTAINMENT", "")
	if err2 != nil {
		t.Fatalf("restrict apply failed: %v", err2)
	}

	// Both actions must be active simultaneously (no premature deduplication across distinct actions)
	active := engine.ActiveResponses()
	if len(active) != 2 {
		t.Fatalf("expected 2 distinct active actions on same PID, got %d", len(active))
	}
	if r1.UUID == r2.UUID {
		t.Fatal("expected distinct response UUIDs for distinct actions")
	}
}

// evidenceRecorder captures the evidence commitments of one engine for assertions.
type evidenceRecorder struct {
	mu     sync.Mutex
	counts map[string]int
}

func newEvidenceRecorder() *evidenceRecorder {
	return &evidenceRecorder{counts: make(map[string]int)}
}

func (r *evidenceRecorder) sink(action, _, _ string, _ time.Time) error {
	r.mu.Lock()
	r.counts[action]++
	r.mu.Unlock()
	return nil
}

func (r *evidenceRecorder) count(action string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts[action]
}

// TestResponseEngine_ExpiredContainmentsAreReleasedBeforeCapacityPressure is the
// verification finding R1 regression: an expired containment may still hold a blocked
// IP. Capacity pressure must release it through the kernel with evidence instead of
// pruning it out of the bookkeeping silently.
func TestResponseEngine_ExpiredContainmentsAreReleasedBeforeCapacityPressure(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	cfg.ActorBanTTL = time.Second
	cfg.EscalationEnabled = false
	evidence := newEvidenceRecorder()
	engine := NewResponseEngine(cfg, dispatcher, evidence.sink)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()

	blocked := make([]string, 0, MaxResponseRecords)
	for index := 0; index < MaxResponseRecords; index++ {
		target := fmt.Sprintf("10.%d.%d.%d", index/65536, (index/256)%256, index%256)
		blocked = append(blocked, target)
		if _, err := engine.ApplyResponse(
			ctx, now, fmt.Sprintf("inc-r1-%d", index), ActionContainIP, "IP", target, 90, "R1", "ev-r1",
		); err != nil {
			t.Fatalf("containment %d/%d: %v", index+1, MaxResponseRecords, err)
		}
	}
	if len(dispatcher.blockedIPs) != MaxResponseRecords {
		t.Fatalf("kernel holds %d blocked IPs, want %d", len(dispatcher.blockedIPs), MaxResponseRecords)
	}

	// All TTLs elapsed, the periodic sweep did not run yet and a new autonomous
	// reaction arrives: the engine must release the expired containments first.
	newRecord, err := engine.ApplyResponse(
		ctx, now.Add(2*time.Second), "inc-r1-new", ActionContainIP, "IP", "203.0.113.9", 90, "R1", "ev-r1",
	)
	if err != nil {
		t.Fatalf("new reaction was refused while expired containments were releasable: %v", err)
	}
	if newRecord == nil || newRecord.Status != StatusApplied {
		t.Fatalf("new reaction record = %+v", newRecord)
	}
	if released := evidence.count("ROLLBACK_VERIFIED"); released != MaxResponseRecords {
		t.Fatalf("evidence shows %d verified releases, want %d (silent prune?)", released, MaxResponseRecords)
	}
	for _, target := range blocked {
		if dispatcher.blockedIPs[target] {
			t.Fatalf("expired containment of %s was discarded without a kernel release", target)
		}
	}
	if !dispatcher.blockedIPs["203.0.113.9"] {
		t.Fatal("the new containment was not applied to the kernel")
	}
	engine.mu.RLock()
	retained := len(engine.responses)
	engine.mu.RUnlock()
	if retained != 1 {
		t.Fatalf("working set retains %d records, want 1: expired containments must be released, not pruned", retained)
	}
}

// TestResponseEngine_DegradedRecordsAreRetriedWithBackoff is verification finding R3:
// a DEGRADED record (failed kernel release) is retried with bounded backoff and leaves
// the working set only after a verified release.
func TestResponseEngine_DegradedRecordsAreRetriedWithBackoff(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	cfg.ActorBanTTL = time.Second
	cfg.EscalationEnabled = false
	evidence := newEvidenceRecorder()
	engine := NewResponseEngine(cfg, dispatcher, evidence.sink)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	const target = "192.0.2.7"

	if _, err := engine.ApplyResponse(ctx, now, "inc-r3", ActionContainIP, "IP", target, 90, "R3", "ev-r3"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	dispatcher.failNextAction = true
	if released, err := engine.RollbackExpired(ctx, now.Add(2*time.Second)); err != nil || len(released) != 0 {
		t.Fatalf("first release attempt: released=%d err=%v", len(released), err)
	}
	if active := engine.ActiveResponses(); len(active) != 1 || active[0].Status != StatusDegraded {
		t.Fatalf("degraded record not retained as active: %+v", active)
	}
	dispatcher.failNextAction = false

	// Before the backoff elapsed the guard must not hammer the kernel again.
	beforeRetry := now.Add(2*time.Second + time.Second)
	if released, err := engine.RollbackExpired(ctx, beforeRetry); err != nil || len(released) != 0 {
		t.Fatalf("degraded record was retried before its backoff elapsed: released=%d err=%v", len(released), err)
	}
	if active := engine.ActiveResponses(); len(active) != 1 || active[0].Status != StatusDegraded {
		t.Fatalf("degraded record changed state before the retry: %+v", active)
	}

	// Once due, the retry releases the containment and the record leaves the set.
	due := beforeRetry.Add(responseRollbackRetryDelay(1))
	released, err := engine.RollbackExpired(ctx, due)
	if err != nil || len(released) != 1 {
		t.Fatalf("retry after backoff: released=%d err=%v", len(released), err)
	}
	if released[0].Status != StatusRolledBack {
		t.Fatalf("retried record status = %s, want ROLLED_BACK", released[0].Status)
	}
	if dispatcher.blockedIPs[target] {
		t.Fatalf("the kernel still blocks %s after the verified retry", target)
	}
	if active := engine.ActiveResponses(); len(active) != 0 {
		t.Fatalf("degraded record did not leave the active set after release: %+v", active)
	}
	if evidence.count("ROLLBACK_RETRY") != 1 || evidence.count("ROLLBACK_VERIFIED") != 1 {
		t.Fatalf("retry evidence = retry:%d verified:%d, want 1/1",
			evidence.count("ROLLBACK_RETRY"), evidence.count("ROLLBACK_VERIFIED"))
	}
}

// TestResponseEngine_DegradedRetryBudgetIsBounded proves the R3 retry stays bounded: a
// permanently failing kernel release is attempted a finite number of times, then the
// record stays visible, blocking and operator-actionable instead of being forgotten.
func TestResponseEngine_DegradedRetryBudgetIsBounded(t *testing.T) {
	t.Parallel()
	dispatcher := newMockDispatcher()
	cfg := DefaultResponseConfig()
	cfg.ActorBanTTL = time.Second
	cfg.EscalationEnabled = false
	evidence := newEvidenceRecorder()
	engine := NewResponseEngine(cfg, dispatcher, evidence.sink)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	const target = "198.51.100.44"

	record, err := engine.ApplyResponse(ctx, now, "inc-r3b", ActionContainIP, "IP", target, 90, "R3", "ev-r3")
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	dispatcher.failNextAction = true
	attemptTime := now.Add(2 * time.Second)
	if _, err := engine.RollbackExpired(ctx, attemptTime); err != nil {
		t.Fatal(err)
	}
	for step := 0; step < maxResponseRollbackAttempts+2; step++ {
		attemptTime = attemptTime.Add(11 * time.Minute) // beyond the capped retry backoff
		if _, err := engine.RollbackExpired(ctx, attemptTime); err != nil {
			t.Fatal(err)
		}
	}
	engine.mu.RLock()
	stored, found := engine.responses[record.UUID]
	engine.mu.RUnlock()
	if !found {
		t.Fatal("the persistently degraded record was dropped from the working set")
	}
	if stored.RollbackAttempts != maxResponseRollbackAttempts {
		t.Fatalf("release attempts = %d, want the bounded budget %d", stored.RollbackAttempts, maxResponseRollbackAttempts)
	}
	if !stored.RollbackExhausted {
		t.Fatal("the exhausted retry budget was not marked")
	}
	if evidence.count("ROLLBACK_EXHAUSTED") != 1 {
		t.Fatalf("exhaustion evidence = %d, want exactly 1", evidence.count("ROLLBACK_EXHAUSTED"))
	}
	if active := engine.ActiveResponses(); len(active) != 1 {
		t.Fatalf("the uncertain kernel state is no longer visible as active: %d records", len(active))
	}
}

// TestResponseEngine_HistoryIsCountBounded is verification finding R2: even when more
// than maxResponseHistoryRecords violations occur inside the 24h lookback window, the
// escalation history must be capped by count, not only by age.
func TestResponseEngine_HistoryIsCountBounded(t *testing.T) {
	t.Parallel()
	engine := NewResponseEngine(DefaultResponseConfig(), nil, nil)
	now := time.Unix(1_800_000_000, 0).UTC()
	engine.mu.Lock()
	for index := 0; index < maxResponseHistoryRecords+5000; index++ {
		engine.history = append(engine.history, ResponseRecord{
			UUID: fmt.Sprintf("hist-%d", index), TargetID: "198.51.100.7", StartedAt: now,
		})
	}
	engine.mu.Unlock()
	if _, err := engine.RollbackExpired(context.Background(), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	engine.mu.RLock()
	length := len(engine.history)
	engine.mu.RUnlock()
	if length != maxResponseHistoryRecords {
		t.Fatalf("history length = %d, want the hard cap %d", length, maxResponseHistoryRecords)
	}
}

// TestResponseEngine_SequentialContainmentsDoNotLockOut is the FIND-027 regression: a host that
// contains and releases one target after another must not run into a permanent capacity wall once
// the number of completed responses exceeds MaxResponseRecords. RollbackExpired removes a verified
// rollback from the working set, so the 8193rd containment is applied as easily as the first.
func TestResponseEngine_SequentialContainmentsDoNotLockOut(t *testing.T) {
	t.Parallel()
	cfg := DefaultResponseConfig()
	cfg.EscalationEnabled = false
	engine := NewResponseEngine(cfg, nil, nil)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	const iterations = 9000 // deliberately above MaxResponseRecords (8192)

	for index := 0; index < iterations; index++ {
		target := fmt.Sprintf("10.%d.%d.%d", index/65536, (index/256)%256, index%256)
		if _, err := engine.ApplyResponse(
			ctx, now, fmt.Sprintf("inc-seq-%d", index), ActionContainIP, "IP", target, 90, "SEQUENTIAL", "evidence-seq",
		); err != nil {
			t.Fatalf("containment %d/%d was blocked by the response capacity: %v", index+1, iterations, err)
		}
		rolledBack, err := engine.RollbackExpired(ctx, now.Add(DefaultResponseTTL+time.Second))
		if err != nil {
			t.Fatalf("rollback %d/%d failed: %v", index+1, iterations, err)
		}
		if len(rolledBack) != 1 {
			t.Fatalf("rollback %d/%d released %d records, want 1", index+1, iterations, len(rolledBack))
		}
	}

	engine.mu.RLock()
	retained := len(engine.responses)
	engine.mu.RUnlock()
	if retained != 0 {
		t.Fatalf("completed responses are still retained in the working set: %d", retained)
	}
	if active := engine.ActiveResponses(); len(active) != 0 {
		t.Fatalf("active responses after the rollbacks = %d, want 0", len(active))
	}
}

// TestResponseEngine_ActiveCapacityLimitIsStillEnforced proves the fix does not remove the safety
// ceiling: the hard limit keeps applying to *active* containments (FIND-027), and the capacity is
// released again after their TTL elapsed.
func TestResponseEngine_ActiveCapacityLimitIsStillEnforced(t *testing.T) {
	t.Parallel()
	cfg := DefaultResponseConfig()
	cfg.ActorBanTTL = 48 * time.Hour
	cfg.EscalationEnabled = false // the capacity ceiling is independent of escalation
	engine := NewResponseEngine(cfg, nil, nil)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()

	for index := 0; index < MaxResponseRecords; index++ {
		target := fmt.Sprintf("10.%d.%d.%d", index/65536, (index/256)%256, index%256)
		if _, err := engine.ApplyResponse(
			ctx, now, fmt.Sprintf("inc-cap-%d", index), ActionContainIP, "IP", target, 90, "CAPACITY", "evidence-cap",
		); err != nil {
			t.Fatalf("active containment %d/%d was refused below the hard limit: %v", index+1, MaxResponseRecords, err)
		}
	}
	rejected, err := engine.ApplyResponse(
		ctx, now, "inc-cap-overflow", ActionContainIP, "IP", "10.255.255.255", 90, "CAPACITY", "evidence-cap",
	)
	if err == nil {
		t.Fatalf("the active capacity limit was not enforced, got record %+v", rejected)
	}
	var storageErr *ResponseStorageException
	if !errors.As(err, &storageErr) {
		t.Fatalf("expected ResponseStorageException at the active limit, got %T: %v", err, err)
	}

	rolledBack, err := engine.RollbackExpired(ctx, now.Add(49*time.Hour))
	if err != nil {
		t.Fatalf("rollback of the expired hard-limit set failed: %v", err)
	}
	if len(rolledBack) != MaxResponseRecords {
		t.Fatalf("released %d records after expiry, want %d", len(rolledBack), MaxResponseRecords)
	}
	if _, err := engine.ApplyResponse(
		ctx, now.Add(50*time.Hour), "inc-cap-released", ActionContainIP, "IP", "10.255.255.255", 90, "CAPACITY", "evidence-cap",
	); err != nil {
		t.Fatalf("capacity was not released after the active responses expired: %v", err)
	}
}
