package updater

import (
	"errors"
	"testing"
	"time"
)

// fakeClock is a deterministic, synchronously advancing clock for health tests.
type fakeClock struct {
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)}
}

func (clock *fakeClock) Now() time.Time { return clock.now }

func (clock *fakeClock) Sleep(duration time.Duration) { clock.now = clock.now.Add(duration) }

// stuckClock never advances, violating the Clock contract.
type stuckClock struct {
	now time.Time
}

func (clock *stuckClock) Now() time.Time { return clock.now }

func (clock *stuckClock) Sleep(time.Duration) {}

type pollStep struct {
	snapshot StatusSnapshot
	err      error
}

func healthySnapshot() StatusSnapshot {
	return StatusSnapshot{Enforce: true, KernelPolicyVerified: true, XDRDegraded: false, L7Healthy: true}
}

func degradedSnapshot() StatusSnapshot {
	return StatusSnapshot{Enforce: false, KernelPolicyVerified: true, XDRDegraded: true, L7Healthy: false}
}

// scriptedPoller cycles through the scripted steps (a single step repeats).
func scriptedPoller(steps []pollStep) StatusPoller {
	index := 0
	return func() (StatusSnapshot, error) {
		step := steps[index%len(steps)]
		index++
		return step.snapshot, step.err
	}
}

func defaultTestHealthOptions(clock Clock) HealthOptions {
	return HealthOptions{
		Window:              60 * time.Second,
		PollInterval:        2 * time.Second,
		MinConsecutiveGreen: MinConsecutiveGreen,
		Clock:               clock,
	}
}

func TestHealthGateProceedsAfterTwoGreenPolls(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	poller := scriptedPoller([]pollStep{{snapshot: healthySnapshot()}})
	report, err := EvaluateHealthGate(poller, defaultTestHealthOptions(clock))
	if err != nil {
		t.Fatalf("EvaluateHealthGate: %v", err)
	}
	if report.Decision != HealthDecisionProceed {
		t.Fatalf("decision: got %q, want proceed", report.Decision)
	}
	if report.Polls != 2 {
		t.Fatalf("polls: got %d, want 2", report.Polls)
	}
	if report.MaxConsecutiveGreen != 2 {
		t.Fatalf("max green streak: %d", report.MaxConsecutiveGreen)
	}
	if !report.FinishedAt.Before(report.Deadline) && !report.FinishedAt.Equal(report.Deadline) {
		t.Fatalf("finished after deadline: %+v", report)
	}
	if report.StartedAt.IsZero() || report.FinishedAt.IsZero() {
		t.Fatalf("timestamps missing: %+v", report)
	}
}

func TestHealthGateRecoversFromTransientUnhealthy(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	poller := scriptedPoller([]pollStep{
		{snapshot: degradedSnapshot()},
		{snapshot: healthySnapshot()},
		{snapshot: healthySnapshot()},
	})
	report, err := EvaluateHealthGate(poller, defaultTestHealthOptions(clock))
	if err != nil {
		t.Fatalf("EvaluateHealthGate: %v", err)
	}
	if report.Decision != HealthDecisionProceed || report.Polls != 3 {
		t.Fatalf("report: %+v", report)
	}
}

func TestHealthGateRecoversFromTransientPollError(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	poller := scriptedPoller([]pollStep{
		{err: errors.New("status endpoint unavailable")},
		{snapshot: healthySnapshot()},
		{snapshot: healthySnapshot()},
	})
	report, err := EvaluateHealthGate(poller, defaultTestHealthOptions(clock))
	if err != nil {
		t.Fatalf("EvaluateHealthGate: %v", err)
	}
	if report.Decision != HealthDecisionProceed {
		t.Fatalf("decision: got %q", report.Decision)
	}
	if report.LastError == "" {
		t.Fatal("transient poll error must be recorded")
	}
}

func TestHealthGateRollsBackOnPersistentDegraded(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	poller := scriptedPoller([]pollStep{
		{snapshot: degradedSnapshot()},
		{snapshot: healthySnapshot()},
	})
	report, err := EvaluateHealthGate(poller, defaultTestHealthOptions(clock))
	if err != nil {
		t.Fatalf("EvaluateHealthGate: %v", err)
	}
	if report.Decision != HealthDecisionRollback {
		t.Fatalf("decision: got %q, want rollback", report.Decision)
	}
	if !report.FinishedAt.After(report.StartedAt) {
		t.Fatalf("rollback timestamps: %+v", report)
	}
	if report.Polls < 3 {
		t.Fatalf("expected multiple polls before rollback, got %d", report.Polls)
	}
}

func TestHealthGateRollsBackOnPersistentPollErrors(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	poller := scriptedPoller([]pollStep{{err: errors.New("connection refused")}})
	report, err := EvaluateHealthGate(poller, defaultTestHealthOptions(clock))
	if err != nil {
		t.Fatalf("EvaluateHealthGate: %v", err)
	}
	if report.Decision != HealthDecisionRollback {
		t.Fatalf("decision: got %q, want rollback", report.Decision)
	}
	if report.LastError == "" {
		t.Fatal("last poll error must be recorded")
	}
}

func TestHealthGateNeverProceedsOnSingleGreenPoll(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	poller := scriptedPoller([]pollStep{
		{snapshot: healthySnapshot()},
		{snapshot: degradedSnapshot()},
	})
	report, err := EvaluateHealthGate(poller, defaultTestHealthOptions(clock))
	if err != nil {
		t.Fatalf("EvaluateHealthGate: %v", err)
	}
	if report.Decision != HealthDecisionRollback {
		t.Fatalf("single green poll must not proceed: %+v", report)
	}
}

func TestHealthGateRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()
	cases := []HealthOptions{
		{Window: 10 * time.Second, PollInterval: 2 * time.Second, MinConsecutiveGreen: 2, Clock: newFakeClock()},
		{Window: 61 * time.Second, PollInterval: 2 * time.Second, MinConsecutiveGreen: 2, Clock: newFakeClock()},
		{Window: 60 * time.Second, PollInterval: 6 * time.Second, MinConsecutiveGreen: 2, Clock: newFakeClock()},
		{Window: 60 * time.Second, PollInterval: 2 * time.Second, MinConsecutiveGreen: 1, Clock: newFakeClock()},
	}
	for index, options := range cases {
		if _, err := EvaluateHealthGate(scriptedPoller([]pollStep{{snapshot: healthySnapshot()}}), options); !errors.Is(err, ErrHealthConfig) {
			t.Fatalf("case %d: got %v, want ErrHealthConfig", index, err)
		}
	}
}

func TestHealthGateRequiresPoller(t *testing.T) {
	t.Parallel()
	if _, err := EvaluateHealthGate(nil, defaultTestHealthOptions(newFakeClock())); !errors.Is(err, ErrHealthPoller) {
		t.Fatalf("nil poller: got %v, want ErrHealthPoller", err)
	}
}

func TestHealthGateRejectsNonAdvancingClock(t *testing.T) {
	t.Parallel()
	clock := &stuckClock{now: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)}
	poller := scriptedPoller([]pollStep{
		{snapshot: degradedSnapshot()},
		{snapshot: healthySnapshot()},
	})
	if _, err := EvaluateHealthGate(poller, defaultTestHealthOptions(clock)); !errors.Is(err, ErrHealthConfig) {
		t.Fatalf("stuck clock: got %v, want ErrHealthConfig", err)
	}
}
