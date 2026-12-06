package updater

import (
	"errors"
	"fmt"
	"time"
)

var (
	// ErrHealthConfig reports invalid health-gate configuration.
	ErrHealthConfig = errors.New("updater: invalid health gate configuration")
	// ErrHealthPoller reports a nil/unsupported poller configuration.
	ErrHealthPoller = errors.New("updater: invalid health status poller")
)

// Health window and polling contract from docs/UPDATER.md: the watchdog window
// is 45-60 seconds, polled at most every 5 seconds, and success requires at
// least two consecutive all-green polls.
const (
	MinHealthWindow       = 45 * time.Second
	MaxHealthWindow       = 60 * time.Second
	MaxHealthPollInterval = 5 * time.Second
	MinConsecutiveGreen   = 2
)

// StatusSnapshot is the health view of a freshly activated release slot. All
// four conditions must hold for the slot to be considered healthy.
type StatusSnapshot struct {
	Enforce              bool
	KernelPolicyVerified bool
	XDRDegraded          bool
	L7Healthy            bool
}

// Healthy reports whether all post-swap health conditions hold.
func (snapshot StatusSnapshot) Healthy() bool {
	return snapshot.Enforce && snapshot.KernelPolicyVerified && !snapshot.XDRDegraded && snapshot.L7Healthy
}

// String describes the snapshot for reports without leaking secrets.
func (snapshot StatusSnapshot) String() string {
	return fmt.Sprintf("enforce=%t kernel_policy_verified=%t xdr_degraded=%t l7_healthy=%t",
		snapshot.Enforce, snapshot.KernelPolicyVerified, snapshot.XDRDegraded, snapshot.L7Healthy)
}

// StatusPoller fetches one status snapshot. A non-nil error is treated as "not
// healthy" and reset the consecutive-green counter; it never fails open.
type StatusPoller func() (StatusSnapshot, error)

// Clock abstracts time for deterministic health-gate tests. Sleep must advance
// Now by at least the requested duration (the real clock does; fake clocks
// used in tests advance synchronously).
type Clock interface {
	Now() time.Time
	Sleep(duration time.Duration)
}

// RealClock is the production Clock implementation.
type RealClock struct{}

// Now returns the current wall-clock time.
func (RealClock) Now() time.Time { return time.Now() }

// Sleep blocks for the requested duration.
func (RealClock) Sleep(duration time.Duration) { time.Sleep(duration) }

// HealthDecision is the fail-closed result of the post-swap health gate.
type HealthDecision string

const (
	// HealthDecisionProceed means the required consecutive green polls were
	// observed inside the window.
	HealthDecisionProceed HealthDecision = "proceed"
	// HealthDecisionRollback means the new slot must be rolled back: the
	// window expired, a poll failed or health never became stable.
	HealthDecisionRollback HealthDecision = "rollback"
)

// HealthOptions configures the health gate. Zero values are replaced by the
// production defaults; the final values are validated against the documented
// window/poll contract.
type HealthOptions struct {
	Window              time.Duration
	PollInterval        time.Duration
	MinConsecutiveGreen int
	Clock               Clock
}

// DefaultHealthOptions returns the production watchdog configuration.
func DefaultHealthOptions() HealthOptions {
	return HealthOptions{
		Window:              60 * time.Second,
		PollInterval:        2 * time.Second,
		MinConsecutiveGreen: MinConsecutiveGreen,
		Clock:               RealClock{},
	}
}

func (options HealthOptions) normalized() (HealthOptions, error) {
	if options.Window == 0 {
		options.Window = MaxHealthWindow
	}
	if options.PollInterval == 0 {
		options.PollInterval = 2 * time.Second
	}
	if options.MinConsecutiveGreen == 0 {
		options.MinConsecutiveGreen = MinConsecutiveGreen
	}
	if options.Clock == nil {
		options.Clock = RealClock{}
	}
	if options.Window < MinHealthWindow || options.Window > MaxHealthWindow {
		return HealthOptions{}, fmt.Errorf("%w: window %s outside %s..%s", ErrHealthConfig, options.Window, MinHealthWindow, MaxHealthWindow)
	}
	if options.PollInterval <= 0 || options.PollInterval > MaxHealthPollInterval {
		return HealthOptions{}, fmt.Errorf("%w: poll interval %s outside 0..%s", ErrHealthConfig, options.PollInterval, MaxHealthPollInterval)
	}
	if options.MinConsecutiveGreen < MinConsecutiveGreen {
		return HealthOptions{}, fmt.Errorf("%w: at least %d consecutive green polls required", ErrHealthConfig, MinConsecutiveGreen)
	}
	if options.PollInterval > options.Window {
		return HealthOptions{}, fmt.Errorf("%w: poll interval exceeds the health window", ErrHealthConfig)
	}
	return options, nil
}

// HealthReport is the structured result of EvaluateHealthGate. It carries the
// decision, the human-readable reason, poll statistics and timestamps, and is
// safe to log (no secrets are included).
type HealthReport struct {
	Decision            HealthDecision
	Reason              string
	StartedAt           time.Time
	Deadline            time.Time
	FinishedAt          time.Time
	Polls               int
	MaxConsecutiveGreen int
	LastError           string
	LastSnapshot        *StatusSnapshot
}

// EvaluateHealthGate polls the freshly activated release until either
// MinConsecutiveGreen consecutive healthy snapshots are observed inside the
// window (proceed) or the window expires / polling fails (rollback). The gate
// never fails open: any configuration or runtime problem yields a rollback
// decision, a nil poller is a configuration error.
func EvaluateHealthGate(poller StatusPoller, options HealthOptions) (HealthReport, error) {
	resolved, err := options.normalized()
	if err != nil {
		return HealthReport{}, err
	}
	if poller == nil {
		return HealthReport{}, fmt.Errorf("%w: poller is nil", ErrHealthPoller)
	}
	clock := resolved.Clock
	started := clock.Now()
	report := HealthReport{
		Decision:  HealthDecisionRollback,
		StartedAt: started,
		Deadline:  started.Add(resolved.Window),
	}
	greenStreak := 0
	lastWake := started
	for {
		now := clock.Now()
		if !now.Before(report.Deadline) {
			report.FinishedAt = now
			report.Reason = "health window expired"
			return report, nil
		}
		snapshot, pollErr := poller()
		report.Polls++
		if pollErr != nil {
			greenStreak = 0
			report.LastError = pollErr.Error()
			report.LastSnapshot = nil
		} else {
			captured := snapshot
			report.LastSnapshot = &captured
			if snapshot.Healthy() {
				greenStreak++
				if greenStreak > report.MaxConsecutiveGreen {
					report.MaxConsecutiveGreen = greenStreak
				}
				if greenStreak >= resolved.MinConsecutiveGreen {
					report.Decision = HealthDecisionProceed
					report.FinishedAt = clock.Now()
					report.Reason = fmt.Sprintf("%d consecutive healthy polls observed", greenStreak)
					return report, nil
				}
			} else {
				greenStreak = 0
				report.LastError = "health conditions not satisfied: " + snapshot.String()
			}
		}
		now = clock.Now()
		if !now.Before(report.Deadline) {
			report.FinishedAt = now
			report.Reason = "health window expired"
			return report, nil
		}
		sleep := resolved.PollInterval
		if remaining := report.Deadline.Sub(now); sleep > remaining {
			sleep = remaining
		}
		if sleep > 0 {
			clock.Sleep(sleep)
			if !clock.Now().After(lastWake) {
				return HealthReport{}, fmt.Errorf("%w: clock did not advance after Sleep", ErrHealthConfig)
			}
			lastWake = clock.Now()
		}
	}
}
