// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// AP4 (2026-12-09): bounded, observation-only watchdog for l7.inline_upstream.
// It never restarts an upstream, a web server or the edge.

// Inline-upstream watchdog bounds.
//
// The watchdog exists to tell the operator that the configured origin stopped
// accepting connections while the inline edge still serves its socket. It is
// deliberately observation-only: it never restarts the web server, the upstream or
// the edge itself, and it never changes a routing or policy decision. Two consecutive
// failures are required before the upstream is reported down, and one success clears
// the verdict again; that hysteresis keeps a single dropped SYN during a web-server
// reload from raising a critical alert.
const (
	l7InlineUpstreamProbeInterval = 10 * time.Second
	l7InlineUpstreamProbeTimeout  = 1500 * time.Millisecond
	l7InlineUpstreamFailureLimit  = 2
	// The event vocabulary is a wire contract: dashboards and alert rules match these
	// kinds, so they must not be renamed and must fire at most once per transition.
	l7InlineUpstreamDownEvent      = "l7.inline_upstream_down"
	l7InlineUpstreamRecoveredEvent = "l7.inline_upstream_recovered"
)

// Sanitized probe outcomes. Only these literals may reach the status and the event
// log: a raw dial error carries the upstream address (and, for a Unix socket, a
// filesystem path), which must not be published.
const (
	l7InlineUpstreamErrNotProbed  = "upstream health probe has not completed yet"
	l7InlineUpstreamErrTimeout    = "upstream probe timed out"
	l7InlineUpstreamErrRefused    = "upstream connection refused"
	l7InlineUpstreamErrMissing    = "upstream socket does not exist"
	l7InlineUpstreamErrPermission = "upstream access denied"
	l7InlineUpstreamErrReset      = "upstream connection reset"
	l7InlineUpstreamErrGeneric    = "upstream probe failed"
)

// l7InlineUpstreamHealth is the watchdog's evidence about l7.inline_upstream. It is
// guarded by L7EdgeService.upstreamMu.
type l7InlineUpstreamHealth struct {
	// healthy is false before the first probe outcome and because health has not been
	// established; lastError says "not probed yet" in that phase so the status never
	// reads as a failure without a cause.
	healthy bool
	// failures counts consecutive failed probes; it is reset by one success.
	failures int
	// down is the hysteresis verdict: it flips only after the failure limit and is
	// what the event dedupe is keyed on, so a third failure cannot repeat the
	// critical event and a success while healthy cannot emit a recovery.
	down bool
	// firstFailure is the first failed probe of the current outage and becomes
	// downSince when the verdict flips.
	firstFailure time.Time
	downSince    *time.Time
	lastError    string
}

// startInlineUpstreamWatchdog launches the one goroutine that observes
// l7.inline_upstream. It is bounded in every dimension: one goroutine, one dial at a
// time, a fixed interval and a per-probe timeout, and it exits when the service is
// shut down. It never restarts anything: recovery is reported when the origin answers
// again, not when this process intervenes.
func (s *L7EdgeService) startInlineUpstreamWatchdog() {
	interval, timeout := s.upstreamProbeBounds()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.watchdogMu.Lock()
	if s.watchdogDone != nil {
		// Start is already guarded by the started CAS; this second guard keeps a
		// second watch loop from being created if the method is ever called directly.
		s.watchdogMu.Unlock()
		cancel()
		return
	}
	s.watchdogCancel = cancel
	s.watchdogDone = done
	s.watchdogMu.Unlock()

	go func() {
		defer close(done)
		// Probe immediately: waiting a full interval would report an unproven state
		// for the first ten seconds after a boot with a dead origin.
		s.runInlineUpstreamProbe(ctx, timeout)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runInlineUpstreamProbe(ctx, timeout)
			}
		}
	}()
}

// upstreamProbeBounds returns the interval and per-probe timeout, with the package
// bounds as defaults.
func (s *L7EdgeService) upstreamProbeBounds() (time.Duration, time.Duration) {
	interval := s.probeInterval
	if interval <= 0 {
		interval = l7InlineUpstreamProbeInterval
	}
	timeout := s.probeTimeout
	if timeout <= 0 {
		timeout = l7InlineUpstreamProbeTimeout
	}
	return interval, timeout
}

// runInlineUpstreamProbe performs one bounded probe and records the outcome. A probe
// interrupted by shutdown is not recorded: a cancelled dial is not evidence that the
// origin is down.
func (s *L7EdgeService) runInlineUpstreamProbe(parent context.Context, timeout time.Duration) {
	probeCtx, cancel := context.WithTimeout(parent, timeout)
	err := s.probeInlineUpstream(probeCtx)
	cancel()
	if parent.Err() != nil {
		return
	}
	s.observeInlineUpstreamProbe(err, time.Now().UTC())
}

// probeInlineUpstream is the production health check: a TCP dial to the loopback
// origin or a Unix-socket dial, whichever l7.inline_upstream names. A successful
// connect is the evidence the proxied path needs; it sends no HTTP request, no bytes
// and never touches the upstream application.
func (s *L7EdgeService) probeInlineUpstream(ctx context.Context) error {
	if s.probeUpstream != nil {
		return s.probeUpstream(ctx)
	}
	if s.upstreamNetwork == "" || s.upstreamAddress == "" {
		return errors.New("l7 inline upstream is not configured")
	}
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, s.upstreamNetwork, s.upstreamAddress)
	if err != nil {
		return err
	}
	return conn.Close()
}

// observeInlineUpstreamProbe records one probe outcome and applies the hysteresis.
//
// It is separated from the dial so the state machine is executable without a socket
// and without waiting: the watchdog calls it with the real outcome and time.Now, the
// tests call it with a synthetic error and a synthetic instant.
//
// Transitions:
//   - a success clears the failure streak, reports the upstream healthy and resets
//     last_error and down_since; if the upstream had been reported down, exactly one
//     l7.inline_upstream_recovered event is emitted;
//   - a failure only changes the verdict after l7InlineUpstreamFailureLimit
//     consecutive failures; a previously healthy verdict is kept and no event fires
//     before that, so one dropped connection is not an outage;
//   - the down transition emits exactly one l7.inline_upstream_down event; further
//     failures while down update last_error but never repeat the event.
func (s *L7EdgeService) observeInlineUpstreamProbe(err error, now time.Time) {
	now = now.UTC()
	var eventSeverity, eventKind, eventMessage string
	s.upstreamMu.Lock()
	health := &s.upstreamHealth
	if err == nil {
		recovered := health.down
		failedProbes := health.failures
		health.healthy = true
		health.failures = 0
		health.down = false
		health.firstFailure = time.Time{}
		health.downSince = nil
		health.lastError = ""
		if recovered {
			eventSeverity = "info"
			eventKind = l7InlineUpstreamRecoveredEvent
			eventMessage = fmt.Sprintf("L7 inline upstream accepted a health probe again after %d failed probe(s)", failedProbes)
		}
	} else {
		health.failures++
		health.lastError = sanitizeInlineUpstreamProbeError(err)
		if health.firstFailure.IsZero() {
			health.firstFailure = now
		}
		if !health.down && health.failures >= l7InlineUpstreamFailureLimit {
			since := health.firstFailure
			if since.IsZero() {
				since = now
			}
			since = since.UTC()
			health.down = true
			health.healthy = false
			health.downSince = &since
			eventSeverity = "critical"
			eventKind = l7InlineUpstreamDownEvent
			eventMessage = fmt.Sprintf("L7 inline upstream failed %d consecutive health probe(s): %s", health.failures, health.lastError)
		}
	}
	s.upstreamMu.Unlock()

	s.publishInlineUpstreamStatus()
	if eventKind != "" {
		s.emitInlineUpstreamEvent(eventSeverity, eventKind, eventMessage)
	}
}

// publishInlineUpstreamStatus writes the watchdog observation into the shared L7
// status. It updates only the three upstream fields, so a probe result can never
// overwrite the listener's health, its counters or the attachment verdict.
func (s *L7EdgeService) publishInlineUpstreamStatus() {
	if s.state == nil {
		return
	}
	s.upstreamMu.Lock()
	healthy := s.upstreamHealth.healthy
	lastErr := s.upstreamHealth.lastError
	var downSince *time.Time
	if s.upstreamHealth.downSince != nil {
		since := *s.upstreamHealth.downSince
		downSince = &since
	}
	s.upstreamMu.Unlock()
	s.state.UpdateL7Status(func(status *state.L7Status) {
		status.InlineUpstreamHealthy = healthy
		status.InlineUpstreamLastError = lastErr
		status.InlineUpstreamDownSince = downSince
	})
}

// emitInlineUpstreamEvent records one upstream transition in the event cache, which is
// what /api/v1/status and the SSE stream serve. The message is built from sanitized
// probe outcomes only and carries no address.
func (s *L7EdgeService) emitInlineUpstreamEvent(severity, kind, message string) {
	if s.state == nil {
		return
	}
	s.state.AddEvent(state.Event{Severity: severity, Kind: kind, Source: "l7", Message: message})
}

// stopInlineUpstreamWatchdog cancels the watch loop and waits for its exit, bounded by
// the caller's shutdown deadline. The loop's longest step is one probe timeout.
func (s *L7EdgeService) stopInlineUpstreamWatchdog(ctx context.Context) {
	if s == nil {
		return
	}
	s.watchdogMu.Lock()
	cancel := s.watchdogCancel
	done := s.watchdogDone
	s.watchdogCancel, s.watchdogDone = nil, nil
	s.watchdogMu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// sanitizeInlineUpstreamProbeError maps a raw dial error to one bounded, address-free
// class. The result is published and written into an event, so the raw error text -
// which contains the upstream host:port or the Unix-socket path - must never pass
// through.
func sanitizeInlineUpstreamProbeError(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return l7InlineUpstreamErrTimeout
	}
	if errors.Is(err, os.ErrNotExist) {
		return l7InlineUpstreamErrMissing
	}
	if errors.Is(err, os.ErrPermission) {
		return l7InlineUpstreamErrPermission
	}
	lowered := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lowered, "timeout"), strings.Contains(lowered, "timed out"):
		return l7InlineUpstreamErrTimeout
	case strings.Contains(lowered, "connection refused"):
		return l7InlineUpstreamErrRefused
	case strings.Contains(lowered, "no such file or directory"):
		return l7InlineUpstreamErrMissing
	case strings.Contains(lowered, "permission denied"):
		return l7InlineUpstreamErrPermission
	case strings.Contains(lowered, "connection reset"):
		return l7InlineUpstreamErrReset
	default:
		return l7InlineUpstreamErrGeneric
	}
}
