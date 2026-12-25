// STATUS: DIAMANT VGT SUPREME
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the inline-upstream watchdog (AP 4, GeDefense 6.4.2).
//
// The watchdog's value is the transition contract, not the dial: one failed probe is
// not an outage, two consecutive failures are, and recovery is reported exactly once.
// The probes are driven through observeInlineUpstreamProbe with a synthetic error and
// a synthetic instant, so the full state machine is exercised in microseconds instead
// of waiting for the ten-second production interval.

func newL7UpstreamWatchdogFixture(t *testing.T) (*L7EdgeService, *State) {
	t.Helper()
	cfg := l7TestConfig()
	cfg.InlineEnabled = true
	cfg.InlineSocket = "/run/vgt-gedefense-l7/edge.sock"
	cfg.InlineUpstream = "http://127.0.0.1:8080"
	state := NewState("test", Config{L7: cfg, XDR: defaultConfig().XDR, Release: defaultConfig().Release})
	service := newL7EdgeServiceForTest(cfg, state)
	service.SetUpstreamTargetForTest("tcp", "127.0.0.1:8080")
	return service, state
}

// l7UpstreamWatchdogEvents returns the events of one kind in the order the API serves
// them (newest first), so a test counts transitions rather than implementation detail.
func l7UpstreamWatchdogEvents(state *State, kind string) []Event {
	var events []Event
	for _, event := range state.Snapshot().Events {
		if event.Kind == kind {
			events = append(events, event)
		}
	}
	return events
}

func TestL7InlineUpstreamWatchdogHysteresisAndDedupe(t *testing.T) {
	t.Parallel()
	service, state := newL7UpstreamWatchdogFixture(t)
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	refused := errors.New("dial tcp 127.0.0.1:8080: connect: connection refused")
	firstFailure := base.Add(10 * time.Second)
	secondFailure := base.Add(20 * time.Second)

	// A successful probe establishes the verdict and emits nothing.
	service.ObserveInlineUpstreamProbeForTest(nil, base)
	status := state.L7Status()
	if !status.InlineUpstreamHealthy {
		t.Fatalf("a successful probe did not report the upstream healthy: %#v", status)
	}
	if status.InlineUpstreamLastError != "" || status.InlineUpstreamDownSince != nil {
		t.Fatalf("a successful probe left failure diagnostics behind: %#v", status)
	}
	if got := len(l7UpstreamWatchdogEvents(state, l7InlineUpstreamDownEvent)); got != 0 {
		t.Fatalf("a healthy probe emitted %d down event(s)", got)
	}

	// One failure is not an outage: the healthy verdict survives and no event fires.
	// The sanitized last error is published immediately, so a flapping origin is
	// visible before the hysteresis confirms it.
	service.ObserveInlineUpstreamProbeForTest(refused, firstFailure)
	status = state.L7Status()
	if !status.InlineUpstreamHealthy {
		t.Fatalf("one failed probe declared an outage without the hysteresis: %#v", status)
	}
	if status.InlineUpstreamLastError != l7InlineUpstreamErrRefused {
		t.Fatalf("last error after one failure = %q, want %q", status.InlineUpstreamLastError, l7InlineUpstreamErrRefused)
	}
	if status.InlineUpstreamDownSince != nil {
		t.Fatalf("down_since was set before the failure limit: %#v", status)
	}
	if got := len(l7UpstreamWatchdogEvents(state, l7InlineUpstreamDownEvent)); got != 0 {
		t.Fatalf("one failed probe emitted %d down event(s)", got)
	}

	// The second consecutive failure flips the verdict, records down_since at the
	// first failure of the streak and emits exactly one critical event.
	service.ObserveInlineUpstreamProbeForTest(refused, secondFailure)
	status = state.L7Status()
	if status.InlineUpstreamHealthy {
		t.Fatalf("two consecutive failures did not report the upstream unhealthy: %#v", status)
	}
	if status.InlineUpstreamDownSince == nil || !status.InlineUpstreamDownSince.Equal(firstFailure) {
		t.Fatalf("down_since = %v, want the first failed probe %v", status.InlineUpstreamDownSince, firstFailure)
	}
	down := l7UpstreamWatchdogEvents(state, l7InlineUpstreamDownEvent)
	if len(down) != 1 {
		t.Fatalf("down events = %d, want exactly one", len(down))
	}
	if down[0].Severity != "critical" || down[0].Source != "l7" || down[0].Message == "" {
		t.Fatalf("down event is not a well-formed critical l7 event: %#v", down[0])
	}
	// The event and the status must never carry the raw upstream address.
	for _, forbidden := range []string{"127.0.0.1", ":8080"} {
		if strings.Contains(down[0].Message, forbidden) {
			t.Fatalf("down event leaks the upstream address %q: %q", forbidden, down[0].Message)
		}
	}
	if strings.Contains(status.InlineUpstreamLastError, "127.0.0.1") || strings.Contains(status.InlineUpstreamLastError, ":8080") {
		t.Fatalf("status last error leaks the upstream address: %q", status.InlineUpstreamLastError)
	}

	// Further failures while down keep the same verdict, the same down_since and do
	// not repeat the critical event.
	service.ObserveInlineUpstreamProbeForTest(refused, secondFailure.Add(10*time.Second))
	status = state.L7Status()
	if status.InlineUpstreamHealthy || status.InlineUpstreamDownSince == nil || !status.InlineUpstreamDownSince.Equal(firstFailure) {
		t.Fatalf("repeated failure changed the down verdict: %#v", status)
	}
	if got := len(l7UpstreamWatchdogEvents(state, l7InlineUpstreamDownEvent)); got != 1 {
		t.Fatalf("repeated failure repeated the down event: %d events", got)
	}

	// Recovery clears the verdict and the diagnostics and emits exactly one info event.
	service.ObserveInlineUpstreamProbeForTest(nil, secondFailure.Add(20*time.Second))
	status = state.L7Status()
	if !status.InlineUpstreamHealthy || status.InlineUpstreamDownSince != nil || status.InlineUpstreamLastError != "" {
		t.Fatalf("recovery did not reset the upstream verdict: %#v", status)
	}
	recovered := l7UpstreamWatchdogEvents(state, l7InlineUpstreamRecoveredEvent)
	if len(recovered) != 1 {
		t.Fatalf("recovered events = %d, want exactly one", len(recovered))
	}
	if recovered[0].Severity != "info" || recovered[0].Source != "l7" || recovered[0].Message == "" {
		t.Fatalf("recovered event is not a well-formed info l7 event: %#v", recovered[0])
	}
	if got := len(l7UpstreamWatchdogEvents(state, l7InlineUpstreamDownEvent)); got != 1 {
		t.Fatalf("recovery changed the down event count: %d", got)
	}

	// A second success is not a second recovery.
	service.ObserveInlineUpstreamProbeForTest(nil, secondFailure.Add(30*time.Second))
	if got := len(l7UpstreamWatchdogEvents(state, l7InlineUpstreamRecoveredEvent)); got != 1 {
		t.Fatalf("a repeated success repeated the recovery event: %d", got)
	}

	// A new outage is a new transition and must emit its own event after the
	// hysteresis again.
	outageStart := secondFailure.Add(40 * time.Second)
	service.ObserveInlineUpstreamProbeForTest(refused, outageStart)
	service.ObserveInlineUpstreamProbeForTest(refused, outageStart.Add(10*time.Second))
	if got := len(l7UpstreamWatchdogEvents(state, l7InlineUpstreamDownEvent)); got != 2 {
		t.Fatalf("a second outage did not emit its own down event: %d", got)
	}
	status = state.L7Status()
	if status.InlineUpstreamDownSince == nil || !status.InlineUpstreamDownSince.Equal(outageStart) {
		t.Fatalf("second outage down_since = %v, want %v", status.InlineUpstreamDownSince, outageStart)
	}
}

func TestL7InlineUpstreamProbeErrorIsSanitized(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		err       error
		want      string
		forbidden []string
	}{
		{
			name:      "refused loopback address",
			err:       errors.New("dial tcp 127.0.0.1:8080: connect: connection refused"),
			want:      l7InlineUpstreamErrRefused,
			forbidden: []string{"127.0.0.1", "8080"},
		},
		{
			name:      "missing unix socket path",
			err:       errors.New("dial unix /run/vgt-gedefense-l7/upstream.sock: connect: no such file or directory"),
			want:      l7InlineUpstreamErrMissing,
			forbidden: []string{"/run/vgt-gedefense-l7", "upstream.sock"},
		},
		{
			name:      "unix socket permission denied",
			err:       errors.New("dial unix /run/vgt-gedefense-l7/upstream.sock: connect: permission denied"),
			want:      l7InlineUpstreamErrPermission,
			forbidden: []string{"/run/vgt-gedefense-l7"},
		},
		{
			name:      "connection reset",
			err:       errors.New("read tcp 127.0.0.1:8080: connection reset by peer"),
			want:      l7InlineUpstreamErrReset,
			forbidden: []string{"127.0.0.1"},
		},
		{
			name: "context deadline",
			err:  context.DeadlineExceeded,
			want: l7InlineUpstreamErrTimeout,
		},
		{
			name:      "dial text timeout",
			err:       errors.New("dial tcp 127.0.0.1:8080: i/o timeout"),
			want:      l7InlineUpstreamErrTimeout,
			forbidden: []string{"127.0.0.1"},
		},
		{
			name:      "unknown failure stays generic",
			err:       errors.New("secret-token-abcdef rejected"),
			want:      l7InlineUpstreamErrGeneric,
			forbidden: []string{"secret-token-abcdef"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := sanitizeInlineUpstreamProbeError(tc.err)
			if got != tc.want {
				t.Fatalf("sanitize(%v) = %q, want %q", tc.err, got, tc.want)
			}
			for _, needle := range tc.forbidden {
				if strings.Contains(got, needle) {
					t.Fatalf("sanitized error %q still contains %q", got, needle)
				}
			}
			if len(got) > 120 {
				t.Fatalf("sanitized error is not bounded: %d bytes", len(got))
			}
		})
	}
	if got := sanitizeInlineUpstreamProbeError(nil); got != "" {
		t.Fatalf("sanitize(nil) = %q, want the empty string", got)
	}
}

// TestL7InlineUpstreamWatchdogRunsBoundedProbesAndStops proves the goroutine really
// probes, publishes and stops. The interval and timeout are lowered for the test, so
// the production cadence stays untouched and the test does not wait ten seconds.
func TestL7InlineUpstreamWatchdogRunsBoundedProbesAndStops(t *testing.T) {
	t.Parallel()
	service, state := newL7UpstreamWatchdogFixture(t)
	var probes atomic.Int64
	service.SetProbeConfigForTest(func(context.Context) error {
		probes.Add(1)
		return nil
	}, 20*time.Millisecond, 50*time.Millisecond)
	service.StartInlineUpstreamWatchdogForTest()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		service.StopInlineUpstreamWatchdogForTest(ctx)
	})

	deadline := time.Now().Add(2 * time.Second)
	for probes.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the watchdog did not probe within the deadline: %d probe(s)", probes.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !state.L7Status().InlineUpstreamHealthy {
		t.Fatalf("successful probes were not published as healthy: %#v", state.L7Status())
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	service.StopInlineUpstreamWatchdogForTest(ctx)
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("stopping the watchdog took %v", elapsed)
	}
	stoppedAt := probes.Load()
	time.Sleep(60 * time.Millisecond)
	if got := probes.Load(); got != stoppedAt {
		t.Fatalf("the watchdog kept probing after stop: %d -> %d", stoppedAt, got)
	}
}

// TestL7InlineUpstreamProductionProbeDialsWithoutSendingData pins the production probe
// contract: a real TCP/Unix dial, bounded by the caller's context, and no request
// bytes. The probe must observe connectivity only - it may never drive the upstream
// application.
func TestL7InlineUpstreamProductionProbeDialsWithoutSendingData(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), l7InlineUpstreamProbeTimeout)
	defer cancel()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	// The accepting side records whether the probe sent any application data. The
	// probe is a connect-and-close, so the read below must return zero bytes.
	receivedData := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			receivedData <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 32)
		n, _ := conn.Read(buf)
		if n > 0 {
			receivedData <- errors.New("the upstream health probe sent application data")
			return
		}
		receivedData <- nil
	}()

	service := newL7EdgeServiceForTest(l7TestConfig(), nil)
	service.SetUpstreamTargetForTest("tcp", address)
	if err := service.ProbeInlineUpstreamForTest(ctx); err != nil {
		t.Fatalf("a listening upstream was reported unreachable: %v", err)
	}
	if dataErr := <-receivedData; dataErr != nil {
		t.Fatal(dataErr)
	}
	_ = listener.Close()

	// A closed port is a failure and its class is sanitized without the address.
	started := time.Now()
	err = service.ProbeInlineUpstreamForTest(ctx)
	if err == nil {
		t.Fatal("a closed upstream was reported reachable")
	}
	if elapsed := time.Since(started); elapsed > l7InlineUpstreamProbeTimeout {
		t.Fatalf("a refused dial was not bounded by the probe timeout: %v", elapsed)
	}
	if got := sanitizeInlineUpstreamProbeError(err); got != l7InlineUpstreamErrRefused {
		t.Fatalf("refused dial sanitized to %q, want %q (%v)", got, l7InlineUpstreamErrRefused, err)
	}
}

// TestL7InlineUpstreamProductionProbeDialsUnixSocket covers the second production
// target: l7.inline_upstream may name a Unix socket instead of a loopback TCP origin.
func TestL7InlineUpstreamProductionProbeDialsUnixSocket(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	socket := filepath.Join(dir, "upstream.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), l7InlineUpstreamProbeTimeout)
	defer cancel()
	service := newL7EdgeServiceForTest(l7TestConfig(), nil)
	service.SetUpstreamTargetForTest("unix", socket)
	if err := service.ProbeInlineUpstreamForTest(ctx); err != nil {
		t.Fatalf("a listening Unix-socket upstream was reported unreachable: %v", err)
	}
	_ = listener.Close()
	err = service.ProbeInlineUpstreamForTest(ctx)
	if err == nil {
		t.Fatal("a missing Unix-socket upstream was reported reachable")
	}
	if got := sanitizeInlineUpstreamProbeError(err); got != l7InlineUpstreamErrMissing {
		t.Fatalf("missing socket sanitized to %q, want %q (%v)", got, l7InlineUpstreamErrMissing, err)
	}
}

// TestL7InlineUpstreamStatusVisibleOnAPIStatus proves the fields are reachable through
// the existing /api/v1/status route, not just on the in-memory struct.
func TestL7InlineUpstreamStatusVisibleOnAPIStatus(t *testing.T) {
	t.Parallel()
	server, _, _ := settingsAPIFixture(t)
	downSince := time.Date(2026, 12, 9, 9, 30, 0, 0, time.UTC)
	server.state.UpdateL7Status(func(status *L7Status) {
		status.InlineEnabled = true
		status.InlineHealthy = true
		status.InlineUpstreamHealthy = false
		status.InlineUpstreamLastError = l7InlineUpstreamErrRefused
		status.InlineUpstreamDownSince = &downSince
	})

	rec := fabricRequest(t, server, http.MethodGet, "/api/v1/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("/api/v1/status is not valid JSON: %v", err)
	}
	l7, ok := payload["l7"].(map[string]any)
	if !ok {
		t.Fatalf("/api/v1/status carries no l7 object: %v", payload["l7"])
	}
	if healthy, ok := l7["inline_upstream_healthy"].(bool); !ok || healthy {
		t.Fatalf("inline_upstream_healthy = %v (%T), want false", l7["inline_upstream_healthy"], l7["inline_upstream_healthy"])
	}
	if got, _ := l7["inline_upstream_last_error"].(string); got != l7InlineUpstreamErrRefused {
		t.Fatalf("inline_upstream_last_error = %q, want %q", got, l7InlineUpstreamErrRefused)
	}
	rawSince, _ := l7["inline_upstream_down_since"].(string)
	parsed, parseErr := time.Parse(time.RFC3339Nano, rawSince)
	if parseErr != nil || !parsed.Equal(downSince) {
		t.Fatalf("inline_upstream_down_since = %q (%v), want %v", rawSince, parseErr, downSince)
	}
	for _, forbidden := range []string{"127.0.0.1", ":8080"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("/api/v1/status leaks the upstream address %q", forbidden)
		}
	}
}

// TestL7InlineUpstreamWatchdogStartsWithInlineEdge proves Start wires the watchdog: the
// first probe runs immediately against the real configured upstream, so a boot with a
// reachable origin becomes healthy without waiting for the first interval.
func TestL7InlineUpstreamWatchdogStartsWithInlineEdge(t *testing.T) {
	t.Parallel()
	service, _, _, _ := newL7EdgeFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "observe")

	deadline := time.Now().Add(2 * time.Second)
	for {
		status := l7EdgeState(service).L7Status()
		if status.InlineUpstreamHealthy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the watchdog never published a healthy upstream: %#v", status)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if events := l7UpstreamWatchdogEvents(l7EdgeState(service), l7InlineUpstreamDownEvent); len(events) != 0 {
		t.Fatalf("a reachable upstream raised %d down event(s)", len(events))
	}
}
