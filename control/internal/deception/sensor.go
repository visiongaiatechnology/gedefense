// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//
// Deception canary sensor.
//
// The privileged Rust core deploys decoy files inside its canary root and owns
// the fanotify instance that observes them. This sensor is the unprivileged
// half of that pipeline: it polls the core, rebuilds the accessor identity from
// the kernel-authenticated PID, feeds the result into the deception engine and
// therefore produces the incident + response without any manual API call.
//
// Every byte crossing the IPC is bounded and validated in coreipc; this file
// adds the lifecycle (start/stop), de-duplication and the deployment hook that
// the deception engine uses instead of writing files itself.

package deception

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	canaryPollInterval     = 250 * time.Millisecond
	canaryStatusInterval   = 10 * time.Second
	canaryDedupeWindow     = 30 * time.Second
	canaryDedupeLimit      = 4096
	canaryErrorLogInterval = 60 * time.Second
	canaryProcessTextLimit = 64
	canaryStatLimit        = 4096
)

// CanaryEventSource is the subset of the core client the sensor needs. It is an
// interface so tests can drive the sensor with a fake kernel event source.
type CanaryEventSource interface {
	CanaryEvents() (coreipc.CanaryEventBatch, error)
	CanaryStatus() (coreipc.CanaryBrokerStatus, error)
}

// Sensor turns kernel canary events into deception incidents.
type Sensor struct {
	source CanaryEventSource
	engine *Engine
	events state.EventSink
	now    func() time.Time

	mu         sync.Mutex
	seen       map[string]time.Time
	lastError  map[string]time.Time
	lastStatus time.Time
}

// NewSensor builds the sensor. A nil source or deception engine yields a sensor
// whose Start is a no-op, so callers do not need their own guards.
func NewSensor(source CanaryEventSource, engine *Engine, events state.EventSink) *Sensor {
	return &Sensor{
		source:    source,
		engine:    engine,
		events:    events,
		now:       time.Now,
		seen:      make(map[string]time.Time),
		lastError: make(map[string]time.Time),
	}
}

// Start runs the poll loop until ctx is cancelled.
func (s *Sensor) Start(ctx context.Context) {
	if s == nil || s.source == nil || s.engine == nil {
		return
	}
	go s.run(ctx)
}

func (s *Sensor) run(ctx context.Context) {
	ticker := time.NewTicker(canaryPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Poll(ctx)
		}
	}
}

// Poll drains one bounded event batch and refreshes sensor status on its own
// slower cadence. It is intentionally single-flight: a slow deception handler
// delays the next poll instead of piling up goroutines.
//
// Historical name: poll (root test facade in deception_compat_test.go).
func (s *Sensor) Poll(ctx context.Context) {
	batch, err := s.source.CanaryEvents()
	if err != nil {
		s.noteError("events", err)
		return
	}
	if batch.Dropped > 0 {
		s.noteError("event-drop", fmt.Errorf("core dropped %d canary event(s)", batch.Dropped))
	}
	for _, event := range batch.Events {
		s.dispatch(ctx, event)
	}
	if s.now().Sub(s.lastStatus) >= canaryStatusInterval {
		s.refreshStatus()
	}
}

// SetClock replaces the time source. It must be called before Start or the
// first Poll; it exists for deterministic tests and the root test facade.
func (s *Sensor) SetClock(now func() time.Time) {
	if s == nil {
		return
	}
	s.now = now
}

// LastStatus returns the time of the last successful status refresh.
func (s *Sensor) LastStatus() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastStatus
}

func (s *Sensor) dispatch(ctx context.Context, event coreipc.CanaryAccessEvent) {
	if event.PID <= 0 || event.Path == "" {
		return
	}
	key := fmt.Sprintf("%s|%d|%d|%t", event.Path, event.PID, event.UID, event.Exec)
	if s.duplicate(key) {
		return
	}
	access := AccessEvent{
		CanaryPath:         event.Path,
		AccessorPID:        event.PID,
		AccessorStartTicks: readProcessStartTicks(event.PID),
		AccessorUID:        event.UID,
		AccessorComm:       readProcessComm(event.PID),
		Timestamp:          s.now().UTC(),
	}
	incident, _, err := s.engine.HandleCanaryAccess(ctx, access)
	if err != nil {
		// A definition removed between the kernel event and this handler is a
		// convergence race, not a sensor fault.
		var validation *ValidationException
		if errors.As(err, &validation) {
			return
		}
		s.noteError("handle", err)
		return
	}
	if incident == nil || s.events == nil {
		return
	}
	s.events.AddEvent(state.Event{
		Time:     incident.Time,
		Severity: strings.ToLower(incident.Severity),
		Kind:     "deception.canary_triggered",
		Source:   "deception-sensor",
		Message:  incident.Summary,
		Target:   event.Path,
	})
}

// duplicate suppresses the burst a single open() can produce (fanotify can
// report open and exec for the same file, and a shell may open a decoy twice).
func (s *Sensor) duplicate(key string) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if at, seen := s.seen[key]; seen && now.Sub(at) < canaryDedupeWindow {
		return true
	}
	if len(s.seen) >= canaryDedupeLimit {
		for existing, at := range s.seen {
			if now.Sub(at) >= canaryDedupeWindow {
				delete(s.seen, existing)
			}
		}
	}
	s.seen[key] = now
	return false
}

// refreshStatus publishes a visible degradation when the privileged fanotify
// watcher is not armed or every decoy vanished from the registry. Silence would
// otherwise look identical to "no attacker touched the decoys".
func (s *Sensor) refreshStatus() {
	status, err := s.source.CanaryStatus()
	if err != nil {
		s.noteError("status", err)
		return
	}
	s.mu.Lock()
	s.lastStatus = s.now()
	s.mu.Unlock()
	if status.Watcher != "active" {
		s.noteError("watcher", fmt.Errorf(
			"canary fanotify watcher is %s (roots=%d registered=%d queued=%d mark_failures=%d)",
			status.Watcher, status.Roots, status.Registered, status.Queued, status.MarkFailures,
		))
	}
	if status.Registered == 0 {
		s.noteError("registration", errors.New("privileged broker reports no registered canary"))
	}
}

func (s *Sensor) noteError(kind string, err error) {
	if err == nil {
		return
	}
	now := s.now()
	s.mu.Lock()
	last, known := s.lastError[kind]
	if known && now.Sub(last) < canaryErrorLogInterval {
		s.mu.Unlock()
		return
	}
	s.lastError[kind] = now
	s.mu.Unlock()
	log.Printf("[VGT-DECEPTION] canary sensor %s error: %v", kind, err)
	if s.events != nil {
		s.events.AddEvent(state.Event{
			Severity: "warning",
			Kind:     "deception.sensor_error",
			Source:   "deception-sensor",
			Message:  fmt.Sprintf("Canary sensor %s: %v", kind, err),
		})
	}
}

// readProcessComm reads the bounded, kernel-provided comm of the accessor. The
// PID itself comes from fanotify; only the display label is read here.
func readProcessComm(pid int) string {
	if pid <= 0 {
		return "unknown"
	}
	file, err := os.Open("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return "unknown"
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, canaryProcessTextLimit+1))
	if err != nil || len(data) == 0 || len(data) > canaryProcessTextLimit {
		return "unknown"
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "unknown"
	}
	for _, character := range text {
		if character < 0x20 || character == 0x7f {
			return "unknown"
		}
	}
	return text
}

// readProcessStartTicks reads field 22 of /proc/<pid>/stat so the response
// engine can address the process by (PID, start time) and cannot hit a recycled
// PID. A read failure yields 0, which the response engine treats as "PID only".
func readProcessStartTicks(pid int) uint64 {
	if pid <= 0 {
		return 0
	}
	file, err := os.Open("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, canaryStatLimit+1))
	if err != nil || len(data) == 0 || len(data) > canaryStatLimit {
		return 0
	}
	closeIndex := strings.LastIndexByte(string(data), ')')
	if closeIndex < 0 || closeIndex+2 >= len(data) {
		return 0
	}
	fields := strings.Fields(string(data[closeIndex+2:]))
	if len(fields) <= 19 {
		return 0
	}
	ticks, parseErr := strconv.ParseUint(fields[19], 10, 64)
	if parseErr != nil {
		return 0
	}
	return ticks
}
