// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

const testSensorPath = CanaryRootPath + "/shadow.bak"

func sensorEvent(path string) coreipc.CanaryAccessEvent {
	return coreipc.CanaryAccessEvent{PID: os.Getpid(), UID: 1000, Path: path, Type: string(settings.CanaryShadow)}
}

func activeStatus() coreipc.CanaryBrokerStatus {
	return coreipc.CanaryBrokerStatus{Roots: 1, Registered: 1, Watcher: "active"}
}

func TestSensorPollDispatchEventAndLastStatus(t *testing.T) {
	fixed := time.Unix(1_700_000_000, 0).UTC()
	recorder := &incidentRecorder{}
	engine := newTestEngine(t, nil, nil, recorder.sink)
	mustRegister(t, engine, testSensorPath, settings.CanaryShadow, 0, 0o600)
	source := &fakeCanarySource{
		batch:  coreipc.CanaryEventBatch{Events: []coreipc.CanaryAccessEvent{sensorEvent(testSensorPath)}},
		status: activeStatus(),
	}
	events := &fakeEventSink{}
	sensor := NewSensor(source, engine, events)
	if sensor == nil {
		t.Fatal("NewSensor returned nil")
	}
	sensor.SetClock(func() time.Time { return fixed })
	sensor.Poll(context.Background())

	incidents := recorder.snapshot()
	if len(incidents) != 1 {
		t.Fatalf("incidents=%d, want 1", len(incidents))
	}
	inc := incidents[0]
	comm := readProcessComm(os.Getpid())
	if comm == "" || comm == "unknown" {
		t.Fatalf("test process comm unavailable: %q", comm)
	}
	if inc.Severity != "critical" || inc.Score != 200 || inc.PID != os.Getpid() || inc.UID != 1000 {
		t.Fatalf("incident=%+v", inc)
	}
	if inc.Process != comm || inc.AttackStory[0].Actor != fmt.Sprintf("UID:1000|%s", comm) {
		t.Fatalf("accessor identity not rebuilt from /proc: process=%q actor=%q comm=%q", inc.Process, inc.AttackStory[0].Actor, comm)
	}
	if inc.AttackStory[0].Metadata["accessor_pid"] != fmt.Sprintf("%d", os.Getpid()) {
		t.Fatalf("metadata accessor_pid=%q", inc.AttackStory[0].Metadata["accessor_pid"])
	}
	if !inc.Time.Equal(fixed) {
		t.Fatalf("incident time=%v, want sensor clock %v", inc.Time, fixed)
	}

	evs := events.snapshot()
	if len(evs) != 1 {
		t.Fatalf("events=%d, want 1: %+v", len(evs), evs)
	}
	want := struct {
		time     time.Time
		severity string
		kind     string
		source   string
		message  string
		target   string
	}{fixed, "critical", "deception.canary_triggered", "deception-sensor", inc.Summary, testSensorPath}
	got := evs[0]
	if !got.Time.Equal(want.time) || got.Severity != want.severity || got.Kind != want.kind ||
		got.Source != want.source || got.Message != want.message || got.Target != want.target {
		t.Fatalf("canary_triggered event=%+v, want %+v", got, want)
	}
	if got.ID != "" {
		t.Fatalf("sensor must leave event ID minting to AddEvent, got %q", got.ID)
	}
	if !sensor.LastStatus().Equal(fixed) {
		t.Fatalf("LastStatus=%v, want %v", sensor.LastStatus(), fixed)
	}
	if eventCalls, statusCalls := source.calls(); eventCalls != 1 || statusCalls != 1 {
		t.Fatalf("source calls events=%d status=%d, want 1/1", eventCalls, statusCalls)
	}
}

func TestSensorDedupeWindowAndExecFlag(t *testing.T) {
	clock := time.Unix(1_700_000_100, 0).UTC()
	recorder := &incidentRecorder{}
	engine := newTestEngine(t, nil, nil, recorder.sink)
	mustRegister(t, engine, testSensorPath, settings.CanaryShadow, 0, 0o600)
	source := &fakeCanarySource{status: activeStatus()}
	sensor := NewSensor(source, engine, nil)
	sensor.SetClock(func() time.Time { return clock })
	poll := func() int {
		sensor.Poll(context.Background())
		return len(recorder.snapshot())
	}

	event := sensorEvent(testSensorPath)
	source.setBatch(coreipc.CanaryEventBatch{Events: []coreipc.CanaryAccessEvent{event}})
	if got := poll(); got != 1 {
		t.Fatalf("after first poll incidents=%d, want 1", got)
	}
	if got := poll(); got != 1 {
		t.Fatalf("duplicate event dispatched again: incidents=%d", got)
	}
	clock = clock.Add(29 * time.Second)
	if got := poll(); got != 1 {
		t.Fatalf("event re-dispatched before dedupe window elapsed: incidents=%d", got)
	}
	clock = clock.Add(time.Second) // exactly 30s after first sighting
	if got := poll(); got != 2 {
		t.Fatalf("event not re-dispatched after 30s dedupe window: incidents=%d", got)
	}

	// The Exec flag is part of the dedupe key: open and exec are distinct bursts.
	execEvent := event
	execEvent.Exec = true
	source.setBatch(coreipc.CanaryEventBatch{Events: []coreipc.CanaryAccessEvent{execEvent}})
	if got := poll(); got != 3 {
		t.Fatalf("exec event suppressed as duplicate: incidents=%d", got)
	}
	if got := poll(); got != 3 {
		t.Fatalf("duplicate exec event dispatched again: incidents=%d", got)
	}

	// A different PID is a distinct accessor.
	otherPID := event
	otherPID.PID = os.Getpid() + 1
	source.setBatch(coreipc.CanaryEventBatch{Events: []coreipc.CanaryAccessEvent{otherPID}})
	if got := poll(); got != 4 {
		t.Fatalf("second accessor suppressed: incidents=%d, want 4", got)
	}
}

func TestSensorDedupePrunesAtLimit(t *testing.T) {
	fixed := time.Unix(1_700_000_200, 0).UTC()
	engine := newTestEngine(t, nil, nil, nil)
	sensor := NewSensor(&fakeCanarySource{status: activeStatus()}, engine, nil)
	sensor.SetClock(func() time.Time { return fixed })
	sensor.mu.Lock()
	for i := 0; i < canaryDedupeLimit; i++ {
		sensor.seen[fmt.Sprintf("stale-%d", i)] = fixed.Add(-canaryDedupeWindow - time.Second)
	}
	sensor.mu.Unlock()
	if sensor.duplicate("fresh") {
		t.Fatal("fresh key reported as duplicate")
	}
	sensor.mu.Lock()
	seen := len(sensor.seen)
	_, hasFresh := sensor.seen["fresh"]
	sensor.mu.Unlock()
	if seen != 1 || !hasFresh {
		t.Fatalf("stale dedupe entries were not pruned at limit: seen=%d hasFresh=%v", seen, hasFresh)
	}
	if !sensor.duplicate("fresh") {
		t.Fatal("fresh key not suppressed inside the dedupe window")
	}
}

func TestSensorDropsOrderedBeforeDispatchAndRateLimited(t *testing.T) {
	fixed := time.Unix(1_700_000_300, 0).UTC()
	clock := fixed
	recorder := &incidentRecorder{}
	engine := newTestEngine(t, nil, nil, recorder.sink)
	mustRegister(t, engine, testSensorPath, settings.CanaryShadow, 0, 0o600)
	source := &fakeCanarySource{
		batch:  coreipc.CanaryEventBatch{Dropped: 3, Events: []coreipc.CanaryAccessEvent{sensorEvent(testSensorPath)}},
		status: activeStatus(),
	}
	events := &fakeEventSink{}
	sensor := NewSensor(source, engine, events)
	sensor.SetClock(func() time.Time { return clock })
	sensor.Poll(context.Background())

	evs := events.snapshot()
	if len(evs) != 2 {
		t.Fatalf("events=%d, want 2 (drop warning before canary event): %+v", len(evs), evs)
	}
	drop, triggered := evs[0], evs[1]
	if drop.Kind != "deception.sensor_error" || drop.Severity != "warning" || drop.Source != "deception-sensor" {
		t.Fatalf("drop event=%+v", drop)
	}
	if drop.Message != "Canary sensor event-drop: core dropped 3 canary event(s)" || drop.Target != "" || !drop.Time.IsZero() {
		t.Fatalf("drop event fields=%+v", drop)
	}
	if triggered.Kind != "deception.canary_triggered" || triggered.Target != testSensorPath {
		t.Fatalf("triggered event=%+v", triggered)
	}
	if len(recorder.snapshot()) != 1 {
		t.Fatalf("incidents=%d, want 1", len(recorder.snapshot()))
	}

	// Same clock: drop warning is rate-limited, canary event deduped.
	source.setBatch(coreipc.CanaryEventBatch{Dropped: 3})
	sensor.Poll(context.Background())
	if got := len(events.snapshot()); got != 2 {
		t.Fatalf("events after rate-limited poll=%d, want 2", got)
	}

	// At 59s the status refresh runs (1s since last refresh is not yet due) but
	// the drop warning is still inside the 60s error-log interval.
	clock = fixed.Add(59 * time.Second)
	sensor.Poll(context.Background())
	if got := len(events.snapshot()); got != 2 {
		t.Fatalf("drop warning re-emitted before 60s: events=%d", got)
	}
	if !sensor.LastStatus().Equal(clock) {
		t.Fatalf("LastStatus=%v, want %v after status refresh", sensor.LastStatus(), clock)
	}

	// At 60s the warning is emitted again; status refresh is not due (1s).
	clock = fixed.Add(60 * time.Second)
	sensor.Poll(context.Background())
	evs = events.snapshot()
	if len(evs) != 3 || evs[2].Message != "Canary sensor event-drop: core dropped 3 canary event(s)" {
		t.Fatalf("events at 60s=%+v", evs)
	}
	if !sensor.LastStatus().Equal(fixed.Add(59 * time.Second)) {
		t.Fatalf("LastStatus=%v, want %v (no refresh due)", sensor.LastStatus(), fixed.Add(59*time.Second))
	}
}

func TestSensorEventsErrorAndNoteError(t *testing.T) {
	fixed := time.Unix(1_700_000_400, 0).UTC()
	clock := fixed
	engine := newTestEngine(t, nil, nil, nil)
	source := &fakeCanarySource{eventsErr: errors.New("ipc down"), status: activeStatus()}
	events := &fakeEventSink{}
	sensor := NewSensor(source, engine, events)
	sensor.SetClock(func() time.Time { return clock })
	sensor.Poll(context.Background())

	evs := events.snapshot()
	if len(evs) != 1 || evs[0].Kind != "deception.sensor_error" || evs[0].Severity != "warning" ||
		evs[0].Source != "deception-sensor" || evs[0].Message != "Canary sensor events: ipc down" {
		t.Fatalf("events error event=%+v", evs)
	}
	if !sensor.LastStatus().IsZero() {
		t.Fatalf("status refreshed after events error: %v", sensor.LastStatus())
	}

	// Non-validation handler errors are logged/evented; nil errors are ignored;
	// the rate limit is per kind.
	sensor.noteError("handle", errors.New("boom"))
	sensor.noteError("handle", errors.New("boom again"))
	sensor.noteError("noop", nil)
	evs = events.snapshot()
	if len(evs) != 2 || evs[1].Message != "Canary sensor handle: boom" || evs[1].Target != "" || !evs[1].Time.IsZero() {
		t.Fatalf("handle error event=%+v (all=%+v)", evs[1:], evs)
	}
	clock = clock.Add(60 * time.Second)
	sensor.noteError("handle", errors.New("boom later"))
	evs = events.snapshot()
	if len(evs) != 3 || evs[2].Message != "Canary sensor handle: boom later" {
		t.Fatalf("handle rate limit did not expire: %+v", evs)
	}
}

func TestSensorWatcherAndRegistrationDegradation(t *testing.T) {
	fixed := time.Unix(1_700_000_500, 0).UTC()
	clock := fixed
	engine := newTestEngine(t, nil, nil, nil)
	source := &fakeCanarySource{status: coreipc.CanaryBrokerStatus{
		Watcher: "degraded", Roots: 1, Registered: 2, Queued: 4, MarkFailures: 5,
	}}
	events := &fakeEventSink{}
	sensor := NewSensor(source, engine, events)
	sensor.SetClock(func() time.Time { return clock })
	sensor.Poll(context.Background())
	evs := events.snapshot()
	if len(evs) != 1 || evs[0].Message != "Canary sensor watcher: canary fanotify watcher is degraded (roots=1 registered=2 queued=4 mark_failures=5)" {
		t.Fatalf("watcher degradation events=%+v", evs)
	}
	if !sensor.LastStatus().Equal(fixed) {
		t.Fatalf("LastStatus=%v, want %v", sensor.LastStatus(), fixed)
	}

	clock = fixed.Add(10 * time.Second)
	source.setStatus(coreipc.CanaryBrokerStatus{Watcher: "active", Registered: 0})
	sensor.Poll(context.Background())
	evs = events.snapshot()
	if len(evs) != 2 || evs[1].Message != "Canary sensor registration: privileged broker reports no registered canary" {
		t.Fatalf("registration degradation events=%+v", evs)
	}
	if !sensor.LastStatus().Equal(clock) {
		t.Fatalf("LastStatus=%v, want %v", sensor.LastStatus(), clock)
	}

	// A status read failure is evented and must not advance LastStatus.
	previousStatus := clock
	clock = fixed.Add(20 * time.Second)
	source.setErrors(nil, errors.New("status ipc down"))
	sensor.Poll(context.Background())
	evs = events.snapshot()
	if len(evs) != 3 || evs[2].Message != "Canary sensor status: status ipc down" {
		t.Fatalf("status error events=%+v", evs)
	}
	if !sensor.LastStatus().Equal(previousStatus) {
		t.Fatalf("LastStatus advanced on failed CanaryStatus: %v, want %v", sensor.LastStatus(), previousStatus)
	}
}

func TestSensorStatusRefreshCadence(t *testing.T) {
	fixed := time.Unix(1_700_000_600, 0).UTC()
	clock := fixed
	engine := newTestEngine(t, nil, nil, nil)
	source := &fakeCanarySource{status: activeStatus()}
	events := &fakeEventSink{}
	sensor := NewSensor(source, engine, events)
	sensor.SetClock(func() time.Time { return clock })

	steps := []struct {
		at         time.Time
		wantStatus int
		wantLast   time.Time
	}{
		{fixed, 1, fixed},
		{fixed.Add(9 * time.Second), 1, fixed},
		{fixed.Add(10 * time.Second), 2, fixed.Add(10 * time.Second)},
		{fixed.Add(19 * time.Second), 2, fixed.Add(10 * time.Second)},
		{fixed.Add(20 * time.Second), 3, fixed.Add(20 * time.Second)},
	}
	for _, step := range steps {
		clock = step.at
		sensor.Poll(context.Background())
		if _, statusCalls := source.calls(); statusCalls != step.wantStatus {
			t.Fatalf("at %v statusCalls=%d, want %d", step.at, statusCalls, step.wantStatus)
		}
		if !sensor.LastStatus().Equal(step.wantLast) {
			t.Fatalf("at %v LastStatus=%v, want %v", step.at, sensor.LastStatus(), step.wantLast)
		}
	}
	if evs := events.snapshot(); len(evs) != 0 {
		t.Fatalf("healthy active status emitted errors: %+v", evs)
	}
}

func TestSensorValidationErrorSwallowedAndFilters(t *testing.T) {
	fixed := time.Unix(1_700_000_700, 0).UTC()
	clock := fixed
	recorder := &incidentRecorder{}
	engine := newTestEngine(t, nil, nil, recorder.sink)
	source := &fakeCanarySource{
		batch: coreipc.CanaryEventBatch{Events: []coreipc.CanaryAccessEvent{
			sensorEvent(testSensorPath),
			{PID: 0, UID: 1000, Path: testSensorPath},
			{PID: os.Getpid(), UID: 1000, Path: ""},
		}},
		status: activeStatus(),
	}
	events := &fakeEventSink{}
	sensor := NewSensor(source, engine, events)
	sensor.SetClock(func() time.Time { return clock })
	sensor.Poll(context.Background())
	if got := len(recorder.snapshot()); got != 0 {
		t.Fatalf("unregistered access produced %d incidents", got)
	}
	if got := len(events.snapshot()); got != 0 {
		t.Fatalf("validation/filtered events produced sensor_error events: %+v", events.snapshot())
	}

	// Once the canary is enrolled, the same accessor works again (after the
	// dedupe window, because the validation pass already consumed the key).
	mustRegister(t, engine, testSensorPath, settings.CanaryShadow, 0, 0o600)
	clock = fixed.Add(30 * time.Second)
	sensor.Poll(context.Background())
	if got := len(recorder.snapshot()); got != 1 {
		t.Fatalf("enrolled access produced %d incidents, want 1", got)
	}
	evs := events.snapshot()
	if len(evs) != 1 || evs[0].Kind != "deception.canary_triggered" || evs[0].Target != testSensorPath {
		t.Fatalf("enrolled access events=%+v", evs)
	}
}

func TestSensorNilSinkNilSourceAndStartGuards(t *testing.T) {
	fixed := time.Unix(1_700_000_800, 0).UTC()
	clock := fixed
	recorder := &incidentRecorder{}
	engine := newTestEngine(t, nil, nil, recorder.sink)
	mustRegister(t, engine, testSensorPath, settings.CanaryShadow, 0, 0o600)
	source := &fakeCanarySource{
		batch:  coreipc.CanaryEventBatch{Events: []coreipc.CanaryAccessEvent{sensorEvent(testSensorPath)}},
		status: coreipc.CanaryBrokerStatus{Watcher: "degraded", Registered: 0},
	}
	sensor := NewSensor(source, engine, nil) // nil EventSink is allowed
	sensor.SetClock(func() time.Time { return clock })
	sensor.Poll(context.Background())
	if got := len(recorder.snapshot()); got != 1 {
		t.Fatalf("incidents with nil sink=%d, want 1", got)
	}
	if !sensor.LastStatus().Equal(fixed) {
		t.Fatalf("LastStatus with nil sink=%v", sensor.LastStatus())
	}
	clock = fixed.Add(10 * time.Second)
	sensor.Poll(context.Background()) // degraded status + drop errors with nil sink must not panic

	// NewSensor is never nil and initializes its maps.
	empty := NewSensor(nil, nil, nil)
	if empty == nil || empty.seen == nil || empty.lastError == nil || empty.now == nil {
		t.Fatalf("NewSensor(nil,nil,nil)=%+v", empty)
	}
	// Start is a no-op for nil receiver, nil source and nil engine.
	var nilSensor *Sensor
	nilSensor.Start(context.Background())
	empty.Start(context.Background())
	NewSensor(source, nil, nil).Start(context.Background())

	// Historical semantics: only Start guards; Poll with a nil source panics.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("Poll with nil source did not panic; historical no-guard semantics changed")
			}
		}()
		empty.Poll(context.Background())
	}()
}

func TestSensorStartAndCancel(t *testing.T) {
	// run() must return promptly when the context is already cancelled.
	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	done := make(chan struct{})
	go func() {
		NewSensor(&fakeCanarySource{status: activeStatus()}, newTestEngine(t, nil, nil, nil), nil).run(cancelled)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("run did not exit for a cancelled context")
	}

	recorder := &incidentRecorder{}
	engine := newTestEngine(t, nil, nil, recorder.sink)
	mustRegister(t, engine, testSensorPath, settings.CanaryShadow, 0, 0o600)
	source := &fakeCanarySource{
		batch:  coreipc.CanaryEventBatch{Events: []coreipc.CanaryAccessEvent{sensorEvent(testSensorPath)}},
		status: activeStatus(),
	}
	sensor := NewSensor(source, engine, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sensor.Start(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for len(recorder.snapshot()) == 0 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("Start did not dispatch an incident within 3s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	// Let an in-flight poll settle, then verify the ticker loop stopped.
	time.Sleep(100 * time.Millisecond)
	eventCalls, _ := source.calls()
	time.Sleep(500 * time.Millisecond)
	afterCalls, _ := source.calls()
	if afterCalls != eventCalls {
		t.Fatalf("sensor kept polling after cancel: eventCalls %d -> %d", eventCalls, afterCalls)
	}
}

func TestReadProcessIdentity(t *testing.T) {
	if got := readProcessComm(0); got != "unknown" {
		t.Fatalf("readProcessComm(0)=%q", got)
	}
	if got := readProcessComm(-7); got != "unknown" {
		t.Fatalf("readProcessComm(-7)=%q", got)
	}
	if got := readProcessStartTicks(0); got != 0 {
		t.Fatalf("readProcessStartTicks(0)=%d", got)
	}
	if got := readProcessStartTicks(-7); got != 0 {
		t.Fatalf("readProcessStartTicks(-7)=%d", got)
	}
	if runtime.GOOS != "linux" {
		t.Skip("procfs identity is Linux-only")
	}
	comm := readProcessComm(os.Getpid())
	if comm == "" || comm == "unknown" {
		t.Fatalf("readProcessComm(self)=%q", comm)
	}
	if ticks := readProcessStartTicks(os.Getpid()); ticks == 0 {
		t.Fatal("readProcessStartTicks(self)=0, want kernel start ticks")
	}
}
