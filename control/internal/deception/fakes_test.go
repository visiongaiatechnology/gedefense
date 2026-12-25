// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const testHMACKey = "vgt-super-secret-deception-key-32"

func newTestEngine(t *testing.T, responses ResponsePort, correlator CorrelatorPort, sink IncidentSink) *Engine {
	t.Helper()
	engine, err := NewEngine([]byte(testHMACKey), responses, correlator, sink)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return engine
}

// ------------------------------------------------------------- response port

type responseCall struct {
	now          time.Time
	incidentUUID string
	action       policy.ResponseActionType
	targetType   string
	targetID     string
	confidence   int
	reasonCode   string
	evidenceRoot string
}

type fakeResponsePort struct {
	mu        sync.Mutex
	calls     []responseCall
	errFor    map[policy.ResponseActionType]error
	recordFor map[policy.ResponseActionType]*policy.ResponseRecord
	onApply   func(responseCall)
}

func (f *fakeResponsePort) ApplyResponse(
	_ context.Context,
	now time.Time,
	incidentUUID string,
	action policy.ResponseActionType,
	targetType, targetID string,
	confidence int,
	reasonCode, evidenceRoot string,
) (*policy.ResponseRecord, error) {
	call := responseCall{
		now: now, incidentUUID: incidentUUID, action: action, targetType: targetType,
		targetID: targetID, confidence: confidence, reasonCode: reasonCode, evidenceRoot: evidenceRoot,
	}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	err := f.errFor[action]
	rec := f.recordFor[action]
	hook := f.onApply
	f.mu.Unlock()
	if hook != nil {
		hook(call)
	}
	if err != nil {
		return nil, err
	}
	if rec == nil {
		rec = &policy.ResponseRecord{
			UUID: "resp-" + string(action), IncidentUUID: incidentUUID, ActionType: action,
			TargetType: targetType, TargetID: targetID, Confidence: confidence, ReasonCode: reasonCode,
		}
	}
	copied := *rec
	return &copied, nil
}

func (f *fakeResponsePort) snapshotCalls() []responseCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]responseCall(nil), f.calls...)
}

// ------------------------------------------------------------- correlator port

type correlateCall struct {
	now          time.Time
	actor        string
	entityFamily string
	category     string
	node         state.AttackStoryNode
}

type fakeCorrelator struct {
	mu          sync.Mutex
	calls       []correlateCall
	result      Correlation
	err         error
	onCorrelate func()
}

func (f *fakeCorrelator) Correlate(now time.Time, actor, entityFamily, category string, node state.AttackStoryNode) (Correlation, error) {
	f.mu.Lock()
	f.calls = append(f.calls, correlateCall{now: now, actor: actor, entityFamily: entityFamily, category: category, node: node})
	result, err, hook := f.result, f.err, f.onCorrelate
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err != nil {
		return Correlation{}, err
	}
	return result, nil
}

func (f *fakeCorrelator) snapshotCalls() []correlateCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]correlateCall(nil), f.calls...)
}

// ------------------------------------------------------------------- event sink

type fakeEventSink struct {
	mu     sync.Mutex
	events []state.Event
}

func (f *fakeEventSink) AddEvent(event state.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
}

func (f *fakeEventSink) snapshot() []state.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]state.Event(nil), f.events...)
}

type incidentRecorder struct {
	mu        sync.Mutex
	incidents []state.XDRIncident
}

func (r *incidentRecorder) sink(inc state.XDRIncident) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.incidents = append(r.incidents, inc)
	return nil
}

func (r *incidentRecorder) snapshot() []state.XDRIncident {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]state.XDRIncident(nil), r.incidents...)
}

// ------------------------------------------------------------- canary transport

type fakeCanaryTransport struct {
	mu           sync.Mutex
	deployed     []string
	contents     [][]byte
	modes        []uint32
	owners       []uint32
	removed      []string
	deployCalls  int
	removeCalls  int
	deployErr    error
	deployErrFor map[string]error
	removeErr    error
	removeErrFor map[string]error
}

func (f *fakeCanaryTransport) DeployCanary(path string, _ settings.CanaryType, ownerUID uint32, mode uint32, content []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deployCalls++
	if err := f.deployErrFor[path]; err != nil {
		return err
	}
	if f.deployErr != nil {
		return f.deployErr
	}
	f.deployed = append(f.deployed, path)
	f.contents = append(f.contents, append([]byte(nil), content...))
	f.modes = append(f.modes, mode)
	f.owners = append(f.owners, ownerUID)
	return nil
}

func (f *fakeCanaryTransport) RemoveCanary(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeCalls++
	if err := f.removeErrFor[path]; err != nil {
		return err
	}
	if f.removeErr != nil {
		return f.removeErr
	}
	f.removed = append(f.removed, path)
	return nil
}

// --------------------------------------------------------------- canary source

type fakeCanarySource struct {
	mu          sync.Mutex
	batch       coreipc.CanaryEventBatch
	status      coreipc.CanaryBrokerStatus
	eventsErr   error
	statusErr   error
	eventCalls  int
	statusCalls int
}

func (f *fakeCanarySource) CanaryEvents() (coreipc.CanaryEventBatch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.eventCalls++
	return f.batch, f.eventsErr
}

func (f *fakeCanarySource) CanaryStatus() (coreipc.CanaryBrokerStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusCalls++
	return f.status, f.statusErr
}

func (f *fakeCanarySource) setBatch(batch coreipc.CanaryEventBatch) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batch = batch
}

func (f *fakeCanarySource) setStatus(status coreipc.CanaryBrokerStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
}

func (f *fakeCanarySource) setErrors(eventsErr, statusErr error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.eventsErr = eventsErr
	f.statusErr = statusErr
}

func (f *fakeCanarySource) calls() (eventCalls, statusCalls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.eventCalls, f.statusCalls
}
