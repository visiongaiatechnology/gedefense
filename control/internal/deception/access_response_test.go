// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func TestHandleCanaryAccessContainmentModes(t *testing.T) {
	cases := []struct {
		name        string
		containment string
		correlate   bool
		pid         int
		startTicks  uint64
		remoteIP    string
		wantActions []policy.ResponseActionType
		wantTargets []string
	}{
		{"observe", settings.DeceptionContainmentObserve, true, 4412, 88888, "203.0.113.99", nil, nil},
		{"contain", settings.DeceptionContainmentContain, true, 4412, 88888, "203.0.113.99", []policy.ResponseActionType{policy.ActionFreezeExecution}, []string{"4412:88888"}},
		{"contain-no-ip-policy", settings.DeceptionContainmentContain, false, 4412, 0, "203.0.113.99", []policy.ResponseActionType{policy.ActionFreezeExecution}, []string{"4412"}},
		{"block-no-remote-ip", settings.DeceptionContainmentContainAndBlock, true, 4412, 0, "", []policy.ResponseActionType{policy.ActionFreezeExecution}, []string{"4412"}},
		{"block-both", settings.DeceptionContainmentContainAndBlock, true, 4412, 88888, "203.0.113.99", []policy.ResponseActionType{policy.ActionFreezeExecution, policy.ActionContainIP}, []string{"4412:88888", "203.0.113.99"}},
		{"block-pid0-ip-only", settings.DeceptionContainmentContainAndBlock, true, 0, 0, "203.0.113.99", []policy.ResponseActionType{policy.ActionContainIP}, []string{"203.0.113.99"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_500, 0).UTC()
			respPort := &fakeResponsePort{recordFor: map[policy.ResponseActionType]*policy.ResponseRecord{
				policy.ActionFreezeExecution: {UUID: "resp-freeze", ActionType: policy.ActionFreezeExecution},
				policy.ActionContainIP:       {UUID: "resp-ip", ActionType: policy.ActionContainIP},
			}}
			recorder := &incidentRecorder{}
			engine := newTestEngine(t, respPort, nil, recorder.sink)
			mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
			setPolicy(engine, true, tc.containment, tc.correlate)
			event := AccessEvent{
				CanaryPath: testCloudPath, AccessorPID: tc.pid, AccessorStartTicks: tc.startTicks,
				AccessorUID: 1000, AccessorComm: "malware.elf", RemoteIP: tc.remoteIP, Timestamp: now,
			}
			inc, respRec, err := engine.HandleCanaryAccess(context.Background(), event)
			if err != nil || inc == nil {
				t.Fatalf("HandleCanaryAccess inc=%v err=%v", inc, err)
			}
			if len(recorder.snapshot()) != 1 {
				t.Fatalf("incident sink calls=%d, want 1", len(recorder.snapshot()))
			}
			calls := respPort.snapshotCalls()
			if len(calls) != len(tc.wantActions) {
				t.Fatalf("response calls=%d, want %d: %+v", len(calls), len(tc.wantActions), calls)
			}
			for i := range calls {
				if calls[i].action != tc.wantActions[i] || calls[i].targetID != tc.wantTargets[i] {
					t.Fatalf("call[%d]=%s/%s, want %s/%s", i, calls[i].action, calls[i].targetID, tc.wantActions[i], tc.wantTargets[i])
				}
				if calls[i].incidentUUID != inc.ID || !calls[i].now.Equal(now) {
					t.Fatalf("call[%d] context=%+v incident=%s", i, calls[i], inc.ID)
				}
			}
			if len(tc.wantActions) > 0 && tc.wantActions[0] == policy.ActionFreezeExecution {
				if respRec == nil || respRec.UUID != "resp-freeze" {
					t.Fatalf("returned response=%+v, want freeze record", respRec)
				}
			} else if respRec != nil {
				t.Fatalf("returned response=%+v, want nil", respRec)
			}
		})
	}
}

func TestHandleCanaryAccessNilResponses(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
	setPolicy(engine, true, settings.DeceptionContainmentContainAndBlock, true)
	inc, respRec, err := engine.HandleCanaryAccess(context.Background(), baseAccessEvent(testCloudPath, time.Unix(1_700_000_600, 0).UTC()))
	if err != nil || inc == nil || respRec != nil {
		t.Fatalf("nil response port: inc=%v rec=%v err=%v", inc, respRec, err)
	}
	if inc.Severity != "critical" || inc.Action != "FREEZE_EXECUTION" {
		t.Fatalf("incident=%+v", inc)
	}
}

func TestHandleCanaryAccessResponseErrorsAreIgnored(t *testing.T) {
	now := time.Unix(1_700_000_700, 0).UTC()
	cases := []struct {
		name        string
		freezeErr   error
		ipErr       error
		wantRecUUID string
	}{
		{"freeze-error", errors.New("freeze failed"), nil, ""},
		{"ip-error", nil, errors.New("ip failed"), "resp-freeze"},
		{"both-error", errors.New("freeze failed"), errors.New("ip failed"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			respPort := &fakeResponsePort{
				errFor: map[policy.ResponseActionType]error{
					policy.ActionFreezeExecution: tc.freezeErr,
					policy.ActionContainIP:       tc.ipErr,
				},
				recordFor: map[policy.ResponseActionType]*policy.ResponseRecord{
					policy.ActionFreezeExecution: {UUID: "resp-freeze", ActionType: policy.ActionFreezeExecution},
					policy.ActionContainIP:       {UUID: "resp-ip", ActionType: policy.ActionContainIP},
				},
			}
			engine := newTestEngine(t, respPort, nil, nil)
			mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
			inc, respRec, err := engine.HandleCanaryAccess(context.Background(), baseAccessEvent(testCloudPath, now))
			if err != nil || inc == nil {
				t.Fatalf("response errors must be ignored: inc=%v err=%v", inc, err)
			}
			if len(respPort.snapshotCalls()) != 2 {
				t.Fatalf("response calls=%d, want 2 (freeze and IP attempted)", len(respPort.snapshotCalls()))
			}
			if tc.wantRecUUID == "" {
				if respRec != nil {
					t.Fatalf("response record=%+v, want nil", respRec)
				}
			} else if respRec == nil || respRec.UUID != tc.wantRecUUID {
				t.Fatalf("response record=%+v, want UUID %s", respRec, tc.wantRecUUID)
			}
		})
	}
}

func TestHandleCanaryAccessDisabledAndUnregistered(t *testing.T) {
	now := time.Unix(1_700_000_800, 0).UTC()
	respPort := &fakeResponsePort{}
	recorder := &incidentRecorder{}
	engine := newTestEngine(t, respPort, nil, recorder.sink)

	_, _, err := engine.HandleCanaryAccess(context.Background(), baseAccessEvent(testCloudPath, now))
	validation := requireValidationError(t, err)
	if validation.Message != "accessed path is not an enrolled canary token" {
		t.Fatalf("unregistered error=%q", validation.Message)
	}

	mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
	setPolicy(engine, false, settings.DeceptionContainmentContainAndBlock, true)
	inc, rec, err := engine.HandleCanaryAccess(context.Background(), baseAccessEvent(testCloudPath, now))
	validation = requireValidationError(t, err)
	if validation.Message != "deception grid is disabled by policy" {
		t.Fatalf("disabled error=%q", validation.Message)
	}
	if inc != nil || rec != nil {
		t.Fatalf("disabled policy returned inc=%v rec=%v", inc, rec)
	}
	if len(recorder.snapshot()) != 0 || len(respPort.snapshotCalls()) != 0 {
		t.Fatalf("disabled policy had side effects: sink=%d responses=%d", len(recorder.snapshot()), len(respPort.snapshotCalls()))
	}

	// Canary lookup happens before the enabled check: an unknown path still
	// reports the enrollment error while the grid is disabled.
	_, _, err = engine.HandleCanaryAccess(context.Background(), baseAccessEvent("/tmp/not-enrolled", now))
	validation = requireValidationError(t, err)
	if validation.Message != "accessed path is not an enrolled canary token" {
		t.Fatalf("disabled+unregistered error=%q", validation.Message)
	}
}

func TestHandleCanaryAccessZeroTimestamp(t *testing.T) {
	respPort := &fakeResponsePort{}
	engine := newTestEngine(t, respPort, nil, nil)
	token := mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
	event := baseAccessEvent(testCloudPath, time.Time{})
	before := time.Now().UTC()
	inc, _, err := engine.HandleCanaryAccess(context.Background(), event)
	after := time.Now().UTC()
	if err != nil || inc == nil {
		t.Fatalf("HandleCanaryAccess inc=%v err=%v", inc, err)
	}
	if inc.Time.IsZero() || inc.Time.Location() != time.UTC || inc.Time.Before(before) || inc.Time.After(after) {
		t.Fatalf("zero timestamp was not replaced with UTC now: %v (window %v..%v)", inc.Time, before, after)
	}
	wantSuffix := "-" + strconv.FormatInt(inc.Time.Unix(), 10)
	if !strings.HasPrefix(inc.ID, "INC-NEMESIS-"+token.ID[:8]+"-") || !strings.HasSuffix(inc.ID, wantSuffix) {
		t.Fatalf("incident ID=%q does not use token prefix and resolved Unix time", inc.ID)
	}
	if !inc.AttackStory[0].Timestamp.Equal(inc.Time) || inc.AttackStory[0].EventUUID != inc.ID {
		t.Fatalf("story node timestamp/event uuid diverged: %+v", inc.AttackStory[0])
	}
	calls := respPort.snapshotCalls()
	if len(calls) != 2 {
		t.Fatalf("response calls=%d, want 2 (freeze + IP): %+v", len(calls), calls)
	}
	for i, call := range calls {
		if !call.now.Equal(inc.Time) {
			t.Fatalf("response call[%d] did not receive incident time: %+v", i, call)
		}
	}
}

func TestHandleCanaryAccessSinkOrderingValueCopyAndNoLock(t *testing.T) {
	now := time.Unix(1_700_001_000, 0).UTC()
	var engine *Engine
	order := make([]string, 0, 4)
	appendOrder := func(entry string) { order = append(order, entry) }

	respPort := &fakeResponsePort{recordFor: map[policy.ResponseActionType]*policy.ResponseRecord{
		policy.ActionFreezeExecution: {UUID: "resp-freeze", ActionType: policy.ActionFreezeExecution},
		policy.ActionContainIP:       {UUID: "resp-ip", ActionType: policy.ActionContainIP},
	}}
	respPort.onApply = func(call responseCall) {
		appendOrder("response:" + string(call.action))
		// A lock held across ApplyResponse would deadlock here.
		engine.mu.Lock()
		engine.mu.Unlock()
	}
	corr := &fakeCorrelator{result: Correlation{
		EvidenceRoot: "corr-root",
		Nodes:        []state.AttackStoryNode{{NodeID: "node-a"}},
	}}
	corr.onCorrelate = func() {
		appendOrder("correlate")
		engine.mu.Lock()
		engine.mu.Unlock()
	}
	sink := func(inc state.XDRIncident) error {
		appendOrder("sink")
		engine.mu.Lock()
		engine.mu.Unlock()
		// Mutating the value copy must not leak into the returned incident.
		inc.Summary = "mutated-by-sink"
		inc.AttackStory = nil
		inc.RuleIDs = []string{"mutated"}
		return errors.New("sink failure is ignored")
	}
	engine = newTestEngine(t, respPort, corr, sink)
	mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)

	result := handleWithTimeout(t, engine, context.Background(), baseAccessEvent(testCloudPath, now))
	if result.err != nil || result.incident == nil || result.response == nil {
		t.Fatalf("HandleCanaryAccess inc=%v rec=%v err=%v", result.incident, result.response, result.err)
	}
	wantOrder := []string{"correlate", "sink", "response:FREEZE_EXECUTION", "response:CONTAIN_IP"}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("callback order=%v, want %v", order, wantOrder)
	}
	inc := result.incident
	if inc.Summary == "mutated-by-sink" || len(inc.AttackStory) != 1 || len(inc.RuleIDs) != 2 || inc.RuleIDs[0] != "KD.LINUX.CANARY_ACCESS" {
		t.Fatalf("sink mutation leaked into the returned incident: %+v", inc)
	}
	if inc.EvidenceRoot != "corr-root" || inc.AttackStory[0].NodeID != "node-a" {
		t.Fatalf("correlated incident changed: %+v", inc)
	}
	if len(respPort.snapshotCalls()) != 2 {
		t.Fatalf("response calls=%d, want 2 (sink error must not suppress responses)", len(respPort.snapshotCalls()))
	}
}

func TestHandleCanaryAccessSecondPolicySnapshotAfterSink(t *testing.T) {
	now := time.Unix(1_700_001_100, 0).UTC()
	respPort := &fakeResponsePort{}
	var engine *Engine
	sink := func(state.XDRIncident) error {
		// The engine must not hold Engine.mu across the sink; changing the policy
		// here is observed by the second policySnapshot() after the sink.
		engine.mu.Lock()
		engine.policy.containment = settings.DeceptionContainmentObserve
		engine.mu.Unlock()
		return nil
	}
	engine = newTestEngine(t, respPort, nil, sink)
	mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
	setPolicy(engine, true, settings.DeceptionContainmentContainAndBlock, true)

	result := handleWithTimeout(t, engine, context.Background(), baseAccessEvent(testCloudPath, now))
	if result.err != nil || result.incident == nil {
		t.Fatalf("HandleCanaryAccess inc=%v err=%v", result.incident, result.err)
	}
	if calls := respPort.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("response used stale first policy snapshot: %+v", calls)
	}
	if result.response != nil {
		t.Fatalf("response record=%+v, want nil under the post-sink observe policy", result.response)
	}
	if result.incident.Severity != "critical" || result.incident.Score != 200 {
		t.Fatalf("incident calibration should come from the first snapshot: %+v", result.incident)
	}
}
