// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D test-only compatibility facade for control/internal/deception.
//
// The frozen root tests (deception_test.go, hardening_fabric_test.go, ...) call
// the historical package-main constructors and read the unexported test seams
// (engine.canaryContent, sensor.now/poll/lastStatus). This file restores those
// test-only names without adding root SCC types to the production compat:
// test files are excluded from the dependency matrix, so the production
// deception_compat.go stays a leaf outside the largest SCC.
//
// The port assertions live here (test-only) for the same reason.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/deception"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time port satisfaction for the root implementations. These are
// deliberately test-only: a production assertion would pull deception_compat.go
// into the largest root SCC through ResponseEngine/State/IncidentCorrelator.
var (
	_ deception.ResponsePort      = (*ResponseEngine)(nil)
	_ state.EventSink             = (*State)(nil)
	_ deception.CorrelatorPort    = deceptionCorrelatorAdapter{}
	_ deception.CanaryEventSource = (*CoreClient)(nil)
)

var _ func(string, CanaryType) error = DeployCanaryFile

// NewDeceptionEngine is the historical root factory used by the unchanged
// deception_test.go and hardening_fabric_test.go. It maps typed nil pointers to
// nil interfaces exactly like the old constructor did (a nil *ResponseEngine or
// *IncidentCorrelator must not become a non-nil interface holding a nil
// pointer).
func NewDeceptionEngine(hmacKey []byte, responseEngine *ResponseEngine, correlator *IncidentCorrelator, sink func(XDRIncident) error) (*DeceptionEngine, error) {
	var responses deception.ResponsePort
	if responseEngine != nil {
		responses = responseEngine
	}
	inner, err := deception.NewEngine(hmacKey, responses, deceptionCorrelatorPort(correlator), deception.IncidentSink(sink))
	if err != nil {
		return nil, err
	}
	return &DeceptionEngine{Engine: inner}, nil
}

// CanarySensor holds the historical test fields now/lastStatus and poll; the
// real sensor logic lives in internal/deception.
type CanarySensor struct {
	*deception.Sensor
	now        func() time.Time
	lastStatus time.Time
}

// NewCanarySensor is the historical root sensor constructor used by the
// unchanged deception_test.go. A nil source or engine still yields a sensor
// whose Start is a no-op; a nil *State is mapped to a nil EventSink so no typed
// nil reaches the Layer-3 sensor.
func NewCanarySensor(source CanaryEventSource, engine *DeceptionEngine, st *State) *CanarySensor {
	var sink state.EventSink
	if st != nil {
		sink = st
	}
	var innerEngine *deception.Engine
	if engine != nil {
		innerEngine = engine.Engine
	}
	inner := deception.NewSensor(source, innerEngine, sink)
	s := &CanarySensor{Sensor: inner, now: time.Now}
	inner.SetClock(func() time.Time {
		if s.now == nil {
			return time.Now()
		}
		return s.now()
	})
	return s
}

func (s *CanarySensor) poll(ctx context.Context) {
	s.Sensor.Poll(ctx)
	s.lastStatus = s.Sensor.LastStatus()
}

// ------------------------------------------------------------------- contracts

func TestDeceptionCompatEdgeConstantMatchesGraphContract(t *testing.T) {
	if deception.EdgeCanaryTriggered != EdgeCanaryTriggered {
		t.Fatalf("deception.EdgeCanaryTriggered=%q, root EdgeCanaryTriggered=%q", deception.EdgeCanaryTriggered, EdgeCanaryTriggered)
	}
	if EdgeCanaryTriggered != "CANARY_TRIGGERED" {
		t.Fatalf("root EdgeCanaryTriggered=%q, want CANARY_TRIGGERED", EdgeCanaryTriggered)
	}
	if canaryRootPath != deception.CanaryRootPath {
		t.Fatalf("canaryRootPath=%q, deception.CanaryRootPath=%q", canaryRootPath, deception.CanaryRootPath)
	}
	if ErrCanaryOutsideRoot != deception.ErrCanaryOutsideRoot {
		t.Fatal("ErrCanaryOutsideRoot lost sentinel identity")
	}
	if ErrCanaryCoreUnavailable != deception.ErrCanaryCoreUnavailable {
		t.Fatal("ErrCanaryCoreUnavailable lost sentinel identity")
	}
}

func TestDeceptionCompatExceptionIdentity(t *testing.T) {
	_, err := NewDeceptionEngine([]byte("too-short"), nil, nil, nil)
	if err == nil {
		t.Fatal("expected short-key error")
	}
	var rootSec *DeceptionSecurityException
	if !errors.As(err, &rootSec) {
		t.Fatalf("short-key error is not *DeceptionSecurityException: %T", err)
	}
	var internalSec *deception.SecurityException
	if !errors.As(err, &internalSec) {
		t.Fatalf("short-key error is not *deception.SecurityException: %T", err)
	}
	// The embedded Exception is a value field (not an Unwrap hop), exactly as
	// in the historical root hierarchy; inspect the promoted base directly.
	var base *DeceptionException = &rootSec.Exception
	if base.Message != "deception master HMAC key too short (min 16 bytes)" || base.Err != nil {
		t.Fatalf("short-key exception changed: %+v", base)
	}
	if rootSec.Exception.Message != base.Message {
		t.Fatalf("embedded exception mismatch: %+v", rootSec.Exception)
	}
	if got := err.Error(); got != "deception master HMAC key too short (min 16 bytes)" {
		t.Fatalf("short-key error text=%q", got)
	}

	wrapped := NewDeceptionValidationException("outer", os.ErrInvalid)
	var rootVal *DeceptionValidationException
	if !errors.As(wrapped, &rootVal) {
		t.Fatalf("wrapper is not *DeceptionValidationException: %T", wrapped)
	}
	var internalVal *deception.ValidationException = wrapped
	if internalVal.Message != "outer" || !errors.Is(internalVal, os.ErrInvalid) {
		t.Fatalf("validation wrapper changed: %+v", internalVal)
	}

	engine, err := NewDeceptionEngine([]byte("vgt-super-secret-deception-key-32"), nil, nil, nil)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	_, _, err = engine.HandleCanaryAccess(context.Background(), DeceptionAccessEvent{CanaryPath: "/tmp/not-enrolled"})
	var accessErr *DeceptionValidationException
	if !errors.As(err, &accessErr) {
		t.Fatalf("unregistered access error is not *DeceptionValidationException: %T", err)
	}
	if accessErr.Message != "accessed path is not an enrolled canary token" {
		t.Fatalf("unregistered access error text=%q", accessErr.Message)
	}
}

func TestDeceptionCompatAccessEventJSONContract(t *testing.T) {
	evt := DeceptionAccessEvent{
		CanaryPath:         canaryRootPath + "/.env",
		AccessorPID:        4242,
		AccessorStartTicks: 777,
		AccessorUID:        1000,
		AccessorComm:       "cat",
		RemoteIP:           "203.0.113.9",
		Timestamp:          time.Unix(1_700_000_000, 0).UTC(),
	}
	raw, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal access event: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal access event: %v", err)
	}
	for _, key := range []string{"canary_path", "accessor_pid", "accessor_start_ticks", "accessor_uid", "accessor_comm", "remote_ip", "timestamp"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("access event JSON lost key %q: %s", key, raw)
		}
	}

	minimal, err := json.Marshal(DeceptionAccessEvent{
		CanaryPath: "/x", AccessorPID: 1, AccessorUID: 2, AccessorComm: "cat", Timestamp: time.Unix(0, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("marshal minimal access event: %v", err)
	}
	for _, omitted := range []string{"accessor_start_ticks", "remote_ip"} {
		if strings.Contains(string(minimal), `"`+omitted+`"`) {
			t.Fatalf("omitempty key %q was serialized: %s", omitted, minimal)
		}
	}

	// Alias identity: the root literal is the Layer-3 DTO, so JSON must be
	// byte-identical both ways.
	var internal deception.AccessEvent = evt
	if internal.CanaryPath != evt.CanaryPath || internal.AccessorPID != evt.AccessorPID ||
		internal.AccessorStartTicks != evt.AccessorStartTicks || internal.AccessorUID != evt.AccessorUID ||
		internal.AccessorComm != evt.AccessorComm || internal.RemoteIP != evt.RemoteIP ||
		!internal.Timestamp.Equal(evt.Timestamp) {
		t.Fatalf("root AccessEvent alias diverged: %+v vs %+v", internal, evt)
	}
	round, err := json.Marshal(internal)
	if err != nil {
		t.Fatalf("marshal internal access event: %v", err)
	}
	if string(round) != string(raw) {
		t.Fatalf("root/internal AccessEvent JSON differs:\nroot=%s\ninternal=%s", raw, round)
	}
}

func TestDeceptionCompatCorrelatorAdapter(t *testing.T) {
	if deceptionCorrelatorPort(nil) != nil {
		t.Fatal("nil correlator must map to a nil CorrelatorPort interface")
	}
	correlator := NewIncidentCorrelator(30 * time.Minute)
	port := deceptionCorrelatorPort(correlator)
	if port == nil {
		t.Fatal("non-nil correlator mapped to nil CorrelatorPort")
	}
	now := time.Unix(1_700_000_100, 0).UTC()
	node := AttackStoryNode{
		NodeID: "node-compat-1", Timestamp: now, Sensor: "DECEPTION_GHOST_TRAP",
		Category: "CREDENTIAL_ACCESS", EventType: "CANARY_HIT",
		EntityID: canaryRootPath + "/shadow.bak", Actor: "UID:1000|cat",
		Severity: "critical", Confidence: 98, CausalEdge: EdgeCanaryTriggered,
		EventUUID: "INC-NEMESIS-compat-1", Metadata: map[string]string{"trigger_reason": "CANARY_UNAUTHORIZED_PROBE"},
	}
	correlation, err := port.Correlate(now, "UID:1000|cat", "HONEYTOKEN", "DECEPTION", node)
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	if len(correlation.Nodes) != 1 || correlation.Nodes[0].NodeID != node.NodeID {
		t.Fatalf("correlation nodes=%+v", correlation.Nodes)
	}
	if correlation.Nodes[0].Digest == "" {
		t.Fatal("correlated node has no digest")
	}
	if correlation.EvidenceRoot == "" {
		t.Fatal("correlated evidence root is empty")
	}

	// The adapter maps an upstream correlator error to the same error the
	// engine's fallback path consumes.
	duplicate, err := port.Correlate(now, "UID:1000|cat", "HONEYTOKEN", "DECEPTION", node)
	if err == nil {
		t.Fatal("duplicate node ID did not produce a correlator error")
	}
	if len(duplicate.Nodes) != 0 || duplicate.EvidenceRoot != "" {
		t.Fatalf("error path returned partial correlation: %+v", duplicate)
	}
}

func TestDeceptionCompatEngineWrapperCanaryContentSeam(t *testing.T) {
	engine, err := NewDeceptionEngine([]byte("vgt-super-secret-deception-key-32"), nil, nil, nil)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	path := canaryRootPath + "/.aws_credentials"
	content := engine.canaryContent(path, CanaryCloudCred)
	if len(content) == 0 || !strings.Contains(string(content), "aws_access_key_id") {
		t.Fatalf("unexpected canary content: %q", string(content))
	}
	if string(content) != string(engine.Engine.CanaryContent(path, CanaryCloudCred)) {
		t.Fatal("root canaryContent seam does not delegate to Engine.CanaryContent")
	}
	if string(content) != string(engine.canaryContent(path, CanaryCloudCred)) {
		t.Fatal("canary content is not deterministic across renders")
	}
}

func TestDeceptionCompatSensorFacadeClockAndStatus(t *testing.T) {
	engine, err := NewDeceptionEngine([]byte("vgt-super-secret-deception-key-32"), nil, nil, nil)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	source := &fakeCanarySource{status: CanaryBrokerStatus{Roots: 1, Registered: 1, Watcher: "active"}}
	sensor := NewCanarySensor(source, engine, nil)
	if sensor == nil || sensor.Sensor == nil {
		t.Fatal("facade returned a nil sensor")
	}
	fixed := time.Unix(1_700_000_500, 0).UTC()
	sensor.now = func() time.Time { return fixed }
	sensor.poll(context.Background())
	if sensor.lastStatus.IsZero() {
		t.Fatal("facade poll did not mirror LastStatus")
	}
	if !sensor.lastStatus.Equal(fixed) || !sensor.LastStatus().Equal(fixed) {
		t.Fatalf("lastStatus=%v LastStatus=%v, want %v", sensor.lastStatus, sensor.LastStatus(), fixed)
	}

	// A nil engine yields a sensor whose Start is a no-op (historical nil
	// semantics), not a typed-nil panic.
	idle := NewCanarySensor(source, nil, nil)
	idle.Start(context.Background())
}
