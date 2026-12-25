// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Engine implements the trust-aware integrity and ingress observation core.
type Engine struct {
	mu        sync.RWMutex
	journalMu sync.Mutex

	version     string
	deps        Deps
	policy      Policy
	policyPath  string
	journalPath string

	events       []Event
	quarantine   []QuarantineItem
	totalEvents  uint64
	sequence     uint64
	openFindings int
	trustCounts  TrustCounts
	corrCounts   CorrelationCounts

	sensor      SensorStatus
	loadWarning string
	enabled     bool

	rootsChanged chan struct{}
	running      bool
}

// NewEngine validates the configuration, restores the bounded policy and
// journal, and returns the engine. A corrupt persisted document never stops the
// control plane: it starts from safe defaults, keeps the corrupt file untouched
// for forensics and reports the condition through the sensor/status error.
func NewEngine(cfg config.TitanConfig, deps Deps) (*Engine, error) {
	if deps.Now == nil {
		deps.Now = func() time.Time { return time.Now().UTC() }
	}
	if deps.DataRoot == "" || !filepath.IsAbs(deps.DataRoot) {
		return nil, errors.New("Titan data root must be absolute")
	}
	if deps.Version == "" {
		return nil, errors.New("Titan version is required")
	}
	policyPath := cfg.PolicyFile
	if policyPath == "" {
		policyPath = filepath.Join(deps.DataRoot, "titan-policy.json")
	}
	journalPath := cfg.JournalFile
	if journalPath == "" {
		journalPath = filepath.Join(deps.DataRoot, "titan-journal.json")
	}
	if !filepath.IsAbs(policyPath) || !filepath.IsAbs(journalPath) {
		return nil, errors.New("Titan policy and journal paths must be absolute")
	}
	policy, err := policyFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	engine := &Engine{
		version: deps.Version, deps: deps, enabled: cfg.Enabled,
		policy: policy, policyPath: policyPath, journalPath: journalPath,
		rootsChanged: make(chan struct{}, 1),
		sensor:       SensorStatus{State: "disabled"},
	}
	if cfg.Enabled {
		engine.sensor = SensorStatus{State: "degraded", Error: "sensor not started"}
	}
	if err := engine.loadPolicy(); err != nil {
		engine.loadWarning = "persisted Titan policy rejected; configured safe defaults are active"
	}
	if err := engine.loadJournal(); err != nil {
		if engine.loadWarning != "" {
			engine.loadWarning += "; "
		}
		engine.loadWarning += "persisted Titan journal rejected; starting with an empty bounded journal"
	}
	engine.recountLocked()
	return engine, nil
}

// observe processes exactly one normalized sensor report through trust
// evaluation, response policy, evidence and the bounded journal.
func (e *Engine) observe(observation Observation) Event {
	e.mu.RLock()
	enabled := e.enabled
	e.mu.RUnlock()
	if !enabled || observation.Path == "" {
		return Event{}
	}
	observedUTC := observation.ObservedUTC.UTC()
	if observedUTC.IsZero() {
		observedUTC = e.now()
	}
	policy := e.currentPolicy()
	identity := ReadFileIdentity(observation.Path, policy.MaxFileBytes)
	event := Event{
		ID:                 state.RandomID(),
		ObservedUTC:        observedUTC,
		Path:               identity.Path,
		ChangeType:         observation.ChangeType,
		Sensor:             observation.Sensor,
		SHA256:             identity.SHA256,
		Size:               identity.Size,
		FileMode:           identity.FileMode,
		Review:             "PENDING",
		CorrelationQuality: CorrelationNone,
	}
	if event.Sensor == "" {
		event.Sensor = "linux-inotify"
	}
	e.attachContext(&event, observation, observedUTC)
	e.evaluateTrust(&event, observation, policy, identity)
	e.applyResponse(&event, policy)
	e.appendEvent(event)
	e.setSensorObservation(observedUTC)
	e.recordEvidence(evidence.Record{
		ID: event.ID, Time: event.ObservedUTC, Severity: event.Severity,
		Kind: "titan." + strings.ToLower(string(event.ChangeType)), Source: "titan",
		Message: "Titan observation: " + event.TrustState.String() + " - " + event.AuthorizationReason,
		Target:  event.Path,
	})
	if event.Severity == "critical" || event.Severity == "high" {
		e.emitEvent(state.Event{
			Severity: event.Severity, Kind: "titan.finding", Source: "titan",
			Message: fmt.Sprintf("Titan %s change on %s: %s (%s)", event.TrustState.String(), event.Path, event.AuthorizationReason, event.Response),
			Target:  event.Path,
		})
	}
	return cloneEvent(event)
}

func (e *Engine) attachContext(event *Event, _ Observation, at time.Time) {
	if e.deps.Context == nil {
		event.CorrelationQuality = CorrelationNone
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	count, err := e.deps.Context.RecentIncidents(ctx, at.Add(-2*time.Minute))
	if err != nil || count <= 0 {
		event.CorrelationQuality = CorrelationNone
		return
	}
	// Only a temporal correlation exists: no process, file-handle or network
	// evidence ties the incident to this specific change, so it is never
	// upgraded to OBSERVED and no actor is named.
	event.CorrelationQuality = CorrelationTemporal
}

func (e *Engine) currentPolicy() Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	policy := e.policy
	policy.Roots = append([]string(nil), e.policy.Roots...)
	policy.Allowlist = append([]string(nil), e.policy.Allowlist...)
	policy.DevelopmentRoots = append([]string(nil), e.policy.DevelopmentRoots...)
	policy.ProtectedPaths = append([]string(nil), e.policy.ProtectedPaths...)
	return policy
}

// Policy returns the effective owner policy.
func (e *Engine) Policy() Policy {
	if e == nil {
		return Policy{}
	}
	return e.currentPolicy()
}

// Enabled reports whether the module is configured to observe.
func (e *Engine) Enabled() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.enabled
}

// Status is the contract of GET /api/v1/titan/status.
func (e *Engine) Status() Status {
	if e == nil {
		return Status{Mode: config.TitanModeObserve, Sensor: SensorStatus{State: "disabled"}}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	sensor := e.sensor
	if sensor.State == "" {
		sensor.State = "degraded"
	}
	return Status{
		Version: e.version, Mode: e.policy.Mode, Armed: e.policy.Armed, AutoContain: e.policy.AutoContain,
		Trust: e.trustCounts, Correlation: e.corrCounts, EventsTotal: e.totalEvents,
		OpenFindings: e.openFindings, QuarantineCount: len(e.quarantine),
		Sensor: sensor, UpdatedUTC: e.now(),
	}
}

// Review records an operator decision for one finding.
func (e *Engine) Review(id, decision, reason string) (Event, error) {
	if e == nil {
		return Event{}, errors.New("Titan engine unavailable")
	}
	if _, err := ValidateReason(reason); err != nil {
		return Event{}, err
	}
	normalized := strings.ToUpper(strings.TrimSpace(decision))
	switch normalized {
	case "REVIEWED", "TOLERATED", "ESCALATED":
	default:
		return Event{}, errors.New("Titan review decision must be REVIEWED, TOLERATED or ESCALATED")
	}
	if len(id) < 8 || len(id) > MaxEventIDBytes {
		return Event{}, errors.New("Titan event identifier is invalid")
	}
	e.mu.Lock()
	found := -1
	for index := len(e.events) - 1; index >= 0; index-- {
		if e.events[index].ID == id {
			found = index
			break
		}
	}
	if found < 0 {
		e.mu.Unlock()
		return Event{}, errors.New("Titan event not found")
	}
	now := e.now()
	e.events[found].Review = normalized
	e.events[found].ReviewReason = BoundedText(reason, MaxReasonBytes)
	e.events[found].ReviewUTC = &now
	event := cloneEvent(e.events[found])
	e.recountLocked()
	document := e.journalDocumentLocked()
	e.mu.Unlock()
	if err := e.persistJournal(document); err != nil {
		return event, err
	}
	e.recordEvidence(evidence.Record{
		Time: now, Severity: "high", Kind: "titan.review", Source: "titan",
		Message: fmt.Sprintf("Titan event %s reviewed as %s; reason-sha256=%s", id, normalized, reasonDigest(reason)),
		Target:  event.Path,
	})
	return event, nil
}

// Contain requests containment of one observed change through the existing
// quarantine transaction applier. It never deletes and never reports success it
// did not verify.
func (e *Engine) Contain(ctx context.Context, eventID, reason string) (ContainResponse, error) {
	if e == nil {
		return ContainResponse{}, errors.New("Titan engine unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := ValidateReason(reason); err != nil {
		return ContainResponse{}, err
	}
	e.mu.RLock()
	var event Event
	found := false
	for index := len(e.events) - 1; index >= 0; index-- {
		if e.events[index].ID == eventID {
			event = cloneEvent(e.events[index])
			found = true
			break
		}
	}
	containment := e.deps.Containment
	e.mu.RUnlock()
	if !found {
		return ContainResponse{}, errors.New("Titan event not found")
	}
	response := ContainResponse{Status: "REJECTED", Action: "NONE", EventID: eventID}
	if event.TrustState == TrustAuthorized {
		response.Detail = "authorized changes are not contained"
		return response, nil
	}
	if containment == nil {
		response.Status = "UNAVAILABLE"
		response.Detail = "privileged quarantine core is unavailable"
		return response, nil
	}
	if err := e.validateContainSafePath(event.Path); err != nil {
		response.Status = "UNAVAILABLE"
		response.Detail = err.Error()
		return response, nil
	}
	result, err := containment.RequestContain(ctx, event.Path, BoundedText(reason, 240))
	if err != nil {
		response.Status = "UNAVAILABLE"
		response.Detail = "quarantine transaction rejected: " + BoundedText(err.Error(), 200)
		e.recordEvidence(evidence.Record{
			Severity: "high", Kind: "titan.contain.failed", Source: "titan",
			Message: "Titan containment failed closed", Target: event.Path,
		})
		return response, nil
	}
	response.Status = "CONTAINED"
	response.Action = "QUARANTINE"
	response.Detail = "object moved to the quarantine vault by verified transaction " + result.TransactionID
	response.QuarantineID = result.TransactionID
	response.SHA256 = result.SHA256
	now := e.now()
	e.mu.Lock()
	for index := len(e.events) - 1; index >= 0; index-- {
		if e.events[index].ID == event.ID {
			e.events[index].Response = ResponseContained
			e.events[index].Containment = "CONTAINED"
			e.events[index].QuarantineID = result.TransactionID
			e.events[index].ContainmentDetail = response.Detail
			break
		}
	}
	e.quarantine = append(e.quarantine, QuarantineItem{
		ID: result.TransactionID, EventID: event.ID, Path: event.Path,
		SampleSHA256: result.SHA256, CreatedUTC: now, State: "APPLIED",
	})
	if len(e.quarantine) > maxQuarantine {
		e.quarantine = append([]QuarantineItem(nil), e.quarantine[len(e.quarantine)-maxQuarantine:]...)
	}
	e.recountLocked()
	document := e.journalDocumentLocked()
	e.mu.Unlock()
	_ = e.persistJournal(document)
	e.recordEvidence(evidence.Record{
		Severity: "critical", Kind: "titan.contained", Source: "titan",
		Message: "Titan containment completed through the quarantine transaction engine",
		Target:  event.Path,
	})
	return response, nil
}
