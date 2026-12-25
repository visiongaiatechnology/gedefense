// STATUS: DIAMANT VGT SUPREME
package main

import (
	"encoding/json"
	"fmt"
	"time"
)

// Forensics Fabric administration.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, section 24.
//
// Scope decision: every value here either bounds work or *restricts* what the
// forensics path may do. Nothing in this namespace can widen access. The
// quarantine denylist is additive only - an operator can forbid more, never less
// - and the built-in set covering /proc, /sys, /dev, /run and the service's own
// directories is compiled in.
//
// The plan also lists a Timeline group. It is deliberately absent: no timeline
// engine exists in this codebase, the evidence ledger already carries
// administrable page bounds, and the correlation window lives with the case
// engine that actually applies it. A settings group without an engine behind it
// would be a control that does nothing.

// ---------------------------------------------------------------- cases

// --------------------------------------------------------------- export

// ----------------------------------------------------------- quarantine

// ------------------------------------------------------------ namespace

// ------------------------------------------------------------ case policy

// ApplyPolicy publishes the case budgets.
func (e *CaseEngine) ApplyPolicy(settings ForensicsCasesSettings) error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	published := settings.Policy()
	published.Published = true
	e.policy = published.Effective()
	e.mu.Unlock()
	return nil
}

func (e *CaseEngine) policySnapshot() casePolicy {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.policy.Effective()
}

// -------------------------------------------------------- quarantine policy

// ApplyPolicy republishes the quarantine path policy. The built-in denylist is
// appended at evaluation time and is not stored here, so no revision can drop it.
func (a *QuarantineTransactionApplier) ApplyPolicy(settings ForensicsQuarantineSettings) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	a.policy = settings.Policy()
	a.mu.Unlock()
	return nil
}

func (a *QuarantineTransactionApplier) policySnapshot() quarantinePolicy {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.policy
}

// --------------------------------------------------------------- redaction

// ------------------------------------------------------------ export shaping

// shapeForensicsSnapshot removes the sections an operator excluded, applies
// address redaction and enforces the size boundary. It runs before signing, so
// the signature covers exactly what the operator received.
func shapeForensicsSnapshot(snapshot Snapshot, settings ForensicsExportSettings, signingAvailable bool) (Snapshot, error) {
	if settings.SigningRequired && !signingAvailable {
		return Snapshot{}, fmt.Errorf("export signing is required but the policy signer is unavailable")
	}
	shaped := snapshot
	if !settings.IncludeRawRecords {
		shaped.Events = nil
		shaped.Incidents = nil
	}
	if !settings.IncludePolicyState {
		shaped.Policy = PolicyStatus{}
		shaped.Settings = RuntimeSettings{}
	}
	if !settings.IncludeSystemMeta {
		shaped.NodeName = ""
		shaped.Telemetry = Telemetry{}
		shaped.Version = ""
	}
	encoded, err := json.Marshal(shaped)
	if err != nil {
		return Snapshot{}, err
	}
	// Redaction runs on the serialised form rather than on a list of known fields,
	// so a string field added later is covered without a second place to remember.
	if settings.RedactInternalIPs {
		encoded = []byte(redactInternalIPs(string(encoded)))
	}
	if int64(len(encoded)) > settings.MaxExportBytes {
		return Snapshot{}, fmt.Errorf("shaped export exceeds the configured boundary of %d bytes", settings.MaxExportBytes)
	}
	var final Snapshot
	if err := json.Unmarshal(encoded, &final); err != nil {
		return Snapshot{}, err
	}
	return final, nil
}

// --------------------------------------------------------- distribution

// applyForensicsPolicies projects the Forensics namespace onto the engines that
// consume it from one choke point.
func applyForensicsPolicies(settings ForensicsFabricSettings, cases *CaseEngine, quarantine *QuarantineTransactionApplier) error {
	if cases != nil {
		if err := cases.ApplyPolicy(settings.Cases); err != nil {
			return fmt.Errorf("apply case policy: %w", err)
		}
	}
	if quarantine != nil {
		if err := quarantine.ApplyPolicy(settings.Quarantine); err != nil {
			return fmt.Errorf("apply quarantine policy: %w", err)
		}
	}
	return nil
}

// boundedCaseLimit clamps a caller-requested case page size to the administrable
// ceiling and substitutes the ceiling when none was given.
func boundedCaseLimit(requested int, policy casePolicy) (int, error) {
	ceiling := policy.Effective().ListMaxLimit
	if requested <= 0 {
		return ceiling, nil
	}
	if requested > ceiling {
		return 0, fmt.Errorf("requested case count exceeds the administrable ceiling of %d", ceiling)
	}
	return requested, nil
}

// correlationExpired reports whether an incident is too far from a case's newest
// observation to join it. Without this bound a recurring rule on one target would
// accumulate unrelated events into a single case indefinitely.
func correlationExpired(record SecurityCase, incident XDRIncident, now time.Time, policy casePolicy) bool {
	window := time.Duration(policy.Effective().CorrelationMins) * time.Minute
	newest := record.UpdatedAt
	// Correlate detector event times; UpdatedAt tracks operator/wall-clock activity.
	var latestEvent time.Time
	for _, observation := range record.Observations {
		if observation.At.After(latestEvent) {
			latestEvent = observation.At
		}
	}
	if !latestEvent.IsZero() {
		newest = latestEvent
	}
	if newest.IsZero() {
		newest = record.CreatedAt
	}
	at := incident.Time
	if at.IsZero() {
		at = now
	}
	if at.After(newest) {
		return at.Sub(newest) > window
	}
	return newest.Sub(at) > window
}

// autoCloseCandidate reports whether an open case has been idle long enough to be
// closed automatically. A zero setting disables the sweep entirely, which is the
// default: closing a case is an operator judgement.
func autoCloseCandidate(record SecurityCase, now time.Time, policy casePolicy) bool {
	hours := policy.Effective().AutoCloseHours
	if hours <= 0 || record.Status != "open" {
		return false
	}
	last := record.UpdatedAt
	if last.IsZero() {
		last = record.CreatedAt
	}
	if last.IsZero() {
		return false
	}
	return now.Sub(last) >= time.Duration(hours)*time.Hour
}
