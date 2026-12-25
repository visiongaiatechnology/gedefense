// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / S2: root bridge for the StyX phase-2 analytics that moved to
// control/internal/styx (phase2.go, phase2_pcr.go, phase2_report.go,
// phase2_sessions.go, phase2_rx.go). This file owns only the *XDREngine
// orchestration: ingress-status polling, the additive beacon projection, the
// evidence-first incident sink, report nil guards and the flow-batch seam. The
// pure PCR/session/report logic and its locks live in the Layer-3 package.

import (
	"strings"
	"time"
)

// pollStyxPhase2 runs one status + IdleHint + evaluation cycle and returns the
// next due time. A missing RX capability is an `info` capability fact; it never
// degrades the platform and never produces a fake OBSERVED correlation.
func (e *XDREngine) pollStyxPhase2(runtime RuntimeSettings, now time.Time, retryAfter time.Time) time.Time {
	if e == nil || e.styxPhase2 == nil || !runtime.XDREnabled || now.Before(retryAfter) {
		return retryAfter
	}
	engine := e.styxPhase2
	now = now.UTC()
	next := now.Add(styxPhase2PollInterval)

	status, statusErr := e.styxIngressStatusQuery()
	e.consumeStyxIngressStatus(status, statusErr, now)
	if statusErr != nil {
		next = now.Add(styxPhase2RetryInterval)
	}

	engine.RefreshSessions(now)
	engine.SetAllowlist(append(append([]string(nil), runtime.ManagementAllowlist...), e.cfg.Defense.Allowlist...))

	incidents := engine.EvaluatePCR(now)
	for _, incident := range incidents {
		e.emitStyxPhase2Incident(incident)
	}
	return next
}

// styxIngressStatusQuery resolves the status source. Production uses the
// authenticated CoreClient; tests inject the engine's rxStatusQuery seam.
func (e *XDREngine) styxIngressStatusQuery() (CoreStyxIngressStatus, error) {
	if e == nil || e.styxPhase2 == nil {
		return CoreStyxIngressStatus{}, ErrStyxIngressUnavailable
	}
	if query := e.styxPhase2.RxStatusQueryForTest(); query != nil {
		return query()
	}
	if e.core == nil {
		return CoreStyxIngressStatus{}, ErrStyxIngressUnavailable
	}
	return e.core.StyxIngressStatus()
}

// consumeStyxIngressStatus projects one STYX_INGRESS_STATUS answer onto the
// engine and the (additive) beacon capability field. Transitions between
// "missing", "attached" and "not attached" are recorded as `info` events only:
// a missing RX capability must never degrade the platform.
//
// Lock order: the engine mutex is released by ApplyIngressStatus before the
// beacon setter is called, so no lock cycle with `applyStyxBeaconSettings`
// (beacon lock -> engine read) can form. The event texts stay in the root.
func (e *XDREngine) consumeStyxIngressStatus(status CoreStyxIngressStatus, statusErr error, now time.Time) {
	if e == nil || e.styxPhase2 == nil {
		return
	}
	transition := e.styxPhase2.ApplyIngressStatus(status, statusErr, now)

	// Additive project onto the beacon path: metadata/reporting only, the
	// Phase-1 rx ratio gate (`RxObservationAvailable`) stays untouched.
	if e.styxBeacon != nil {
		e.styxBeacon.SetRxObservationCapability(transition.Available)
	}
	// The first status answer is always announced (verified baseline); later
	// answers only on a real transition, so the event stream never repeats the
	// same capability fact on every five-second poll.
	if e.state == nil || !transition.ShouldAnnounce() {
		return
	}
	switch {
	case !transition.Known:
		e.state.AddEvent(Event{
			Severity: "info", Kind: "styx.phase2_rx_capability_missing", Source: "kernel",
			Message: "StyX phase-2 ingress RX capability is missing (old core, rejected command or object without the AP-6 program); this is a capability fact, not a degradation. PCR is not computed from tx-only data and correlation quality stays NONE/TEMPORAL.",
		})
	case transition.Available:
		e.state.AddEvent(Event{
			Severity: "info", Kind: "styx.phase2_rx_available", Source: "kernel",
			Message: "StyX phase-2 ingress RX observer is attached; PCR may claim OBSERVED correlation for entities with matched inbound flow samples.",
		})
	default:
		e.state.AddEvent(Event{
			Severity: "info", Kind: "styx.phase2_rx_unavailable", Source: "kernel",
			Message: "StyX phase-2 ingress RX observer is not attached; PCR is not computed from tx-only data and correlation quality stays NONE/TEMPORAL.",
		})
	}
}

// emitStyxPhase2Incident is the detector's sink. Evidence first, then the
// incident; it never calls `respond()` and therefore can never kill, contain or
// otherwise act on this evidence.
func (e *XDREngine) emitStyxPhase2Incident(incident XDRIncident) {
	if e == nil || e.state == nil {
		return
	}
	incident.Severity = strings.ToLower(strings.TrimSpace(incident.Severity))
	evidenceErr := e.state.RecordEvidence(EvidenceRecord{
		Severity: incident.Severity, Kind: "xdr.styx_pcr_exfil", Source: styxPhase2SensorName,
		Message: "StyX phase-2 PCR exfiltration evidence recorded before any response: " + incident.Summary,
		Target:  incident.Remote, Time: incident.Time,
	})
	if evidenceErr != nil {
		// No evidence, no active response; the incident is still recorded with an
		// outcome that says why nothing happened.
		incident.Action = "none"
		incident.Outcome = "mandatory evidence commit failed; the phase-2 PCR detector never takes active response and the containment path is untouched"
		e.appendIncident(incident)
		return
	}
	e.appendIncident(incident)
	e.state.AddEvent(Event{
		Severity: "high", Kind: "xdr.styx_pcr_exfil", Source: styxPhase2SensorName,
		Message: incident.Summary, Target: incident.Remote,
	})
}

// phase2ObserveFlowBatch feeds one drained flow batch into the phase-2 window.
// The beacon detector remains the only consumer of the Phase-1 asymmetry rules.
func (e *XDREngine) phase2ObserveFlowBatch(events []CoreStyxFlowEvent, now time.Time) {
	if e == nil || e.styxPhase2 == nil || len(events) == 0 {
		return
	}
	e.styxPhase2.ObserveBatch(events, now.UTC())
}

// StyxPhase2Report projects the bounded phase-2 state for the anti-spyware
// report. It never mutates detection state and never initiates a response.
func (e *XDREngine) StyxPhase2Report() StyxPhase2Report {
	if e == nil || e.styxPhase2 == nil {
		return StyxPhase2Report{RxObservation: "unknown", IdleHint: "unavailable"}
	}
	return e.styxPhase2.Report(time.Now().UTC())
}
