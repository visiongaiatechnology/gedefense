// STATUS: DIAMANT VGT SUPREME
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

func init() {
	setXDRSoftwareVersion(version)
}

type XDRIntegrityReport struct {
	Component       string                  `json:"component"`
	Health          string                  `json:"health"`
	XDRDegraded     bool                    `json:"xdr_degraded"`
	DegradedReason  string                  `json:"degraded_reason,omitempty"`
	RecoveryAllowed bool                    `json:"recovery_allowed"`
	Ledger          IncidentIntegrityStatus `json:"ledger"`
}

func (e *XDREngine) IncidentIntegrityReport() XDRIntegrityReport {
	if e == nil || e.logger == nil {
		return XDRIntegrityReport{
			Component: "xdr_incident_ledger", Health: "unavailable", XDRDegraded: true,
			DegradedReason: "incident logger unavailable",
			Ledger:         IncidentIntegrityStatus{Healthy: false, ReasonCode: "LOGGER_UNAVAILABLE"},
		}
	}
	status := e.logger.IntegrityStatus()
	degraded, reason := e.degradedState()
	health := "healthy"
	if !status.Healthy || degraded {
		health = "degraded"
	}
	return XDRIntegrityReport{
		Component: "xdr_incident_ledger", Health: health, XDRDegraded: degraded,
		DegradedReason: reason, RecoveryAllowed: e.incidentRecoveryAllowed() && status.Recoverable,
		Ledger: status,
	}
}

func (e *XDREngine) VerifyIncidentIntegrity(ctx context.Context) (XDRIntegrityReport, error) {
	if e == nil || e.logger == nil {
		return e.IncidentIntegrityReport(), errors.New("incident logger unavailable")
	}
	if err := ctx.Err(); err != nil {
		return e.IncidentIntegrityReport(), err
	}
	if err := e.logger.Verify(); err != nil {
		e.markDegradedCause("incident_log", "incident log verification failed: "+err.Error())
		return e.IncidentIntegrityReport(), err
	}
	return e.IncidentIntegrityReport(), nil
}

func (e *XDREngine) RecoverIncidentLedger(ctx context.Context, reason string) (IncidentRecoveryResult, error) {
	if e == nil || e.logger == nil {
		return IncidentRecoveryResult{}, errors.New("incident logger unavailable")
	}
	select {
	case <-ctx.Done():
		return IncidentRecoveryResult{}, ctx.Err()
	case <-e.recoveryGate:
	}
	defer func() { e.recoveryGate <- struct{}{} }()

	// Recovery used to require observe enforcement. That guard was written when an automatic
	// fall-back emptied the kernel policy, so a recovering operator was already unarmed; under
	// fail-closed retention the platform keeps enforcing while it is degraded, and the guard
	// turned into a deadlock: the incident ledger could only be recovered by first giving up the
	// protection that the recovery exists to preserve, and the degradation that pauses automatic
	// response could never be cleared. What actually matters for auditability is that the
	// archived segment is sealed with a manifest and that the recovery itself is written to the
	// evidence ledger - both of which happen below, whatever the enforcement mode is.

	if !e.incidentRecoveryAllowed() {
		return IncidentRecoveryResult{}, errors.New("XDR has additional degraded causes or no recoverable incident-ledger degradation")
	}
	status := e.logger.IntegrityStatus()
	if status.Healthy && !status.Quarantined {
		return IncidentRecoveryResult{}, errIncidentRecoveryNotRequired
	}
	if !status.Recoverable {
		return IncidentRecoveryResult{}, errIncidentRecoveryNotAllowed
	}
	if e.state == nil || e.state.EvidenceLedger() == nil {
		return IncidentRecoveryResult{}, errors.New("mandatory evidence ledger unavailable")
	}

	reasonDigest := sha256.Sum256([]byte(reason))
	reasonSHA := hex.EncodeToString(reasonDigest[:])
	started := EvidenceRecord{
		Severity: "high", Kind: "xdr.recovery_started", Source: "operator",
		Message: "Operator-authorized XDR incident-ledger recovery started",
		Target:  "reason_sha256:" + reasonSHA,
	}
	if err := e.state.RecordEvidence(started); err != nil {
		e.markDegradedCause("evidence", "mandatory evidence ledger unavailable during XDR recovery")
		return IncidentRecoveryResult{}, err
	}

	result, err := e.logger.Recover(ctx, reasonSHA)
	if err != nil {
		_ = e.state.RecordEvidence(EvidenceRecord{
			Severity: "critical", Kind: "xdr.recovery_failed", Source: "xdr",
			Message: "XDR incident-ledger recovery failed; fail-closed state retained",
			Target:  "reason_sha256:" + reasonSHA,
		})
		return IncidentRecoveryResult{}, err
	}

	if err := e.state.RecordEvidence(EvidenceRecord{
		Severity: "high", Kind: "xdr.corrupt_chain_archived", Source: "xdr",
		Message: "Corrupt XDR incident chain archived before reinitialization",
		Target:  "archive:" + result.ArchiveID + " manifest_sha256:" + result.ManifestSHA256,
	}); err != nil {
		e.markDegradedCause("evidence", "mandatory evidence ledger unavailable during XDR recovery")
		return IncidentRecoveryResult{}, err
	}
	if err := e.logger.Verify(); err != nil {
		e.markDegradedCause("incident_log", "fresh incident log verification failed: "+err.Error())
		return IncidentRecoveryResult{}, err
	}
	if e.behavior != nil {
		if summary := e.behavior.Summary(); e.cfg.XDR.BehaviorEnabled && !summary.IntegrityOK {
			e.markDegradedCause("behavior", "behavior profile integrity failure: "+summary.Error)
			return IncidentRecoveryResult{}, errors.New("behavior profile integrity is not healthy")
		}
	}
	if err := e.state.RecordEvidence(EvidenceRecord{
		Severity: "info", Kind: "xdr.new_chain_verified", Source: "xdr",
		Message: "Fresh XDR incident chain verified after forensic recovery",
		Target:  "archive:" + result.ArchiveID,
	}); err != nil {
		e.markDegradedCause("evidence", "mandatory evidence ledger unavailable during XDR recovery")
		return IncidentRecoveryResult{}, err
	}
	if err := e.state.RecordEvidence(EvidenceRecord{
		Severity: "info", Kind: "xdr.recovery_completed", Source: "xdr",
		Message: "XDR incident-ledger recovery completed; protection promotion remains operator-controlled",
		Target:  "archive:" + result.ArchiveID,
	}); err != nil {
		e.markDegradedCause("evidence", "mandatory evidence ledger unavailable during XDR recovery")
		return IncidentRecoveryResult{}, err
	}

	e.clearDegradedCause("incident_log")
	result.Integrity = e.logger.IntegrityStatus()
	return result, nil
}
