// Package-main compatibility facade for the extracted ResponseEngine core
// (Wave 2B, control/internal/policy/response_engine.go).
//
// The typed response transactions, capacity/rollback bookkeeping and evidence
// emission live in Layer 2b. This wrapper only adds the two root-owned seams:
//
//   - the hard host self-IP guard callback (self_ip_guard.go, GF-004) and its
//     historical ErrSelfBanPrevented sentinel identity;
//   - the unexported selfIPAudit field that xdr.go and the self-IP guard tests
//     assign after construction to record the State audit event.
//
// All other methods (CalculateTTL, RollbackExpired, ActiveResponses,
// ResolveProcessStartTicks, ...) are promoted from the embedded engine.

package main

import (
	"context"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

// Core response types and constants stay available under their historical
// package-main names.
type (
	ResponseException           = policy.ResponseException
	ResponseValidationException = policy.ResponseValidationException
	ResponseSecurityException   = policy.ResponseSecurityException
	ResponseStorageException    = policy.ResponseStorageException
	ResponseActionType          = policy.ResponseActionType
	ResponseStatus              = policy.ResponseStatus
	CoreActionDispatcher        = policy.CoreActionDispatcher
	ResponseEvidenceSink        = policy.ResponseEvidenceSink
	ResponseRecord              = policy.ResponseRecord
	ResponseConfig              = policy.ResponseConfig
)

const (
	ActionContainIP       = policy.ActionContainIP
	ActionRestrictProcess = policy.ActionRestrictProcess
	ActionIsolateNetwork  = policy.ActionIsolateNetwork
	ActionFreezeExecution = policy.ActionFreezeExecution
	ActionContainCell     = policy.ActionContainCell

	StatusApplied           = policy.StatusApplied
	StatusAlreadyContained  = policy.StatusAlreadyContained
	StatusRollbackRequested = policy.StatusRollbackRequested
	StatusRolledBack        = policy.StatusRolledBack
	StatusDegraded          = policy.StatusDegraded
	StatusFailed            = policy.StatusFailed

	DefaultResponseTTL = policy.DefaultResponseTTL
	MaxEscalatedTTL    = policy.MaxEscalatedTTL
	LookbackWindow24h  = policy.LookbackWindow24h
	MaxResponseRecords = policy.MaxResponseRecords
)

// NewResponseValidationException, NewResponseSecurityException and
// NewResponseStorageException remain the historical constructors.
func NewResponseValidationException(msg string, err error) *ResponseValidationException {
	return policy.NewResponseValidationException(msg, err)
}

func NewResponseSecurityException(msg string, err error) *ResponseSecurityException {
	return policy.NewResponseSecurityException(msg, err)
}

func NewResponseStorageException(msg string, err error) *ResponseStorageException {
	return policy.NewResponseStorageException(msg, err)
}

// DefaultResponseConfig returns the default response TTL/escalation configuration.
func DefaultResponseConfig() ResponseConfig {
	return policy.DefaultResponseConfig()
}

// DeriveResponseUUID, ResolveProcessStartTicks and ResolveProcessTarget remain
// the historical package-main helpers.
func DeriveResponseUUID(incidentUUID string, action ResponseActionType, targetType, targetID string) string {
	return policy.DeriveResponseUUID(incidentUUID, action, targetType, targetID)
}

func ResolveProcessStartTicks(pid int) uint64 {
	return policy.ResolveProcessStartTicks(pid)
}

func ResolveProcessTarget(targetID string) (int, uint64, error) {
	return policy.ResolveProcessTarget(targetID)
}

// ResponseEngine is the root handle around the extracted engine. The unexported
// selfIPAudit field mirrors the historical field that xdr.go assigns after
// NewResponseEngine; ApplyResponse forwards it into the engine before taking the
// engine lock, so the audit hook is installed exactly like before.
type ResponseEngine struct {
	*policy.ResponseEngine
	selfIPAudit func(target, ruleID, detail string, now time.Time)
}

// NewResponseEngine constructs the engine and wires the hard host self-IP guard
// and its historical sentinel identity. Without that wiring the extracted core
// fails closed for automatic IP containments.
func NewResponseEngine(cfg ResponseConfig, dispatcher CoreActionDispatcher, evidenceSink ResponseEvidenceSink) *ResponseEngine {
	engine := policy.NewResponseEngine(cfg, dispatcher, evidenceSink)
	engine.SetSelfIPGuard(selfIPGuardMatch, ErrSelfBanPrevented)
	return &ResponseEngine{ResponseEngine: engine}
}

// ApplyResponse executes a typed mitigation; the only addition over the
// promoted internal method is forwarding the late-bound selfIPAudit hook.
func (e *ResponseEngine) ApplyResponse(
	ctx context.Context,
	now time.Time,
	incidentUUID string,
	action ResponseActionType,
	targetType, targetID string,
	confidence int,
	reasonCode string,
	evidenceRoot string,
) (*ResponseRecord, error) {
	if e == nil || e.ResponseEngine == nil {
		return nil, policy.NewResponseValidationException("response engine unavailable", nil)
	}
	e.ResponseEngine.SetSelfIPAudit(e.selfIPAudit)
	return e.ResponseEngine.ApplyResponse(ctx, now, incidentUUID, action, targetType, targetID, confidence, reasonCode, evidenceRoot)
}
