// Package-main compatibility facade for control/internal/state (Wave 2C).
//
// The pure state projection core - status DTOs (including the nine leaf status
// views, Wave 3/State-Hub S1, and the XDR status/incident contracts, Wave 3/
// State-Hub S2), protection-status derivation, Titan exec core-mode projection,
// block TTL helpers and evidence identifier minting - lives in the Layer-2c
// package control/internal/state. State, Snapshot, cloneReleaseStatus and the
// persistence/engine-pointer hub stay in the root composition (documented 2C
// residual) and keep using the historical package-main names.
//
// This file keeps those names and signatures available:
//
//   - Event, Telemetry, ProtectionDomain, ProtectionStatus,
//     DetectionRulesCount and StreamDiagnostics, the nine S1 leaf status
//     DTOs (ReleaseStatus, ReleaseReadiness, ReleaseReadinessSet,
//     WitnessStatus, WitnessCheckpointStatus, WitnessAckStatus,
//     WitnessOutboxStatus, StartupStatus, StartupModuleStatus) and the ten S2
//     XDR contracts (XDRStatus, BehaviorSummary, RansomSensorStatus,
//     CredentialGuardStatus, XDRIncident, AttackStoryNode, GIEFEnvelope,
//     GIEFCapability, SBCContext, PermitDecision) are type aliases (one
//     struct, identical JSON wire format, no copy). FindingExplainability
//     remains the existing alias on internal/policy in explainability.go and
//     is intentionally not redeclared here;
//   - randomID delegates to state.RandomID;
//   - blockExpired delegates to state.BlockExpired and the State method
//     blockExpiryDeadline reads the root-owned blockDeadlines map and delegates
//     the pure selection to state.BlockExpiryDeadline.
//
// The transitional facade is removed in Welle 5.
package main

import (
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// ---- DTO aliases -----------------------------------------------------------

// Event, Telemetry, ProtectionDomain, ProtectionStatus, DetectionRulesCount and
// StreamDiagnostics remain the historical package-main names for the state
// wire types. Aliases (not new defined types) keep JSON tags, assignments,
// conversions and method sets identical to the former package-main structs.
type (
	Event               = statecore.Event
	Telemetry           = statecore.Telemetry
	ProtectionDomain    = statecore.ProtectionDomain
	ProtectionStatus    = statecore.ProtectionStatus
	DetectionRulesCount = statecore.DetectionRulesCount
	StreamDiagnostics   = statecore.StreamDiagnostics

	// Wave 3 / State-Hub S1: leaf status views extracted to internal/state.
	ReleaseStatus           = statecore.ReleaseStatus
	ReleaseReadiness        = statecore.ReleaseReadiness
	ReleaseReadinessSet     = statecore.ReleaseReadinessSet
	WitnessStatus           = statecore.WitnessStatus
	WitnessCheckpointStatus = statecore.WitnessCheckpointStatus
	WitnessAckStatus        = statecore.WitnessAckStatus
	WitnessOutboxStatus     = statecore.WitnessOutboxStatus
	StartupStatus           = statecore.StartupStatus
	StartupModuleStatus     = statecore.StartupModuleStatus

	// Wave 3 / State-Hub S2: XDR contracts extracted to internal/state.
	// FindingExplainability remains the existing policy alias in
	// explainability.go; it is intentionally not redeclared here.
	XDRStatus             = statecore.XDRStatus
	BehaviorSummary       = statecore.BehaviorSummary
	RansomSensorStatus    = statecore.RansomSensorStatus
	CredentialGuardStatus = statecore.CredentialGuardStatus
	XDRIncident           = statecore.XDRIncident
	AttackStoryNode       = statecore.AttackStoryNode
	GIEFEnvelope          = statecore.GIEFEnvelope
	GIEFCapability        = statecore.GIEFCapability
	SBCContext            = statecore.SBCContext
	PermitDecision        = statecore.PermitDecision
)

// ---- identifier minting ----------------------------------------------------

// randomID keeps the historical package-main signature and delegates to the
// extracted Layer-2c identifier source.
func randomID() string {
	return statecore.RandomID()
}

// ---- block TTL helpers -----------------------------------------------------

// blockExpired keeps the historical package-main signature and delegates to
// the extracted pure expiry predicate.
func blockExpired(deadline, wallNow, monoNow time.Time) bool {
	return statecore.BlockExpired(deadline, wallNow, monoNow)
}

// blockExpiryDeadline keeps the historical State method: the monotonic deadline
// map stays owned by the root State, the selection logic is the extracted
// state.BlockExpiryDeadline.
func (s *State) blockExpiryDeadline(target string, entry BlockEntry) time.Time {
	deadline, hasDeadline := s.blockDeadlines[target]
	return statecore.BlockExpiryDeadline(deadline, hasDeadline, entry.ExpiresAt)
}
