// Package-main adapter for the extracted protection-status projection (Wave 2C).
//
// The derivation lives in Layer 2c (control/internal/state/protection.go). This
// wrapper keeps the historical package-main signature, evaluates the two
// root-only predicates the neutral input expects (isXDROperationallyDegraded
// and testModeProtectionSuffix) and delegates without changing any result.
package main

import (
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// deriveProtectionStatus keeps the historical package-main signature: the
// caller passes the full Snapshot and the release-owned XDR mode; the facade
// projects the facts the pure derivation actually uses into ProjectionInput.
func deriveProtectionStatus(snap Snapshot, releaseXDRMode string) ProtectionStatus {
	return statecore.DeriveProtectionStatus(statecore.ProjectionInput{
		ReleasePhase:           snap.Release.Phase,
		EmergencyStop:          snap.Release.EmergencyStop,
		Enforcement:            snap.Enforcement,
		KernelPolicyState:      snap.Release.KernelPolicyState,
		XDREnabled:             snap.XDR.Enabled,
		XDRMode:                snap.XDR.Mode,
		ReleaseXDRMode:         releaseXDRMode,
		XDRDegraded:            isXDROperationallyDegraded(snap.XDR),
		CoreConnected:          snap.CoreConnected,
		CoreMode:               snap.CoreMode,
		KineticEnabled:         snap.Settings.Kinetic.Enabled,
		KineticMode:            snap.Settings.Kinetic.EnforcementMode,
		KineticCoverageSummary: snap.Coverage.Summary,
		L7Enabled:              snap.L7.Enabled,
		L7Mode:                 snap.L7.Mode,
		L7CoverageReason:       snap.L7.CoverageReason,
		EvidenceEnabled:        snap.Evidence.Enabled,
		EvidenceHealthy:        snap.Evidence.Healthy,
		EvidenceVerifyScope:    snap.Evidence.VerifyScope,
		TestModeSuffix:         testModeProtectionSuffix(snap.Settings, time.Now().UTC()),
	})
}
