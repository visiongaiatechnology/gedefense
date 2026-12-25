// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package integrity

// FIM health states are the single source of truth for every consumer of FIMStatus.Health.
//
// They are constants rather than string literals because a drift between producer and consumer
// is invisible: the hardening posture used to compare against "HEALTHY" while this engine
// reported "VERIFIED", so a fully verified baseline was scored as unprotected forever.
const (
	FIMHealthNoBaseline  = "NO_BASELINE"
	FIMHealthQuarantined = "QUARANTINED"
	FIMHealthPending     = "PENDING"
	FIMHealthDegraded    = "DEGRADED"
	FIMHealthTampered    = "TAMPERED"
	FIMHealthVerified    = "VERIFIED"
	FIMHealthDisabled    = "DISABLED"
)

// FIMIntegrityVerified reports whether the published FIM health means "the whole protected set
// matched the authenticated baseline". Only this state is a pass; PENDING is not yet evidence
// and TAMPERED/DEGRADED/QUARANTINED are failures. The root compatibility facade keeps the
// historical name fimIntegrityVerified as a thin delegation.
func FIMIntegrityVerified(health string) bool {
	return health == FIMHealthVerified
}
