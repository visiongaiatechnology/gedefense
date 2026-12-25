// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

// Package kinetic holds the Layer-3 Kinetic detection, response and telemetry
// core: coverage/telemetry DTOs and the bounded event queue, the rule registry,
// the strike cache, the detection engine with its rule/evaluation pipeline, the
// live window aggregation, the L7/TLS signal ingestion, the safe response engine
// (gates, allowlist, rate limit, reputation, commit/rollback) and the read-only
// kinetic-to-XDR context correlator.
//
// All state, core, evidence, test-mode, release truth, and host self-IP guard
// access goes through the ports below; the composition root implements them on
// *State, *CoreClient and *XDREngine. Kernel/netlink/core-IPC calls, StyX,
// release control, the self-IP guard implementation and HTTP handlers stay in
// the composition root (Welle 4, K1/K2/K3a).
package kinetic

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

// StatePort is the exact State surface used by the Kinetic detection core (four
// methods). *State implements it without an adapter: the signatures are identical
// types (state.Event, contracts.PolicyBlock, state.KineticTelemetry).
//
// A nil StatePort is accepted by NewKineticEngine and keeps the historical
// "no state" guards. Callers must pass an untyped nil literal, not a typed nil
// *State pointer: a typed nil stored in the interface is non-nil and the guards
// would call its methods.
type StatePort interface {
	AddEvent(state.Event)
	BlocksSnapshot() []contracts.PolicyBlock
	KineticTelemetry() state.KineticTelemetry
	UpdateKineticTelemetry(func(*state.KineticTelemetry))
}

// ThreatMatcher is the read-only membership surface of one live threat feed.
// *feeds.ThreatIndex implements it; the engine stores the live index value, so
// in-place feed reloads (Replace) stay visible without a new generation cache.
// Matcher fields may be nil and are nil-guarded at every use.
type ThreatMatcher interface {
	ContainsString(string) bool
}

// ResponseReadiness is the narrow projection of State.Modes()/State.Snapshot()
// used by the response readiness gate. The full root snapshot is not L3-viable
// and stays in the composition root; the *State adapter computes the same
// release/sensor/allowlist/policy/core verdict as the former direct checks.
type ResponseReadiness struct {
	NetworkMode           string
	ReleasePhase          string
	ReleaseReady          bool
	ReleaseEmergencyStop  bool
	ReleaseEnforcing      bool // Phase==enforce && Ready && !EmergencyStop (computed by the root adapter)
	IngressSensorPresent  bool
	IngressSensorStatus   state.SensorCoverageStatus
	IngressSensorRequired bool
	AllowlistReady        bool
	PolicyVerified        bool
	CoreConnected         bool
}

// ResponseStatePort is the State surface used by the response engine. It is
// deliberately separate from StatePort: the detection core keeps its four-method
// port. *State satisfies it through its existing methods plus the thin adapters
// declared in control/state.go; BlockEntry/EvidenceRecord/KineticTelemetry are
// alias-identical to the internal DTOs, so no wrapper is required for them.
//
// A nil ResponseHost is accepted by the constructor for test fixtures and keeps
// the historical nil-state guards. Callers must pass an untyped nil literal, not
// a typed nil *State pointer.
type ResponseStatePort interface {
	KineticResponseReadiness() ResponseReadiness
	BlockByTarget(target string) (contracts.PolicyBlock, bool)
	AddBlockAt(target, reason, source string, ttl time.Duration, enforced bool, maxEntries int, now time.Time) (contracts.PolicyBlock, error)
	RestoreBlock(contracts.PolicyBlock)
	RemoveBlockByID(id string) (contracts.PolicyBlock, bool)
	RecordEvidence(evidence.Record) error
	UpdateKineticTelemetry(func(*state.KineticTelemetry))
}

// ResponseAuditPort is the incident, test-mode and host self-IP audit surface of
// the response engine. The host self-IP guard itself stays in the root
// (control/self_ip_guard.go); the port only projects its match function and the
// dedicated KINETIC.SELF_BAN_PREVENTED audit sink onto *State.
type ResponseAuditPort interface {
	AddIncident(state.XDRIncident)
	KineticResponseTestMode() *testmode.Settings
	ReconcileKineticTestModeExpiry(now time.Time)
	NoteKineticTestModeSuppression(target, source, ruleID string, now time.Time) uint64
	RecordKineticTestModeAudit(kind, severity, message, target, ruleID, action string, wouldTTL int64, now time.Time)
	KineticHostSelfIPMatch(target string) (bool, string, error)
	RecordKineticSelfBanPrevented(target, ruleID, source, detail string, now time.Time)
}

// ResponseHost is the complete root surface of the response engine. *State
// implements it; it is intentionally wider than StatePort and never replaces it.
type ResponseHost interface {
	ResponseStatePort
	ResponseAuditPort
}

// BlockCore is the minimal kernel containment surface of the response engine:
// the legacy ADD/DEL command pair. *CoreClient and the test mock satisfy it.
type BlockCore interface {
	Add(target string) error
	Delete(target string) error
}

// AdditiveContainmentCore is the optional additive containment command family a
// CoreClient exposes through its promoted methods. It is preferred over the
// legacy ADD/DEL pair so the response engine uses CONTAIN_ADD/CONTAIN_DEL when
// available and falls back to Add/Delete for fakes and old cores.
type AdditiveContainmentCore interface {
	ContainAdd(target string) error
	ContainDelete(target string) error
}

// AddContainment prefers the additive containment command family and falls back
// to the legacy ADD command for fakes and old cores.
func AddContainment(core BlockCore, target string) error {
	if c, ok := core.(AdditiveContainmentCore); ok {
		return c.ContainAdd(target)
	}
	return core.Add(target)
}

// DeleteContainment prefers the additive containment command family and falls
// back to the legacy DEL command for fakes and old cores.
func DeleteContainment(core BlockCore, target string) error {
	if c, ok := core.(AdditiveContainmentCore); ok {
		return c.ContainDelete(target)
	}
	return core.Delete(target)
}

// XDRBatchBlock is the projection of one committed kinetic block needed by the
// batched XDR context. The response engine's pending transaction stays internal
// to this package; the root runtime maps its pending blocks onto this DTO.
type XDRBatchBlock struct {
	RuleID string
	Target string
}

// XDRContextSink is the read-only XDR surface used by XDRContext. *XDREngine
// implements it through three thin methods in control/xdr_correlator.go; the
// XDR correlator, incident store and state event ring stay in the root.
type XDRContextSink interface {
	IngestKineticAttackNode(now time.Time, actor, entityFamily, category string, node state.AttackStoryNode) (nodes []state.AttackStoryNode, evidenceRoot, chainID string, ok bool)
	AppendXDRIncident(state.XDRIncident)
	AddXDRKineticEvent(state.Event)
}
