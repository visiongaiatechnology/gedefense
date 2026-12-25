// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / W4-S1+S2+S3: pure compatibility facade for the StyX egress, beacon,
// phase-2, syncer and cgroup-identity core that moved to control/internal/styx
// (styx_egress.go, styx_beacon.go, styx_phase2*.go, styx_syncer*.go and
// styx_cgroup_*.go).
//
// This file contains aliases, constants and thin delegations only. It never
// references another root package symbol (no *XDREngine, *State, *CoreClient or
// *IncidentCorrelator in a signature), so the dependency matrix keeps it as a
// singleton with 0 root-outbound edges. The root bridge (styx_policy.go), the
// views (styx_views.go), the *XDREngine wiring (xdr.go) and the StoryIngestor
// adapter live in their historical files.
//
// The temporary S1 wrappers saturatingAdd/sanitizeBeaconComm were removed in
// S2: the phase-2 engine now calls the internal helpers directly. W4-S3 added
// the syncer/cgroup aliases, NewStyxPolicySyncer (through PolicyCore and
// state.EventSink) and the historical boundedStyxText wrapper.

import (
	"net"
	"net/netip"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	"github.com/visiongaiatechnology/gedefense/control/internal/styx"
)

// ---------------------------------------------------------------- type aliases

// True aliases: method sets, JSON tags, field order and receiver types stay
// those of the moved types. No root copy is defined here.
type (
	EgressPolicyMode        = styx.EgressPolicyMode
	EgressRule              = styx.EgressRule
	StyxEngine              = styx.StyxEngine
	StyxException           = styx.StyxException
	StyxValidationException = styx.StyxValidationException
	StyxSecurityException   = styx.StyxSecurityException

	StyxBeaconConfig       = styx.StyxBeaconConfig
	StyxBeaconEngine       = styx.StyxBeaconEngine
	StyxBeaconFlowSnapshot = styx.StyxBeaconFlowSnapshot
	StyxBeaconSnapshot     = styx.StyxBeaconSnapshot

	StyxPhase2Engine       = styx.StyxPhase2Engine
	StyxPhase2Report       = styx.StyxPhase2Report
	StyxPhase2EntityReport = styx.StyxPhase2EntityReport
	StyxSessionSummary     = styx.StyxSessionSummary

	// W4-S3: syncer status and cgroup identity DTOs keep their JSON layout and
	// field order through true aliases of the moved types.
	StyxSyncStatus    = styx.StyxSyncStatus
	StyxIdentityState = styx.IdentityState

	// styxStoryPort is the unexported spelling used by the xdr.go wiring; a
	// missing correlator stays an untyped nil interface, never a typed nil.
	styxStoryPort = styx.StoryIngestor

	// W4-S3: historical package-main spellings for the syncer/cgroup ports. The
	// root wiring, the *XDREngine field and the root tests keep these names.
	styxPolicySyncer   = styx.PolicySyncer
	styxPolicyCore     = styx.PolicyCore
	styxCgroupResolver = styx.CgroupResolver
)

// -------------------------------------------------------------------- constants

const (
	EgressModeDefaultDeny   = styx.EgressModeDefaultDeny
	EgressModeWhitelistOnly = styx.EgressModeWhitelistOnly
	EgressModeMonitored     = styx.EgressModeMonitored

	MaxTrackedBeaconFlows = styx.MaxTrackedBeaconFlows
	MaxFlowsPerCgroup     = styx.MaxFlowsPerCgroup
	FlowTTLSeconds        = styx.FlowTTLSeconds
	MaxIncidentsPerMinute = styx.MaxIncidentsPerMinute
	DedupeSeconds         = styx.DedupeSeconds

	StyxBeaconEventPeriodicity = styx.StyxBeaconEventPeriodicity
	StyxBeaconEventAsymmetry   = styx.StyxBeaconEventAsymmetry
	StyxBeaconEventDirectIP    = styx.StyxBeaconEventDirectIP
	StyxBeaconRulePeriodicity  = styx.StyxBeaconRulePeriodicity
	StyxBeaconRuleAsymmetry    = styx.StyxBeaconRuleAsymmetry
	StyxBeaconRuleDirectIP     = styx.StyxBeaconRuleDirectIP

	// Phase-2 bridge cadence and sensor identity. The historical root spellings
	// stay available to the bridge and the root tests; the values stay owned by
	// internal/styx.
	styxPhase2PollInterval  = styx.Phase2PollInterval
	styxPhase2RetryInterval = styx.Phase2RetryInterval
	styxPhase2SensorName    = styx.Phase2SensorName
)

// --------------------------------------------------------------------- wrappers

// NewStyxEngine constructs the Go-side StyX egress engine through the
// StoryIngestor port. The root xdr.go wiring passes a styxStoryIngestor adapter
// only when the correlator is non-nil.
func NewStyxEngine(mode EgressPolicyMode, story styx.StoryIngestor, sink func(state.XDRIncident) error) *StyxEngine {
	return styx.NewStyxEngine(mode, story, sink)
}

// NewStyxValidationException keeps the historical constructor available in the
// composition root; it returns the moved exception type itself.
func NewStyxValidationException(msg string, err error) *StyxValidationException {
	return styx.NewStyxValidationException(msg, err)
}

// NewStyxSecurityException keeps the historical constructor available in the
// composition root; it returns the moved exception type itself.
func NewStyxSecurityException(msg string, err error) *StyxSecurityException {
	return styx.NewStyxSecurityException(msg, err)
}

// ClassifyEgressDestination is the shared outbound-destination predicate used
// by the feed, L7 and StyX paths.
func ClassifyEgressDestination(ip net.IP) (bool, string) {
	return styx.ClassifyEgressDestination(ip)
}

// IsForbiddenEgressIP is the shared boolean form of ClassifyEgressDestination.
func IsForbiddenEgressIP(ip net.IP) bool {
	return styx.IsForbiddenEgressIP(ip)
}

// IsCloudMetadataDestination preserves the historical SSRF predicate used by
// the StyX egress engine.
func IsCloudMetadataDestination(ip net.IP) bool {
	return styx.IsCloudMetadataDestination(ip)
}

// NewStyxBeaconEngine constructs the passive beacon/exfiltration detector
// through the StoryIngestor port. The sink is the root evidence-first incident
// path (emitStyxBeaconIncident) in production.
func NewStyxBeaconEngine(cfg StyxBeaconConfig, story styx.StoryIngestor, sink func(state.XDRIncident) error) *StyxBeaconEngine {
	return styx.NewStyxBeaconEngine(cfg, story, sink)
}

// NewStyxPhase2Engine constructs the inert phase-2 PCR/session engine. The root
// bridge drives it through ObserveBatch/EvaluatePCR/RefreshSessions/Report.
func NewStyxPhase2Engine() *StyxPhase2Engine {
	return styx.NewStyxPhase2Engine()
}

// NewStyxPolicySyncer constructs the kernel policy syncer through the
// PolicyCore and state.EventSink ports. The root xdr.go wiring passes an
// untyped nil PolicyCore when no core is attached, so the syncer's `s.core ==
// nil` capability guard stays honest instead of dereferencing a typed nil
// *CoreClient.
func NewStyxPolicySyncer(core styx.PolicyCore, events state.EventSink, runtime settings.RuntimeSettings) *styxPolicySyncer {
	return styx.NewPolicySyncer(core, events, runtime)
}

// boundedStyxText keeps the historical root spelling for the bounded status
// text shared by the syncer/flow-health status and the xdr_* consumers; the
// single implementation lives in internal/styx (BoundedText).
func boundedStyxText(err error) string {
	return styx.BoundedText(err)
}

// parseAllowlistPrefixes keeps the root helper name used by the settings
// projection.
func parseAllowlistPrefixes(entries []string) []netip.Prefix {
	return styx.ParseAllowlistPrefixes(entries)
}
