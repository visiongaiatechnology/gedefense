// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / W4-K1+K2 compatibility facade for control/internal/kinetic.
//
// The Kinetic detection and telemetry core (coverage/telemetry DTOs, bounded
// event queue, rule registry, strike cache, engine, rule/evaluation pipeline,
// live windows, L7/TLS signal ingestion) and the kinetic response engine (gates,
// allowlist, rate limit, reputation, commit/rollback) moved into the Layer-3
// package internal/kinetic. This file keeps every historical package-main name
// available for the unchanged root runtime, XDR context, handlers, state hub
// and tests. It contains no detection, cache, window, evaluation, signal or
// response logic: only type/constant aliases and thin delegation wrappers.
//
// The facade is deliberately pure: its wrappers name internal/config types and
// kinetic.StatePort (never the root aliases Config, KineticConfig or State), so
// it has zero outbound edges into root files and stays a singleton after the
// move. Threat-intelligence wiring lives in server.go (nil-safe), the L7 signal
// mapping in main_runtime.go.
//
// What stays root: kinetic_runtime.go (K3b deferred to Welle 5),
// server_handlers_kinetic.go, the self-IP guard implementation, the state hub,
// core/evidence/styx/release/geo wiring and all HTTP handlers. K3a moved the
// XDR context into internal/kinetic; its root sink methods live in
// xdr_correlator.go.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/kinetic"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Wave 3 / State-Hub S3c alias anchor A: the three Kinetic/Coverage enum types
// and the four coverage/telemetry DTOs are defined in internal/state (NOT
// state_compat.go). A root alias must stay the *same defined type* - not a
// copy, wrapper or converted struct - so reflect identity, the internal/state
// package path, byte-identical JSON and the DefenseLayer-keyed map types hold.
type (
	DefenseLayer         = state.DefenseLayer
	EnforcementMode      = state.EnforcementMode
	SensorCoverageStatus = state.SensorCoverageStatus
	SensorCoverage       = state.SensorCoverage
	SystemCoverage       = state.SystemCoverage
	DefenseLayerState    = state.DefenseLayerState
	KineticTelemetry     = state.KineticTelemetry
)

// Enum constants: same typed values as internal/kinetic and internal/state.
const (
	LayerIngressNetwork = kinetic.LayerIngressNetwork
	LayerHostXDR        = kinetic.LayerHostXDR
	LayerEgress         = kinetic.LayerEgress
	LayerApplicationL7  = kinetic.LayerApplicationL7
	LayerThreatIntel    = kinetic.LayerThreatIntel
	LayerFIM            = kinetic.LayerFIM
	LayerBootTrust      = kinetic.LayerBootTrust
	LayerPolicyTrust    = kinetic.LayerPolicyTrust
)

const (
	EnforcementObserve = kinetic.EnforcementObserve
	EnforcementContain = kinetic.EnforcementContain
	EnforcementBlock   = kinetic.EnforcementBlock
)

const (
	CoverageOnline        = kinetic.CoverageOnline
	CoverageDegraded      = kinetic.CoverageDegraded
	CoverageOffline       = kinetic.CoverageOffline
	CoverageDisabled      = kinetic.CoverageDisabled
	CoverageNotApplicable = kinetic.CoverageNotApplicable
)

// kineticSourceRetention keeps the historical root constant name for the
// bounded source-history horizon of the live API.
const kineticSourceRetention = kinetic.SourceRetention

// Moved Kinetic types: true aliases of internal/kinetic, so JSON layout, field
// order, method sets and method receivers are those of the moved types.
type (
	KineticEvent           = kinetic.KineticEvent
	BoundedEventQueue      = kinetic.BoundedEventQueue
	KineticRuleDefinition  = kinetic.KineticRuleDefinition
	KineticRuleRegistry    = kinetic.KineticRuleRegistry
	KineticStrikeCache     = kinetic.KineticStrikeCache
	KineticStrikeSummary   = kinetic.KineticStrikeSummary
	IngressPacket          = kinetic.IngressPacket
	IPTrackingBucket       = kinetic.IPTrackingBucket
	SubnetV4Bucket         = kinetic.SubnetV4Bucket
	WideV4Bucket           = kinetic.WideV4Bucket
	SubnetV6Bucket         = kinetic.SubnetV6Bucket
	KineticEngine          = kinetic.KineticEngine
	KineticSourceSnapshot  = kinetic.KineticSourceSnapshot
	KineticPortActivity    = kinetic.KineticPortActivity
	KineticTrafficWindow   = kinetic.KineticTrafficWindow
	KineticWindowSpec      = kinetic.KineticWindowSpec
	KineticSubnetAggregate = kinetic.KineticSubnetAggregate
	KineticTopRule         = kinetic.KineticTopRule
	KineticTopPort         = kinetic.KineticTopPort
	KineticTrafficBucket   = kinetic.KineticTrafficBucket
	NetworkDecision        = kinetic.NetworkDecision
	KineticResponseEngine  = kinetic.KineticResponseEngine
	TargetReputation       = kinetic.TargetReputation
)

// Err* are the response engine sentinels and true aliases of the canonical
// internal/kinetic error values, so errors.Is identity is preserved across the
// root runtime, XDR correlator, self-IP guard and tests.
var (
	ErrAllowlistProtected   = kinetic.ErrAllowlistProtected
	ErrBroadSectorProtected = kinetic.ErrBroadSectorProtected
	ErrRateLimitThrottled   = kinetic.ErrRateLimitThrottled
	ErrSubnetEvidenceLow    = kinetic.ErrSubnetEvidenceLow
	ErrEmergencyStopActive  = kinetic.ErrEmergencyStopActive
	ErrResponseNotReady     = kinetic.ErrResponseNotReady
	ErrAutoContainDisabled  = kinetic.ErrAutoContainDisabled
	ErrKernelStateDivergent = kinetic.ErrKernelStateDivergent
	ErrAlreadyEnforced      = kinetic.ErrAlreadyEnforced
)

// NewKineticEngine instantiates the detection engine through the internal
// package. The signature uses config.KineticConfig and kinetic.StatePort
// directly, so the facade never names *State or a root compatibility alias;
// *State and untyped nil both satisfy StatePort at the call sites.
func NewKineticEngine(cfg config.KineticConfig, state kinetic.StatePort, rules *KineticRuleRegistry, allowlist []string) *KineticEngine {
	return kinetic.NewKineticEngine(cfg, state, rules, allowlist)
}

// NewKineticResponseEngine instantiates the response engine through the internal
// package. The signature uses config.Config and kinetic.ResponseHost/BlockCore
// directly, so the facade never names *State, *CoreClient or a root alias.
// Callers must pass an untyped nil for a missing host/core, never a typed nil.
func NewKineticResponseEngine(cfg config.Config, state kinetic.ResponseHost, core kinetic.BlockCore) *KineticResponseEngine {
	return kinetic.NewKineticResponseEngine(cfg, state, core)
}

// NewKineticRuleRegistry initializes the standard Kinetic rule registry.
func NewKineticRuleRegistry() *KineticRuleRegistry {
	return kinetic.NewKineticRuleRegistry()
}

// NewKineticStrikeCache creates the bounded strike aggregation window.
func NewKineticStrikeCache(maxEntries int) *KineticStrikeCache {
	return kinetic.NewKineticStrikeCache(maxEntries)
}

// NewBoundedEventQueue creates the bounded realtime event queue.
func NewBoundedEventQueue(capacity int) *BoundedEventQueue {
	return kinetic.NewBoundedEventQueue(capacity)
}

// EvaluateCoverage derives the nominal system coverage from the sensor map.
func EvaluateCoverage(sensors map[string]SensorCoverage) SystemCoverage {
	return kinetic.EvaluateCoverage(sensors)
}

// DefaultKineticTelemetry returns the fail-safe baseline telemetry.
func DefaultKineticTelemetry() KineticTelemetry {
	return kinetic.DefaultKineticTelemetry()
}

// kineticConfigFromRuntime overlays persisted runtime kinetic settings onto a
// base configuration; the wrapper delegates to the L3 implementation.
func kineticConfigFromRuntime(base config.KineticConfig, runtime settings.KineticRuntimeSettings) config.KineticConfig {
	return kinetic.KineticConfigFromRuntime(base, runtime)
}

// parseKineticWindow resolves the canonical server-side live window spec.
func parseKineticWindow(raw string) (KineticWindowSpec, bool) {
	return kinetic.ParseKineticWindow(raw)
}

// aggregateKineticSubnets rolls bounded source snapshots up to subnet aggregates.
func aggregateKineticSubnets(sources []KineticSourceSnapshot, limit int) []KineticSubnetAggregate {
	return kinetic.AggregateKineticSubnets(sources, limit)
}

// aggregateKineticRules counts events per rule, deterministically sorted.
func aggregateKineticRules(events []KineticEvent, limit int) []KineticTopRule {
	return kinetic.AggregateKineticRules(events, limit)
}

// aggregateKineticPorts counts events per destination port, deterministically sorted.
func aggregateKineticPorts(events []KineticEvent, limit int) []KineticTopPort {
	return kinetic.AggregateKineticPorts(events, limit)
}

// kineticDecisions returns the newest contain/block/drop events in chronological order.
func kineticDecisions(events []KineticEvent, limit int) []KineticEvent {
	return kinetic.KineticDecisions(events, limit)
}

// generateEventID returns a process-unique kinetic event identifier.
func generateEventID() string {
	return kinetic.GenerateEventID()
}
