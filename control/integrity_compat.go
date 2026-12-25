// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 4 / W4-I1 + W4-I2 + W4-I3a + W4-I3b compatibility facade for control/internal/integrity.
//
// The FIM engine, authorized release rebaseline, Chronos Merkle scanner,
// package-integrity scanner, native integrity watcher, Integrity Fabric policy
// projection and their two background runners, the BootTrust collector and the
// kernel-advisory exposure engine (W4-I2), and the hardening posture collector,
// sysctl transaction applier and Host Security Fabric projection (W4-I3a), and
// the kernel-mitigation guard, its MAC-authenticated restore and default probe
// catalogue (W4-I3b) moved into the Layer-3 package internal/integrity. This
// file keeps every historical package-main name available for the unchanged root
// handlers, wiring, state hub and tests. It contains no baseline, scan,
// rebaseline, watcher, trust, advisory, hardening, mitigation, policy or
// boundary logic: only type/constant aliases and thin delegation wrappers.
//
// The facade is deliberately pure: it imports the Layer-1/2 types directly
// (internal/config, internal/secguard, internal/settings, internal/state)
// instead of the root compatibility aliases StorageCipher, SettingsStore, Config,
// AdvisoryConfig or State. It therefore has zero outbound edges into the root
// SCC and stays a singleton after the move. resolveFIMProtectionRoots is
// intentionally NOT here: its candidates come from the root-mutable
// securityProtectionRootCandidates, so main_wire.go calls
// integrity.ResolveFIMProtectionRoots(..., candidates) directly. The Collector
// and ExposureCache instances and their lifecycle stay root; ApplyPolicy/Policy
// remain methods on the alias-identical BootTrustCollector.
//
// What stays root: State.fim / Snapshot.FIM, APIServer fields and handlers,
// main_wire construction, the runFIM/runEvidenceVerification goroutines,
// update finalization, release gating, Titan consumption, the hardening
// collector/applier instances, lifecycle, startup routines, route/JSON
// projection and the evidence ledger; root projects Snapshot.FIM and
// Snapshot.Evidence onto HardeningPostureInputs before calling Collect.
// The mitigation guard instance, APIServer.mitigationGuard, its routes and
// handlers, the startup key/MAC/restore/adopt/auto-apply wiring and the
// probation watcher lifecycle also stay root; only the engine and its persisted
// state moved.
// runEvidenceVerification lives in evidence_adapter_state.go because it is
// evidence governance, not FIM.

import (
	"context"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/integrity"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Historical type names: true aliases, so JSON layout, field order, method
// sets and error identity are those of internal/integrity (and of internal/state
// for the three FIM status DTOs).
type (
	FIMEngine                  = integrity.FIMEngine
	FIMBaseline                = integrity.FIMBaseline
	FIMRecord                  = integrity.FIMRecord
	FIMRebaselineAuthorization = integrity.FIMRebaselineAuthorization
	FIMRebaselineResult        = integrity.FIMRebaselineResult
	FIMRebaselineChange        = integrity.FIMRebaselineChange
	ChronosScanner             = integrity.ChronosScanner
	ChronosCheckpoint          = integrity.ChronosCheckpoint
	ChronosException           = integrity.ChronosException
	ChronosValidationException = integrity.ChronosValidationException
	ChronosStorageException    = integrity.ChronosStorageException
	PackageIntegrityScanner    = integrity.PackageIntegrityScanner
	PackageIntegrityStatus     = integrity.PackageIntegrityStatus
	PackageIntegrityFinding    = integrity.PackageIntegrityFinding
	FIMFinding                 = state.FIMFinding
	FIMScanSummary             = state.FIMScanSummary
	FIMStatus                  = state.FIMStatus

	BootTrustCollector = integrity.BootTrustCollector
	BootTrustReport    = integrity.BootTrustReport
	BootTrustEvidence  = integrity.BootTrustEvidence

	kernelExposureCache  = integrity.KernelExposureCache
	kernelExposureSource = integrity.KernelExposureSource
	KernelExposure       = integrity.KernelExposure
	KernelVerdict        = integrity.KernelVerdict
	KernelAdvisory       = integrity.KernelAdvisory
	KernelAdvisoryMatch  = integrity.KernelAdvisoryMatch
	KernelPrecondition   = integrity.KernelPrecondition
	KernelIdentity       = integrity.KernelIdentity
	KernelVersion        = integrity.KernelVersion
	KernelMitigationInfo = integrity.KernelMitigationInfo
	KernelAdvisoryClass  = integrity.KernelAdvisoryClass

	// W4-I3a: hardening types and ports. True aliases, so JSON layout, field
	// order and method sets stay those of internal/integrity.
	HardeningCheck                = integrity.HardeningCheck
	HardeningDomain               = integrity.HardeningDomain
	HardeningPosture              = integrity.HardeningPosture
	HardeningCollector            = integrity.HardeningCollector
	HardeningDomainFinding        = integrity.HardeningDomainFinding
	HardeningPostureInputs        = integrity.HardeningPostureInputs
	SysctlProfile                 = integrity.SysctlProfile
	SysctlTransactionApplier      = integrity.SysctlTransactionApplier
	SysctlCore                    = integrity.SysctlCore
	SysctlHardeningRecommendation = integrity.SysctlHardeningRecommendation

	// W4-I3b: kernel-mitigation guard types plus the MitigationCore port and the
	// shared KernelExposureCache alias used by the root constructor wrapper.
	KernelExposureCache  = integrity.KernelExposureCache
	MitigationGuard      = integrity.MitigationGuard
	MitigationStatus     = integrity.MitigationStatus
	MitigationPlan       = integrity.MitigationPlan
	MitigationProbe      = integrity.MitigationProbe
	MitigationTransition = integrity.MitigationTransition
	AuxiliaryMitigation  = integrity.AuxiliaryMitigation
	MitigationCore       = integrity.MitigationCore
)

// Historical constant names: the single source of truth is internal/integrity.
const (
	fimHealthNoBaseline  = integrity.FIMHealthNoBaseline
	fimHealthQuarantined = integrity.FIMHealthQuarantined
	fimHealthPending     = integrity.FIMHealthPending
	fimHealthDegraded    = integrity.FIMHealthDegraded
	fimHealthTampered    = integrity.FIMHealthTampered
	fimHealthVerified    = integrity.FIMHealthVerified
	fimHealthDisabled    = integrity.FIMHealthDisabled

	fimRebaselineScopeRelease      = integrity.FIMRebaselineScopeRelease
	fimRebaselineConfirmPhrase     = integrity.FIMRebaselineConfirmPhrase
	fimRebaselineMinReasonBytes    = integrity.FIMRebaselineMinReasonBytes
	fimRebaselineMaxReasonBytes    = integrity.FIMRebaselineMaxReasonBytes
	fimRebaselineMaxPaths          = integrity.FIMRebaselineMaxPaths
	fimRebaselineMaxDroppedDivisor = integrity.FIMRebaselineMaxDroppedDivisor
	fimRebaselineChangeUpdated     = integrity.FIMRebaselineChangeUpdated
	fimRebaselineChangeAdded       = integrity.FIMRebaselineChangeAdded
	fimRebaselineChangeRemoved     = integrity.FIMRebaselineChangeRemoved
)

// Boot-trust and kernel-advisory historical constant names: the single source
// of truth is internal/integrity.
const (
	bootStateObserved     = integrity.BootStateObserved
	bootStateEnabled      = integrity.BootStateEnabled
	bootStateDisabled     = integrity.BootStateDisabled
	bootStateWarning      = integrity.BootStateWarning
	bootStateUnknown      = integrity.BootStateUnknown
	bootStateNotAvailable = integrity.BootStateNotAvailable

	bootTrustStatusVerified     = integrity.BootTrustStatusVerified
	bootTrustStatusObserve      = integrity.BootTrustStatusObserve
	bootTrustStatusNotSupported = integrity.BootTrustStatusNotSupported

	kernelVerdictUnaffected = integrity.KernelVerdictUnaffected
	kernelVerdictVulnerable = integrity.KernelVerdictVulnerable
	kernelVerdictUnknown    = integrity.KernelVerdictUnknown
)

// W4-I3b: the disabled-state marker used by the root mitigation handlers. The
// single source of truth is internal/integrity; the handler text is unchanged.
const mitigationStateDisabled = integrity.MitigationStateDisabled

// Constructors keep the historical package-main names; the returned pointers
// are the alias-identical internal/integrity types. The signatures name the
// Layer-1/2 types directly so this facade never references the root aliases
// StorageCipher or SettingsStore.
func NewFIMEngine(paths []string, baselinePath string, storage *secguard.StorageCipher) (*FIMEngine, error) {
	return integrity.NewFIMEngine(paths, baselinePath, storage)
}

func NewChronosScanner(
	roots []string,
	checkpointPath string,
	batchSize int,
	yieldDuration time.Duration,
	storage ...*secguard.StorageCipher,
) (*ChronosScanner, error) {
	return integrity.NewChronosScanner(roots, checkpointPath, batchSize, yieldDuration, storage...)
}

func NewPackageIntegrityScanner() *PackageIntegrityScanner {
	return integrity.NewPackageIntegrityScanner()
}

// Historical exception constructors delegate to the single source of truth.
func NewChronosValidationException(msg string, err error) *ChronosValidationException {
	return integrity.NewChronosValidationException(msg, err)
}

func NewChronosStorageException(msg string, err error) *ChronosStorageException {
	return integrity.NewChronosStorageException(msg, err)
}

// ComputeMerkleRoot remains available for historical callers; the Chronos
// scanner itself uses the same exported function in internal/integrity.
func ComputeMerkleRoot(fileHashes map[string]string) string {
	return integrity.ComputeMerkleRoot(fileHashes)
}

// Policy projection and comparison wrappers. The evidence parameter is the
// engine-local EvidencePolicyApplier port; *EvidenceLedger satisfies it and
// its nil-safe ApplyPolicy adapter preserves the historical typed-nil handling.
func applyIntegrityPolicies(settings settings.IntegrityFabricSettings, fim *FIMEngine, chronos *ChronosScanner, packages *PackageIntegrityScanner, evidence integrity.EvidencePolicyApplier) error {
	return integrity.ApplyIntegrityPolicies(settings, fim, chronos, packages, evidence)
}

func equalStringSlices(a, b []string) bool { return integrity.EqualStringSlices(a, b) }

func fimIntegrityVerified(health string) bool { return integrity.FIMIntegrityVerified(health) }

func fimDynamicRootSkipMessage(root string) string {
	return integrity.FIMDynamicRootSkipMessage(root)
}

// Watcher and background-runner wrappers. The runners accept the narrow
// state.EventSink port and the Layer-2 SettingsStore directly; *State and
// *SettingsStore in the root composition satisfy them unchanged.
func watchIntegrityChanges(ctx context.Context, paths []string) (<-chan struct{}, func(), error) {
	return integrity.WatchIntegrityChanges(ctx, paths)
}

func runFIM(ctx context.Context, sink state.EventSink, engine *FIMEngine, store *settings.SettingsStore) {
	integrity.RunFIM(ctx, sink, engine, store)
}

func runPackageIntegrity(ctx context.Context, sink state.EventSink, scanner *PackageIntegrityScanner, store *settings.SettingsStore) {
	integrity.RunPackageIntegrity(ctx, sink, scanner, store)
}

// Boot-trust and kernel-advisory wrappers. ApplyPolicy/Policy are methods on the
// alias-identical BootTrustCollector, so the trust_fabric.go call site is
// unchanged. Advisory configuration is passed as internal/config.AdvisoryConfig
// directly; the root AdvisoryConfig alias is identical to it.
func NewBootTrustCollector(ttl time.Duration) *BootTrustCollector {
	return integrity.NewBootTrustCollector(ttl)
}

func newKernelExposureCache(now func() time.Time, source func() kernelExposureSource) *kernelExposureCache {
	return integrity.NewKernelExposureCache(now, source)
}

func newOSExposureSource(root string) kernelExposureSource {
	return integrity.NewOSExposureSource(root)
}

func kernelAdvisories() []KernelAdvisory { return integrity.KernelAdvisories() }

func kernelAdvisoryBlocker(target, currentPhase string, cfg config.AdvisoryConfig, exposure KernelExposure) string {
	return integrity.KernelAdvisoryBlocker(target, currentPhase, cfg, exposure)
}

// Hardening (W4-I3a) constructors. The collector and applier types moved to
// internal/integrity; the instances, their lifecycle and their APIServer fields
// stay in the root. NewHardeningCollector and NewSysctlTransactionApplier keep
// their historical signatures; *CoreClient (SysctlCore) and *State still satisfy
// the engine exactly as before.
func NewHardeningCollector() *HardeningCollector { return integrity.NewHardeningCollector() }

func NewSysctlTransactionApplier(core SysctlCore) *SysctlTransactionApplier {
	return integrity.NewSysctlTransactionApplier(core)
}

// applyHardeningPolicy is the historical root choke point. The Host Security
// namespace reaches the three engines exclusively through the engine-local
// RASPApplier / AirlockApplier / DeceptionApplier ports. Because the arguments
// are typed root pointers, nil is converted to a nil port here: *MorpheusRASP
// and *AirlockInspector are nil-receiver safe, while *DeceptionEngine is a root
// wrapper embedding *deception.Engine whose promoted ApplyPolicy would
// dereference the embedded pointer before any nil-receiver check. This keeps
// the historical `if x != nil` skip semantics without touching xdr_correlator.go
// or deception_compat.go.
func applyHardeningPolicy(fabric settings.HardeningFabricSettings, morpheus *MorpheusRASP, airlock *AirlockInspector, deception *DeceptionEngine) error {
	var rasps integrity.RASPApplier
	if morpheus != nil {
		rasps = morpheus
	}
	var airlocks integrity.AirlockApplier
	if airlock != nil {
		airlocks = airlock
	}
	var deceptions integrity.DeceptionApplier
	if deception != nil {
		deceptions = deception
	}
	return integrity.ApplyHardeningPolicy(fabric, rasps, airlocks, deceptions)
}

// Hardening posture/projection wrappers. The root handlers, lifecycle
// evaluation and Fabric module projection keep calling these historical names;
// packageIntegrityPostureCheck must stay visible in the server*.go call sites
// (audit 03 anchor).
func assessHardeningPosture(posture HardeningPosture, cfg settings.HardeningPostureSettings) []HardeningDomainFinding {
	return integrity.AssessHardeningPosture(posture, cfg)
}

func summarizeHardening(now time.Time, checks []HardeningCheck, thresholds settings.HardeningThresholds) HardeningPosture {
	return integrity.SummarizeHardening(now, checks, thresholds)
}

func packageIntegrityPostureCheck(status PackageIntegrityStatus) HardeningCheck {
	return integrity.PackageIntegrityPostureCheck(status)
}

func boolToDecision(condition bool, whenTrue, whenFalse string) string {
	return integrity.BoolToDecision(condition, whenTrue, whenFalse)
}

// Mitigation (W4-I3b) wrappers. The guard, its persisted state and the probe
// catalogue moved to internal/integrity; the APIServer/controlPlane holder, the
// routes/handlers, startup wiring and the probation watcher lifecycle stay root.
// The constructor takes the narrow MitigationCore port, the shared
// KernelExposureCache and the existing state.EventSink port: *CoreClient and
// *State satisfy them unchanged, and advisory configuration is
// internal/config.AdvisoryConfig directly. The wrapper names and signatures are
// the historical ones, so main_wire.go and server_handlers_defense.go are
// textually unchanged.
func NewMitigationGuard(core MitigationCore, exposure *KernelExposureCache, cfg config.AdvisoryConfig, events state.EventSink, probes []MitigationProbe) *MitigationGuard {
	return integrity.NewMitigationGuard(core, exposure, cfg, events, probes)
}

func DefaultMitigationProbes(corePing func(context.Context) error) []MitigationProbe {
	return integrity.DefaultMitigationProbes(corePing)
}

func deriveMitigationStateKey(runtimeKeyFile string) ([]byte, error) {
	return integrity.DeriveMitigationStateKey(runtimeKeyFile)
}
