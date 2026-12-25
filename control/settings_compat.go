// Package-main compatibility facade for control/internal/settings.
//
// Welle 2B moved the pure settings core into Layer 2b (internal/settings).
// Existing package-main call sites and tests keep their historical names
// through the type aliases, constants, variables and thin wrappers below.
// No settings logic is duplicated here; every wrapper delegates.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/netip"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

type CustomRule = settings.CustomRule
type KineticRuntimeSettings = settings.KineticRuntimeSettings
type NetworkRuntimeSettings = settings.NetworkRuntimeSettings
type ProtectionRuntimeSettings = settings.ProtectionRuntimeSettings
type XDRRuleOverride = settings.XDRRuleOverride
type XDRFabricSettings = settings.XDRFabricSettings
type RuntimeSettings = settings.RuntimeSettings
type runtimeSettingsEnvelope = settings.RuntimeSettingsEnvelope
type SettingsStore = settings.SettingsStore

func cloneRuntimeSettings(in RuntimeSettings) (out0 RuntimeSettings) {
	return settings.CloneRuntimeSettings(in)
}

func cloneKineticRuntimeSettings(in KineticRuntimeSettings) (out0 KineticRuntimeSettings) {
	return settings.CloneKineticRuntimeSettings(in)
}

func cloneRuntimeSettingsHistory(in []RuntimeSettings) (out0 []RuntimeSettings) {
	return settings.CloneRuntimeSettingsHistory(in)
}

const runtimeSettingsSchema = settings.RuntimeSettingsSchema

var supportedRuleModules = settings.SupportedRuleModules

const fabricSettingsVersion = settings.FabricSettingsVersion
const runtimeSettingsHistoryLimit = settings.RuntimeSettingsHistoryLimit

func NewSettingsStore(path string, keyPath string, cfg Config) (out0 *SettingsStore, out1 error) {
	return settings.NewSettingsStore(path, keyPath, cfg)
}

const temporaryAllowlistStateSchema = settings.TemporaryAllowlistStateSchema
const temporaryAllowlistStatePurpose = settings.TemporaryAllowlistStatePurpose

type persistedTemporaryAllowlistEntry = settings.PersistedTemporaryAllowlistEntry
type persistedTemporaryAllowlistEnvelope = settings.PersistedTemporaryAllowlistEnvelope

func canonicalTemporaryAllowlistEntries(entries []persistedTemporaryAllowlistEntry) (out0 []persistedTemporaryAllowlistEntry) {
	return settings.CanonicalTemporaryAllowlistEntries(entries)
}

func loadPrivateKeyFile(path string, expected int) (out0 []byte, out1 error) {
	return settings.LoadPrivateKeyFile(path, expected)
}

func upgradeRuntimeSettings(settingsArg *RuntimeSettings, defaults RuntimeSettings) (out0 bool) {
	return settings.UpgradeRuntimeSettings(settingsArg, defaults)
}

func systemDefaults(defaults RuntimeSettings) (out0 SystemFabricSettings) {
	return settings.SystemDefaults(defaults)
}

func forensicsDefaults(defaults RuntimeSettings) (out0 ForensicsFabricSettings) {
	return settings.ForensicsDefaults(defaults)
}

func bootTrustDefaults(defaults RuntimeSettings) (out0 BootTrustFabricSettings) {
	return settings.BootTrustDefaults(defaults)
}

func policyTrustDefaults(defaults RuntimeSettings) (out0 PolicyTrustFabricSettings) {
	return settings.PolicyTrustDefaults(defaults)
}

func integrityDefaults(defaults RuntimeSettings) (out0 IntegrityFabricSettings) {
	return settings.IntegrityDefaults(defaults)
}

func hardeningDefaults(defaults RuntimeSettings) (out0 HardeningFabricSettings) {
	return settings.HardeningDefaults(defaults)
}

func threatIntelDefaults(defaults RuntimeSettings) (out0 ThreatIntelFabricSettings) {
	return settings.ThreatIntelDefaults(defaults)
}

func l7Defaults(defaults RuntimeSettings) (out0 L7FabricSettings) {
	return settings.L7Defaults(defaults)
}

func defaultRuntimeSettings(cfg Config) (out0 RuntimeSettings) {
	return settings.DefaultRuntimeSettings(cfg)
}

func effectiveThreatIntelSettings(settingsArg RuntimeSettings) (out0 ThreatIntelFabricSettings) {
	return settings.EffectiveThreatIntelSettings(settingsArg)
}

func effectiveL7Settings(settingsArg RuntimeSettings, bootstrap L7Config) (out0 L7FabricSettings) {
	return settings.EffectiveL7Settings(settingsArg, bootstrap)
}

func validateRuntimeSettings(settingsArg *RuntimeSettings) (out0 error) {
	return settings.ValidateRuntimeSettings(settingsArg)
}

func effectiveRuleModules(settingsArg RuntimeSettings) (out0 map[string]bool) {
	return settings.EffectiveRuleModules(settingsArg)
}

func archiveRetentionFromIntegrity(settingsArg *IntegrityFabricSettings) {
	settings.ApplyArchiveRetentionFromIntegrity(settingsArg)
}

type DetectionFabricSettings = settings.DetectionFabricSettings

const detectionCredentialRuleID = settings.DetectionCredentialRuleID
const detectionCredentialRuleScore = settings.DetectionCredentialRuleScore
const detectionMaxCredentialPaths = settings.DetectionMaxCredentialPaths
const detectionMaxCredentialPath = settings.DetectionMaxCredentialPath
const detectionMaxCredentialBytes = settings.DetectionMaxCredentialBytes

var detectionDefaultCredentialPaths = settings.DetectionDefaultCredentialPaths
var detectionRuleIDs = settings.DetectionRuleIDs

func defaultDetectionFabricSettings() (out0 DetectionFabricSettings) {
	return settings.DefaultDetectionFabricSettings()
}

func effectiveDetectionSettings(settingsArg RuntimeSettings) (out0 DetectionFabricSettings) {
	return settings.EffectiveDetectionSettings(settingsArg)
}

func normalizeDetectionCredentialPaths(paths []string) (out0 []string, out1 error) {
	return settings.NormalizeDetectionCredentialPaths(paths)
}

func validateDetectionFabricSettings(in *DetectionFabricSettings) (out0 error) {
	return settings.ValidateDetectionFabricSettings(in)
}

func detectionCredentialRule(paths []string) (out0 CustomRule, out1 bool) {
	return settings.DetectionCredentialRule(paths)
}

func detectionRuleOverrides(in DetectionFabricSettings, existing []XDRRuleOverride) (out0 []XDRRuleOverride) {
	return settings.DetectionRuleOverrides(in, existing)
}

func applyDetectionSettings(next *RuntimeSettings, in DetectionFabricSettings) (out0 error) {
	return settings.ApplyDetectionSettings(next, in)
}

const StyxModeOff = settings.StyxModeOff
const StyxModeMonitor = settings.StyxModeMonitor
const StyxModeEnforce = settings.StyxModeEnforce
const styxWireVersion = settings.StyxWireVersion
const styxMaxPerCellModes = settings.StyxMaxPerCellModes
const styxMaxAllowRules = settings.StyxMaxAllowRules
const styxMaxDNSResolvers = settings.StyxMaxDNSResolvers
const styxModeFlagDNSResolver = settings.StyxModeFlagDNSResolver
const styxModeFlagAllowHostAllowlist = settings.StyxModeFlagAllowHostAllowlist
const styxModeFlagLogFlows = settings.StyxModeFlagLogFlows
const styxGlobalFlagLogFlows = settings.StyxGlobalFlagLogFlows
const styxPolicySyncRetryInterval = settings.StyxPolicySyncRetryInterval
const styxStatusErrorMaxBytes = settings.StyxStatusErrorMaxBytes
const StyxSyncStateApplied = settings.StyxSyncStateApplied
const StyxSyncStatePending = settings.StyxSyncStatePending
const StyxSyncStateFailed = settings.StyxSyncStateFailed
const StyxSyncStateCapabilityMissing = settings.StyxSyncStateCapabilityMissing
const StyxSyncStateUnavailable = settings.StyxSyncStateUnavailable
const StyxSyncStateDegraded = settings.StyxSyncStateDegraded
const styxCapabilityUnknown = settings.StyxCapabilityUnknown
const styxCapabilityMissing = settings.StyxCapabilityMissing

type StyxCellMode = settings.StyxCellMode
type StyxAllowRule = settings.StyxAllowRule
type StyxFabricSettings = settings.StyxFabricSettings

func defaultStyxFabricSettings() (out0 StyxFabricSettings) {
	return settings.DefaultStyxFabricSettings()
}

func cloneStyxFabricSettings(in StyxFabricSettings) (out0 StyxFabricSettings) {
	return settings.CloneStyxFabricSettings(in)
}

func styxDefaults(defaults RuntimeSettings) (out0 StyxFabricSettings) {
	return settings.StyxDefaults(defaults)
}

func effectiveStyxFabricSettings(settingsArg RuntimeSettings) (out0 StyxFabricSettings) {
	return settings.EffectiveStyxFabricSettings(settingsArg)
}

func styxEffectiveLogFlows(in StyxFabricSettings) (out0 bool) {
	return settings.StyxEffectiveLogFlows(in)
}

func styxModeValue(mode string) (out0 uint8, out1 error) {
	return settings.StyxModeValue(mode)
}

func styxModeName(mode uint8) (out0 string) {
	return settings.StyxModeName(mode)
}

func normalizeStyxProto(proto string) (out0 uint8, out1 error) {
	return settings.NormalizeStyxProto(proto)
}

func normalizeStyxTarget(raw string) (family uint8, canonical string, prefix netip.Prefix, err error) {
	return settings.NormalizeStyxTarget(raw)
}

func styxFullPrefixBits(family uint8) (out0 int) {
	return settings.StyxFullPrefixBits(family)
}

type styxCellPlan = settings.StyxCellPlan
type styxAllowPlan = settings.StyxAllowPlan
type styxResolverPlan = settings.StyxResolverPlan
type styxPolicyPlan = settings.StyxPolicyPlan

func buildStyxPolicyPlan(in StyxFabricSettings) (out0 styxPolicyPlan, out1 error) {
	return settings.BuildStyxPolicyPlan(in)
}

func styxAllowPlanLess(left styxAllowPlan, right styxAllowPlan) (out0 bool) {
	return settings.StyxAllowPlanLess(left, right)
}

func styxModeOffName(mode string) (out0 string) {
	return settings.StyxModeOffName(mode)
}

func normalizeStyxAllowRule(rule StyxAllowRule) (out0 styxAllowPlan, out1 error) {
	return settings.NormalizeStyxAllowRule(rule)
}

func validateStyxFabricSettings(in *StyxFabricSettings) (out0 error) {
	return settings.ValidateStyxFabricSettings(in)
}

const styxCgroupV2Root = settings.StyxCgroupV2Root
const styxCgroupPathMaxBytes = settings.StyxCgroupPathMaxBytes
const styxCgroupPathMaxSegments = settings.StyxCgroupPathMaxSegments
const styxIdentityReportMaxEntries = settings.StyxIdentityReportMaxEntries
const styxCgroupReasonMaxBytes = settings.StyxCgroupReasonMaxBytes

func normalizeStyxCgroupPath(raw string) (out0 string, out1 error) {
	return settings.NormalizeStyxCgroupPath(raw)
}

func styxCgroupPathByte(value byte) (out0 bool) {
	return settings.StyxCgroupPathByte(value)
}

const TitanExecModeOff = settings.TitanExecModeOff
const TitanExecModeObserve = settings.TitanExecModeObserve
const TitanExecModeContain = settings.TitanExecModeContain
const TitanExecModeStrict = settings.TitanExecModeStrict
const TitanExecModeUntrusted = settings.TitanExecModeUntrusted
const titanExecSupportedVersion = settings.TitanExecSupportedVersion
const titanExecActionAllow = settings.TitanExecActionAllow
const titanExecPolicyFlagRequireCtime = settings.TitanExecPolicyFlagRequireCtime
const titanExecScopeFlagJitAllow = settings.TitanExecScopeFlagJitAllow
const titanExecGlobalFlagRequireCtime = settings.TitanExecGlobalFlagRequireCtime
const titanExecMaxPathBytes = settings.TitanExecMaxPathBytes
const titanExecMaxPolicyEntries = settings.TitanExecMaxPolicyEntries
const titanExecMaxPolicyScopes = settings.TitanExecMaxPolicyScopes
const titanExecDefaultMaxEntries = settings.TitanExecDefaultMaxEntries
const titanExecDefaultMaxScopes = settings.TitanExecDefaultMaxScopes
const titanExecMaxExecRoots = settings.TitanExecMaxExecRoots
const titanExecMaxAllowPaths = settings.TitanExecMaxAllowPaths
const titanExecMaxDevRoots = settings.TitanExecMaxDevRoots
const titanExecStatusErrorMaxBytes = settings.TitanExecStatusErrorMaxBytes

type TitanExecFabricSettings = settings.TitanExecFabricSettings

func defaultTitanExecFabricSettings() (out0 TitanExecFabricSettings) {
	return settings.DefaultTitanExecFabricSettings()
}

func cloneTitanExecFabricSettings(in TitanExecFabricSettings) (out0 TitanExecFabricSettings) {
	return settings.CloneTitanExecFabricSettings(in)
}

func titanExecDefaults(defaults RuntimeSettings) (out0 TitanExecFabricSettings) {
	return settings.TitanExecDefaults(defaults)
}

func effectiveTitanExecFabricSettings(settingsArg RuntimeSettings) (out0 TitanExecFabricSettings) {
	return settings.EffectiveTitanExecFabricSettings(settingsArg)
}

func titanExecModeValue(mode string) (out0 uint8, out1 error) {
	return settings.TitanExecModeValue(mode)
}

func titanExecModeName(mode uint8) (out0 string) {
	return settings.TitanExecModeName(mode)
}

func titanExecGlobalFlags(in TitanExecFabricSettings) (out0 uint8) {
	return settings.TitanExecGlobalFlags(in)
}

func titanExecCanonicalPath(raw string) (out0 string, out1 error) {
	return settings.TitanExecCanonicalPath(raw)
}

func canonicalizeTitanExecPaths(raw []string, label string, limit int) (out0 []string, out1 error) {
	return settings.CanonicalizeTitanExecPaths(raw, label, limit)
}

func canonicalizeTitanExecCgroups(raw []uint64, label string, limit int) (out0 []uint64, out1 error) {
	return settings.CanonicalizeTitanExecCgroups(raw, label, limit)
}

func validateTitanExecFabricSettings(in *TitanExecFabricSettings) (out0 error) {
	return settings.ValidateTitanExecFabricSettings(in)
}

var witnessEC2MetadataV6 = settings.WitnessEC2MetadataV6

const witnessModeOff = settings.WitnessModeOff
const witnessModeHTTP = settings.WitnessModeHTTP
const witnessModeExport = settings.WitnessModeExport
const witnessMaxEndpointBytes = settings.WitnessMaxEndpointBytes
const witnessMaxPathBytes = settings.WitnessMaxPathBytes
const witnessMaxSPKIPinBytes = settings.WitnessMaxSPKIPinBytes
const witnessOutboxCeilingBytes = settings.WitnessOutboxCeilingBytes
const witnessOutboxFloorBytes = settings.WitnessOutboxFloorBytes
const witnessMaxOutboxEntries = settings.WitnessMaxOutboxEntries
const witnessMinOutboxEntries = settings.WitnessMinOutboxEntries
const witnessMigrationNote = settings.WitnessMigrationNote

type WitnessFabricSettings = settings.WitnessFabricSettings

func defaultWitnessFabricSettings() (out0 WitnessFabricSettings) {
	return settings.DefaultWitnessFabricSettings()
}

func cloneWitnessFabricSettings(in WitnessFabricSettings) (out0 WitnessFabricSettings) {
	return settings.CloneWitnessFabricSettings(in)
}

func effectiveWitnessSettings(settingsArg RuntimeSettings) (out0 WitnessFabricSettings) {
	return settings.EffectiveWitnessSettings(settingsArg)
}

func witnessDefaults(defaults RuntimeSettings) (out0 WitnessFabricSettings) {
	return settings.WitnessDefaults(defaults)
}

func validateWitnessFabricSettings(in *WitnessFabricSettings) (out0 error) {
	return settings.ValidateWitnessFabricSettings(in)
}

func validateWitnessEndpoint(endpoint string) (out0 error) {
	return settings.ValidateWitnessEndpoint(endpoint)
}

var witnessCGNATPrefix = settings.WitnessCGNATPrefix

func witnessIPAllowed(ip netip.Addr) (out0 bool) {
	return settings.WitnessIPAllowed(ip)
}

func validateWitnessHost(host string) (out0 error) {
	return settings.ValidateWitnessHost(host)
}

func validateWitnessPath(name string, path string) (out0 error) {
	return settings.ValidateWitnessPath(name, path)
}

func witnessModeActive(settingsArg WitnessFabricSettings) (out0 bool) {
	return settings.WitnessModeActive(settingsArg)
}

const lockdownModeLocked = settings.LockdownModeLocked
const lockdownModeUnlocked = settings.LockdownModeUnlocked
const lockdownCellScopeAll = settings.LockdownCellScopeAll
const lockdownCellScopeHighRisk = settings.LockdownCellScopeHighRisk
const lockdownMaxRequireSources = settings.LockdownMaxRequireSources
const lockdownMaxCooldownSeconds = settings.LockdownMaxCooldownSeconds
const lockdownMaxTargetsCap = settings.LockdownMaxTargetsCap
const lockdownMaxDuressPathBytes = settings.LockdownMaxDuressPathBytes
const lockdownMaxPhaseDetailBytes = settings.LockdownMaxPhaseDetailBytes
const lockdownMaxTriggerReasonLen = settings.LockdownMaxTriggerReasonLen
const lockdownMinTriggerReasonLen = settings.LockdownMinTriggerReasonLen
const lockdownMigrationNote = settings.LockdownMigrationNote

type LockdownFabricSettings = settings.LockdownFabricSettings

func defaultLockdownFabricSettings() (out0 LockdownFabricSettings) {
	return settings.DefaultLockdownFabricSettings()
}

func cloneLockdownFabricSettings(in LockdownFabricSettings) (out0 LockdownFabricSettings) {
	return settings.CloneLockdownFabricSettings(in)
}

func effectiveLockdownSettings(settingsArg RuntimeSettings) (out0 LockdownFabricSettings) {
	return settings.EffectiveLockdownSettings(settingsArg)
}

func lockdownDefaults(defaults RuntimeSettings) (out0 LockdownFabricSettings) {
	return settings.LockdownDefaults(defaults)
}

func validateLockdownFabricSettings(in *LockdownFabricSettings) (out0 error) {
	return settings.ValidateLockdownFabricSettings(in)
}

func validateLockdownDuressPath(path string) (out0 error) {
	return settings.ValidateLockdownDuressPath(path)
}

const lockdownStateDisarmed = settings.LockdownStateDisarmed
const lockdownStateArmed = settings.LockdownStateArmed
const lockdownStateTriggering = settings.LockdownStateTriggering
const lockdownStateActive = settings.LockdownStateActive
const lockdownStateClearing = settings.LockdownStateClearing
const lockdownPhaseApplied = settings.LockdownPhaseApplied
const lockdownPhasePartial = settings.LockdownPhasePartial
const lockdownPhaseUnavailable = settings.LockdownPhaseUnavailable
const lockdownPhaseUnsupported = settings.LockdownPhaseUnsupported
const lockdownPhaseFailed = settings.LockdownPhaseFailed
const lockdownPhaseNameNet = settings.LockdownPhaseNameNet
const lockdownPhaseNameUSB = settings.LockdownPhaseNameUSB
const lockdownPhaseNameTB = settings.LockdownPhaseNameTB
const lockdownPhaseNameHardening = settings.LockdownPhaseNameHardening
const lockdownPhaseNameProcesses = settings.LockdownPhaseNameProcesses
const lockdownPhaseNameBrokers = settings.LockdownPhaseNameBrokers
const lockdownPhaseNameCells = settings.LockdownPhaseNameCells
const lockdownPhaseNameParserCells = settings.LockdownPhaseNameParserCells
const lockdownPhaseNameSessions = settings.LockdownPhaseNameSessions
const lockdownPhaseNameDM = settings.LockdownPhaseNameDM
const lockdownPhaseNameKernelLockdown = settings.LockdownPhaseNameKernelLockdown

var lockdownPhaseOrder = settings.LockdownPhaseOrder
var lockdownCorePhaseNames = settings.LockdownCorePhaseNames

const lockdownSourceManual = settings.LockdownSourceManual
const lockdownSourceUevent = settings.LockdownSourceUevent
const lockdownSourcePolicy = settings.LockdownSourcePolicy
const lockdownSourceTimer = settings.LockdownSourceTimer
const lockdownReasonManual = settings.LockdownReasonManual
const lockdownReasonUSBUnknown = settings.LockdownReasonUSBUnknown
const lockdownReasonTBUnknown = settings.LockdownReasonTBUnknown
const lockdownReasonScreenLock = settings.LockdownReasonScreenLock
const lockdownReasonTamper = settings.LockdownReasonTamper
const lockdownReasonXDRCritical = settings.LockdownReasonXDRCritical
const lockdownReasonBootTrust = settings.LockdownReasonBootTrust
const lockdownReasonPolicy = settings.LockdownReasonPolicy
const lockdownReasonWitnessEquivocation = settings.LockdownReasonWitnessEquivocation
const lockdownConfirmationTrigger = settings.LockdownConfirmationTrigger
const lockdownConfirmationClear = settings.LockdownConfirmationClear

func lockdownSourceValid(source string) (out0 bool) {
	return settings.LockdownSourceValid(source)
}

func lockdownReasonValid(reason string) (out0 bool) {
	return settings.LockdownReasonValid(reason)
}

func lockdownCorePhaseValid(phase string) (out0 bool) {
	return settings.LockdownCorePhaseValid(phase)
}

func lockdownStatusPhaseValid(phase string) (out0 bool) {
	return settings.LockdownStatusPhaseValid(phase)
}

func lockdownTruncateText(value string, max int) (out0 string) {
	return settings.LockdownTruncateText(value, max)
}

type LockdownPhaseView = settings.LockdownPhaseView
type LockdownTriggerView = settings.LockdownTriggerView
type LockdownClearView = settings.LockdownClearView
type LockdownCooldownView = settings.LockdownCooldownView
type LockdownSettingsView = settings.LockdownSettingsView

func lockdownSettingsView(settingsArg LockdownFabricSettings) (out0 LockdownSettingsView) {
	return settings.BuildLockdownSettingsView(settingsArg)
}

type LockdownCoreView = settings.LockdownCoreView
type LockdownStatusView = settings.LockdownStatusView

const parserCellsABI = settings.ParserCellsABI
const parserCellsClassEphemeral = settings.ParserCellsClassEphemeral
const parserCellsMinTTLSeconds = settings.ParserCellsMinTTLSeconds
const parserCellsMaxTTLSeconds = settings.ParserCellsMaxTTLSeconds
const parserCellsMaxConcurrentCap = settings.ParserCellsMaxConcurrentCap
const parserCellsMinInputBytes = settings.ParserCellsMinInputBytes
const parserCellsMaxInputBytesCap = settings.ParserCellsMaxInputBytesCap
const parserCellsMinExportBytes = settings.ParserCellsMinExportBytes
const parserCellsMaxExportBytesCap = settings.ParserCellsMaxExportBytesCap
const parserCellsMaxCooldownSeconds = settings.ParserCellsMaxCooldownSeconds
const parserCellsMaxIncidentScore = settings.ParserCellsMaxIncidentScore
const parserCellsDefaultTTLSeconds = settings.ParserCellsDefaultTTLSeconds
const parserCellsDefaultMaxConcurrent = settings.ParserCellsDefaultMaxConcurrent
const parserCellsDefaultInputBytes = settings.ParserCellsDefaultInputBytes
const parserCellsDefaultExportBytes = settings.ParserCellsDefaultExportBytes
const parserCellsDefaultIncidentScore = settings.ParserCellsDefaultIncidentScore
const parserCellsDefaultCooldownSecs = settings.ParserCellsDefaultCooldownSecs
const parserCellsErrorMaxBytes = settings.ParserCellsErrorMaxBytes

type ParserCellLayerStatus = settings.ParserCellLayerStatus
type ParserCellExportMeta = settings.ParserCellExportMeta
type ParserCellRuntime = settings.ParserCellRuntime
type ParserCellInput = settings.ParserCellInput
type ParserCellResult = settings.ParserCellResult
type ParserCellsStatus = settings.ParserCellsStatus
type ParserCellsFabricSettings = settings.ParserCellsFabricSettings

func defaultParserCellsFabricSettings() (out0 ParserCellsFabricSettings) {
	return settings.DefaultParserCellsFabricSettings()
}

func cloneParserCellsFabricSettings(in ParserCellsFabricSettings) (out0 ParserCellsFabricSettings) {
	return settings.CloneParserCellsFabricSettings(in)
}

func parserCellsDefaults(defaults RuntimeSettings) (out0 ParserCellsFabricSettings) {
	return settings.ParserCellsDefaults(defaults)
}

func effectiveParserCellsSettings(settingsArg RuntimeSettings) (out0 ParserCellsFabricSettings) {
	return settings.EffectiveParserCellsSettings(settingsArg)
}

func validateParserCellsFabricSettings(in *ParserCellsFabricSettings) (out0 error) {
	return settings.ValidateParserCellsFabricSettings(in)
}

func parserCellProfileAllowed(settingsArg ParserCellsFabricSettings, profile string) (out0 bool) {
	return settings.ParserCellProfileAllowed(settingsArg, profile)
}

func parserCellBoundedError(err error) (out0 string) {
	return settings.ParserCellBoundedError(err)
}

const webExposureMigrationNote = settings.WebExposureMigrationNote
const workerGuardMigrationNote = settings.WorkerGuardMigrationNote
const tlsSensorMigrationNote = settings.TLSSensorMigrationNote
const lpeGuardMigrationNote = settings.LPEGuardMigrationNote

type WebExposureFabricSettings = settings.WebExposureFabricSettings

func defaultWebExposureFabricSettings() (out0 WebExposureFabricSettings) {
	return settings.DefaultWebExposureFabricSettings()
}

func cloneWebExposureFabricSettings(in WebExposureFabricSettings) (out0 WebExposureFabricSettings) {
	return settings.CloneWebExposureFabricSettings(in)
}

func effectiveWebExposureSettings(settingsArg RuntimeSettings) (out0 WebExposureFabricSettings) {
	return settings.EffectiveWebExposureSettings(settingsArg)
}

func webExposureDefaults(defaults RuntimeSettings) (out0 WebExposureFabricSettings) {
	return settings.WebExposureDefaults(defaults)
}

func validateWebExposureFabricSettings(in *WebExposureFabricSettings) (out0 error) {
	return settings.ValidateWebExposureFabricSettings(in)
}

type WorkerGuardFabricSettings = settings.WorkerGuardFabricSettings

func defaultWorkerGuardFabricSettings() (out0 WorkerGuardFabricSettings) {
	return settings.DefaultWorkerGuardFabricSettings()
}

func cloneWorkerGuardFabricSettings(in WorkerGuardFabricSettings) (out0 WorkerGuardFabricSettings) {
	return settings.CloneWorkerGuardFabricSettings(in)
}

func effectiveWorkerGuardSettings(settingsArg RuntimeSettings) (out0 WorkerGuardFabricSettings) {
	return settings.EffectiveWorkerGuardSettings(settingsArg)
}

func workerGuardDefaults(defaults RuntimeSettings) (out0 WorkerGuardFabricSettings) {
	return settings.WorkerGuardDefaults(defaults)
}

func validateWorkerGuardFabricSettings(in *WorkerGuardFabricSettings) (out0 error) {
	return settings.ValidateWorkerGuardFabricSettings(in)
}

type TLSSensorFabricSettings = settings.TLSSensorFabricSettings

func defaultTLSSensorFabricSettings() (out0 TLSSensorFabricSettings) {
	return settings.DefaultTLSSensorFabricSettings()
}

func cloneTLSSensorFabricSettings(in TLSSensorFabricSettings) (out0 TLSSensorFabricSettings) {
	return settings.CloneTLSSensorFabricSettings(in)
}

func effectiveTLSSensorSettings(settingsArg RuntimeSettings) (out0 TLSSensorFabricSettings) {
	return settings.EffectiveTLSSensorSettings(settingsArg)
}

func tlsSensorDefaults(defaults RuntimeSettings) (out0 TLSSensorFabricSettings) {
	return settings.TLSSensorDefaults(defaults)
}

func validateTLSSensorFabricSettings(in *TLSSensorFabricSettings) (out0 error) {
	return settings.ValidateTLSSensorFabricSettings(in)
}

type LPEGuardFabricSettings = settings.LPEGuardFabricSettings

func defaultLPEGuardFabricSettings() (out0 LPEGuardFabricSettings) {
	return settings.DefaultLPEGuardFabricSettings()
}

func cloneLPEGuardFabricSettings(in LPEGuardFabricSettings) (out0 LPEGuardFabricSettings) {
	return settings.CloneLPEGuardFabricSettings(in)
}

func effectiveLPEGuardSettings(settingsArg RuntimeSettings) (out0 LPEGuardFabricSettings) {
	return settings.EffectiveLPEGuardSettings(settingsArg)
}

func lpeGuardDefaults(defaults RuntimeSettings) (out0 LPEGuardFabricSettings) {
	return settings.LPEGuardDefaults(defaults)
}

func validateLPEGuardFabricSettings(in *LPEGuardFabricSettings) (out0 error) {
	return settings.ValidateLPEGuardFabricSettings(in)
}

func canonicalCIDRList(name string, values []string, limit int) (out0 []string, out1 error) {
	return settings.CanonicalCIDRList(name, values, limit)
}

const edgeProxyMigrationNote = settings.EdgeProxyMigrationNote

type EdgeProxyFabricSettings = settings.EdgeProxyFabricSettings

var edgeProxyAllowedMethods = settings.EdgeProxyAllowedMethods

func defaultEdgeProxyFabricSettings() (out0 EdgeProxyFabricSettings) {
	return settings.DefaultEdgeProxyFabricSettings()
}

func cloneEdgeProxyFabricSettings(in EdgeProxyFabricSettings) (out0 EdgeProxyFabricSettings) {
	return settings.CloneEdgeProxyFabricSettings(in)
}

func effectiveEdgeProxySettings(settingsArg RuntimeSettings) (out0 EdgeProxyFabricSettings) {
	return settings.EffectiveEdgeProxySettings(settingsArg)
}

func edgeProxyDefaults(defaults RuntimeSettings) (out0 EdgeProxyFabricSettings) {
	return settings.EdgeProxyDefaults(defaults)
}

func validateEdgeProxyFabricSettings(in *EdgeProxyFabricSettings) (out0 error) {
	return settings.ValidateEdgeProxyFabricSettings(in)
}

func validateLoopbackListen(listen string) (out0 error) {
	return settings.ValidateLoopbackListen(listen)
}

func validateLoopbackUpstream(upstream string) (out0 error) {
	return settings.ValidateLoopbackUpstream(upstream)
}

type edgeProxySettingsStateSource = settings.EdgeProxySettingsStateSource
type HardeningPostureSettings = settings.HardeningPostureSettings
type SysctlProfileSettings = settings.SysctlProfileSettings
type HardeningSysctlSettings = settings.HardeningSysctlSettings
type HardeningRASPSettings = settings.HardeningRASPSettings
type CanarySettings = settings.CanarySettings
type DeceptionFabricSettings = settings.DeceptionFabricSettings
type AirlockFabricSettings = settings.AirlockFabricSettings
type HardeningFabricSettings = settings.HardeningFabricSettings

var hardeningDomainAllowlist = settings.HardeningDomainAllowlist
var defaultProtectedRASPNames = settings.DefaultProtectedRASPNames

const hardeningDefaultPostureIntervalSeconds = settings.HardeningDefaultPostureIntervalSeconds
const deceptionContainmentObserve = settings.DeceptionContainmentObserve
const deceptionContainmentContain = settings.DeceptionContainmentContain
const deceptionContainmentContainAndBlock = settings.DeceptionContainmentContainAndBlock
const airlockMimeActionReport = settings.AirlockMimeActionReport
const airlockMimeActionIgnore = settings.AirlockMimeActionIgnore
const airlockExecPolicyReport = settings.AirlockExecPolicyReport
const airlockExecPolicyReject = settings.AirlockExecPolicyReject
const hardeningCanaryLimit = settings.HardeningCanaryLimit
const hardeningSysctlProfileLimit = settings.HardeningSysctlProfileLimit

func defaultHardeningFabricSettings(cfg Config, storageDir string) (out0 HardeningFabricSettings) {
	return settings.DefaultHardeningFabricSettings(cfg, storageDir)
}

func hostSecurityStorageDir(cfg Config, override string) (out0 string) {
	return settings.HostSecurityStorageDir(cfg, override)
}

func cloneHardeningFabricSettings(in HardeningFabricSettings) (out0 HardeningFabricSettings) {
	return settings.CloneHardeningFabricSettings(in)
}

func validateHardeningFabricSettings(settingsArg *HardeningFabricSettings, allowedSysctlControls map[string]bool) (out0 error) {
	return settings.ValidateHardeningFabricSettings(settingsArg, allowedSysctlControls)
}

func pathUnderAnyRoot(path string, roots []string) (out0 bool) {
	return settings.PathUnderAnyRoot(path, roots)
}

func effectiveHardeningSettings(settingsArg RuntimeSettings) (out0 HardeningFabricSettings) {
	return settings.EffectiveHardeningSettings(settingsArg)
}

func sysctlControlAllowlist() (out0 map[string]bool) {
	return settings.SysctlControlAllowlist()
}

type FIMFabricSettings = settings.FIMFabricSettings
type ChronosFabricSettings = settings.ChronosFabricSettings
type PackageFabricSettings = settings.PackageFabricSettings
type EvidenceFabricSettings = settings.EvidenceFabricSettings
type IntegrityFabricSettings = settings.IntegrityFabricSettings

const integrityFIMRootLimit = settings.IntegrityFIMRootLimit
const integrityChronosRootLimit = settings.IntegrityChronosRootLimit
const integrityFIMIntervalFloor = settings.IntegrityFIMIntervalFloor

func defaultIntegrityFabricSettings(cfg Config) (out0 IntegrityFabricSettings) {
	return settings.DefaultIntegrityFabricSettings(cfg)
}

func cloneIntegrityFabricSettings(in IntegrityFabricSettings) (out0 IntegrityFabricSettings) {
	return settings.CloneIntegrityFabricSettings(in)
}

func validateIntegrityFabricSettings(settingsArg *IntegrityFabricSettings) (out0 error) {
	return settings.ValidateIntegrityFabricSettings(settingsArg)
}

func validateIntegrityRoots(label string, roots []string, limit int) (out0 error) {
	return settings.ValidateIntegrityRoots(label, roots, limit)
}

func effectiveIntegritySettings(settingsArg RuntimeSettings) (out0 IntegrityFabricSettings) {
	return settings.EffectiveIntegritySettings(settingsArg)
}

type fimPolicy = settings.FIMPolicy
type chronosPolicy = settings.ChronosPolicy
type packagePolicy = settings.PackagePolicy
type ForensicsCasesSettings = settings.ForensicsCasesSettings
type ForensicsExportSettings = settings.ForensicsExportSettings
type ForensicsQuarantineSettings = settings.ForensicsQuarantineSettings
type ForensicsFabricSettings = settings.ForensicsFabricSettings

var quarantineBuiltinForbidden = settings.QuarantineBuiltinForbidden

func defaultForensicsFabricSettings() (out0 ForensicsFabricSettings) {
	return settings.DefaultForensicsFabricSettings()
}

func cloneForensicsFabricSettings(in ForensicsFabricSettings) (out0 ForensicsFabricSettings) {
	return settings.CloneForensicsFabricSettings(in)
}

func validateForensicsFabricSettings(settingsArg *ForensicsFabricSettings) (out0 error) {
	return settings.ValidateForensicsFabricSettings(settingsArg)
}

func normalizeQuarantineRoots(label string, roots []string) (out0 []string, out1 error) {
	return settings.NormalizeQuarantineRoots(label, roots)
}

func effectiveForensicsSettings(settingsArg RuntimeSettings) (out0 ForensicsFabricSettings) {
	return settings.EffectiveForensicsSettings(settingsArg)
}

type casePolicy = settings.CasePolicy
type quarantinePolicy = settings.QuarantinePolicy

func redactInternalIPs(value string) (out0 string) {
	return settings.RedactInternalIPs(value)
}

func isInternalAddress(address net.IP) (out0 bool) {
	return settings.IsInternalAddress(address)
}

func inCarrierGradeNAT(address net.IP) (out0 bool) {
	return settings.InCarrierGradeNAT(address)
}

func internalAddressToken(address net.IP) (out0 string) {
	return settings.InternalAddressToken(address)
}

type SystemDashboardSettings = settings.SystemDashboardSettings
type SystemEventSettings = settings.SystemEventSettings
type SystemCoreSettings = settings.SystemCoreSettings
type SystemFabricSettings = settings.SystemFabricSettings

func defaultSystemFabricSettings(cfg Config) (out0 SystemFabricSettings) {
	return settings.DefaultSystemFabricSettings(cfg)
}

func validateSystemFabricSettings(settingsArg *SystemFabricSettings) (out0 error) {
	return settings.ValidateSystemFabricSettings(settingsArg)
}

func effectiveSystemSettings(settingsArg RuntimeSettings) (out0 SystemFabricSettings) {
	return settings.EffectiveSystemSettings(settingsArg)
}

type BootTrustFabricSettings = settings.BootTrustFabricSettings
type bootTrustPolicy = settings.BootTrustPolicy

const bootTrustPCRFloor = settings.BootTrustPCRFloor
const bootTrustPCRCeiling = settings.BootTrustPCRCeiling
const bootTrustEvidenceFloor = settings.BootTrustEvidenceFloor
const bootTrustEvidenceCeiling = settings.BootTrustEvidenceCeiling
const bootTrustKernelFloor = settings.BootTrustKernelFloor
const bootTrustKernelCeiling = settings.BootTrustKernelCeiling
const bootTrustArgumentLimit = settings.BootTrustArgumentLimit
const bootTrustTTLFloorSeconds = settings.BootTrustTTLFloorSeconds
const bootTrustTTLCeilingSeconds = settings.BootTrustTTLCeilingSeconds

func defaultBootTrustFabricSettings() (out0 BootTrustFabricSettings) {
	return settings.DefaultBootTrustFabricSettings()
}

func cloneBootTrustFabricSettings(in BootTrustFabricSettings) (out0 BootTrustFabricSettings) {
	return settings.CloneBootTrustFabricSettings(in)
}

func validateBootTrustFabricSettings(settingsArg *BootTrustFabricSettings) (out0 error) {
	return settings.ValidateBootTrustFabricSettings(settingsArg)
}

func effectiveBootTrustSettings(settingsArg RuntimeSettings) (out0 BootTrustFabricSettings) {
	return settings.EffectiveBootTrustSettings(settingsArg)
}

type PolicyTrustFabricSettings = settings.PolicyTrustFabricSettings

const policyTrustStateFloorBytes = settings.PolicyTrustStateFloorBytes
const policyTrustStateCeilBytes = settings.PolicyTrustStateCeilBytes
const policyTrustVerifyFloor = settings.PolicyTrustVerifyFloor
const policyTrustVerifyCeiling = settings.PolicyTrustVerifyCeiling

func defaultPolicyTrustFabricSettings() (out0 PolicyTrustFabricSettings) {
	return settings.DefaultPolicyTrustFabricSettings()
}

func validatePolicyTrustFabricSettings(settingsArg *PolicyTrustFabricSettings) (out0 error) {
	return settings.ValidatePolicyTrustFabricSettings(settingsArg)
}

func effectivePolicyTrustSettings(settingsArg RuntimeSettings) (out0 PolicyTrustFabricSettings) {
	return settings.EffectivePolicyTrustSettings(settingsArg)
}

func formatPCRSelection(pcrs []int) (out0 string) {
	return settings.FormatPCRSelection(pcrs)
}

type ThreatFeedSourceSettings = settings.ThreatFeedSourceSettings
type ThreatIntelTransportSettings = settings.ThreatIntelTransportSettings
type ThreatIntelValidationSettings = settings.ThreatIntelValidationSettings
type ThreatIntelRetrySettings = settings.ThreatIntelRetrySettings
type ThreatIntelKernelSettings = settings.ThreatIntelKernelSettings
type ThreatIntelFabricSettings = settings.ThreatIntelFabricSettings

const threatIntelFeedLimit = settings.ThreatIntelFeedLimit
const threatIntelConcurrentLimit = settings.ThreatIntelConcurrentLimit
const threatIntelRedirectLimit = settings.ThreatIntelRedirectLimit
const threatIntelRetryLimit = settings.ThreatIntelRetryLimit
const threatIntelBackoffLimit = settings.ThreatIntelBackoffLimit
const threatIntelRefreshFloor = settings.ThreatIntelRefreshFloor
const threatIntelRefreshCeiling = settings.ThreatIntelRefreshCeiling
const threatIntelDownloadFloorBytes = settings.ThreatIntelDownloadFloorBytes
const threatIntelDownloadCeilBytes = settings.ThreatIntelDownloadCeilBytes

func defaultThreatIntelFabricSettings(cfg FeedConfig, sources []ThreatFeedSource) (out0 ThreatIntelFabricSettings) {
	return settings.DefaultThreatIntelFabricSettings(cfg, sources)
}

func cloneThreatIntelFabricSettings(in ThreatIntelFabricSettings) (out0 ThreatIntelFabricSettings) {
	return settings.CloneThreatIntelFabricSettings(in)
}

func validateThreatIntelFabricSettings(settingsArg *ThreatIntelFabricSettings) (out0 error) {
	return settings.ValidateThreatIntelFabricSettings(settingsArg)
}

type L7RuleOverride = settings.L7RuleOverride
type L7FabricSettings = settings.L7FabricSettings

func defaultL7FabricSettings(cfg L7Config) (out0 L7FabricSettings) {
	return settings.DefaultL7FabricSettings(cfg)
}

func cloneL7FabricSettings(in L7FabricSettings) (out0 L7FabricSettings) {
	return settings.CloneL7FabricSettings(in)
}

var l7RestartClassKeys = settings.L7RestartClassKeys

func l7RestartClassChanged(previous L7FabricSettings, next L7FabricSettings) (out0 bool) {
	return settings.L7RestartClassChanged(previous, next)
}

func equalUint32Slice(a []uint32, b []uint32) (out0 bool) {
	return settings.EqualUint32Slice(a, b)
}

func l7RuleWiringChanged(previous L7FabricSettings, next L7FabricSettings) (out0 bool) {
	return settings.L7RuleWiringChanged(previous, next)
}

func equalL7RuleOverrides(a []L7RuleOverride, b []L7RuleOverride) (out0 bool) {
	return settings.EqualL7RuleOverrides(a, b)
}

func validateL7FabricSettings(settingsArg *L7FabricSettings) (out0 error) {
	return settings.ValidateL7FabricSettings(settingsArg)
}

func normalizeUIDList(values []uint32) (out0 []uint32) {
	return settings.NormalizeUIDList(values)
}

func validateAbsoluteCleanPath(label string, path string) (out0 error) {
	return settings.ValidateAbsoluteCleanPath(label, path)
}

func normalizeAllowedTLSHostname(raw string) (out0 string, out1 error) {
	return settings.NormalizeAllowedTLSHostname(raw)
}

func normalizeL7Host(raw string) (out0 string, out1 error) {
	return settings.NormalizeL7Host(raw)
}

func validDNSHostname(host string) (out0 bool) {
	return settings.ValidDNSHostname(host)
}

type hardeningThresholds = settings.HardeningThresholds

func defaultHardeningThresholds() (out0 hardeningThresholds) {
	return settings.DefaultHardeningThresholds()
}

type sysctlControlDefinition = settings.SysctlControlDefinition

var sysctlControlDefinitions = settings.SysctlControlDefinitions

const sysctlControlReservedMaskBits = settings.SysctlControlReservedMaskBits
const FabricApplyHot = settings.FabricApplyHot
const FabricApplyReload = settings.FabricApplyReload
const FabricApplyDrain = settings.FabricApplyDrain
const FabricApplyRestart = settings.FabricApplyRestart
const FabricApplyReboot = settings.FabricApplyReboot
const FabricRiskLow = settings.FabricRiskLow
const FabricRiskMedium = settings.FabricRiskMedium
const FabricRiskHigh = settings.FabricRiskHigh
const FabricRiskCritical = settings.FabricRiskCritical
const FabricTypeInteger = settings.FabricTypeInteger
const FabricTypeBoolean = settings.FabricTypeBoolean
const FabricTypeEnum = settings.FabricTypeEnum
const FabricTypeText = settings.FabricTypeText
const FabricTypePath = settings.FabricTypePath
const FabricTypePorts = settings.FabricTypePorts
const FabricTypeList = settings.FabricTypeList
const FabricTypeJSON = settings.FabricTypeJSON

type FabricSettingMetadata = settings.FabricSettingMetadata
type fabricSettingDefinition = settings.FabricSettingDefinition

func intPtr(value int) (out0 *int) {
	return settings.IntPtr(value)
}

var fabricSettingIndex = settings.FabricSettingIndex
var fabricSchemaGroups = settings.FabricSchemaGroups

func fabricSettingKey(module string, key string) (out0 string) {
	return settings.FabricSettingKey(module, key)
}

func fabricSettingFor(module string, key string) (out0 FabricSettingMetadata, out1 bool) {
	return settings.FabricSettingFor(module, key)
}

func fabricModuleSettings(module string) (out0 []FabricSettingMetadata) {
	return settings.FabricModuleSettings(module)
}

var fabricModuleGroups = settings.FabricModuleGroups

func fabricModuleRestartClass(module string) (out0 []string) {
	return settings.FabricModuleRestartClass(module)
}

var fabricSettingDefinitions = settings.FabricSettingDefinitions

type NetworkModuleSettings = settings.NetworkModuleSettings
type ProtectionModuleSettings = settings.ProtectionModuleSettings
type XDRModuleSettings = settings.XDRModuleSettings
type FabricModuleView = settings.FabricModuleView
type FabricSettingDiff = settings.FabricSettingDiff
type FabricSettingsPreview = settings.FabricSettingsPreview
type fabricModuleMutation = settings.FabricModuleMutation
type fabricRollbackRequest = settings.FabricRollbackRequest

func fabricModuleName(raw string) (out0 string, out1 bool) {
	return settings.FabricModuleName(raw)
}

func fabricModuleSnapshot(settingsArg RuntimeSettings, module string) (out0 interface{}, out1 error) {
	return settings.FabricModuleSnapshot(settingsArg, module)
}

func cloneXDRFabricSettings(in XDRFabricSettings) (out0 XDRFabricSettings) {
	return settings.CloneXDRFabricSettings(in)
}

func decodeModuleSettings(raw json.RawMessage, module string, next *RuntimeSettings) (out0 error) {
	return settings.DecodeModuleSettings(raw, module, next)
}

func settingRisk(module string, key string) (out0 string, out1 string) {
	return settings.SettingRisk(module, key)
}

func riskRank(risk string) (out0 int) {
	return settings.RiskRank(risk)
}

func moduleDiff(module string, oldValue interface{}, newValue interface{}) (out0 []FabricSettingDiff, out1 string, out2 bool, out3 error) {
	return settings.ModuleDiff(module, oldValue, newValue)
}

func flattenSettingsValue(prefix string, value interface{}, out map[string]interface{}) {
	settings.FlattenSettingsValue(prefix, value, out)
}

func xdrRestartSettingsChanged(current RuntimeSettings, next RuntimeSettings) (out0 bool) {
	return settings.XDRRestartSettingsChanged(current, next)
}

func xdrRuleWiringChanged(current RuntimeSettings, next RuntimeSettings) (out0 bool) {
	return settings.XDRRuleWiringChanged(current, next)
}

const settingsBundleSchema = settings.SettingsBundleSchema
const settingsImportNonceV2Prefix = settings.SettingsImportNonceV2Prefix
const settingsBundleDomain = settings.SettingsBundleDomain
const settingsSearchLimit = settings.SettingsSearchLimit
const settingsSearchMinChars = settings.SettingsSearchMinChars
const settingsImportMaxBytes = settings.SettingsImportMaxBytes

type FabricSearchHit = settings.FabricSearchHit

func searchFabricSettings(query string, values map[string]map[string]any) (out0 []FabricSearchHit) {
	return settings.SearchFabricSettings(query, values)
}

func fabricSearchScore(meta fabricSettingDefinition, needle string) (out0 int) {
	return settings.FabricSearchScore(meta, needle)
}

func fabricSearchHighlight(meta fabricSettingDefinition, needle string) (out0 string) {
	return settings.FabricSearchHighlight(meta, needle)
}

type SettingsBundle = settings.SettingsBundle

func settingsBundlePayload(bundle SettingsBundle) (out0 []byte, out1 error) {
	return settings.SettingsBundlePayload(bundle)
}

func verifySettingsBundle(raw []byte, trusted ed25519.PublicKey) (out0 SettingsBundle, out1 error) {
	return settings.VerifySettingsBundle(raw, trusted)
}

func decodeSettingsBundle(bundle SettingsBundle, current RuntimeSettings) (out0 RuntimeSettings, out1 []FabricSettingDiff, out2 error) {
	return settings.DecodeSettingsBundle(bundle, current)
}

var fabricModuleSnapshotOrder = settings.FabricModuleSnapshotOrder

func fabricRevisionDiff(current RuntimeSettings, candidate RuntimeSettings) (out0 []FabricSettingDiff, out1 error) {
	return settings.FabricRevisionDiff(current, candidate)
}

func importNonce(secret []byte, raw []byte, revision uint64, expires time.Time) (out0 string) {
	return settings.ImportNonce(secret, raw, revision, expires)
}

type FabricDriftFinding = settings.FabricDriftFinding

func driftSummary(findings []FabricDriftFinding) (out0 string) {
	return settings.DriftSummary(findings)
}

const importPreviewTTL = settings.ImportPreviewTTL
const importPreviewCapacity = settings.ImportPreviewCapacity
const driftWatchFloor = settings.DriftWatchFloor

type pendingImport = settings.PendingImport
type importPreviewStore = settings.ImportPreviewStore

func newImportPreviewStore() (out0 *importPreviewStore, out1 error) {
	return settings.NewImportPreviewStore()
}

func changedModuleList(diff []FabricSettingDiff) (out0 []string) {
	return settings.ChangedModuleList(diff)
}

func cutFabricKey(key string) (out0 string, out1 string, out2 bool) {
	return settings.CutFabricKey(key)
}

type fabricSearchResponse = settings.FabricSearchResponse
type fabricImportPreviewResponse = settings.FabricImportPreviewResponse

const settingsImportTokenMaxBytes = settings.SettingsImportTokenMaxBytes

type fabricImportApplyRequest = settings.FabricImportApplyRequest
type fabricDriftResponse = settings.FabricDriftResponse

func equalThreatIntelSettings(a ThreatIntelFabricSettings, b ThreatIntelFabricSettings) (out0 bool) {
	return settings.EqualThreatIntelSettings(a, b)
}

func sysctlControlCatalog() (out0 []map[string]any) {
	return settings.SysctlControlCatalog()
}

type CanaryType = settings.CanaryType

const CanarySSHKey = settings.CanarySSHKey
const CanaryCloudCred = settings.CanaryCloudCred
const CanaryShadow = settings.CanaryShadow
const CanaryDotEnv = settings.CanaryDotEnv

type CanaryToken = settings.CanaryToken
type CanaryDeployer = settings.CanaryDeployer
type CanaryRemover = settings.CanaryRemover
type CanaryInventory = settings.CanaryInventory
